/*
 * SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use cda_interfaces::{
    Connectivity, DiagComm, DiagServiceError, DynamicPlugin, EcuGateway, EcuManager, EcuSecurity,
    EcuState, PayloadDecoder, PendingNrc, ServicePayload, TransmissionParameters,
    TransportResponse, UdsTransport, VariantDetection, VariantState,
    communication_control::{CommunicationGuard, PreemptibleCommunicationGuard},
    datatypes::RetryPolicy,
    diagservices::{DiagServiceResponse, UdsPayloadData},
    dlt_ctx, iso_14229_nrc,
    request_authorization::{UdsRequestSendContext, UdsRequestTarget},
    service_ids,
    uds::nrc,
    util::tracing::UdsHex,
};
use futures::FutureExt as _;
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, mpsc},
    task::JoinHandle,
};

use crate::{UdsEcuDb, UdsManager, types::UdsParameters};

/// Grace period for a per-request gateway task to finish cooperatively.
///
/// Dropping the previous attempt's response channel only *signals* that task
/// to stop; it does not guarantee the task has released whatever per-ECU
/// resource it holds (e.g. a `DoIP` connection mutex, or - critically for CAN,
/// which has no equivalent per-connection lock - an ISO-TP socket bound to
/// the same CAN ID pair the next attempt is about to open). Awaiting the
/// handle closes that gap. After this grace period, the stale task is aborted
/// and joined before another attempt may start.
const RETRY_TEARDOWN_GRACE: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug)]
pub(crate) enum CommunicationReadiness {
    /// Require communication to be enabled for the send.
    Enforce,
    /// Send without checking communication readiness.
    AssumeReady,
    /// Send as preemptible background work that does not block a disable and
    /// may be aborted by one (see `CommunicationAccess::acquire_preemptible`).
    ///
    /// Only for work that a `deinitialize` hook stops, such as tester present.
    Preemptible,
}

/// Keeps whichever communication guard a send holds alive for its duration.
enum HeldCommunication {
    #[expect(dead_code, reason = "held only for its drop")]
    Request(CommunicationGuard),
    #[expect(dead_code, reason = "held only for its drop")]
    Preemptible(PreemptibleCommunicationGuard),
}

/// A per-request gateway task together with the ECU permits it must hold until it has finished.
///
/// The normal path joins the task via [`await_gateway_task`]. Only when the request is
/// cancelled while the task is still running does `Drop` abort the task and spawn a small
/// holder task that releases the permits once the aborted task has really ended. This keeps
/// the common path free of an extra task spawn per request.
struct SupervisedGatewayTask {
    task: Option<JoinHandle<()>>,
    ecu_permits: Option<Arc<[OwnedSemaphorePermit]>>,
}

impl SupervisedGatewayTask {
    fn new(gateway_task: JoinHandle<()>, ecu_permits: Arc<[OwnedSemaphorePermit]>) -> Self {
        Self {
            task: Some(gateway_task),
            ecu_permits: Some(ecu_permits),
        }
    }
}

impl Drop for SupervisedGatewayTask {
    fn drop(&mut self) {
        let Some(task) = self.task.take() else {
            return;
        };
        if task.is_finished() {
            if let Some(result) = task.now_or_never() {
                log_gateway_task_result(result);
            }
            return;
        }
        task.abort();
        let ecu_permits = self.ecu_permits.take();
        // Without a runtime (shutdown) the task cannot run anymore, so the permits
        // can be released right away.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                log_gateway_task_result(task.await);
                drop(ecu_permits);
            });
        }
    }
}

fn log_gateway_task_result(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        tracing::debug!(%error, "Gateway task ended abnormally");
    }
}

/// Reports whether `security_plugin` is the void plugin that CDA-internal traffic is sent with.
///
/// Requests originating from a caller always carry the plugin created from their token.
pub(crate) fn is_void_plugin(security_plugin: &DynamicPlugin) -> bool {
    security_plugin.downcast_ref::<()>().is_some()
}

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    #[tracing::instrument(
        skip_all,
        fields(
            ecu_name = %ecu_name,
            service_name = %service.name,
            dlt_context = dlt_ctx!("UDS")
        )
    )]
    pub(crate) async fn send_with_optional_timeout(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
        timeout: Option<Duration>,
    ) -> Result<<T as PayloadDecoder>::Response, DiagServiceError> {
        let _guard = self.require_communication_ready()?;
        let ecu = self.uds_ecu_db(ecu_name)?;

        // Pre-send: gate on variant detection when the variant has never been
        // tested (see ``ecu_concluded_variant_detection``), and separately run
        // detection as a reachability probe for ECUs marked Offline (see
        // `needs_variant_detection`).
        {
            let status = ecu.read().await.ecu_status();
            if status.variant_state == VariantState::NotTested {
                self.uds_ecu_variant_detection_concluded(ecu_name).await?;
            } else if needs_variant_detection(&status) {
                tracing::debug!(
                    connectivity = ?status.connectivity,
                    "ECU is not online, probing it with variant detection before sending"
                );
                if let Err(e) = self.detect_variant_if_needed(ecu_name).await {
                    tracing::warn!(
                        ecu_name,
                        error = %e,
                        "Pre-send variant detection failed"
                    );
                }

                // Detection doubles as a reachability probe: if the ECU is still
                // Offline afterwards, the actual send is doomed to time out as
                // well - fail fast instead of waiting for a second timeout.
                if ecu.read().await.ecu_status().connectivity == Connectivity::Offline {
                    return Err(DiagServiceError::EcuOffline(ecu_name.to_owned()));
                }
            }
        }

        self.send_without_variant_guard(
            ecu_name,
            service,
            security_plugin,
            payload,
            map_to_json,
            timeout,
            CommunicationReadiness::Enforce,
        )
        .await
    }

    /// Inner send path that skips the variant detection guard.
    /// Used by `detect_variant` to avoid infinite recursion.
    #[allow(
        clippy::too_many_arguments,
        reason = "Arguments mirror the public send path plus variant-detection readiness"
    )]
    pub(crate) async fn send_without_variant_guard(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
        timeout: Option<Duration>,
        communication_readiness: CommunicationReadiness,
    ) -> Result<<T as PayloadDecoder>::Response, DiagServiceError> {
        let start = Instant::now();
        tracing::trace!(
            service = %service.name,
            payload = payload.as_ref().map(tracing::field::display),
            "Sending UDS request"
        );
        let ecu = self.uds_ecu_db(ecu_name)?;

        let payload = {
            let ecu = ecu.read().await;
            ecu.create_uds_payload(&service, security_plugin, payload, None)
                .await?
        };

        let payload_build_after = start.elapsed();

        // Inspect the subfunction byte for `suppressPosRspMsgIndicationBit` (bit 7).
        // When set, the ECU is not expected to send a positive response, so the
        // absence of a response must not be treated as a timeout/error (mirrors
        // the same check already applied for functional sends, see
        // `send_functional_to_gateway`).
        let expect_response = !payload.is_suppress_positive_response();

        let response = self
            .send_authorized_raw_payload(
                ecu_name,
                payload,
                Some(security_plugin),
                timeout,
                expect_response,
                communication_readiness,
            )
            .await;
        let response_after = start.elapsed().saturating_sub(payload_build_after);

        let response = match response {
            Ok(Some(msg)) => {
                self.uds_ecu_db(ecu_name)
                    .expect("ECU name has been already checked")
                    .read()
                    .await
                    .convert_from_uds(&service, &msg, map_to_json, None)
                    .await
            }
            Ok(None) => {
                // Only reachable when `expect_response` was `false`, i.e. the
                // suppress-positive-response bit was set: the ECU legitimately
                // did not respond. This is a success, not an error - mirror the
                // treatment already applied on the raw path (`send_genericservice`,
                // which maps `Ok(None)` to an empty result) by returning a
                // positive, empty response. Callers render it as no-content.
                Ok(<T as PayloadDecoder>::Response::empty_positive(
                    service.clone(),
                ))
            }
            Err(e) => Err(e),
        };

        let response_mapped = start
            .elapsed()
            .saturating_sub(payload_build_after)
            .saturating_sub(response_after);
        tracing::trace!(
            total_duration = ?start.elapsed(),
            payload_build_duration = ?payload_build_after,
            response_duration = ?response_after,
            mapping_duration = ?response_mapped,
            "UDS request timing breakdown"
        );

        response
    }
}

impl<S: EcuGateway, T: UdsEcuDb + VariantDetection + EcuSecurity> UdsManager<S, T> {
    /// Authorizes a fully resolved UDS request for a physical ECU through the security plugin.
    ///
    /// Samples the lock relevant to the ECU immediately before consulting the plugin. The void
    /// plugin marks CDA-internal traffic (variant detection, resets) and is never checked.
    ///
    /// # Errors
    /// Returns [`DiagServiceError::RequestNotAllowed`] if the plugin rejects the request.
    pub(crate) async fn authorize_physical_send(
        &self,
        ecu: &RwLock<T>,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        payload: &ServicePayload,
    ) -> Result<(), DiagServiceError> {
        if is_void_plugin(security_plugin) {
            return Ok(());
        }
        let target = UdsRequestTarget::Ecu {
            name: ecu_name.to_owned(),
            additional_fields: Vec::new(),
        };
        let context = UdsRequestSendContext {
            lock: self.request_lock_provider.current_lock(&target).await,
            target,
            payload,
        };
        ecu.read()
            .await
            .validate_request_send(security_plugin, &context)
            .await
    }

    /// Sends an internal raw payload to the ECU without caller authorization.
    ///
    /// Used for housekeeping traffic (tester present, session/security resets) that carries
    /// no request-scoped credentials and therefore skips the pre-send authorization hook.
    #[tracing::instrument(skip_all, fields(ecu_name = %ecu_name, dlt_context = dlt_ctx!("UDS")))]
    pub(crate) async fn send_with_raw_payload(
        &self,
        ecu_name: &str,
        payload: ServicePayload,
        timeout: Option<Duration>,
        expect_response: bool,
        communication_readiness: CommunicationReadiness,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        self.send_authorized_raw_payload(
            ecu_name,
            payload,
            None,
            timeout,
            expect_response,
            communication_readiness,
        )
        .await
    }

    #[allow(
        clippy::needless_continue,
        reason = "Explicit continue improves readability to make it clearer, which loop is being \
                  continued"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "Splitting the send/receive flow would reduce readability"
    )]
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(ecu_name = %ecu_name, dlt_context = dlt_ctx!("UDS"))
    )]
    /// Sends the raw payload to the ECU.
    ///
    /// When `security_plugin` is provided, the request is authorized immediately before every
    /// transmission attempt (including retries), and nothing is sent if it is denied.
    pub(crate) async fn send_authorized_raw_payload(
        &self,
        ecu_name: &str,
        payload: ServicePayload,
        security_plugin: Option<&DynamicPlugin>,
        timeout: Option<Duration>,
        expect_response: bool,
        communication_readiness: CommunicationReadiness,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        let _communication_guard = match communication_readiness {
            CommunicationReadiness::Enforce => Some(HeldCommunication::Request(
                self.require_communication_ready()?,
            )),
            CommunicationReadiness::Preemptible => Some(HeldCommunication::Preemptible(
                self.require_preemptible_communication()?,
            )),
            CommunicationReadiness::AssumeReady => None,
        };

        // todo: do we need to ensure that we do not send here
        // when we have an ongoing data transfer as well?
        let start = std::time::Instant::now();

        let ecu = self.uds_ecu_db(ecu_name)?;
        let (uds_params, transmission_params) = Self::ecu_send_params(ecu).await;
        let sent_sid = *payload.data.first().ok_or(DiagServiceError::BadPayload(
            "Cannot sent message without SID".to_owned(),
        ))?;
        let ecu_sem_key = ecu.read().await.request_lock_key();

        let ecu_permits = Arc::from(
            self.request_ecu_permits(vec![ecu_sem_key.clone()])
                .await
                .map_err(|error| {
                    tracing::error!(
                        ecu = ecu_name,
                        request_lock_key = %ecu_sem_key,
                        %error,
                        "Failed waiting for ECU request permit"
                    );
                    error
                })?,
        );
        let mut gateway_task = None;

        let rx_timeout = timeout.unwrap_or(uds_params.timeout_default);

        // Counts application-layer retries per ISO 14229-2:2021 Table 9
        // ("Client error handling"): a transmission failure, a raw receive
        // error, or a plain timeout with no response at all shall each cause
        // the client to repeat the last request, up to `CP_RepeatReqCountApp`
        // times (independent of, and not to be confused with, the NRC
        // 0x21/0x78/0x94 busy-repeat handling below, which has its own,
        // separate time-bounded retry policy).
        let mut app_retry_count: u32 = 0;
        let mut stats = ExchangeStats::default();

        // outer loop to retry sending frames, resend frames must deal with (N)ACK again
        let (response, sent_after) = 'send: loop {
            // Create a fresh response channel for every attempt. Each
            // `continue 'send` (transmission/receive error, plain timeout, or
            // NRC 0x21/0x94 busy-repeat) drops the previous attempt's
            // `response_rx` together with its sole `response_tx`, which in turn
            // fires `response_sender.closed()` in the gateway's per-request
            // task, signaling it to tear itself down.
            //
            // Reusing a single channel across attempts (as done previously)
            // kept every prior gateway task alive and subscribed to the same
            // sender; a stale task could then push a late response or error
            // into the shared channel and trip the receive-error branch below,
            // causing a retry to fire immediately instead of only after this
            // attempt's `rx_timeout` had elapsed.
            let (response_tx, mut response_rx) = mpsc::channel(2);

            // Dropping the previous attempt's channel only *signals* its
            // gateway task to stop; it does not guarantee that task has
            // actually finished releasing whatever per-ECU resource it holds
            // (e.g. a DoIP connection mutex, or an ISO-TP socket for CAN,
            // which has no equivalent lock). Await its handle before sending
            // the next attempt. A task exceeding `RETRY_TEARDOWN_GRACE` is
            // aborted and joined, so retries never overlap the stale task.
            if let Some(task) = gateway_task.take() {
                await_gateway_task(task, ecu_name).await;
            }

            if let Some(security_plugin) = security_plugin
                && let Err(e) = self
                    .authorize_physical_send(ecu, ecu_name, security_plugin, &payload)
                    .await
            {
                log_exchange(&payload.data, Err(&e), start.elapsed(), &stats);
                return Err(e);
            }

            match self
                .gateway
                .send(
                    transmission_params.clone(),
                    payload.clone(),
                    response_tx,
                    expect_response,
                )
                .await
            {
                Ok(handle) => {
                    gateway_task =
                        Some(SupervisedGatewayTask::new(handle, Arc::clone(&ecu_permits)));
                }
                Err(e) => {
                    if app_retry_count < uds_params.repeat_req_count_app {
                        app_retry_count = app_retry_count.saturating_add(1);
                        tracing::debug!(
                            ecu_name,
                            attempt = app_retry_count,
                            max_attempts = uds_params.repeat_req_count_app,
                            error = %e,
                            "Transmission error, repeating request (CP_RepeatReqCountApp)"
                        );
                        continue 'send;
                    }
                    // Tester present is a keep-alive and runs its own retry. A failed TP (or a functional
                    // TP without a response) is not reliable proof the ECU is gone, so only real service
                    // requests demote connectivity.
                    if sent_sid != service_ids::TESTER_PRESENT && e.demotes_connectivity() {
                        self.state_coordinator
                            .handle_ecu_disconnected(ecu_name)
                            .await;
                    }
                    stats.retries = app_retry_count;
                    log_exchange(&payload.data, Err(&e), start.elapsed(), &stats);
                    return Err(e);
                }
            }
            let sent_after = start.elapsed();

            // responses might be disabled, i.e. for functional tester presents...
            if !expect_response {
                // ...but wait until the message was (n)ack'd. Bounded by `rx_timeout`
                // so a gateway that never (n)acks and never closes the channel cannot
                // block this call forever.
                if tokio::time::timeout(rx_timeout, response_rx.recv())
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        ecu_name,
                        "Timed out waiting for (n)ack on a request with no expected response"
                    );
                }
                drop(response_rx);
                if let Some(task) = gateway_task.take() {
                    await_gateway_task(task, ecu_name).await;
                }
                stats.retries = app_retry_count;
                log_exchange(&payload.data, Ok(None), start.elapsed(), &stats);
                return Ok(None);
            }

            // Frames that do not answer this request must not extend the wait,
            // so the response timeout is an overall deadline for this attempt.
            // Only NRC 0x78 (response pending) moves it, by `CP_P6Star`.
            let mut rx_timeout_current = rx_timeout;
            let mut rx_deadline = rx_deadline_after(rx_timeout_current);

            // inner loop, deals with UDS frames only, i.e. used to read repeated frames
            // for response pending, without sending a new frame in between.
            let uds_result = 'read_uds_messages: loop {
                match tokio::time::timeout_at(rx_deadline, response_rx.recv()).await {
                    Ok(Some(result)) => match result {
                        Ok(Some(TransportResponse::UdsResponse(msg))) => {
                            // Every frame on this per-ECU channel is a reply of the ECU,
                            // also one that does not answer this request (e.g. a late
                            // answer to an earlier request).
                            // [[ dimpl~uds-ecu-reply-contact, Any reply of the ECU counts as contact, dimpl ]]
                            self.state_coordinator.handle_ecu_responded(ecu_name).await;
                            // if we received a response matching our sent SID, return it
                            // other responses are logged as warnings and ignored.
                            if !msg.data.is_empty() && msg.is_response_for_sid(sent_sid) {
                                // Validate that echo bytes (e.g. DID) in the response
                                // match those in the request (ISO 14229-1).
                                if !msg.has_matching_echo_bytes(&payload.data) {
                                    tracing::warn!(
                                        request = %UdsHex::new(&payload.data),
                                        response = %UdsHex::new(&msg.data),
                                        "Ignoring response with the right SID but other echo \
                                         bytes (e.g. DID)"
                                    );
                                    stats.ignored = stats.ignored.saturating_add(1);
                                    continue 'read_uds_messages;
                                }
                                break 'read_uds_messages Ok(msg);
                            }
                            tracing::warn!(
                                request = %UdsHex::new(&payload.data),
                                response = %UdsHex::new(&msg.data),
                                "Ignoring response to another request"
                            );
                            stats.ignored = stats.ignored.saturating_add(1);
                        }
                        Ok(Some(TransportResponse::Pending(pending))) => {
                            // Every pending NRC is a reply of the ECU.
                            self.state_coordinator.handle_ecu_responded(ecu_name).await;
                            match pending {
                                // BusyRepeatRequest and TemporarilyNotAvailable differ
                                // only in which com-params drive
                                // them: both mean "retry the whole request after a
                                // delay", unlike ResponsePending which keeps waiting below.
                                PendingNrc::BusyRepeatRequest { .. }
                                | PendingNrc::TemporarilyNotAvailable { .. } => {
                                    let (nrc, policy, completion_timeout, sleep_time) = if matches!(
                                        pending,
                                        PendingNrc::BusyRepeatRequest { .. }
                                    ) {
                                        (
                                            nrc::BUSY_REPEAT_REQUEST,
                                            &uds_params.rc_21_retry_policy,
                                            &uds_params.rc_21_completion_timeout,
                                            uds_params.rc_21_repeat_request_time,
                                        )
                                    } else {
                                        (
                                            nrc::TEMPORARILY_NOT_AVAILABLE,
                                            &uds_params.rc_94_retry_policy,
                                            &uds_params.rc_94_completion_timeout,
                                            uds_params.rc_94_repeat_request_time,
                                        )
                                    };
                                    if let Err(e) = validate_timeout_by_policy(
                                        ecu_name,
                                        nrc,
                                        policy,
                                        &start.elapsed(),
                                        completion_timeout,
                                    ) {
                                        break 'read_uds_messages Err(e);
                                    }
                                    // TRACE: the exchange line counts the repeats.
                                    tracing::trace!(
                                        delay = ?sleep_time,
                                        "Repeating request after NRC {}",
                                        NrcText(nrc)
                                    );
                                    stats.repeated = stats.repeated.saturating_add(1);
                                    cda_interfaces::util::tokio_ext::sleep_for(sleep_time).await;
                                    continue 'send; // continue 'send, will resend the message
                                }
                                PendingNrc::ResponsePending { .. } => {
                                    if let Err(e) = validate_timeout_by_policy(
                                        ecu_name,
                                        nrc::RESPONSE_PENDING,
                                        &uds_params.rc_78_retry_policy,
                                        &start.elapsed(),
                                        &uds_params.rc_78_completion_timeout,
                                    ) {
                                        break 'read_uds_messages Err(e);
                                    }
                                    tracing::trace!(
                                        "Response pending, waiting for the final response"
                                    );
                                    stats.pending = stats.pending.saturating_add(1);
                                    rx_timeout_current = uds_params.rc_78_timeout;
                                    rx_deadline = rx_deadline_after(rx_timeout_current);
                                    continue 'read_uds_messages; // continue reading UDS frames
                                }
                            }
                        }
                        Ok(response) => {
                            break 'read_uds_messages Err(DiagServiceError::UnexpectedResponse(
                                Some(format!("Unexpected response received: {response:?}")),
                            ));
                        }
                        Err(e) => {
                            tracing::debug!(
                                error = ?e,
                                "Error receiving UDS response from gateway"
                            );
                            // i.e. happens when the response is a NACK
                            // or no (n)ack was received before timeout.
                            // The Gateway will handle these cases and only
                            // return this error if there is no recovery path left.
                            // Per ISO 14229-2 Table 9 ("Response reception" error),
                            // repeat the last request up to CP_RepeatReqCountApp
                            // times before giving up.
                            if app_retry_count < uds_params.repeat_req_count_app {
                                app_retry_count = app_retry_count.saturating_add(1);
                                tracing::debug!(
                                    ecu_name,
                                    attempt = app_retry_count,
                                    max_attempts = uds_params.repeat_req_count_app,
                                    "Repeating request after receive error (CP_RepeatReqCountApp)"
                                );
                                continue 'send;
                            }
                            break 'read_uds_messages Err(e);
                        }
                    },
                    Ok(None) => {
                        // The gateway closed the response channel without
                        // delivering a usable response for this request (e.g.
                        // its per-request task ended after forwarding only
                        // non-matching frames, such as a wrong-DID echo that
                        // was ignored above). This is a "no response" condition
                        // per ISO 14229-2 Table 9, not an unexpected response:
                        // treat it exactly like a plain timeout, applying the
                        // CP_RepeatReqCountApp retry policy and ultimately
                        // surfacing DiagServiceError::Timeout.
                        tracing::debug!(
                            "Response channel closed with no matching response for request"
                        );
                        if app_retry_count < uds_params.repeat_req_count_app {
                            app_retry_count = app_retry_count.saturating_add(1);
                            tracing::debug!(
                                ecu_name,
                                attempt = app_retry_count,
                                max_attempts = uds_params.repeat_req_count_app,
                                "Repeating request after response channel closed \
                                 (CP_RepeatReqCountApp)"
                            );
                            continue 'send;
                        }
                        break 'read_uds_messages Err(DiagServiceError::Timeout);
                    }
                    Err(_) => {
                        // error means the tokio::time::timeout
                        // elapsed before a response was received
                        tracing::debug!(
                            timeout = ?rx_timeout_current,
                            "No response within timeout"
                        );
                        // Per ISO 14229-2 Table 9 (`tP_Client`/`tP*_Client`
                        // timeout), repeat the last request up to
                        // CP_RepeatReqCountApp times before giving up. This is
                        // independent of NRC 0x21/0x78/0x94 busy-repeat
                        // handling above, which is not affected by this
                        // counter and keeps its own, separate time-bounded
                        // retry policy.
                        if app_retry_count < uds_params.repeat_req_count_app {
                            app_retry_count = app_retry_count.saturating_add(1);
                            tracing::debug!(
                                ecu_name,
                                attempt = app_retry_count,
                                max_attempts = uds_params.repeat_req_count_app,
                                "Repeating request after timeout (CP_RepeatReqCountApp)"
                            );
                            continue 'send;
                        }
                        break 'read_uds_messages Err(DiagServiceError::Timeout);
                    }
                }
            };
            // `response_rx` (and its `response_tx`) are dropped here as this
            // attempt's scope ends, closing the channel and releasing the
            // gateway's per-request task and the ECU lock it holds.
            break 'send (uds_result, sent_after);
        };
        if let Some(task) = gateway_task.take() {
            await_gateway_task(task, ecu_name).await;
        }

        // Post-send: if a service send (not tester present) timed out,
        // the ECU is unreachable - notify the coordinator.
        // The coordinator will suppress this if variant detection is in progress.
        if sent_sid != service_ids::TESTER_PRESENT
            && response
                .as_ref()
                .is_err_and(DiagServiceError::demotes_connectivity)
        {
            self.state_coordinator
                .handle_ecu_disconnected(ecu_name)
                .await;
        }

        if let Ok(ref msg) = response
            && msg.is_positive_response_for_sid(sent_sid)
        {
            let ecu_mgr = self
                .uds_ecu_db(ecu_name)
                .expect("ECU name has been already checked");
            let ecu_read = ecu_mgr.read().await;
            if let Some(new_session) = payload.new_session {
                ecu_read
                    .set_service_state(service_ids::SESSION_CONTROL, new_session)
                    .await;
            }
            if let Some(new_security) = payload.new_security {
                ecu_read
                    .set_service_state(service_ids::SECURITY_ACCESS, new_security)
                    .await;
            }
            // An ECU reset ends the authenticated state (ISO 14229-1 clause 10.6.4).
            // A pending expiration finds the ECU deauthenticated and sends nothing.
            if sent_sid == service_ids::ECU_RESET
                && ecu_read.authentication_state().is_authenticated()
            {
                tracing::info!(ecu_name, "ECU reset, authentication state reset");
                ecu_read.set_authentication_state(
                    cda_interfaces::authentication::AuthenticationState::default(),
                );
            }
        }

        let finish = start.elapsed().saturating_sub(sent_after);
        tracing::trace!(
            total_duration = ?start.elapsed(),
            send_duration = ?sent_after,
            receive_duration = ?finish,
            "Raw UDS request timing breakdown"
        );
        stats.retries = app_retry_count;
        log_exchange(
            &payload.data,
            response.as_ref().map(Some),
            start.elapsed(),
            &stats,
        );

        response.map(Option::from)
    }

    pub(crate) async fn ecu_send_params(
        ecu: &RwLock<T>,
    ) -> (UdsParameters, TransmissionParameters) {
        let (uds_params, transmission_params) = {
            let ecu = ecu.read().await;
            (
                UdsParameters {
                    timeout_default: ecu.timeout_default(),
                    rc_21_retry_policy: ecu.rc_21_retry_policy(),
                    rc_21_completion_timeout: ecu.rc_21_completion_timeout(),
                    rc_21_repeat_request_time: ecu.rc_21_repeat_request_time(),
                    rc_78_retry_policy: ecu.rc_78_retry_policy(),
                    rc_78_completion_timeout: ecu.rc_78_completion_timeout(),
                    rc_78_timeout: ecu.rc_78_timeout(),
                    rc_94_retry_policy: ecu.rc_94_retry_policy(),
                    rc_94_completion_timeout: ecu.rc_94_completion_timeout(),
                    rc_94_repeat_request_time: ecu.rc_94_repeat_request_time(),
                    repeat_req_count_app: ecu.repeat_req_count_app(),
                },
                TransmissionParameters {
                    gateway_address: ecu.logical_gateway_address(),
                    timeout_ack: ecu.diagnostic_ack_timeout(),
                    ecu_name: ecu.ecu_name(),
                    repeat_request_count_transmission: ecu.repeat_request_count_transmission(),
                    transport: None,
                },
            )
        };
        (uds_params, transmission_params)
    }
}

#[async_trait::async_trait]
impl<S: EcuGateway, T: EcuManager> UdsTransport for UdsManager<S, T> {
    type Response = <T as PayloadDecoder>::Response;

    async fn send_with_timeout(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
        timeout: Duration,
    ) -> Result<Self::Response, DiagServiceError> {
        self.send_with_optional_timeout(
            ecu_name,
            service,
            security_plugin,
            payload,
            map_to_json,
            Some(timeout),
        )
        .await
    }

    async fn send(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> Result<Self::Response, DiagServiceError> {
        self.send_with_optional_timeout(
            ecu_name,
            service,
            security_plugin,
            payload,
            map_to_json,
            None,
        )
        .await
    }

    #[tracing::instrument(skip_all,
        fields(dlt_context = dlt_ctx!("UDS"))
    )]
    async fn send_genericservice(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        payload: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, DiagServiceError> {
        tracing::trace!(ecu_name = %ecu_name, payload = ?payload, "Sending raw UDS packet");

        let _guard = self.require_communication_ready()?;
        let ecu = self.uds_ecu_variant_detection_concluded(ecu_name).await?;

        let payload = ecu
            .read()
            .await
            .check_genericservice(security_plugin, payload)
            .await?;

        // See `send_without_variant_guard` for why this bit must be respected.
        let expect_response = !payload.is_suppress_positive_response();

        match self
            .send_authorized_raw_payload(
                ecu_name,
                payload,
                Some(security_plugin),
                timeout,
                expect_response,
                CommunicationReadiness::Enforce,
            )
            .await?
        {
            Some(response) => Ok(response.data),
            None => Ok(Vec::new()),
        }
    }
}

/// Decide whether variant detection must run before sending a UDS request.
///
/// Detection is required when
/// - the variant has not been tested yet (initial boot, or reconnect cleared
///   the variant to `NotTested`), or
/// - the ECU is `Offline` with a previously known variant state
///   (`Detected`/`NotDetected`). This covers ECUs behind a gateway: they share
///   the gateway's transport connection and never receive a per-ECU reconnect
///   event, so detection doubles as a reachability probe to bring them back
///   `Online`.
///
/// `Duplicate` ECUs are excluded: resolving a duplicate requires manual
/// intervention, re-running detection on every send would be pointless.
pub(crate) fn needs_variant_detection(status: &EcuState) -> bool {
    matches!(status.variant_state, VariantState::NotTested)
        || (status.connectivity == Connectivity::Offline
            && matches!(
                status.variant_state,
                VariantState::Detected { .. } | VariantState::NotDetected
            ))
}

/// Waits for a per-request gateway task to terminate before releasing its resources.
///
/// Dropping the previous attempt's response channel only signals that task to
/// stop; this actually confirms it has finished (and released whatever
/// per-ECU resource it was holding), closing the race between a stale task
/// and the next attempt's fresh one. If the grace period elapses first, the
/// task is aborted and joined.
async fn await_gateway_task(mut task: SupervisedGatewayTask, ecu_name: &str) {
    // The handle stays inside `task` while awaiting: if this future is cancelled, `Drop`
    // still aborts the gateway task and keeps the permits until it has finished.
    let Some(handle) = task.task.as_mut() else {
        return;
    };
    let result = match tokio::time::timeout(RETRY_TEARDOWN_GRACE, &mut *handle).await {
        Ok(result) => result,
        Err(_elapsed) => {
            tracing::warn!(
                ecu_name,
                grace_period = ?RETRY_TEARDOWN_GRACE,
                "Gateway task did not finish within the teardown grace period; aborting it"
            );
            handle.abort();
            (&mut *handle).await
        }
    };
    // Joined: nothing left for `Drop` to do, the permits are released with `task`.
    task.task = None;
    log_gateway_task_result(result);
}

/// What happened while waiting for the final response of one UDS request, reported by
/// [`log_exchange`].
#[derive(Default)]
struct ExchangeStats {
    /// NRC 0x78 (response pending) received.
    pending: u32,
    /// Request repeated after NRC 0x21 or 0x94.
    repeated: u32,
    /// Request repeated after a transmission error or timeout (`CP_RepeatReqCountApp`).
    retries: u32,
    /// Responses ignored because they did not answer the request.
    ignored: u32,
}

/// An NRC with its name for logs, e.g. `0x31 (Request Out Of Range)`.
struct NrcText(u8);

impl std::fmt::Display for NrcText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:#04x} ({})",
            self.0,
            iso_14229_nrc::get_nrc_code(self.0)
        )
    }
}

/// Logs one line per UDS request with its outcome, see ADR-009. Tester present is logged
/// at TRACE only if it got a positive or no response, as it is sent periodically.
fn log_exchange(
    request: &[u8],
    response: Result<Option<&ServicePayload>, &DiagServiceError>,
    duration: Duration,
    stats: &ExchangeStats,
) {
    let outcome = match response {
        Ok(Some(response)) => match response.data.as_slice() {
            [service_ids::NEGATIVE_RESPONSE, _, nrc, ..] => {
                format!(
                    "{} ({})",
                    UdsHex::new(&response.data),
                    iso_14229_nrc::get_nrc_code(*nrc)
                )
            }
            data => UdsHex::new(data).to_string(),
        },
        Ok(None) => "no response expected".to_owned(),
        Err(e) => format!("failed: {e}"),
    };
    let count = |count: u32| (count > 0).then_some(count);
    let (pending, repeated, retries, ignored) = (
        count(stats.pending),
        count(stats.repeated),
        count(stats.retries),
        count(stats.ignored),
    );
    let periodic = request.first() == Some(&service_ids::TESTER_PRESENT)
        && match response {
            Ok(Some(response)) => response.data.first() != Some(&service_ids::NEGATIVE_RESPONSE),
            Ok(None) => true,
            Err(_) => false,
        };
    let request = UdsHex::new(request);
    macro_rules! exchange {
        ($level:expr) => {
            tracing::event!(
                $level,
                pending,
                repeated,
                retries,
                ignored,
                "{request} -> {outcome} {duration:.1?}"
            )
        };
    }
    if periodic {
        exchange!(tracing::Level::TRACE);
    } else {
        exchange!(tracing::Level::DEBUG);
    }
}

/// Checks whether the retry policy of NRC 0x21, 0x78 or 0x94 allows to keep retrying.
/// The deadline for a response that is expected within `timeout` from now.
fn rx_deadline_after(timeout: Duration) -> tokio::time::Instant {
    // Longer timeouts never elapse in practice, and are clamped so that the
    // deadline cannot overflow.
    const MAX_RX_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 60 * 60);
    let now = tokio::time::Instant::now();
    now.checked_add(timeout.min(MAX_RX_TIMEOUT)).unwrap_or(now)
}

pub(crate) fn validate_timeout_by_policy(
    ecu_name: &str,
    nrc: u8,
    policy: &RetryPolicy,
    elapsed: &Duration,
    completion_timeout: &Duration,
) -> Result<(), DiagServiceError> {
    match policy {
        RetryPolicy::Disabled => {
            tracing::debug!(
                ecu_name = %ecu_name,
                "Retry policy for NRC {} is disabled, aborting",
                NrcText(nrc)
            );
            Err(DiagServiceError::Timeout)
        }
        RetryPolicy::ContinueUntilTimeout if elapsed > completion_timeout => {
            // DEBUG: the request summary reports the resulting timeout.
            tracing::debug!(
                ecu_name = %ecu_name,
                completion_timeout = ?completion_timeout,
                "ECU still answered NRC {} when the completion timeout elapsed, aborting",
                NrcText(nrc)
            );
            Err(DiagServiceError::Timeout)
        }
        RetryPolicy::ContinueUntilTimeout | RetryPolicy::ContinueUnlimited => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cda_interfaces::datatypes::RetryPolicy;

    use super::*;

    #[test]
    fn test_validate_timeout_by_policy_disabled() {
        let result = validate_timeout_by_policy(
            "ECU1",
            nrc::BUSY_REPEAT_REQUEST,
            &RetryPolicy::Disabled,
            &Duration::from_secs(1),
            &Duration::from_secs(5),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_timeout_by_policy_continue_until_timeout_not_expired() {
        let result = validate_timeout_by_policy(
            "ECU1",
            nrc::BUSY_REPEAT_REQUEST,
            &RetryPolicy::ContinueUntilTimeout,
            &Duration::from_secs(1),
            &Duration::from_secs(5),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_timeout_by_policy_continue_until_timeout_expired() {
        let result = validate_timeout_by_policy(
            "ECU1",
            nrc::BUSY_REPEAT_REQUEST,
            &RetryPolicy::ContinueUntilTimeout,
            &Duration::from_secs(10),
            &Duration::from_secs(5),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_timeout_by_policy_continue_until_timeout_equal() {
        let result = validate_timeout_by_policy(
            "ECU1",
            nrc::BUSY_REPEAT_REQUEST,
            &RetryPolicy::ContinueUntilTimeout,
            &Duration::from_secs(5),
            &Duration::from_secs(5),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_timeout_by_policy_continue_unlimited() {
        let result = validate_timeout_by_policy(
            "ECU1",
            nrc::BUSY_REPEAT_REQUEST,
            &RetryPolicy::ContinueUnlimited,
            &Duration::from_secs(100),
            &Duration::from_secs(1),
        );
        assert!(result.is_ok());
    }

    fn ecu_state(connectivity: Connectivity, variant_state: VariantState) -> EcuState {
        EcuState {
            connectivity,
            variant_state,
            variant_index: None,
        }
    }

    fn detected_variant() -> VariantState {
        VariantState::Detected {
            name: "TestVariant".to_owned(),
            is_base_variant: false,
            is_fallback: false,
        }
    }

    #[test]
    fn test_needs_variant_detection_not_tested() {
        // NotTested always triggers detection, regardless of connectivity.
        assert!(needs_variant_detection(&ecu_state(
            Connectivity::Online,
            VariantState::NotTested
        )));
        assert!(needs_variant_detection(&ecu_state(
            Connectivity::Offline,
            VariantState::NotTested
        )));
    }

    #[test]
    fn test_needs_variant_detection_offline_with_known_variant() {
        // Offline ECUs with a previously known variant state must be re-probed.
        // This is the recovery path for ECUs behind a gateway, which never
        // receive a per-ECU reconnect event.
        assert!(needs_variant_detection(&ecu_state(
            Connectivity::Offline,
            detected_variant()
        )));
        assert!(needs_variant_detection(&ecu_state(
            Connectivity::Offline,
            VariantState::NotDetected
        )));
    }

    #[test]
    fn test_needs_variant_detection_online_skips_detection() {
        assert!(!needs_variant_detection(&ecu_state(
            Connectivity::Online,
            detected_variant()
        )));
        assert!(!needs_variant_detection(&ecu_state(
            Connectivity::Online,
            VariantState::NotDetected
        )));
    }

    #[test]
    fn test_needs_variant_detection_duplicate_never_triggers() {
        // Duplicates require manual resolution, no automatic re-detection.
        assert!(!needs_variant_detection(&ecu_state(
            Connectivity::Online,
            VariantState::Duplicate
        )));
        assert!(!needs_variant_detection(&ecu_state(
            Connectivity::Offline,
            VariantState::Duplicate
        )));
    }
}

#[cfg(test)]
pub(crate) mod send_tests {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use cda_interfaces::{
        DiagServiceError, DynamicPlugin, EcuAddresses, EcuGateway, EcuRuntimeState, EcuSecurity,
        EcuStateManager, FunctionalTransport, HashMap, HashMapExtensions, NetworkTopology,
        PendingNrc, PhysicalTransport, ResetOutcome, ServicePayload, TesterPresentType,
        TransmissionParameters, TransportResponse, UDS_ID_RESPONSE_BITMASK, UdsSecurity,
        UdsSession, UdsTesterPresent, VariantDetection,
        communication_control::{
            ActivationCause, CommunicationAccess, CommunicationError, CommunicationGuard,
            CommunicationLifecycle, CommunicationOperation, CommunicationState,
            VariantDetectionMode,
        },
        datatypes::FaultConfig,
        service_ids,
    };
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use tokio::{
        sync::{Mutex, RwLock, mpsc, oneshot},
        task::JoinHandle,
    };

    use super::{CommunicationReadiness, RETRY_TEARDOWN_GRACE};
    use crate::{
        ListenerState, UdsEcuDb, UdsManager, VariantDetectionState,
        state_coordinator::EcuStateCoordinator,
        test_helpers::{TestEcuDb, TestGateway},
        tester_present::TesterPresentTask,
        types::{ResetTask, TesterPresentTaskId},
    };

    const TEST_COMMUNICATION_RETRY_AFTER: Duration = Duration::from_secs(2);

    impl<S: EcuGateway, T: UdsEcuDb + VariantDetection + EcuSecurity + EcuAddresses> UdsManager<S, T> {
        /// Test-only constructor that creates a `UdsManager` without spawning
        /// background tasks (variant detection, etc.), so `T` only needs the
        /// narrower trait bounds required by `send_with_raw_payload`.
        pub(crate) fn new_for_raw_payload_tests(
            gateway: S,
            ecus: Arc<HashMap<String, RwLock<T>>>,
            fault_config: FaultConfig,
            communication_access: Arc<dyn CommunicationAccess>,
        ) -> Self {
            let runtime_states: HashMap<String, EcuRuntimeState> = ecus
                .keys()
                .map(|name| (name.clone(), EcuRuntimeState::new()))
                .collect();
            let state_coordinator = EcuStateCoordinator::new(runtime_states);
            Self {
                ecus,
                gateway,
                data_transfers: Arc::new(Mutex::new(HashMap::default())),
                ecu_semaphores: Arc::new(Mutex::new(HashMap::default())),
                tester_present_tasks: Arc::new(RwLock::new(HashMap::default())),
                session_reset_tasks: Arc::new(RwLock::new(HashMap::default())),
                security_reset_tasks: Arc::new(RwLock::new(HashMap::default())),
                authentication_reset_tasks: Arc::new(RwLock::new(HashMap::default())),
                state_coordinator,
                functional_description_database: Arc::from(""),
                fault_config: Arc::new(fault_config),
                request_lock_provider: Arc::new(
                    cda_interfaces::request_authorization::NoRequestLockProvider,
                ),
                communication_access,
                communication_retry_after: TEST_COMMUNICATION_RETRY_AFTER,
                variant_detection: VariantDetectionState {
                    listener: Arc::new(Mutex::new(ListenerState::Closed)),
                    activity: cda_interfaces::VariantDetectionActivity::new(),
                },
            }
        }
    }

    fn disabled_communication_access() -> Arc<dyn CommunicationAccess> {
        struct Disabled;
        impl CommunicationAccess for Disabled {
            fn state(&self) -> CommunicationState {
                CommunicationState::Disabled
            }

            fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
                Err(CommunicationError::Disabled)
            }

            fn request_activate(&self, _cause: ActivationCause) -> CommunicationState {
                CommunicationState::Disabled
            }

            fn variant_detection(&self) -> VariantDetectionMode {
                VariantDetectionMode::Always
            }
        }
        Arc::new(Disabled)
    }

    /// Lifecycle phase modelled by [`FakeCommunicationAccess`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CommunicationPhase {
        Off,
        Enabling,
        Enabled,
        Disabling,
    }

    /// A `CommunicationAccess` fake with controllable `acquire` and
    /// `request_activate` behavior. Once "enabled" it delegates guard minting to
    /// [`enabled_communication_access_for_test`], so tests never mint a
    /// `CommunicationGuard` themselves.
    struct FakeCommunicationAccess {
        phase: std::sync::Mutex<CommunicationPhase>,
        activate_calls: std::sync::atomic::AtomicUsize,
        activate_succeeds: bool,
        real: Arc<dyn CommunicationAccess>,
    }

    impl FakeCommunicationAccess {
        fn new(initially_enabled: bool, activate_succeeds: bool) -> Arc<Self> {
            Arc::new(Self {
                phase: std::sync::Mutex::new(if initially_enabled {
                    CommunicationPhase::Enabled
                } else {
                    CommunicationPhase::Off
                }),
                activate_calls: std::sync::atomic::AtomicUsize::new(0),
                activate_succeeds,
                real: enabled_communication_access_for_test(),
            })
        }

        fn phase(&self) -> CommunicationPhase {
            *self.phase.lock().expect("fake phase lock poisoned")
        }

        fn set_phase(&self, phase: CommunicationPhase) {
            *self.phase.lock().expect("fake phase lock poisoned") = phase;
        }

        fn activate_call_count(&self) -> usize {
            self.activate_calls
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Models the window in which `initialize` runs: the transport is up,
        /// but the activation has not published `Enabled` yet.
        fn begin_enabling(&self) {
            self.set_phase(CommunicationPhase::Enabling);
        }

        /// Models the lifecycle worker publishing `Enabled`, which it does
        /// before calling any hook's `on_enabled`.
        fn finish_enabling(&self) {
            self.set_phase(CommunicationPhase::Enabled);
        }

        /// Models the activation ending without ever reaching `Enabled`, as
        /// happens when a later lifecycle hook or variant detection fails.
        fn abort_enabling(&self) {
            self.set_phase(CommunicationPhase::Off);
        }

        /// Models a disable being claimed. The controller moves the state to
        /// `Disabling` synchronously, before the worker deinitializes any hook,
        /// so once `Enabled` is published this can happen before the worker
        /// has called `on_enabled`.
        fn begin_disabling(&self) {
            self.set_phase(CommunicationPhase::Disabling);
        }

        /// Models the worker finishing a disable, after every hook's
        /// `deinitialize`.
        fn finish_disabling(&self) {
            self.set_phase(CommunicationPhase::Off);
        }
    }

    impl CommunicationAccess for FakeCommunicationAccess {
        fn state(&self) -> CommunicationState {
            match self.phase() {
                CommunicationPhase::Enabled => CommunicationState::Enabled,
                CommunicationPhase::Enabling => {
                    CommunicationState::Enabling(CommunicationOperation::EnableAndDetect)
                }
                CommunicationPhase::Off => CommunicationState::Disabled,
                CommunicationPhase::Disabling => CommunicationState::Disabling,
            }
        }

        fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
            match self.phase() {
                CommunicationPhase::Enabled => self.real.acquire(),
                CommunicationPhase::Enabling => Err(CommunicationError::Enabling),
                CommunicationPhase::Off => Err(CommunicationError::Disabled),
                CommunicationPhase::Disabling => Err(CommunicationError::Disabling),
            }
        }

        fn request_activate(&self, _cause: ActivationCause) -> CommunicationState {
            self.activate_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Fire-and-forget, like the real implementation. The fake models an
            // instant activation by flipping to `Enabled` synchronously, so a
            // retrying caller observes the effect.
            if self.activate_succeeds {
                self.set_phase(CommunicationPhase::Enabled);
                CommunicationState::Enabled
            } else {
                self.state()
            }
        }

        fn variant_detection(&self) -> VariantDetectionMode {
            VariantDetectionMode::Always
        }
    }

    /// Keeps a `response_sender` alive for the remainder of the test process,
    /// modelling a real gateway task that stays parked (holding its sender)
    /// after sending no usable response - e.g. an offline or answer-suppressing
    /// ECU that positively ACKs but never replies. This lets the caller's
    /// `rx_timeout` fire instead of the channel closing early (`recv() == None`).
    ///
    /// Closures that instead want to model a gateway which closes the channel
    /// after forwarding its frame(s) (e.g. the CAN gateway breaking after the
    /// first SID-matching response) must simply let the sender drop.
    fn park_sender(sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>) {
        type ParkedSenders = std::sync::Mutex<
            Vec<mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>>,
        >;
        static PARKED: std::sync::OnceLock<ParkedSenders> = std::sync::OnceLock::new();
        PARKED
            .get_or_init(|| std::sync::Mutex::new(Vec::new()))
            .lock()
            .unwrap()
            .push(sender);
    }

    /// Test gateway dedicated to exercising the retry-teardown synchronization
    /// in `send_with_raw_payload`: every `send` call immediately closes its
    /// response channel (as a stale gateway task would once it has forwarded
    /// its last usable message and moved to shutting down), but the *returned
    /// task handle* only resolves after `task_delay`, modelling a per-request
    /// task that is slow to actually finish (e.g. still releasing a
    /// connection lock or socket).
    ///
    /// Every invocation's timestamp is recorded in `send_times`, so tests can
    /// assert on the gap between successive attempts to verify the caller
    /// waited for the previous attempt's handle before issuing the next one.
    #[derive(Clone)]
    struct SlowTeardownGateway {
        task_delay: Duration,
        send_times: Arc<std::sync::Mutex<Vec<Instant>>>,
    }

    #[derive(Clone)]
    struct CancellationGateway {
        teardown_started: Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>,
        drop_checked: Arc<std::sync::Mutex<Option<oneshot::Sender<bool>>>>,
        request_gate: Arc<std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
    }

    struct GateCheckingDrop {
        drop_checked: Option<oneshot::Sender<bool>>,
        request_gate: Arc<std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
    }

    impl Drop for GateCheckingDrop {
        fn drop(&mut self) {
            let gate_was_held = self
                .request_gate
                .lock()
                .expect("request-gate lock must remain available")
                .as_ref()
                .is_some_and(|gate| Arc::clone(gate).try_acquire_owned().is_err());
            if let Some(drop_checked) = self.drop_checked.take() {
                let _ = drop_checked.send(gate_was_held);
            }
        }
    }

    impl PhysicalTransport for CancellationGateway {
        fn send(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
            _expect_uds_reply: bool,
        ) -> impl Future<Output = Result<JoinHandle<()>, DiagServiceError>> + Send {
            let teardown_started = self
                .teardown_started
                .lock()
                .expect("teardown-started sender lock must remain available")
                .take();
            let drop_checked = self
                .drop_checked
                .lock()
                .expect("drop-checked sender lock must remain available")
                .take();
            let request_gate = Arc::clone(&self.request_gate);
            async move {
                Ok(tokio::spawn(async move {
                    let _gate_checking_drop = GateCheckingDrop {
                        drop_checked,
                        request_gate,
                    };
                    let response = ServicePayload {
                        data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    };
                    let _ = response_sender
                        .send(Ok(Some(TransportResponse::UdsResponse(response))))
                        .await;
                    response_sender.closed().await;
                    if let Some(teardown_started) = teardown_started {
                        let _ = teardown_started.send(());
                    }
                    std::future::pending::<()>().await;
                }))
            }
        }

        fn ecu_online<T: EcuAddresses>(
            &self,
            _ecu_name: &str,
            _ecu_db: &RwLock<T>,
        ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
            std::future::ready(Ok(()))
        }
    }

    impl PhysicalTransport for SlowTeardownGateway {
        fn send(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
            _expect_uds_reply: bool,
        ) -> impl Future<Output = Result<tokio::task::JoinHandle<()>, DiagServiceError>> + Send
        {
            self.send_times.lock().unwrap().push(Instant::now());
            let delay = self.task_delay;
            async move {
                // Simulate the stale task's response-forwarding phase already
                // being over: drop the sender right away so the caller's
                // `recv()` observes the channel closing immediately, well
                // before `delay` elapses.
                drop(response_sender);
                Ok(tokio::task::spawn(async move {
                    cda_interfaces::util::tokio_ext::sleep_for(delay).await;
                }))
            }
        }

        fn ecu_online<T: EcuAddresses>(
            &self,
            _ecu_name: &str,
            _ecu_db: &RwLock<T>,
        ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
            std::future::ready(Ok(()))
        }
    }

    impl FunctionalTransport for SlowTeardownGateway {
        fn send_functional(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            _expected_ecu_logical_addrs: HashMap<u16, String>,
            _timeout: Duration,
            _expect_positive_response: bool,
        ) -> impl Future<
            Output = Result<
                HashMap<String, Result<ServicePayload, DiagServiceError>>,
                DiagServiceError,
            >,
        > + Send {
            std::future::ready(Ok(HashMap::new()))
        }
    }

    impl FunctionalTransport for CancellationGateway {
        fn send_functional(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            _expected_ecu_logical_addrs: HashMap<u16, String>,
            _timeout: Duration,
            _expect_positive_response: bool,
        ) -> impl Future<
            Output = Result<
                HashMap<String, Result<ServicePayload, DiagServiceError>>,
                DiagServiceError,
            >,
        > + Send {
            std::future::ready(Ok(HashMap::new()))
        }
    }

    impl NetworkTopology for SlowTeardownGateway {
        fn get_gateway_network_address(
            &self,
            _logical_address: u16,
        ) -> impl Future<Output = Option<String>> + Send {
            std::future::ready(None)
        }
    }

    impl NetworkTopology for CancellationGateway {
        fn get_gateway_network_address(
            &self,
            _logical_address: u16,
        ) -> impl Future<Output = Option<String>> + Send {
            std::future::ready(None)
        }
    }

    #[async_trait::async_trait]
    impl cda_interfaces::Shutdown for SlowTeardownGateway {
        async fn shutdown(&self) {}
    }

    #[async_trait::async_trait]
    impl cda_interfaces::Shutdown for CancellationGateway {
        async fn shutdown(&self) {}
    }

    // Test helpers

    fn make_test_payload(sid: u8, data: &[u8]) -> ServicePayload {
        let mut payload_data = vec![sid];
        payload_data.extend_from_slice(data);
        ServicePayload {
            data: payload_data,
            source_address: 0x0E00,
            target_address: 0x0001,
            new_session: None,
            new_security: None,
        }
    }

    fn make_manager(gateway: TestGateway) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::new()),
        )]));
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        )
    }

    fn make_manager_with_timeout_default(
        gateway: TestGateway,
        timeout_default: Duration,
    ) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::with_timeout_default(timeout_default)),
        )]));
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        )
    }

    fn make_manager_with_timeout_default_and_repeat_req_count_app(
        gateway: TestGateway,
        timeout_default: Duration,
        repeat_req_count_app: u32,
    ) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::with_timeout_default_and_repeat_req_count_app(
                timeout_default,
                repeat_req_count_app,
            )),
        )]));
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        )
    }

    fn make_manager_no_ecus(gateway: TestGateway) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::new());
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        )
    }

    fn make_manager_with_access(
        gateway: TestGateway,
        communication_access: Arc<dyn CommunicationAccess>,
    ) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::new());
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            communication_access,
        )
    }

    fn make_manager_with_ecu_and_access(
        gateway: TestGateway,
        communication_access: Arc<dyn CommunicationAccess>,
    ) -> UdsManager<TestGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::new()),
        )]));
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            communication_access,
        )
    }

    fn make_gateway() -> TestGateway {
        TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                let msg = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(msg))).ok();
                Ok(())
            }),
        }
    }

    #[tokio::test]
    async fn send_with_raw_payload_enforces_communication_readiness() {
        let manager = make_manager(make_gateway());
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::Enforce,
            )
            .await;

        assert!(matches!(
            result,
            Err(DiagServiceError::CommunicationNotReady { .. })
        ));
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_positive_response() {
        let gateway = make_gateway();
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let response = result.expect("should be Ok");
        assert!(response.is_some());
        let msg = response.expect("should have message");
        assert_eq!(
            msg.data,
            vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01]
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_no_response_expected() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Gateway sends an ack (None) indicating message was sent
                response_tx.try_send(Ok(None)).ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                false,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        assert!(result.expect("should be Ok").is_none());
    }

    /// A request with `suppressPosRspMsgIndicationBit` set (here
    /// `ECUReset 0x81`) drives `expect_response = false`, so
    /// `send_with_raw_payload` completes with `Ok(None)` once the frame is
    /// (n)ack'd - never a `Timeout`/`NoResponse` error - even though the ECU
    /// deliberately sends no response. `send_without_variant_guard` then
    /// converts this `Ok(None)` into a positive, empty decoded response via
    /// `DiagServiceResponse::empty_positive` (unit-tested in cda-core), which
    /// callers render as no-content instead of an error.
    #[tokio::test]
    async fn test_send_with_raw_payload_suppress_positive_response_returns_ok_none() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Only an ack (None); the ECU sends no positive response.
                response_tx.try_send(Ok(None)).ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        // ECUReset (0x11) with SPRMIB bit set on the subfunction byte (0x81).
        let payload = make_test_payload(service_ids::ECU_RESET, &[0x81]);
        assert!(
            payload.is_suppress_positive_response(),
            "test payload must have the suppress-positive-response bit set"
        );
        let expect_response = !payload.is_suppress_positive_response();

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                expect_response,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok(), "expected Ok(None), got {result:?}");
        assert!(
            result.expect("should be Ok").is_none(),
            "suppressed response must yield Ok(None), not a decoded payload"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_ecu_not_found() {
        let gateway = TestGateway {
            send_fn: Arc::new(|_, _| Ok(())),
        };
        let manager = make_manager_no_ecus(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "NonExistent",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(DiagServiceError::NotFound(_))),
            "Expected NotFound error"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_empty_payload_returns_bad_payload() {
        let gateway = TestGateway {
            send_fn: Arc::new(|_, _| Ok(())),
        };
        let manager = make_manager(gateway);
        let empty_payload = ServicePayload {
            data: vec![],
            source_address: 0x0E00,
            target_address: 0x0001,
            new_session: None,
            new_security: None,
        };

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                empty_payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(DiagServiceError::BadPayload(_))),
            "Expected BadPayload error"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_gateway_send_error() {
        let gateway = TestGateway {
            send_fn: Arc::new(|_, _| Err(DiagServiceError::EcuOffline("TestECU".to_string()))),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(DiagServiceError::EcuOffline(_))),
            "Expected EcuOffline error"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_timeout() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Model a parked gateway task: keep the channel open with no
                // response so the caller's rx_timeout fires (instead of the
                // channel closing early).
                park_sender(response_tx);
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                Some(Duration::from_millis(50)),
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error"
        );
    }

    /// Regression test (mirrors the `test_wrong_did_in_response_returns_504`
    /// CAN integration test): when the ECU replies with the correct SID but a
    /// mismatched echo (e.g. wrong DID), that frame is ignored and the gateway
    /// then closes the response channel. This must surface as
    /// `DiagServiceError::Timeout` (HTTP 504), not `UnexpectedResponse` (HTTP
    /// 500). With a per-attempt channel, the closed channel yields
    /// `recv() == None`, which the read loop now treats as a "no response"
    /// condition per ISO 14229-2 Table 9.
    #[tokio::test]
    async fn test_send_with_raw_payload_wrong_echo_then_channel_close_is_timeout() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Correct SID (0x62 for 0x22) but wrong DID (0xF200 instead of
                // 0xF190) plus fake data. The read loop matches the SID, sees
                // the mismatched echo bytes, ignores the frame, and loops back
                // to recv(); the gateway task then ends and drops its sender.
                let msg = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![
                        service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                        0xF2,
                        0x00,
                        0x41,
                        0x42,
                        0x43,
                        0x44,
                    ],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(msg))).ok();
                Ok(())
            }),
        };
        // No app-layer retries so the first channel-close resolves directly.
        let manager = make_manager_with_timeout_default_and_repeat_req_count_app(
            gateway,
            Duration::from_millis(50),
            0,
        );
        // Request: 22 F1 90 (ReadDataByIdentifier, DID 0xF190).
        let payload = make_test_payload(service_ids::READ_DATA_BY_IDENTIFIER, &[0xF1, 0x90]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout (504) for wrong-DID response then channel close, got {result:?}"
        );
    }

    /// Frames that do not answer the request (here positive `TesterPresent`
    /// responses) are ignored and must not extend the response timeout: the
    /// request times out after `CP_P6Max`, although such frames keep arriving
    /// more often than that.
    #[tokio::test(start_paused = true)]
    async fn test_send_with_raw_payload_unrelated_frames_do_not_extend_timeout() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                tokio::spawn(async move {
                    for _ in 0..20 {
                        cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(40)).await;
                        let unrelated = TransportResponse::UdsResponse(ServicePayload {
                            data: vec![service_ids::TESTER_PRESENT | UDS_ID_RESPONSE_BITMASK, 0x00],
                            source_address: 0x0001,
                            target_address: 0x0E00,
                            new_session: None,
                            new_security: None,
                        });
                        if response_tx.send(Ok(Some(unrelated))).await.is_err() {
                            return;
                        }
                    }
                    park_sender(response_tx);
                });
                Ok(())
            }),
        };
        let timeout = Duration::from_millis(100);
        let manager =
            make_manager_with_timeout_default_and_repeat_req_count_app(gateway, timeout, 0);
        let payload = make_test_payload(service_ids::READ_DATA_BY_IDENTIFIER, &[0xF1, 0x90]);

        let start = tokio::time::Instant::now();
        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout, got {result:?}"
        );
        assert!(
            elapsed < timeout * 2,
            "Unrelated frames extended the response timeout of {timeout:?} to {elapsed:?}"
        );
    }

    /// ISO 14229-2:2021 Table 9 ("Client error handling"): on a plain timeout
    /// with no response at all, the client shall repeat the last request, up
    /// to `CP_RepeatReqCountApp` times (worst case: `1 + N` total
    /// transmissions).
    #[tokio::test]
    async fn test_send_with_raw_payload_retries_on_timeout_up_to_repeat_req_count_app() {
        let send_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let send_count_clone = Arc::clone(&send_count);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                send_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Never send any response - every attempt times out. Park the
                // sender so the channel stays open and the caller's rx_timeout
                // fires for each attempt.
                park_sender(response_tx);
                Ok(())
            }),
        };
        let repeat_req_count_app = 3;
        let manager = make_manager_with_timeout_default_and_repeat_req_count_app(
            gateway,
            Duration::from_millis(20),
            repeat_req_count_app,
        );
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error, got {result:?}"
        );
        assert_eq!(
            send_count.load(std::sync::atomic::Ordering::SeqCst),
            1 + repeat_req_count_app,
            "Expected exactly 1 original transmission + {repeat_req_count_app} repeats"
        );
    }

    /// ISO 14229-2:2021 Table 9: a request-transmission failure shall also be
    /// repeated up to `CP_RepeatReqCountApp` times, and should succeed once
    /// the gateway accepts a subsequent attempt.
    #[tokio::test]
    async fn test_send_with_raw_payload_retries_on_transmission_error_then_succeeds() {
        let call_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = Arc::clone(&call_count);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                let count = call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if count < 2 {
                    // First two attempts fail to transmit at all.
                    return Err(DiagServiceError::SendFailed("simulated".to_owned()));
                }
                let msg = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(msg))).ok();
                Ok(())
            }),
        };
        let manager = make_manager_with_timeout_default_and_repeat_req_count_app(
            gateway,
            Duration::from_secs(5),
            3,
        );
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok(), "Expected eventual success, got {result:?}");
        assert_eq!(
            call_count.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "Expected 2 failed transmission attempts + 1 successful one"
        );
    }

    /// Regression test for the "immediate retry" bug observed on offline/answer-
    /// suppressing ECUs (positive ACK, then no UDS reply). Previously a single
    /// response channel was shared across all retries, so a stale gateway task
    /// from a prior attempt could push a late response/error into that shared
    /// channel and trip the receive-error branch, firing the next
    /// `CP_RepeatReqCountApp` retry *immediately* instead of only after this
    /// attempt's `rx_timeout` had elapsed (see log.pcapng: retry #1 correctly
    /// waited ~`P6Max`, retry #2 fired ~1ms later).
    ///
    /// With a per-attempt channel, dropping the previous attempt's
    /// `response_rx`/`response_tx` closes the stale task's sender, so a late
    /// error injected into a *prior* attempt's sender cannot reach the current
    /// attempt. Every retry must therefore be gated by the full timeout, so the
    /// total elapsed time is `(1 + repeat_req_count_app) * timeout`.
    #[tokio::test]
    async fn test_stale_task_error_does_not_cause_sub_timeout_retry() {
        // Holds the `response_tx` handed to the *previous* attempt, so we can
        // simulate a stale gateway task pushing a late error into it after the
        // next attempt has already started.
        type ResponseSender = mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>;
        let prev_tx: Arc<std::sync::Mutex<Option<ResponseSender>>> =
            Arc::new(std::sync::Mutex::new(None));
        let send_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

        let prev_tx_clone = Arc::clone(&prev_tx);
        let send_count_clone = Arc::clone(&send_count);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                send_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Simulate the stale task of the *previous* attempt delivering a
                // late receive-error. Post-fix the previous sender is already
                // closed (its `response_rx` was dropped), so this is a no-op and
                // must not influence the current attempt.
                if let Some(stale) = prev_tx_clone.lock().unwrap().take() {
                    let _ = stale.try_send(Err(DiagServiceError::NoResponse(
                        "stale task late error".to_owned(),
                    )));
                }
                // Retain this attempt's sender as the "previous" one for the
                // next attempt, and otherwise never answer -> this attempt must
                // time out on its own channel.
                *prev_tx_clone.lock().unwrap() = Some(response_tx);
                Ok(())
            }),
        };

        let repeat_req_count_app = 2;
        let timeout = Duration::from_millis(50);
        let manager = make_manager_with_timeout_default_and_repeat_req_count_app(
            gateway,
            timeout,
            repeat_req_count_app,
        );
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let start = std::time::Instant::now();
        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error, got {result:?}"
        );
        assert_eq!(
            send_count.load(std::sync::atomic::Ordering::SeqCst),
            1 + repeat_req_count_app,
            "Expected exactly 1 original transmission + {repeat_req_count_app} repeats"
        );
        // The crux: each attempt (including retries) must wait its full timeout.
        // Pre-fix, the stale error tripped the receive-error branch and retries
        // fired near-instantly, so total elapsed was ~one timeout. Require the
        // total to be at least the sum for all attempts.
        let min_expected = timeout * (1 + repeat_req_count_app);
        assert!(
            elapsed >= min_expected,
            "Retries fired before their timeout elapsed: total {elapsed:?} < expected \
             {min_expected:?} (stale-task error must not trigger a sub-timeout retry)"
        );
    }

    /// NRC 0x21 (`BusyRepeatRequest`) busy-repeat handling is independent of
    /// `CP_RepeatReqCountApp`: once its own, time-bounded completion timeout
    /// is exhausted, the result must still be `Timeout`, without any
    /// additional application-layer retries layered on top (ISO 14229-2
    /// Table 9's repeat-on-timeout applies to a *raw* timeout with no
    /// response at all, not to NRC-driven busy-repeat exhaustion).
    #[tokio::test]
    async fn test_send_with_raw_payload_nrc_busy_repeat_exhaustion_not_subject_to_app_level_retry()
    {
        let send_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let send_count_clone = Arc::clone(&send_count);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                send_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Always respond with NRC 0x21 (BusyRepeatRequest).
                response_tx
                    .try_send(Ok(Some(TransportResponse::Pending(
                        PendingNrc::BusyRepeatRequest {
                            source_address: 0x0001,
                        },
                    ))))
                    .ok();
                Ok(())
            }),
        };
        // A short rc_21_completion_timeout via a short overall test bound:
        // TestEcuDb's rc_21_completion_timeout is 10s and rc_21_repeat_request_time
        // is 10ms, so this test would take too long to exhaust naturally;
        // instead, this test only asserts that the NRC-driven `continue 'send`
        // path (busy-repeat) is not itself gated by `repeat_req_count_app` by
        // running a bounded number of iterations and confirming the call
        // count exceeds `repeat_req_count_app` (which would be impossible if
        // the two mechanisms were conflated).
        let repeat_req_count_app = 1;
        let manager = make_manager_with_timeout_default_and_repeat_req_count_app(
            gateway,
            Duration::from_millis(50),
            repeat_req_count_app,
        );
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = tokio::time::timeout(
            Duration::from_millis(200),
            manager.send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            ),
        )
        .await;

        // The overall test-level timeout fires first (NRC busy-repeat keeps
        // going well past repeat_req_count_app+1 sends), proving the NRC loop
        // is not bounded by `repeat_req_count_app`.
        assert!(
            result.is_err(),
            "Expected the NRC busy-repeat loop to still be running after the test timeout"
        );
        assert!(
            send_count.load(std::sync::atomic::Ordering::SeqCst) > 1 + repeat_req_count_app,
            "NRC busy-repeat retries must not be bounded by CP_RepeatReqCountApp"
        );
    }

    /// Regression test: sends that omit an explicit timeout
    /// must fall back to the ECU's configured `CP_P6Max`-backed
    /// `UdsComParams::timeout_default`, not a hardcoded literal. Previously,
    /// `gather_detection_responses` (in `variant.rs`) hardcoded a 10s timeout
    /// for every `0x22 F100` variant-detection send, ignoring the ECU's
    /// actual configured response timeout entirely. The fix changed that
    /// call site to pass `None` instead, relying on exactly the fallback
    /// (`timeout.unwrap_or(uds_params.timeout_default)`) exercised here.
    ///
    /// This test exercises `send_with_raw_payload` directly rather than
    /// `gather_detection_responses`/`detect_variant` itself, since those
    /// require the full `EcuManager` trait (a much larger surface than the
    /// `UdsEcuDb + VariantDetection` bound used by the existing test double
    /// in this module), which is out of proportion for this scoped fix.
    #[tokio::test]
    async fn test_send_with_raw_payload_uses_configured_timeout_default_when_none() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Don't send any response - the call must time out based on
                // the ECU's configured `timeout_default`. Park the sender so
                // the channel stays open until that timeout fires.
                park_sender(response_tx);
                Ok(())
            }),
        };
        let short_timeout = Duration::from_millis(100);
        let manager = make_manager_with_timeout_default(gateway, short_timeout);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let start = std::time::Instant::now();
        // No explicit timeout: must fall back to `uds_params.timeout_default`
        // (this is exactly what `send_without_variant_guard` does when
        // called from `gather_detection_responses` post-fix).
        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error, got {result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "Expected timeout close to the configured {short_timeout:?}, but took {elapsed:?} (a \
             regression would hardcode ~10s here)"
        );
        assert!(
            elapsed >= short_timeout,
            "Timeout fired earlier than the configured {short_timeout:?}: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_busy_repeat_request_then_success() {
        let call_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                let count = call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if count == 0 {
                    response_tx
                        .try_send(Ok(Some(TransportResponse::Pending(
                            PendingNrc::BusyRepeatRequest {
                                source_address: 0x0001,
                            },
                        ))))
                        .ok();
                } else {
                    let msg = TransportResponse::UdsResponse(ServicePayload {
                        data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    });
                    response_tx.try_send(Ok(Some(msg))).ok();
                }
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let msg = result.expect("should be Ok").expect("should have message");
        assert_eq!(
            msg.data,
            vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01]
        );
        assert!(call_count.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_response_pending_then_success() {
        let call_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                let count = call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if count == 0 {
                    // First send ResponsePending, then the actual message
                    response_tx
                        .try_send(Ok(Some(TransportResponse::Pending(
                            PendingNrc::ResponsePending {
                                source_address: 0x0001,
                            },
                        ))))
                        .ok();
                    response_tx
                        .try_send(Ok(Some(TransportResponse::UdsResponse(ServicePayload {
                            data: vec![
                                service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK,
                                0x01,
                            ],
                            source_address: 0x0001,
                            target_address: 0x0E00,
                            new_session: None,
                            new_security: None,
                        }))))
                        .ok();
                }
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let msg = result.expect("should be Ok").expect("should have message");
        assert_eq!(
            msg.data,
            vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01]
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_temporarily_not_available_then_success() {
        let call_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                let count = call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if count == 0 {
                    response_tx
                        .try_send(Ok(Some(TransportResponse::Pending(
                            PendingNrc::TemporarilyNotAvailable {
                                source_address: 0x0001,
                            },
                        ))))
                        .ok();
                } else {
                    let msg = TransportResponse::UdsResponse(ServicePayload {
                        data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    });
                    response_tx.try_send(Ok(Some(msg))).ok();
                }
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let msg = result.expect("should be Ok").expect("should have message");
        assert_eq!(
            msg.data,
            vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x01]
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_negative_response() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // NRC 0x7F, SID 0x10, NRC code 0x22 (conditionsNotCorrect)
                let msg = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![
                        service_ids::NEGATIVE_RESPONSE,
                        service_ids::SESSION_CONTROL,
                        0x22, /* conditionsNotCorrect */
                    ],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(msg))).ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let msg = result.expect("should be Ok").expect("should have message");
        // Negative response: 0x7F + original SID + NRC
        assert_eq!(
            msg.data,
            vec![
                service_ids::NEGATIVE_RESPONSE,
                service_ids::SESSION_CONTROL,
                0x22
            ]
        );
    }

    fn nrc_response(sid: u8, nrc: u8) -> TransportResponse {
        TransportResponse::UdsResponse(ServicePayload {
            data: vec![service_ids::NEGATIVE_RESPONSE, sid, nrc],
            source_address: 0x0001,
            target_address: 0x0E00,
            new_session: None,
            new_security: None,
        })
    }

    fn last_seen_of(manager: &UdsManager<TestGateway, TestEcuDb>) -> Option<std::time::SystemTime> {
        manager
            .state_coordinator
            .get_handle("TestECU")
            .expect("handle exists")
            .state
            .last_seen()
    }

    async fn send_for_contact(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        payload: ServicePayload,
        expect_response: bool,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                expect_response,
                CommunicationReadiness::AssumeReady,
            )
            .await
    }

    /// A request to an `AssumedOnline` ECU whose gateway has no connection (yet)
    /// keeps the ECU's state, so the restored variant survives while the gateway
    /// is still reconnecting.
    /// [[ test~ecu-state-assumed-online-keeps-state-without-gateway, A request to an assumed online ECU without a gateway connection keeps its state, test ]]
    #[tokio::test]
    async fn assumed_online_ecu_without_gateway_connection_keeps_state() {
        use cda_interfaces::Connectivity;

        for (before, after) in [
            (Connectivity::AssumedOnline, Connectivity::AssumedOnline),
            (Connectivity::Online, Connectivity::Online),
        ] {
            let gateway = TestGateway {
                send_fn: Arc::new(|_, _| Err(DiagServiceError::EcuOffline("TestECU".to_owned()))),
            };
            let manager = make_manager(gateway);
            let state = &manager
                .state_coordinator
                .get_handle("TestECU")
                .expect("handle exists")
                .state;
            state.ecu_state.write().unwrap().connectivity = before;

            let result = send_for_contact(
                &manager,
                make_test_payload(service_ids::SESSION_CONTROL, &[0x01]),
                true,
            )
            .await;

            assert!(matches!(result, Err(DiagServiceError::EcuOffline(_))));
            assert_eq!(state.status().connectivity, after, "{before:?}");
        }
    }

    /// 0x78 followed by silence ends in a timeout, but the ECU replied.
    /// [[ test~uds-ecu-reply-contact, A response-pending reply counts as contact even if the request times out, test ]]
    #[tokio::test(start_paused = true)]
    async fn reply_contact_response_pending_then_timeout_updates_last_seen() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                response_tx
                    .try_send(Ok(Some(TransportResponse::Pending(
                        PendingNrc::ResponsePending {
                            source_address: 0x0001,
                        },
                    ))))
                    .ok();
                park_sender(response_tx);
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        assert_eq!(last_seen_of(&manager), None);

        let result = send_for_contact(
            &manager,
            make_test_payload(service_ids::SESSION_CONTROL, &[0x01]),
            true,
        )
        .await;

        assert!(matches!(result, Err(DiagServiceError::Timeout)));
        assert!(last_seen_of(&manager).is_some());
    }

    /// A negative response is a reply of the ECU.
    #[tokio::test]
    async fn reply_contact_negative_response_updates_last_seen() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                response_tx
                    .try_send(Ok(Some(nrc_response(service_ids::SESSION_CONTROL, 0x22))))
                    .ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        assert_eq!(last_seen_of(&manager), None);

        let result = send_for_contact(
            &manager,
            make_test_payload(service_ids::SESSION_CONTROL, &[0x01]),
            true,
        )
        .await;

        assert!(
            matches!(result, Ok(Some(ref msg)) if msg.data.first() == Some(&service_ids::NEGATIVE_RESPONSE))
        );
        assert!(last_seen_of(&manager).is_some());
    }

    /// A frame with another SID followed by silence ends in a timeout, but the
    /// frame is still a reply of the ECU (e.g. a late answer to an earlier request).
    #[tokio::test(start_paused = true)]
    async fn reply_contact_other_sid_then_timeout_updates_last_seen() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                response_tx
                    .try_send(Ok(Some(TransportResponse::UdsResponse(ServicePayload {
                        data: vec![
                            service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                            0xF1,
                            0x90,
                        ],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    }))))
                    .ok();
                park_sender(response_tx);
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        assert_eq!(last_seen_of(&manager), None);

        let result = send_for_contact(
            &manager,
            make_test_payload(service_ids::SESSION_CONTROL, &[0x01]),
            true,
        )
        .await;

        assert!(matches!(result, Err(DiagServiceError::Timeout)));
        assert!(last_seen_of(&manager).is_some());
    }

    /// A positive response with mismatched echo bytes (here another DID) followed
    /// by silence ends in a timeout: the frame does not answer the request, but
    /// it is still a reply of the ECU.
    #[tokio::test(start_paused = true)]
    async fn reply_contact_mismatched_echo_then_timeout_updates_last_seen() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                response_tx
                    .try_send(Ok(Some(TransportResponse::UdsResponse(ServicePayload {
                        data: vec![
                            service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                            0xF1,
                            0x87,
                        ],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    }))))
                    .ok();
                park_sender(response_tx);
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        assert_eq!(last_seen_of(&manager), None);

        let result = send_for_contact(
            &manager,
            make_test_payload(service_ids::READ_DATA_BY_IDENTIFIER, &[0xF1, 0x90]),
            true,
        )
        .await;

        assert!(matches!(result, Err(DiagServiceError::Timeout)));
        assert!(last_seen_of(&manager).is_some());
    }

    /// A request with a suppressed positive response is not a contact, even if
    /// the ECU answers it with an NRC: the request ends with the (n)ack.
    /// [[ test~uds-suppressed-response-no-contact, A suppressed positive response does not update `last_seen`, test ]]
    #[tokio::test]
    async fn reply_contact_suppressed_positive_keeps_last_seen() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                response_tx.try_send(Ok(None)).ok();
                response_tx
                    .try_send(Ok(Some(nrc_response(service_ids::ECU_RESET, 0x22))))
                    .ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::ECU_RESET, &[0x81]);

        let result = send_for_contact(&manager, payload, false).await;

        assert!(matches!(result, Ok(None)));
        assert_eq!(last_seen_of(&manager), None);
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_custom_timeout() {
        let gateway = make_gateway();
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                Some(Duration::from_secs(1)),
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_sets_session_state_on_positive_response() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                let msg = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x03],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(msg))).ok();
                Ok(())
            }),
        };

        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::new()),
        )]));
        let manager: UdsManager<TestGateway, TestEcuDb> = UdsManager::new_for_raw_payload_tests(
            gateway,
            Arc::clone(&ecus),
            FaultConfig::default(),
            disabled_communication_access(),
        );

        // Payload with new_session set - should be stored on positive response
        let payload = ServicePayload {
            data: vec![service_ids::SESSION_CONTROL, 0x03],
            source_address: 0x0E00,
            target_address: 0x0001,
            new_session: Some("extended".to_string()),
            new_security: None,
        };

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());

        // Verify the session state was stored
        let ecu = ecus.get("TestECU").expect("ECU should exist");
        let ecu_read = ecu.read().await;
        let session_state = ecu_read
            .get_service_state(cda_interfaces::service_ids::SESSION_CONTROL)
            .await;
        assert_eq!(session_state, Some("extended".to_string()));
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_channel_error() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // Send an error through the channel
                response_tx
                    .try_send(Err(DiagServiceError::NoResponse("Test error".to_string())))
                    .ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(DiagServiceError::NoResponse(_))),
            "Expected NoResponse error"
        );
    }

    #[tokio::test]
    async fn test_send_with_raw_payload_mismatched_echo_bytes_skipped() {
        let gateway = TestGateway {
            send_fn: Arc::new(|response_tx, _| {
                // First: a message with correct SID response but wrong DID (echo bytes)
                // ReadDataByIdentifier (0x22) response SID is 0x62
                let wrong_did = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![
                        service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                        0xF2,
                        0x00,
                        0xAA,
                    ],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(wrong_did))).ok();
                // Then: the correct response with matching DID
                let correct = TransportResponse::UdsResponse(ServicePayload {
                    data: vec![
                        service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                        0xF1,
                        0x90,
                        0xBB,
                    ],
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(correct))).ok();
                Ok(())
            }),
        };
        let manager = make_manager(gateway);
        // ReadDataByIdentifier for DID 0xF190
        let payload = make_test_payload(service_ids::READ_DATA_BY_IDENTIFIER, &[0xF1, 0x90]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(result.is_ok());
        let msg = result.expect("should be Ok").expect("should have message");
        // Should have received the second message (correct DID)
        assert_eq!(
            msg.data,
            vec![
                service_ids::READ_DATA_BY_IDENTIFIER | UDS_ID_RESPONSE_BITMASK,
                0xF1,
                0x90,
                0xBB
            ]
        );
    }

    fn make_manager_with_slow_teardown_gateway(
        gateway: SlowTeardownGateway,
        timeout_default: Duration,
        repeat_req_count_app: u32,
    ) -> UdsManager<SlowTeardownGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::with_timeout_default_and_repeat_req_count_app(
                timeout_default,
                repeat_req_count_app,
            )),
        )]));
        UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        )
    }

    fn make_manager_with_cancellation_gateway(
        gateway: CancellationGateway,
    ) -> Arc<UdsManager<CancellationGateway, TestEcuDb>> {
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_string(),
            RwLock::new(TestEcuDb::new()),
        )]));
        Arc::new(UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            disabled_communication_access(),
        ))
    }

    #[tokio::test]
    async fn test_cancelled_teardown_holds_gate_until_gateway_task_terminates() {
        let (teardown_started_tx, teardown_started_rx) = oneshot::channel();
        let (drop_checked_tx, drop_checked_rx) = oneshot::channel();
        let request_gate = Arc::new(std::sync::Mutex::new(None));
        let gateway = CancellationGateway {
            teardown_started: Arc::new(std::sync::Mutex::new(Some(teardown_started_tx))),
            drop_checked: Arc::new(std::sync::Mutex::new(Some(drop_checked_tx))),
            request_gate: Arc::clone(&request_gate),
        };
        let manager = make_manager_with_cancellation_gateway(gateway);
        let first_manager = Arc::clone(&manager);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);
        let first_send = tokio::spawn(async move {
            first_manager
                .send_with_raw_payload(
                    "TestECU",
                    payload,
                    None,
                    true,
                    CommunicationReadiness::AssumeReady,
                )
                .await
        });

        teardown_started_rx
            .await
            .expect("gateway task must start final teardown");
        let gate = {
            let registry = manager.ecu_semaphores.lock().await;
            Arc::clone(registry.values().next().expect("request gate must exist"))
        };
        *request_gate
            .lock()
            .expect("request-gate lock must remain available") = Some(Arc::clone(&gate));
        first_send.abort();

        assert!(
            drop_checked_rx
                .await
                .expect("aborted gateway task must check gate during destruction"),
            "another send must not acquire request gate before stale task terminates"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while gate.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("request gate must release after gateway task termination");
        assert_eq!(gate.available_permits(), 1);
        let _ = first_send.await;
    }

    /// Regression test for the retry-teardown synchronization fix: the
    /// caller must await a previous attempt's gateway-task handle before
    /// issuing the next attempt, not just drop the response channel and hope
    /// the stale task has already finished.
    ///
    /// `SlowTeardownGateway` closes its response channel immediately (so the
    /// caller's read loop sees a fast "no response" and retries right away),
    /// but its returned task handle only resolves after `task_delay`. If the
    /// caller waited for the handle as designed, the gap between successive
    /// `send()` invocations must be at least `task_delay`; pre-fix, the next
    /// `send()` would fire almost immediately after the channel closed.
    #[tokio::test]
    async fn test_send_with_raw_payload_awaits_previous_task_before_next_retry() {
        let task_delay = Duration::from_millis(100);
        let gateway = SlowTeardownGateway {
            task_delay,
            send_times: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let send_times = Arc::clone(&gateway.send_times);
        // rx_timeout is intentionally larger than task_delay: without the
        // fix, retries fire right after the channel closes (near-instantly),
        // not after task_delay.
        let manager = make_manager_with_slow_teardown_gateway(gateway, Duration::from_secs(5), 2);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);

        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error, got {result:?}"
        );

        let times = send_times.lock().unwrap();
        assert_eq!(times.len(), 3, "Expected 1 original send + 2 retries");
        for pair in times.windows(2) {
            let (Some(a), Some(b)) = (pair.first(), pair.get(1)) else {
                panic!("windows(2) must yield exactly 2 elements");
            };
            let gap = b.duration_since(*a);
            assert!(
                gap >= task_delay,
                "Expected consecutive attempts to be at least task_delay ({task_delay:?}) apart, \
                 got {gap:?}"
            );
        }
    }

    /// A stale gateway task exceeding the grace period must be terminated
    /// before the retry starts.
    #[tokio::test]
    async fn test_send_with_raw_payload_aborts_stale_task_before_retry() {
        // Far longer than RETRY_TEARDOWN_GRACE (500ms): the task handle will
        // never resolve within the scope of this test.
        // Using 601 seconds to avoid triggering clippy's duration-subsec lint.
        let task_delay = Duration::from_secs(601);
        let gateway = SlowTeardownGateway {
            task_delay,
            send_times: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let send_times = Arc::clone(&gateway.send_times);
        let manager =
            make_manager_with_slow_teardown_gateway(gateway, Duration::from_millis(50), 1);
        let payload = make_test_payload(service_ids::SESSION_CONTROL, &[0x01]);
        let start = Instant::now();
        let result = manager
            .send_with_raw_payload(
                "TestECU",
                payload,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "Expected Timeout error, got {result:?}"
        );
        let times = send_times.lock().unwrap();
        assert_eq!(times.len(), 2, "Expected 1 original send + 1 retry");
        let gap = times
            .get(1)
            .expect("2 elements")
            .duration_since(*times.first().expect("2 elements"));
        assert!(
            gap >= RETRY_TEARDOWN_GRACE,
            "Expected the retry to wait at least the teardown grace period \
             ({RETRY_TEARDOWN_GRACE:?}), got {gap:?}"
        );
        // Sanity bound: forced task termination keeps the call bounded.
        assert!(
            elapsed < Duration::from_secs(5),
            "Expected stale task abortion to keep the call bounded, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn require_communication_ready_returns_guard_immediately_when_already_enabled() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_access(make_gateway(), Arc::clone(&access) as _);

        let result = manager.require_communication_ready();

        assert!(result.is_ok());
        assert_eq!(access.activate_call_count(), 0);
    }

    /// The first call while not enabled returns `CommunicationNotReady`
    /// immediately rather than blocking through the activation it just fired. A
    /// later retry succeeds.
    #[tokio::test]
    async fn require_communication_ready_fires_background_trigger_and_returns_not_ready_immediately()
     {
        let access = FakeCommunicationAccess::new(false, true);
        let manager = make_manager_with_access(make_gateway(), Arc::clone(&access) as _);

        let first = manager.require_communication_ready();
        assert!(matches!(
            first,
            Err(DiagServiceError::CommunicationNotReady {
                retry_after: TEST_COMMUNICATION_RETRY_AFTER,
                ..
            })
        ));
        assert_eq!(access.activate_call_count(), 1);

        // The background trigger has taken effect by the time of a retry.
        assert_eq!(access.state(), CommunicationState::Enabled);
        let retry = manager.require_communication_ready();
        assert!(retry.is_ok());
        // The retry found communication already enabled, so no second trigger.
        assert_eq!(access.activate_call_count(), 1);
    }

    #[tokio::test]
    async fn require_communication_ready_surfaces_not_ready_when_activation_not_authorized() {
        let access = FakeCommunicationAccess::new(false, false);
        let manager = make_manager_with_access(make_gateway(), Arc::clone(&access) as _);

        let result = manager.require_communication_ready();

        assert!(matches!(
            result,
            Err(DiagServiceError::CommunicationNotReady {
                retry_after: TEST_COMMUNICATION_RETRY_AFTER,
                ..
            })
        ));
        assert_eq!(access.activate_call_count(), 1);
        assert_eq!(access.state(), CommunicationState::Disabled);
    }

    /// Preemptible background work must never bring communication up, so a
    /// refusal does not request activation.
    ///
    /// [[ test~communication-preemptible-no-activation, Preemptible communication never requests activation, test ]]
    #[tokio::test]
    async fn require_preemptible_communication_never_requests_activation() {
        let access = FakeCommunicationAccess::new(false, true);
        let manager = make_manager_with_access(make_gateway(), Arc::clone(&access) as _);

        let result = manager.require_preemptible_communication();

        assert!(matches!(
            result,
            Err(DiagServiceError::CommunicationNotReady { .. })
        ));
        assert_eq!(access.activate_call_count(), 0);
        assert_eq!(access.state(), CommunicationState::Disabled);

        access.set_phase(CommunicationPhase::Enabled);
        assert!(manager.require_preemptible_communication().is_ok());
    }

    #[tokio::test]
    async fn tester_present_starts_only_after_communication_is_ready() {
        let access = FakeCommunicationAccess::new(false, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        let first = manager.start_tester_present(type_.clone()).await;

        assert!(matches!(
            first,
            Err(DiagServiceError::CommunicationNotReady {
                retry_after: TEST_COMMUNICATION_RETRY_AFTER,
                ..
            })
        ));
        assert!(!manager.check_tester_present_active(&type_).await);
        assert_eq!(access.activate_call_count(), 1);

        manager.start_tester_present(type_.clone()).await.unwrap();
        assert!(manager.check_tester_present_active(&type_).await);
        manager.stop_tester_present(type_).await.unwrap();
    }

    /// The state of a [`TesterPresentTask`] without its task handle, which can
    /// be neither cloned nor compared.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum TesterPresentState {
        Running,
        Suspended,
    }

    impl From<&TesterPresentTask> for TesterPresentState {
        fn from(task: &TesterPresentTask) -> Self {
            match task {
                TesterPresentTask::Running(_) => Self::Running,
                TesterPresentTask::Suspended => Self::Suspended,
            }
        }
    }

    /// Reads whether `(type_, ecu)` is `Running`, `Suspended` or has no entry
    /// at all.
    ///
    /// `check_tester_present_active` intentionally treats `Suspended` the same
    /// as `Running` (a lock that wants tester present must not see it as
    /// absent just because communication is currently disabled), so tests
    /// that assert on the *actual* send state read the map directly instead.
    async fn tester_present_state(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        type_: &TesterPresentType,
        ecu: &str,
    ) -> Option<TesterPresentState> {
        let tasks = manager.tester_present_tasks.read().await;
        tasks
            .get(&TesterPresentTaskId {
                type_: type_.clone(),
                ecu: ecu.to_owned(),
            })
            .map(TesterPresentState::from)
    }

    /// Disables communication the way the lifecycle worker does: the disable
    /// is claimed (`Disabling`), every hook is deinitialized, then the state
    /// settles at `Disabled`.
    async fn disable_communication(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        access: &FakeCommunicationAccess,
    ) {
        access.begin_disabling();
        manager.deinitialize().await;
        access.finish_disabling();
    }

    /// Runs a successful activation the way the lifecycle worker does:
    /// `initialize` while `Enabling`, then `Enabled` is published, then
    /// `on_enabled`.
    async fn enable_communication(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        access: &FakeCommunicationAccess,
    ) {
        access.begin_enabling();
        manager.initialize().await.unwrap();
        access.finish_enabling();
        manager.on_enabled().await;
    }

    /// `initialize()` only (re)starts the variant-detection listener; it must
    /// not resume tester present. Resuming happens later, from `on_enabled()`,
    /// once the state is actually `Enabled`.
    #[tokio::test]
    async fn initialize_does_not_resume_tester_present() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        access.finish_enabling();
        manager.initialize().await.unwrap();

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Suspended),
            "initialize() must not resume tester present"
        );

        manager.stop_tester_present(type_).await.unwrap();
    }

    /// A disable -> enable cycle resumes every suspended entry by the time
    /// `on_enabled()` returns: no task, no wait.
    #[tokio::test]
    async fn on_enabled_resumes_suspended_entries() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;
        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Suspended)
        );

        enable_communication(&manager, &access).await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Running),
            "on_enabled() must resume a suspended entry once Enabled"
        );

        manager.stop_tester_present(type_).await.unwrap();
    }

    /// `Enabled` is published before the worker calls `on_enabled()`, so a
    /// disable can be claimed in between. `acquire()` then fails with
    /// `Disabling`, and the suspended entries are left alone for the next
    /// activation to resume.
    #[tokio::test]
    async fn on_enabled_keeps_entries_suspended_when_disable_is_claimed_first() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        access.begin_enabling();
        manager.initialize().await.unwrap();
        access.finish_enabling();
        access.begin_disabling();
        manager.on_enabled().await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Suspended),
            "on_enabled() must not resume while a disable is in progress"
        );

        manager.deinitialize().await;
        access.finish_disabling();
        enable_communication(&manager, &access).await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Running),
            "the next successful activation must resume the entry"
        );

        manager.stop_tester_present(type_).await.unwrap();
    }

    /// A lock released while communication is disabled must not
    /// get its tester present back once communication is re-enabled. The
    /// suspended entry is the only record of tester-present state, removing it
    /// via `stop_tester_present` must take effect even though communication is
    /// disabled at the time.
    #[tokio::test]
    async fn stopped_while_suspended_is_not_resumed() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        // The lock expires (or is deleted) while communication is disabled.
        manager.stop_tester_present(type_.clone()).await.unwrap();

        enable_communication(&manager, &access).await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            None,
            "a lock released while communication was disabled must not get tester present back"
        );
    }

    /// Same as [`stopped_while_suspended_is_not_resumed`], but the lock is
    /// released while the activation is still `Enabling`, after `initialize`
    /// already ran. The stop must win: `on_enabled` must not bring it back.
    #[tokio::test]
    async fn stop_during_enabling_wins_over_resume() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        access.begin_enabling();
        manager.initialize().await.unwrap();
        manager.stop_tester_present(type_.clone()).await.unwrap();
        access.finish_enabling();
        manager.on_enabled().await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            None,
            "a stop that arrives while communication is Enabling must win over the resume"
        );
    }

    /// An activation can end after `initialize` ran but before it reaches
    /// `Enabled`, when a later lifecycle hook or whole-vehicle detection fails
    /// and the worker deinitializes every hook that already ran. `on_enabled`
    /// is then never called for that activation, but the suspended entry it
    /// would have resumed must survive for the next one.
    #[tokio::test]
    async fn suspended_entry_survives_an_activation_that_never_reaches_enabled() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        // First activation fails after `initialize`: no `on_enabled`, and
        // every hook that already ran is deinitialized.
        access.begin_enabling();
        manager.initialize().await.unwrap();
        manager.deinitialize().await;
        access.abort_enabling();
        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Suspended)
        );

        // Second activation reaches `Enabled`.
        enable_communication(&manager, &access).await;

        assert_eq!(
            tester_present_state(&manager, &type_, "TestECU").await,
            Some(TesterPresentState::Running),
            "tester present must be resumed by the next successful activation"
        );

        manager.stop_tester_present(type_).await.unwrap();
    }

    /// `start_tester_present` must resume an entry that is `Suspended` rather
    /// than leaving it suspended or spawning a duplicate task, so a lock
    /// acquired again after `Enabled` is published but before the worker has
    /// called `on_enabled` still gets working tester present. The later
    /// `on_enabled` must then leave that running task alone.
    #[tokio::test]
    async fn start_on_suspended_resumes_entry() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());
        let key = TesterPresentTaskId {
            type_: type_.clone(),
            ecu: "TestECU".to_owned(),
        };
        let running_task_id =
            |tasks: &HashMap<TesterPresentTaskId, TesterPresentTask>| match tasks.get(&key) {
                Some(TesterPresentTask::Running(handle)) => handle.id(),
                _ => panic!("expected a running entry"),
            };

        manager.start_tester_present(type_.clone()).await.unwrap();
        disable_communication(&manager, &access).await;

        access.begin_enabling();
        manager.initialize().await.unwrap();
        access.finish_enabling();

        manager.start_tester_present(type_.clone()).await.unwrap();
        let started = running_task_id(&*manager.tester_present_tasks.read().await);

        manager.on_enabled().await;
        let after_on_enabled = running_task_id(&*manager.tester_present_tasks.read().await);

        assert_eq!(
            started, after_on_enabled,
            "on_enabled must not replace a task start_tester_present already resumed"
        );

        manager.stop_tester_present(type_).await.unwrap();
    }

    /// `shutdown()` drains the tester-present map, so an `on_enabled` that
    /// runs afterwards finds nothing suspended and spawns nothing.
    #[tokio::test]
    async fn on_enabled_after_shutdown_does_not_resume() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let type_ = TesterPresentType::Ecu("TestECU".to_owned());

        manager.start_tester_present(type_).await.unwrap();
        disable_communication(&manager, &access).await;

        cda_interfaces::Shutdown::shutdown(&manager).await;
        access.begin_enabling();
        access.finish_enabling();
        manager.on_enabled().await;

        assert!(
            manager.tester_present_tasks.read().await.is_empty(),
            "on_enabled after shutdown must not spawn tester present"
        );
    }

    /// Like [`make_gateway`], but counts every request it receives.
    fn make_counting_gateway(sends: Arc<std::sync::atomic::AtomicUsize>) -> TestGateway {
        let inner = make_gateway();
        TestGateway {
            send_fn: Arc::new(move |response_tx, request| {
                sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (inner.send_fn)(response_tx, request)
            }),
        }
    }

    async fn set_tracked_state(manager: &UdsManager<TestGateway, TestEcuDb>, sid: u8, value: &str) {
        manager
            .uds_ecu_db("TestECU")
            .unwrap()
            .read()
            .await
            .set_service_state(sid, value.to_owned())
            .await;
    }

    async fn tracked_session(manager: &UdsManager<TestGateway, TestEcuDb>) -> String {
        manager
            .uds_ecu_db("TestECU")
            .unwrap()
            .read()
            .await
            .session()
            .await
            .unwrap()
    }

    fn is_deferred(tasks: &HashMap<String, ResetTask>) -> bool {
        matches!(tasks.get("TestECU"), Some(ResetTask::Deferred))
    }

    /// A lock that expires while communication is disabled must still reset
    /// the ECU session. Nothing is sent and no activation is requested while
    /// disabled; the reset is sent once communication is enabled again.
    #[tokio::test]
    async fn session_reset_while_disabled_is_sent_once_enabled() {
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(
            make_counting_gateway(Arc::clone(&sends)),
            Arc::clone(&access) as _,
        );
        set_tracked_state(&manager, service_ids::SESSION_CONTROL, "extended").await;
        disable_communication(&manager, &access).await;

        let outcome = manager.reset_ecu_session("TestECU").await.unwrap();

        assert_eq!(outcome, ResetOutcome::Deferred);
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            access.activate_call_count(),
            0,
            "a deferred reset must not switch communication on"
        );
        assert!(is_deferred(&*manager.session_reset_tasks.read().await));

        enable_communication(&manager, &access).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while tracked_session(&manager).await != "default" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the deferred session reset must run once communication is enabled");

        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(manager.session_reset_tasks.read().await.is_empty());
    }

    /// The timed reset scheduled from a session's `mode_expiration` may fire
    /// while communication is disabled. It must be deferred without sending
    /// anything or requesting activation, and sent once communication is
    /// enabled again.
    #[tokio::test]
    async fn timed_session_reset_firing_while_disabled_is_sent_once_enabled() {
        tokio::time::pause();
        let expiration = Duration::from_millis(50);
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(
            make_counting_gateway(Arc::clone(&sends)),
            Arc::clone(&access) as _,
        );
        set_tracked_state(&manager, service_ids::SESSION_CONTROL, "default").await;

        manager
            .set_ecu_session(
                "TestECU",
                "extended",
                &(Box::new(()) as DynamicPlugin),
                Some(expiration),
            )
            .await
            .unwrap();
        assert_eq!(tracked_session(&manager).await, "extended");
        let sends_after_set = sends.load(std::sync::atomic::Ordering::SeqCst);

        disable_communication(&manager, &access).await;
        tokio::time::advance(expiration).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while !is_deferred(&*manager.session_reset_tasks.read().await) {
                cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the timed session reset must be deferred while disabled");

        assert_eq!(
            sends.load(std::sync::atomic::Ordering::SeqCst),
            sends_after_set
        );
        assert_eq!(
            access.activate_call_count(),
            0,
            "a deferred reset must not switch communication on"
        );
        assert_eq!(tracked_session(&manager).await, "extended");

        enable_communication(&manager, &access).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while tracked_session(&manager).await != "default" {
                cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the deferred session reset must run once communication is enabled");

        assert_eq!(
            sends.load(std::sync::atomic::Ordering::SeqCst),
            sends_after_set + 1
        );
        assert!(manager.session_reset_tasks.read().await.is_empty());
    }

    /// The security-access reset is deferred the same way while
    /// communication is disabled.
    #[tokio::test]
    async fn security_access_reset_while_disabled_is_deferred() {
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(
            make_counting_gateway(Arc::clone(&sends)),
            Arc::clone(&access) as _,
        );
        set_tracked_state(&manager, service_ids::SECURITY_ACCESS, "level_01").await;
        disable_communication(&manager, &access).await;

        let outcome = manager.reset_ecu_security_access("TestECU").await.unwrap();

        assert_eq!(outcome, ResetOutcome::Deferred);
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(access.activate_call_count(), 0);
        assert!(is_deferred(&*manager.security_reset_tasks.read().await));
    }

    /// A session set after communication is enabled again, but before
    /// `on_enabled` ran, makes the deferred reset obsolete: it must not
    /// overwrite the new session.
    #[tokio::test]
    async fn session_set_after_enable_discards_deferred_reset() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        set_tracked_state(&manager, service_ids::SESSION_CONTROL, "extended").await;
        disable_communication(&manager, &access).await;
        manager.reset_ecu_session("TestECU").await.unwrap();

        access.begin_enabling();
        manager.initialize().await.unwrap();
        access.finish_enabling();
        manager
            .set_ecu_session(
                "TestECU",
                "programming",
                &(Box::new(()) as DynamicPlugin),
                None,
            )
            .await
            .unwrap();
        manager.on_enabled().await;

        assert!(manager.session_reset_tasks.read().await.is_empty());
        assert_eq!(tracked_session(&manager).await, "programming");
    }

    /// `shutdown()` drops deferred resets along with every other pending
    /// reset, so a later `on_enabled` sends nothing.
    #[tokio::test]
    async fn shutdown_drops_deferred_resets() {
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(
            make_counting_gateway(Arc::clone(&sends)),
            Arc::clone(&access) as _,
        );
        set_tracked_state(&manager, service_ids::SESSION_CONTROL, "extended").await;
        disable_communication(&manager, &access).await;
        manager.reset_ecu_session("TestECU").await.unwrap();

        cda_interfaces::Shutdown::shutdown(&manager).await;
        access.begin_enabling();
        access.finish_enabling();
        manager.on_enabled().await;

        assert!(manager.session_reset_tasks.read().await.is_empty());
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// `stop_tester_present(Functional(group))` must remove every entry of
    /// that type regardless of current group membership, so an ECU that left
    /// the group between start and stop does not leak a running task.
    #[tokio::test]
    async fn functional_stop_removes_all_keys_of_type() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let group_type = TesterPresentType::Functional("group".to_owned());

        // Seed entries directly: the manager's `TestEcuDb` does not implement
        // functional-group membership, so this bypasses
        // `ecus_for_functional_group` to isolate `stop_tester_present`'s
        // removal behavior from group resolution.
        {
            let mut tasks = manager.tester_present_tasks.write().await;
            tasks.insert(
                TesterPresentTaskId {
                    type_: group_type.clone(),
                    ecu: "member-still-in-group".to_owned(),
                },
                TesterPresentTask::Suspended,
            );
            tasks.insert(
                TesterPresentTaskId {
                    type_: group_type.clone(),
                    ecu: "member-that-left-the-group".to_owned(),
                },
                TesterPresentTask::Suspended,
            );
        }

        manager
            .stop_tester_present(group_type.clone())
            .await
            .unwrap();

        let tasks = manager.tester_present_tasks.read().await;
        assert!(
            !tasks.keys().any(|id| id.type_ == group_type),
            "stop must remove every entry of the type, including members no longer in the group"
        );
    }

    /// Acquiring a functional lock replaces the physical tester present of a
    /// covered ECU: both entries can be suspended independently, and stopping
    /// the functional entry must not disturb the ECU's own entry.
    #[tokio::test]
    async fn ecu_tp_survives_functional_stop_while_suspended() {
        let access = FakeCommunicationAccess::new(true, true);
        let manager = make_manager_with_ecu_and_access(make_gateway(), Arc::clone(&access) as _);
        let ecu_type = TesterPresentType::Ecu("TestECU".to_owned());
        let group_type = TesterPresentType::Functional("group".to_owned());

        {
            let mut tasks = manager.tester_present_tasks.write().await;
            tasks.insert(
                TesterPresentTaskId {
                    type_: ecu_type.clone(),
                    ecu: "TestECU".to_owned(),
                },
                TesterPresentTask::Suspended,
            );
            tasks.insert(
                TesterPresentTaskId {
                    type_: group_type.clone(),
                    ecu: "TestECU".to_owned(),
                },
                TesterPresentTask::Suspended,
            );
        }

        manager
            .stop_tester_present(group_type.clone())
            .await
            .unwrap();

        let tasks = manager.tester_present_tasks.read().await;
        assert!(
            tasks.contains_key(&TesterPresentTaskId {
                type_: ecu_type,
                ecu: "TestECU".to_owned(),
            }),
            "the ECU's own tester-present entry must survive the functional stop"
        );
        assert!(!tasks.keys().any(|id| id.type_ == group_type));
    }
}

#[cfg(test)]
mod pre_send_authorization_tests {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use cda_interfaces::{
        DiagServiceError, DynamicPlugin, EcuStateManager, HashMap, ResetOutcome, ServicePayload,
        TransportResponse, UDS_ID_RESPONSE_BITMASK, UdsSession,
        datatypes::FaultConfig,
        request_authorization::{RequestLockContext, RequestLockProvider, UdsRequestTarget},
        service_ids,
    };
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use tokio::sync::RwLock;

    use super::CommunicationReadiness;
    use crate::{
        UdsManager,
        test_helpers::{RequestSendPolicy, TestEcuDb, TestGateway},
    };

    type SentContext = (UdsRequestTarget, ServicePayload, Option<RequestLockContext>);

    struct FixedLock(Option<RequestLockContext>);

    #[async_trait]
    impl RequestLockProvider for FixedLock {
        async fn current_lock(&self, _target: &UdsRequestTarget) -> Option<RequestLockContext> {
            self.0.clone()
        }
    }

    /// Plugin of a caller. The void plugin `()` marks internal traffic and is never checked.
    fn caller_plugin() -> DynamicPlugin {
        Box::new("caller".to_owned())
    }

    fn payload() -> ServicePayload {
        ServicePayload {
            data: vec![service_ids::SESSION_CONTROL, 0x03],
            source_address: 0x0E00,
            target_address: 0x0001,
            new_session: Some("extended".to_owned()),
            new_security: None,
        }
    }

    fn lock() -> RequestLockContext {
        RequestLockContext {
            holder: "holder-sub".to_owned(),
            claims: serde_json::Map::from_iter([("scope".to_owned(), "x".into())]),
            metadata: serde_json::Map::from_iter([("use_case".to_owned(), "sw_update".into())]),
        }
    }

    /// Gateway counting transmissions. It answers positively unless `silent` is set,
    /// in which case every attempt times out.
    fn counting_gateway(silent: bool) -> (TestGateway, Arc<AtomicU32>) {
        let sends = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&sends);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                counter.fetch_add(1, Ordering::SeqCst);
                if silent {
                    // Keep the channel open so the caller's receive timeout fires.
                    tokio::spawn(async move {
                        cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(60)).await;
                        drop(response_tx);
                    });
                } else {
                    let message = TransportResponse::UdsResponse(ServicePayload {
                        data: vec![service_ids::SESSION_CONTROL | UDS_ID_RESPONSE_BITMASK, 0x03],
                        source_address: 0x0001,
                        target_address: 0x0E00,
                        new_session: None,
                        new_security: None,
                    });
                    response_tx.try_send(Ok(Some(message))).ok();
                }
                Ok(())
            }),
        };
        (gateway, sends)
    }

    fn manager(
        gateway: TestGateway,
        policy: Arc<RequestSendPolicy>,
        lock: Option<RequestLockContext>,
    ) -> UdsManager<TestGateway, TestEcuDb> {
        let ecu =
            TestEcuDb::with_timeout_default_and_repeat_req_count_app(Duration::from_millis(20), 2)
                .with_request_send_policy(policy);
        let ecus = Arc::new(HashMap::from_iter([(
            "TestECU".to_owned(),
            RwLock::new(ecu),
        )]));
        let mut manager = UdsManager::new_for_raw_payload_tests(
            gateway,
            ecus,
            FaultConfig::default(),
            enabled_communication_access_for_test(),
        );
        manager.request_lock_provider = Arc::new(FixedLock(lock));
        manager
    }

    async fn send(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        plugin: Option<&DynamicPlugin>,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        manager
            .send_authorized_raw_payload(
                "TestECU",
                payload(),
                plugin,
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await
    }

    #[tokio::test]
    async fn allowed_request_is_sent_once_with_exact_context() {
        let seen: Arc<Mutex<Vec<SentContext>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let (gateway, sends) = counting_gateway(false);
        let manager = manager(
            gateway,
            Arc::new(move |context| {
                recorder.lock().unwrap().push((
                    context.target.clone(),
                    context.payload.clone(),
                    context.lock.clone(),
                ));
                Ok(())
            }),
            Some(lock()),
        );
        let plugin = caller_plugin();

        send(&manager, Some(&plugin)).await.expect("send allowed");

        assert_eq!(sends.load(Ordering::SeqCst), 1);
        let seen = seen.lock().unwrap();
        let [(target, sent, lock_context)] = seen.as_slice() else {
            panic!(
                "expected exactly one authorization call, got {}",
                seen.len()
            );
        };
        assert_eq!(
            *target,
            UdsRequestTarget::Ecu {
                name: "TestECU".to_owned(),
                additional_fields: Vec::new(),
            }
        );
        assert_eq!(sent.data, payload().data);
        assert_eq!(sent.source_address, 0x0E00);
        assert_eq!(sent.target_address, 0x0001);
        assert_eq!(sent.new_session.as_deref(), Some("extended"));
        assert_eq!(lock_context.as_ref(), Some(&lock()));
    }

    #[tokio::test]
    async fn denied_request_sends_nothing_and_reports_request_not_allowed() {
        let (gateway, sends) = counting_gateway(false);
        let manager = manager(
            gateway,
            Arc::new(|_| Err(DiagServiceError::request_not_allowed("denied"))),
            None,
        );
        let plugin = caller_plugin();

        let result = send(&manager, Some(&plugin)).await;

        assert!(
            matches!(result, Err(DiagServiceError::RequestNotAllowed { .. })),
            "unexpected result: {result:?}"
        );
        assert_eq!(sends.load(Ordering::SeqCst), 0, "no bytes may be sent");
    }

    #[tokio::test]
    async fn every_retry_is_authorized_before_it_is_sent() {
        let checks = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&checks);
        let (gateway, sends) = counting_gateway(true);
        let manager = manager(
            gateway,
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            None,
        );
        let plugin = caller_plugin();

        let result = send(&manager, Some(&plugin)).await;

        assert!(
            matches!(result, Err(DiagServiceError::Timeout)),
            "{result:?}"
        );
        // One original transmission plus two application-level repeats.
        assert_eq!(sends.load(Ordering::SeqCst), 3);
        assert_eq!(
            checks.load(Ordering::SeqCst),
            sends.load(Ordering::SeqCst),
            "each transmission needs its own authorization"
        );
    }

    #[tokio::test]
    async fn denial_on_a_retry_prevents_the_next_frame() {
        let checks = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&checks);
        let (gateway, sends) = counting_gateway(true);
        let manager = manager(
            gateway,
            Arc::new(move |_| {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(())
                } else {
                    Err(DiagServiceError::request_not_allowed("revoked"))
                }
            }),
            None,
        );
        let plugin = caller_plugin();

        let result = send(&manager, Some(&plugin)).await;

        assert!(
            matches!(result, Err(DiagServiceError::RequestNotAllowed { .. })),
            "{result:?}"
        );
        assert_eq!(
            sends.load(Ordering::SeqCst),
            1,
            "only the first frame is sent"
        );
    }

    #[tokio::test]
    async fn physical_authorization_alone_never_touches_the_gateway() {
        let (gateway, sends) = counting_gateway(false);
        let manager = manager(
            gateway,
            Arc::new(|context| {
                // A flash transfer is authorized with its TransferData probe frame.
                assert_eq!(context.payload.data, [service_ids::TRANSFER_DATA, 1]);
                Err(DiagServiceError::request_not_allowed("no 0x36"))
            }),
            Some(lock()),
        );
        let plugin = caller_plugin();
        let ecu = manager.ecus.get("TestECU").expect("test ECU exists");
        let probe = ServicePayload {
            data: vec![service_ids::TRANSFER_DATA, 1],
            source_address: 0x0E00,
            target_address: 0x0001,
            new_session: None,
            new_security: None,
        };

        let result = manager
            .authorize_physical_send(ecu, "TestECU", &plugin, &probe)
            .await;

        assert!(matches!(
            result,
            Err(DiagServiceError::RequestNotAllowed { .. })
        ));
        assert_eq!(sends.load(Ordering::SeqCst), 0);
    }

    /// Resets, including those run by lock cleanup, must always reach the ECU, even if the
    /// pre-send authorization would deny every request.
    #[tokio::test]
    async fn session_reset_is_sent_even_if_authorization_would_deny() {
        let checks = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&checks);
        let sends = Arc::new(AtomicU32::new(0));
        let send_counter = Arc::clone(&sends);
        let gateway = TestGateway {
            send_fn: Arc::new(move |response_tx, _| {
                send_counter.fetch_add(1, Ordering::SeqCst);
                let message = TransportResponse::UdsResponse(ServicePayload {
                    data: crate::test_helpers::positive_session_response(),
                    source_address: 0x0001,
                    target_address: 0x0E00,
                    new_session: None,
                    new_security: None,
                });
                response_tx.try_send(Ok(Some(message))).ok();
                Ok(())
            }),
        };
        let manager = manager(
            gateway,
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(DiagServiceError::request_not_allowed("denied"))
            }),
            None,
        );
        manager
            .uds_ecu_db("TestECU")
            .expect("test ECU exists")
            .read()
            .await
            .set_service_state(service_ids::SESSION_CONTROL, "extended".to_owned())
            .await;

        let outcome = manager
            .reset_ecu_session("TestECU")
            .await
            .expect("reset must not be blocked");

        assert_eq!(outcome, ResetOutcome::Completed);
        assert_eq!(sends.load(Ordering::SeqCst), 1, "the reset frame is sent");
        assert_eq!(
            checks.load(Ordering::SeqCst),
            0,
            "resets must not be subject to the pre-send authorization"
        );
    }

    #[tokio::test]
    async fn internal_traffic_without_plugin_skips_authorization() {
        let checks = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&checks);
        let (gateway, sends) = counting_gateway(false);
        let manager = manager(
            gateway,
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(DiagServiceError::request_not_allowed("must not run"))
            }),
            None,
        );

        manager
            .send_with_raw_payload(
                "TestECU",
                payload(),
                None,
                true,
                CommunicationReadiness::AssumeReady,
            )
            .await
            .expect("internal send is not subject to caller authorization");

        assert_eq!(checks.load(Ordering::SeqCst), 0);
        assert_eq!(sends.load(Ordering::SeqCst), 1);
    }
}

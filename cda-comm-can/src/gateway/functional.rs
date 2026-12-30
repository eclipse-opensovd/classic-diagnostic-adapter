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

//! CAN functional addressing (#417).
//!
//! A functional request is sent once, as an ISO-TP single frame, on the
//! functional broadcast CAN ID (`CP_CanFuncReqId`, default `0x7DF`). Every
//! ECU answers physically on its own response ID, and a long answer is
//! segmented - the tester must then send the flow control frame on that
//! ECU's physical request ID. So before the request goes out, one listening
//! ISO-TP socket per expected ECU is opened on its (response, request) ID
//! pair; each socket receives (and flow-controls) only its own ECU's answer.

use std::{sync::Arc, time::Duration};

use cda_interfaces::{
    CanId, DiagServiceError, EcuConnectivityHandler, HashMap, ServicePayload,
    functional_response_window, record_functional_silence, util::tracing::UdsHex,
};
use tracing::Instrument as _;

use super::{
    CanDiagGateway, CanEcuAddressing, DiscoveredAs, check_answer_or_report,
    connection::{CanEcuConnection, CanExchange},
    deadline_in,
    error::CanError,
    keepalive,
};
use crate::config::CanAddressingMode;

/// Largest request that fits a classic-CAN ISO-TP single frame with normal
/// addressing. Functional requests must not be segmented (ISO 15765-2): with
/// several receivers there is no single peer to send the flow control.
const MAX_FUNCTIONAL_PAYLOAD: usize = 7;

/// Result map returned by a functional send, keyed by ECU name.
type FunctionalResults = HashMap<String, Result<ServicePayload, DiagServiceError>>;

/// An expected ECU and, if the CAN topology knows it, its addressing and
/// logical address.
type FunctionalTarget = (String, Option<(Arc<CanEcuAddressing>, u16)>);

impl CanDiagGateway {
    /// Sends `message` once on the functional CAN ID and collects the
    /// physical responses of all `expected_ecus` concurrently.
    ///
    /// Only the ECU names in `expected_ecus` are used; the source address of
    /// each response is the ECU's logical address from the CAN topology.
    /// Like on `DoIP`, ECUs that are unknown or not discovered are skipped,
    /// and every silent ECU is handled by [`record_functional_silence`].
    pub(super) async fn send_functional_can(
        &self,
        message: ServicePayload,
        expected_ecus: HashMap<u16, String>,
        timeout: Duration,
        expect_positive_response: bool,
    ) -> Result<FunctionalResults, DiagServiceError> {
        let mut results = FunctionalResults::default();
        if expected_ecus.is_empty() {
            return Ok(results);
        }
        validate_functional_payload(&message.data)?;

        let (functional_id, targets) = self.functional_targets(&expected_ecus).await;

        // Listen first: open one ISO-TP socket per ECU before anything is
        // sent, so no fast answer is missed.
        let listeners = self
            .open_functional_listeners(targets, &mut results, CanEcuConnection::open_listener)
            .await;

        if !listeners.is_empty() {
            // Send the request once on the functional broadcast ID, on the same
            // socket kind as the keep-alive broadcast.
            let sent_sid = message.data.first().copied().unwrap_or_default();
            let socket = keepalive::open_broadcast_socket(&self.interface, functional_id)
                .map_err(|e| DiagServiceError::SendFailed(e.to_string()))?;
            tracing::debug!(
                functional_id = %functional_id,
                request_sid = format_args!("{sent_sid:#04x}"),
                data = %UdsHex::new(&message.data),
                expected_ecus = listeners.len(),
                "Sending CAN functional request"
            );
            socket.write_packet(&message.data).await.map_err(|e| {
                DiagServiceError::SendFailed(format!(
                    "Failed to send functional request on {functional_id}: {e}"
                ))
            })?;

            // Collect all answers in parallel.
            let window = functional_response_window(timeout, expect_positive_response);
            let tester_address = message.source_address;
            let connectivity_handler = self.connectivity_handler.as_ref();
            let waits = listeners
                .into_iter()
                .map(|(ecu_name, logical_addr, exchange)| {
                    let span =
                        tracing::debug_span!("can_functional_response", ecu_name = %ecu_name);
                    async move {
                        let response = wait_for_functional_response(
                            &exchange,
                            connectivity_handler,
                            &ecu_name,
                            sent_sid,
                            window,
                            logical_addr,
                            tester_address,
                        )
                        .await;
                        (ecu_name, response)
                    }
                    .instrument(span)
                });
            for (ecu_name, response) in futures::future::join_all(waits).await {
                record_response(&mut results, ecu_name, response);
            }
        }

        record_functional_silence(&mut results, &expected_ecus, expect_positive_response);
        Ok(results)
    }

    /// Resolves the addressing and logical address of every expected ECU and
    /// the functional ID under one topology guard, then releases it before
    /// any bus I/O (see `CanDiagGateway::topology`). The targets are sorted
    /// by ECU name, so the result does not depend on map order.
    async fn functional_targets(
        &self,
        expected_ecus: &HashMap<u16, String>,
    ) -> (CanId, Vec<FunctionalTarget>) {
        let topology = self.topology.read().await;
        let mut targets: Vec<FunctionalTarget> = expected_ecus
            .values()
            .map(|ecu_name| {
                let key = ecu_name.to_lowercase();
                // CAN-only databases leave the logical address unresolved
                // (0x0000), so the topology does not register it.
                let target = topology.connection(&key).map(|addressing| {
                    (
                        addressing,
                        topology.logical_address_for_ecu(&key).unwrap_or_default(),
                    )
                });
                (ecu_name.clone(), target)
            })
            .collect();
        let functional_id = topology.functional_id();
        drop(topology);
        targets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        (functional_id, targets)
    }

    /// Opens a listening ISO-TP socket for every target that can answer.
    ///
    /// Unknown and undiscovered ECUs are skipped, like on `DoIP`. ECUs with
    /// extended addressing and failed sockets get an error in `results`.
    ///
    /// Only one ECU per response ID of an interface gets a socket. Two sockets
    /// on the same response ID would both receive every answer, and both send
    /// flow control for a segmented one, which corrupts the transfer. That
    /// happens when two databases describe the same node (for example
    /// alternative ECUs of which only one is installed), whatever their
    /// request lock keys are. The first ECU by name whose socket opens keeps
    /// the ID; later ECUs on it get an error in `results`. An ID whose socket
    /// failed to open stays free for the next ECU.
    ///
    /// `open` opens the socket of one ECU (`CanEcuConnection::open_listener`;
    /// tests pass a stand-in).
    async fn open_functional_listeners<E>(
        &self,
        targets: Vec<FunctionalTarget>,
        results: &mut FunctionalResults,
        mut open: impl FnMut(&CanEcuConnection) -> Result<E, CanError>,
    ) -> Vec<(String, u16, E)> {
        let mut listeners = Vec::new();
        let mut listening_on: HashMap<(String, CanId), String> = HashMap::default();
        for (ecu_name, target) in targets {
            let Some((addressing, logical_addr)) = target else {
                continue;
            };
            // The functional frame goes out on the broadcast socket with normal
            // addressing; an ECU with extended addressing would get it without
            // its address-extension byte.
            if let CanAddressingMode::Extended(_) = addressing.addressing_mode {
                results.insert(
                    ecu_name.clone(),
                    Err(DiagServiceError::RequestNotSupported(format!(
                        "Functional requests over CAN support normal addressing only, ECU \
                         {ecu_name} uses extended addressing"
                    ))),
                );
                continue;
            }
            let response_key = (addressing.interface.clone(), addressing.response_id);
            let conn = CanEcuConnection::new(addressing);
            if !self
                .is_ecu_discovered_by_name(&ecu_name.to_lowercase(), DiscoveredAs::from(&conn))
                .await
            {
                continue;
            }
            if let Some(listening_ecu) = listening_on.get(&response_key) {
                tracing::error!(
                    ecu_name = %ecu_name,
                    listening_ecu = %listening_ecu,
                    interface = %response_key.0,
                    response_id = %response_key.1,
                    "Multiple online CAN ECUs with the same response ID detected for \
                    functional request. Only using the first one."
                );
                results.insert(
                    ecu_name.clone(),
                    Err(DiagServiceError::ResourceError(format!(
                        "ECU {ecu_name} is online, but another ECU with the same CAN addressing \
                         exists and is online."
                    ))),
                );
                continue;
            }
            match open(&conn) {
                Ok(exchange) => {
                    // Reserved only now: a socket that failed to open owns no ID.
                    listening_on.insert(response_key, ecu_name.clone());
                    listeners.push((ecu_name, logical_addr, exchange));
                }
                Err(e) => {
                    results.insert(ecu_name, Err(DiagServiceError::NoResponse(e.to_string())));
                }
            }
        }
        listeners
    }
}

/// Checks that `data` fits one classic-CAN ISO-TP single frame.
fn validate_functional_payload(data: &[u8]) -> Result<(), DiagServiceError> {
    if data.is_empty() || data.len() > MAX_FUNCTIONAL_PAYLOAD {
        return Err(DiagServiceError::BadPayload(format!(
            "CAN functional request must be 1..={MAX_FUNCTIONAL_PAYLOAD} bytes (single frame), \
             got {} bytes",
            data.len()
        )));
    }
    Ok(())
}

/// Stores the outcome of one ECU and logs it like the `DoIP` gateway.
/// A silent ECU gets no entry here; [`record_functional_silence`] decides.
fn record_response(
    results: &mut FunctionalResults,
    ecu_name: String,
    response: Result<Option<ServicePayload>, DiagServiceError>,
) {
    match response {
        Ok(Some(payload)) => {
            tracing::debug!(
                ecu_name = %ecu_name,
                source_addr = payload.source_address,
                "Received functional response"
            );
            results.insert(ecu_name, Ok(payload));
        }
        Ok(None) => {}
        Err(e) => {
            tracing::debug!(
                ecu_name = %ecu_name,
                "Error receiving functional response: {e}"
            );
            results.insert(ecu_name, Err(e));
        }
    }
}

/// Where the answers of one ECU come from: its ISO-TP exchange in operation,
/// a fake in the tests.
trait ResponseSource {
    /// Reads the next frame, or `CanError::Timeout` after `timeout`.
    fn read_response(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send;
}

impl ResponseSource for CanExchange {
    fn read_response(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send {
        CanExchange::read_response(self, timeout)
    }
}

/// Reads one ECU's answer to a functional request.
///
/// Frames that do not answer `sent_sid` are dropped (shared bus), but still
/// reported as a reply of `ecu_name`, like on the physical path. The first
/// frame that answers it is returned as it is, negative responses included.
/// `Ok(None)` means the ECU stayed silent within `window`.
async fn wait_for_functional_response(
    source: &impl ResponseSource,
    connectivity_handler: &dyn EcuConnectivityHandler,
    ecu_name: &str,
    sent_sid: u8,
    window: Duration,
    ecu_address: u16,
    tester_address: u16,
) -> Result<Option<ServicePayload>, DiagServiceError> {
    let deadline = deadline_in(window);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match source.read_response(remaining).await {
            Ok(data) => {
                if check_answer_or_report(connectivity_handler, ecu_name, sent_sid, &data).await {
                    return Ok(Some(ServicePayload {
                        data,
                        source_address: ecu_address,
                        target_address: tester_address,
                        new_session: None,
                        new_security: None,
                    }));
                }
            }
            Err(CanError::Timeout) => return Ok(None),
            Err(e) => return Err(DiagServiceError::NoResponse(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use cda_interfaces::{CanId, util::test_utils::RecordingConnectivityHandler};

    use super::*;
    use crate::gateway::CanTopology;

    const ECU: u16 = 0x1001;
    const TESTER: u16 = 0x0E80;

    /// Answers queued frames in order, then times out; records the timeout
    /// of every read.
    #[derive(Default)]
    struct FakeSource {
        frames: Mutex<VecDeque<Result<Vec<u8>, CanError>>>,
        timeouts: Mutex<Vec<Duration>>,
    }

    impl FakeSource {
        fn with(frames: Vec<Result<Vec<u8>, CanError>>) -> Self {
            Self {
                frames: Mutex::new(frames.into()),
                timeouts: Mutex::default(),
            }
        }
    }

    impl ResponseSource for FakeSource {
        fn read_response(
            &self,
            timeout: Duration,
        ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send {
            self.timeouts.lock().expect("lock").push(timeout);
            let next = self
                .frames
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or(Err(CanError::Timeout));
            std::future::ready(next)
        }
    }

    /// Waits for the answer of "ecu1" to service 0x10 and returns it with the
    /// ECUs reported as replied.
    async fn wait_reporting(
        source: &FakeSource,
        window: Duration,
    ) -> (
        Result<Option<ServicePayload>, DiagServiceError>,
        Vec<String>,
    ) {
        let handler = RecordingConnectivityHandler::default();
        let response =
            wait_for_functional_response(source, &handler, "ecu1", 0x10, window, ECU, TESTER).await;
        (response, handler.replied())
    }

    async fn wait(
        source: &FakeSource,
        window: Duration,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        wait_reporting(source, window).await.0
    }

    fn payload(data: &[u8]) -> ServicePayload {
        ServicePayload {
            data: data.to_vec(),
            source_address: TESTER,
            target_address: 0x7DF,
            new_session: None,
            new_security: None,
        }
    }

    fn expected(ecus: &[(u16, &str)]) -> HashMap<u16, String> {
        ecus.iter().map(|(a, n)| (*a, (*n).to_owned())).collect()
    }

    fn gateway(ecus: &[(&str, u16, u32, u32)], discovered: Vec<&str>) -> CanDiagGateway {
        gateway_with_mode(ecus, discovered, CanAddressingMode::Standard)
    }

    fn gateway_with_mode(
        ecus: &[(&str, u16, u32, u32)],
        discovered: Vec<&str>,
        mode: CanAddressingMode,
    ) -> CanDiagGateway {
        let mut connections = HashMap::default();
        let mut to_ecu = HashMap::default();
        let mut of_ecu = HashMap::default();
        for (name, logical, request, response) in ecus {
            let addressing = CanEcuAddressing::new(
                (*name).to_owned(),
                "test0".to_owned(),
                CanId::try_from(*request).expect("valid CAN id"),
                CanId::try_from(*response).expect("valid CAN id"),
                mode,
                cda_interfaces::CanFlowControl::default(),
            );
            let key = name.to_lowercase();
            to_ecu.insert(*logical, key.clone());
            of_ecu.insert(key.clone(), *logical);
            connections.insert(key, Arc::new(addressing));
        }
        let topology = CanTopology::new(
            connections,
            to_ecu,
            of_ecu,
            CanId::try_from(0x7DF).expect("valid CAN id"),
        );
        CanDiagGateway::test_instance(
            topology,
            discovered,
            Arc::new(RecordingConnectivityHandler::default()),
        )
    }

    /// [[ test~can-functional-payload-single-frame, Functional request fits one CAN frame, test ]]
    #[test]
    fn payload_must_fit_one_single_frame() {
        assert!(validate_functional_payload(&[0x10, 0x03]).is_ok());
        assert!(validate_functional_payload(&[0x3E; MAX_FUNCTIONAL_PAYLOAD]).is_ok());
        for bad in [&[][..], &[0x22; MAX_FUNCTIONAL_PAYLOAD + 1][..]] {
            assert!(matches!(
                validate_functional_payload(bad),
                Err(DiagServiceError::BadPayload(_))
            ));
        }
    }

    /// A frame answering another service (here a late keep-alive NRC) is not
    /// the answer, but still counts as a reply of the ECU.
    ///
    /// [[ test~can-functional-collect-answer, Answer of an ECU after foreign frames, test ]]
    #[tokio::test]
    async fn answer_is_returned_after_foreign_frames() {
        let source = FakeSource::with(vec![Ok(vec![0x7F, 0x3E, 0x12]), Ok(vec![0x50, 0x03])]);
        let (answer, replied) = wait_reporting(&source, Duration::from_secs(1)).await;
        let answer = answer.expect("no error").expect("an answer");
        assert_eq!(answer.data, vec![0x50, 0x03]);
        assert_eq!(answer.source_address, ECU);
        assert_eq!(answer.target_address, TESTER);
        assert_eq!(replied, ["ecu1"]);
    }

    /// [[ test~can-functional-nrc-returned-as-is, Negative responses are returned as they are, test ]]
    #[tokio::test]
    async fn negative_responses_are_returned_as_they_are() {
        for nrc in [0x78, 0x21, 0x94] {
            let source = FakeSource::with(vec![Ok(vec![0x7F, 0x10, nrc]), Ok(vec![0x50, 0x03])]);
            let answer = wait(&source, Duration::from_millis(500))
                .await
                .expect("no error");
            assert_eq!(answer.map(|a| a.data), Some(vec![0x7F, 0x10, nrc]));
            // Only one read: the CDA does not wait for the final response.
            assert_eq!(source.timeouts.lock().expect("lock").len(), 1);
        }
    }

    /// [[ test~can-functional-silence, Silent ECU and read errors, test ]]
    #[tokio::test]
    async fn silence_and_read_errors() {
        let silent = FakeSource::default();
        assert!(matches!(
            wait(&silent, Duration::from_millis(10)).await,
            Ok(None)
        ));
        let broken = FakeSource::with(vec![Err(CanError::ReceiveFailed("bus off".to_owned()))]);
        assert!(matches!(
            wait(&broken, Duration::from_millis(10)).await,
            Err(DiagServiceError::NoResponse(_))
        ));
    }

    /// [[ test~can-functional-record-results, Results per ECU, test ]]
    #[test]
    fn answers_and_errors_are_recorded_silence_is_not() {
        let mut results = FunctionalResults::default();
        record_response(&mut results, "a".to_owned(), Ok(None));
        record_response(&mut results, "c".to_owned(), Ok(Some(payload(&[0x50]))));
        record_response(
            &mut results,
            "d".to_owned(),
            Err(DiagServiceError::NoResponse("x".to_owned())),
        );
        assert!(!results.contains_key("a"));
        assert!(matches!(results.get("c"), Some(Ok(_))));
        assert!(matches!(
            results.get("d"),
            Some(Err(DiagServiceError::NoResponse(_)))
        ));
    }

    /// [[ test~can-functional-no-expected-ecus, No expected ECUs, test ]]
    #[tokio::test]
    async fn no_expected_ecus_sends_nothing() {
        let gw = gateway(&[], vec![]);
        let results = gw
            .send_functional_can(
                payload(&[0x3E, 0x80]),
                HashMap::default(),
                Duration::ZERO,
                false,
            )
            .await
            .expect("no error");
        assert!(results.is_empty());
    }

    /// [[ test~can-functional-rejects-long-payload, Too long functional request, test ]]
    #[tokio::test]
    async fn too_long_request_is_rejected_before_sending() {
        let gw = gateway(&[("ECU1", 0x1001, 0x700, 0x708)], vec!["ECU1"]);
        let result = gw
            .send_functional_can(
                payload(&[0x2E; MAX_FUNCTIONAL_PAYLOAD + 1]),
                expected(&[(0x1001, "ECU1")]),
                Duration::from_millis(10),
                true,
            )
            .await;
        assert!(matches!(result, Err(DiagServiceError::BadPayload(_))));
    }

    /// Like on `DoIP`, ECUs the CAN gateway cannot wait for are skipped: they
    /// get a `Timeout` when a positive response is expected, no entry otherwise.
    ///
    /// [[ test~can-functional-unknown-ecus-like-doip, Unknown and undiscovered ECUs are handled like on `DoIP`, test ]]
    #[tokio::test]
    async fn unknown_and_undiscovered_ecus_are_handled_like_on_doip() {
        // ECU2 is known but not discovered; ECU9 has no CAN addressing. Neither
        // gets a socket, so the missing interface "test0" is never touched.
        let gw = gateway(&[("ECU2", 0x1002, 0x710, 0x718)], vec![]);
        let ecus = expected(&[(0x1002, "ECU2"), (0x1009, "ECU9")]);
        let results = gw
            .send_functional_can(
                payload(&[0x10, 0x03]),
                ecus.clone(),
                Duration::from_millis(10),
                true,
            )
            .await
            .expect("no error");
        for ecu in ["ECU2", "ECU9"] {
            assert!(matches!(
                results.get(ecu),
                Some(Err(DiagServiceError::Timeout))
            ));
        }

        let results = gw
            .send_functional_can(
                payload(&[0x10, 0x83]),
                ecus,
                Duration::from_millis(10),
                false,
            )
            .await
            .expect("no error");
        assert!(results.is_empty());
    }

    /// The response source address is the ECU's logical address from the CAN
    /// topology, not the key it is expected under.
    ///
    /// [[ test~can-functional-source-address, Responses carry the logical address of the ECU, test ]]
    #[tokio::test]
    async fn targets_carry_the_logical_address_of_the_topology() {
        let gw = gateway(&[("ECU1", 0x1001, 0x700, 0x708)], vec!["ECU1"]);
        let (_, targets) = gw
            .functional_targets(&expected(&[(0, "ECU1"), (1, "ECU9")]))
            .await;
        let logical = |name: &str| {
            targets
                .iter()
                .find(|(ecu, _)| ecu == name)
                .map(|(_, target)| target.as_ref().map(|(_, logical)| *logical))
        };
        assert_eq!(logical("ECU1"), Some(Some(0x1001)));
        assert_eq!(logical("ECU9"), Some(None));
    }

    /// [[ test~can-functional-rejects-extended-addressing, ECUs with extended addressing are rejected, test ]]
    #[tokio::test]
    async fn extended_addressing_ecus_are_rejected() {
        // Known and discovered, but with extended addressing: rejected before any
        // socket is opened, so the missing interface "test0" is never touched.
        let gw = gateway_with_mode(
            &[("ECU3", 0x1003, 0x720, 0x728)],
            vec!["ECU3"],
            CanAddressingMode::Extended(0x33),
        );
        let results = gw
            .send_functional_can(
                payload(&[0x10, 0x03]),
                expected(&[(0x1003, "ECU3")]),
                Duration::from_millis(10),
                true,
            )
            .await
            .expect("no error");
        assert!(matches!(
            results.get("ECU3"),
            Some(Err(DiagServiceError::RequestNotSupported(_)))
        ));
    }

    /// Two online ECUs on the same CAN response ID get one listener only, also
    /// when their request lock keys differ (here: different logical
    /// addresses) or their request IDs differ. The ID is reserved only by a
    /// socket that opened: when the first ECU's socket fails, the next ECU on
    /// the ID gets it. ECUs on other IDs are not affected.
    ///
    /// [[ test~can-functional-duplicate-can-ids, ECUs sharing a CAN response ID get one listener, test ]]
    #[tokio::test]
    async fn ecus_sharing_a_response_id_get_one_listener() {
        let gw = gateway(
            &[
                ("ECU_A", 0x1001, 0x700, 0x708),
                ("ECU_B", 0x1002, 0x700, 0x708),
                ("ECU_C", 0x1003, 0x701, 0x708),
                ("ECU_D", 0x1004, 0x702, 0x70A),
            ],
            vec!["ECU_A", "ECU_B", "ECU_C", "ECU_D"],
        );
        let (_, targets) = gw
            .functional_targets(&expected(&[
                (0x1004, "ECU_D"),
                (0x1003, "ECU_C"),
                (0x1002, "ECU_B"),
                (0x1001, "ECU_A"),
            ]))
            .await;
        let mut results = FunctionalResults::default();
        // Stand-in for the socket: the first one (ECU_A, by name) fails to open.
        let mut opened = 0u32;
        let open = |_: &CanEcuConnection| {
            opened = opened.saturating_add(1);
            if opened == 1 {
                Err(CanError::SocketError("no such device".to_owned()))
            } else {
                Ok(())
            }
        };

        let listeners = gw
            .open_functional_listeners(targets, &mut results, open)
            .await;

        let listening: Vec<&str> = listeners.iter().map(|(ecu, _, ())| ecu.as_str()).collect();
        assert_eq!(listening, ["ECU_B", "ECU_D"]);
        assert!(matches!(
            results.get("ECU_A"),
            Some(Err(DiagServiceError::NoResponse(_)))
        ));
        assert!(matches!(
            results.get("ECU_C"),
            Some(Err(DiagServiceError::ResourceError(message)))
                if message.contains("same CAN addressing")
        ));
        assert_eq!(results.len(), 2);
    }
}

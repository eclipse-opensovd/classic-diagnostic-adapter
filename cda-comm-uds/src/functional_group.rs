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

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use cda_interfaces::{
    DiagComm, DiagServiceError, DynamicPlugin, EcuGateway, EcuManager, EcuSecurity, HashMap,
    HashMapExtensions, PayloadDecoder, ServicePayload, TransmissionParameters, TransportType,
    UdsFunctionalGroup, UdsTransport,
    datatypes::{ComponentDataInfo, ComponentOperationsInfo, RoutineSubfunctions},
    diagservices::{DiagServiceResponse, DiagServiceResponseType, UdsPayloadData},
    dlt_ctx,
    request_authorization::{UdsRequestSendContext, UdsRequestTarget},
};
use tokio::sync::Mutex;

use crate::{
    UdsEcuDb, UdsManager,
    types::{PerGatewayInfo, ResetType},
};

struct PendingEcuInfo {
    ecu_name: String,
    request_lock_key: String,
}

impl<S: EcuGateway, T: UdsEcuDb + PayloadDecoder + EcuSecurity> UdsManager<S, T> {
    /// Send a functional request to a single gateway and collect responses from all expected ECUs
    #[allow(
        clippy::too_many_arguments,
        reason = "Combining parameters into a struct is not preferred here, to keep call \
                  semantics consistent across all send functions"
    )]
    async fn send_functional_to_gateway(
        &self,
        transmission_params: TransmissionParameters,
        expected_ecus: HashMap<u16, String>,
        service: DiagComm,
        payload: ServicePayload,
        map_to_json: bool,
        timeout: Duration,
        functional_group_name: &str,
        request_lock_keys: Vec<String>,
        security_plugin: Option<&DynamicPlugin>,
    ) -> HashMap<String, Result<<T as PayloadDecoder>::Response, DiagServiceError>> {
        // Inspect the subfunction byte for `suppressPosRspMsgIndicationBit` (bit 7).
        // When set, ECUs are not expected to send a positive response.
        let expect_positive_response = !payload.is_suppress_positive_response();
        let is_not_tester_present =
            payload.data.first() != Some(&cda_interfaces::service_ids::TESTER_PRESENT);

        let _ecu_permits = match self.request_ecu_permits(request_lock_keys).await {
            Ok(permits) => permits,
            Err(error) => {
                tracing::error!(%error, "Failed waiting for functional ECU permits");
                return expected_ecus
                    .into_values()
                    .map(|ecu_name| (ecu_name, Err(error.clone())))
                    .collect();
            }
        };

        // Authorize the fully resolved request immediately before it is put on the wire.
        if let Some(security_plugin) = security_plugin
            && let Err(error) = self
                .authorize_functional_send(
                    security_plugin,
                    functional_group_name,
                    &expected_ecus,
                    &payload,
                )
                .await
        {
            tracing::warn!(
                functional_group = %functional_group_name,
                %error,
                "Functional request not allowed, nothing sent"
            );
            return expected_ecus
                .into_values()
                .map(|ecu_name| (ecu_name, Err(error.clone())))
                .collect();
        }

        // Send functional request via gateway
        match self
            .gateway
            .send_functional(
                transmission_params,
                payload,
                expected_ecus.clone(),
                timeout,
                expect_positive_response,
            )
            .await
        {
            Ok(uds_responses) => {
                let mut result_map = HashMap::new();

                let Some(fgl_ecu) = self.ecus.get(&*self.functional_description_database) else {
                    tracing::error!(
                        "Functional description database ECU not found: {}",
                        self.functional_description_database
                    );
                    return HashMap::new();
                };
                for (ecu_name, uds_result) in uds_responses {
                    match uds_result {
                        Ok(msg) => {
                            // Every response of this ECU is a reply: positive or negative,
                            // a pending NRC (the gateway returns the first frame of each
                            // ECU), one that does not answer this request, and also one
                            // to a request with a suppressed positive response.
                            self.state_coordinator.handle_ecu_responded(&ecu_name).await;
                            // Process the response using the ECU's convert_from_uds
                            let ecu_read = fgl_ecu.read().await;
                            let response = ecu_read
                                .convert_from_uds(
                                    &service,
                                    &msg,
                                    map_to_json,
                                    Some(functional_group_name),
                                )
                                .await;
                            result_map.insert(ecu_name, response);
                        }
                        Err(e) => {
                            if is_not_tester_present && e.demotes_connectivity() {
                                self.state_coordinator
                                    .handle_ecu_disconnected(&ecu_name)
                                    .await;
                            }
                            result_map.insert(ecu_name, Err(e));
                        }
                    }
                }

                result_map
            }
            Err(e) => {
                // Gateway-level error - return error for all ECUs
                let mut result_map = HashMap::new();
                for (_, ecu_name) in expected_ecus {
                    if is_not_tester_present && e.demotes_connectivity() {
                        self.state_coordinator
                            .handle_ecu_disconnected(&ecu_name)
                            .await;
                    }
                    result_map.insert(ecu_name, Err(e.clone()));
                }
                result_map
            }
        }
    }
}

impl<S: EcuGateway, T: UdsEcuDb + EcuSecurity> UdsManager<S, T> {
    /// Runs the security plugin's pre-send authorization for a functional request.
    ///
    /// The functional description database ECU acts as bridge to the concrete plugin type.
    async fn authorize_functional_send(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
        expected_ecus: &HashMap<u16, String>,
        payload: &ServicePayload,
    ) -> Result<(), DiagServiceError> {
        if crate::transport::is_void_plugin(security_plugin) {
            return Ok(());
        }
        let bridge = self
            .ecus
            .get(&*self.functional_description_database)
            .ok_or_else(|| {
                DiagServiceError::NotFound(format!(
                    "Functional description database {} not found",
                    self.functional_description_database
                ))
            })?;
        let mut ecus: Vec<String> = expected_ecus.values().cloned().collect();
        ecus.sort_unstable();
        let target = UdsRequestTarget::FunctionalGroup {
            name: functional_group_name.to_owned(),
            ecus,
        };
        let context = UdsRequestSendContext {
            lock: self.request_lock_provider.current_lock(&target).await,
            target,
            payload,
        };
        bridge
            .read()
            .await
            .validate_request_send(security_plugin, &context)
            .await
    }
}

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    /// Builds the group of a functional request for the ECUs bound to a
    /// transport without `DoIP` gateways (CAN, K-Line) from its `members`.
    ///
    /// The group has no gateway ECU, so its parameters must not depend on
    /// the map order of the members: the response window is the longest
    /// `timeout_default` (`CP_P6Max`) of all members, and the other
    /// parameters come from the first member by name.
    async fn transport_group_info(
        &self,
        transport: TransportType,
        mut members: Vec<PendingEcuInfo>,
    ) -> Option<PerGatewayInfo> {
        members.sort_unstable_by(|a, b| a.ecu_name.cmp(&b.ecu_name));
        let first = self.ecus.get(&members.first()?.ecu_name)?;
        let (mut uds_params, mut transmission_params) = Self::ecu_send_params(first).await;
        transmission_params.transport = Some(transport);
        let (source_address, functional_address) = {
            let first = first.read().await;
            (first.tester_address(), first.logical_functional_address())
        };
        for member in &members {
            if let Some(ecu) = self.ecus.get(&member.ecu_name) {
                let timeout = ecu.read().await.timeout_default();
                uds_params.timeout_default = uds_params.timeout_default.max(timeout);
            }
        }
        Some(PerGatewayInfo {
            uds_params,
            transmission_params,
            source_address,
            functional_address,
            // The keys only keep the members apart: CAN-only ECUs share the
            // fallback logical address, and the gateway of the transport takes
            // each response's source address from its own topology.
            ecus: (0u16..)
                .zip(&members)
                .map(|(key, member)| (key, member.ecu_name.clone()))
                .collect(),
            request_lock_keys: members
                .into_iter()
                .map(|member| member.request_lock_key)
                .collect(),
        })
    }
}

#[async_trait]
impl<S: EcuGateway, T: EcuManager> UdsFunctionalGroup for UdsManager<S, T> {
    async fn get_functional_group_data_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError> {
        self.uds_ecu_db(&self.functional_description_database)?
            .read()
            .await
            .get_functional_group_data_info(security_plugin, functional_group_name)
    }

    async fn get_functional_group_operations_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError> {
        self.uds_ecu_db(&self.functional_description_database)?
            .read()
            .await
            .get_functional_group_operations_info(security_plugin, functional_group_name)
    }

    async fn get_functional_group_routine_subfunctions(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
        service_name: &str,
    ) -> Result<RoutineSubfunctions, DiagServiceError> {
        self.uds_ecu_db(&self.functional_description_database)?
            .read()
            .await
            .get_functional_group_routine_subfunctions(
                security_plugin,
                functional_group_name,
                service_name,
            )
    }

    async fn ecu_functional_groups(&self, ecu_name: &str) -> Result<Vec<String>, DiagServiceError> {
        let groups = self.uds_ecu_db(ecu_name)?.read().await.functional_groups();
        Ok(groups)
    }

    async fn ecus_for_functional_group(
        &self,
        functional_group: &str,
        gateway_only: bool,
    ) -> Vec<String> {
        let mut ecu_names = Vec::new();
        for (name, ecu) in self.ecus.iter() {
            let ecu_guard = ecu.read().await;
            if gateway_only && ecu_guard.logical_address() != ecu_guard.logical_gateway_address() {
                continue; // skip non gateway ECUs
            }
            if !ecu_guard.is_physical_ecu() {
                continue; // skip functional description database
            }
            if !ecu_guard
                .functional_groups()
                .contains(&functional_group.to_owned())
            {
                continue; // skip ECUs not in the functional group
            }
            ecu_names.push(name.clone());
        }
        ecu_names
    }

    #[tracing::instrument(skip_all,
        fields(
            functional_group = %functional_group,
            service_name = %service.name,
            dlt_context = dlt_ctx!("UDS")
        )
    )]
    async fn send_functional_group(
        &self,
        functional_group: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> HashMap<String, Result<Self::Response, DiagServiceError>> {
        let mut ecu_list = self
            .ecus_for_functional_group(functional_group, false)
            .await;
        // The list comes from map iteration; sorted by name, the grouping and
        // the winner among ECUs with the same addressing do not depend on it.
        ecu_list.sort_unstable();

        if ecu_list.is_empty() {
            tracing::warn!(
                functional_group = %functional_group,
                "No ECUs found in functional group"
            );
            return HashMap::new();
        }

        let _guard = match self.require_communication_ready() {
            Ok(guard) => guard,
            Err(error) => {
                let mut result_map = HashMap::new();
                for ecu_name in ecu_list {
                    result_map.insert(ecu_name, Err(error.clone()));
                }
                return result_map;
            }
        };

        let Some(globals_ecu) = self.ecus.get(&*self.functional_description_database) else {
            tracing::warn!(
                functional_group = %functional_group,
                description_database = %self.functional_description_database,
                "Functional description database not found for functional group request"
            );
            return HashMap::new();
        };

        // Create service payload with functional address
        let service_payload = {
            let ecu_read = globals_ecu.read().await;
            match ecu_read
                .create_uds_payload(&service, security_plugin, payload, Some(functional_group))
                .await
            {
                Ok(p) => p,
                Err(e) => {
                    // If payload creation fails, return error for all ECUs
                    let mut result_map = HashMap::new();
                    for ecu_name in ecu_list {
                        result_map.insert(ecu_name, Err(e.clone()));
                    }
                    return result_map;
                }
            }
        };

        let result_map: Arc<
            Mutex<HashMap<String, Result<<T as PayloadDecoder>::Response, DiagServiceError>>>,
        > = Arc::new(Mutex::new(HashMap::new()));

        // Group ECUs by their gateway address
        let mut ecus_by_gateway: HashMap<u16, PerGatewayInfo> = HashMap::new();
        let mut ecu_infos_by_gateway = HashMap::<u16, HashMap<u16, PendingEcuInfo>>::new();

        // ECUs are grouped by the transport they are bound to first. ECUs bound
        // to CAN or K-Line form one group per transport, whatever DoIP addressing
        // their database carries; only ECUs bound to DoIP, or not bound yet, are
        // grouped by DoIP gateway below.
        let mut can_members: Vec<PendingEcuInfo> = Vec::new();
        let mut kline_members: Vec<PendingEcuInfo> = Vec::new();

        for ecu_name in &ecu_list {
            if let Some(ecu) = self.ecus.get(ecu_name) {
                let ecu_lock = ecu.read().await;
                if !ecu_lock.is_physical_ecu() {
                    continue;
                }

                let ecu_status = ecu_lock.ecu_status();
                if !ecu_status.is_online_and_detected() {
                    tracing::debug!(
                        ecu = %ecu_name,
                        connectivity = ?ecu_status.connectivity,
                        variant_state = ?ecu_status.variant_state,
                        "Skipping ECU that is not online"
                    );
                    continue;
                }
                let tester_addr = ecu_lock.tester_address();
                let gateway_addr = ecu_lock.logical_gateway_address();
                let logical_addr = ecu_lock.logical_address();
                let func_addr = ecu_lock.logical_functional_address();
                let request_lock_key = ecu_lock.request_lock_key();
                drop(ecu_lock);

                let transport = self.gateway.ecu_transport(ecu_name).await;
                let members = match transport {
                    Some(TransportType::Can) => Some(&mut can_members),
                    Some(TransportType::KLine) => Some(&mut kline_members),
                    Some(TransportType::DoIP) | None => None,
                };
                if let (Some(transport), Some(members)) = (transport, members) {
                    if members
                        .iter()
                        .any(|member| member.request_lock_key == request_lock_key)
                    {
                        tracing::error!(
                            ecu_name = %ecu_name,
                            functional_group = %functional_group,
                            transport = %transport,
                            request_lock_key = %request_lock_key,
                            "Multiple online ECUs with the same addressing detected for \
                            functional group request. Only using the first one."
                        );
                        result_map.lock().await.insert(
                            ecu_name.clone(),
                            Err(DiagServiceError::ResourceError(format!(
                                "ECU {ecu_name} is online, but another ECU with the same \
                                 {transport} addressing exists and is online."
                            ))),
                        );
                    } else {
                        members.push(PendingEcuInfo {
                            ecu_name: ecu_name.clone(),
                            request_lock_key,
                        });
                    }
                    continue;
                }

                if gateway_addr == logical_addr {
                    let (uds_params, mut transmission_params) = Self::ecu_send_params(ecu).await;
                    transmission_params.transport = Some(TransportType::DoIP);
                    if let Some(_old) = ecus_by_gateway.insert(
                        gateway_addr,
                        PerGatewayInfo {
                            uds_params,
                            transmission_params,
                            source_address: tester_addr,
                            functional_address: func_addr,
                            ecus: HashMap::from_iter([(logical_addr, ecu_name.clone())]),
                            request_lock_keys: vec![request_lock_key],
                        },
                    ) {
                        tracing::error!(
                            ecu_name = %ecu_name,
                            functional_group = %functional_group,
                            gateway_addr = %gateway_addr,
                            "Multiple Online Gateway ecus detected for functional group request. \
                            Only using the first one."
                        );
                        result_map.lock().await.insert(
                            ecu_name.clone(),
                            Err(DiagServiceError::ResourceError(format!(
                                "ECU {ecu_name} is online, but another ECU with the same logical \
                                 address exists and is online."
                            ))),
                        );
                    }
                } else {
                    ecu_infos_by_gateway
                        .entry(gateway_addr)
                        .or_default()
                        .insert(
                            logical_addr,
                            PendingEcuInfo {
                                ecu_name: ecu_name.clone(),
                                request_lock_key,
                            },
                        );
                }
            }
        }

        for (gateway_addr, ecu_info_list) in ecu_infos_by_gateway {
            if let Some(gateway_info) = ecus_by_gateway.get_mut(&gateway_addr) {
                for (logical_addr, ecu_info) in ecu_info_list {
                    gateway_info.ecus.insert(logical_addr, ecu_info.ecu_name);
                    gateway_info
                        .request_lock_keys
                        .push(ecu_info.request_lock_key);
                }
            } else {
                tracing::warn!(
                    functional_group = %functional_group,
                    gateway_addr = %gateway_addr,
                    "No gateway ECU found for functional group request."
                );
            }
        }

        // K-Line ECUs are sent as their own group too, so the transport rejects
        // them as unsupported instead of them being sent over DoIP.
        let mut transport_groups = Vec::new();
        for (transport, members) in [
            (TransportType::Can, can_members),
            (TransportType::KLine, kline_members),
        ] {
            if let Some(group) = self.transport_group_info(transport, members).await {
                transport_groups.push(group);
            }
        }

        tracing::debug!(
            functional_group = %functional_group,
            gateway_count = ecus_by_gateway
                .len()
                .saturating_add(transport_groups.len()),
            total_ecus = ecu_list.len(),
            "Sending functional request to gateways"
        );

        let mut futures = Vec::new();
        for gw_infos in ecus_by_gateway.into_values().chain(transport_groups) {
            let service = service.clone();
            let mut service_payload = service_payload.clone();
            service_payload.source_address = gw_infos.source_address;
            service_payload.target_address = gw_infos.functional_address;
            let result_map = Arc::clone(&result_map);
            let manager = self.clone();
            let fg_name = functional_group.to_owned();
            let fut = async move {
                let gateway_results = manager
                    .send_functional_to_gateway(
                        gw_infos.transmission_params,
                        gw_infos.ecus,
                        service,
                        service_payload,
                        map_to_json,
                        gw_infos.uds_params.timeout_default,
                        &fg_name,
                        gw_infos.request_lock_keys,
                        Some(security_plugin),
                    )
                    .await;

                result_map.lock().await.extend(gateway_results);
            };
            futures.push(fut);
        }

        futures::future::join_all(futures).await;

        let lock = result_map.lock().await;
        let result_map = lock.clone();
        drop(lock);
        result_map
    }

    async fn set_ecu_state(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        sid: u8,
        service_name: &str,
        params: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> Result<Self::Response, DiagServiceError> {
        let ecu = self.uds_ecu_variant_detection_concluded(ecu_name).await?;
        let service = ecu
            .read()
            .await
            .lookup_service_by_sid_and_name(sid, service_name, None)?;

        let response = self
            .send(
                ecu_name,
                service.clone(),
                security_plugin,
                params,
                map_to_json,
            )
            .await;

        if let Ok(response) = response.as_ref()
            && response.response_type() == DiagServiceResponseType::Positive
        {
            ecu.write()
                .await
                .set_service_state(sid, service_name.to_owned())
                .await;
        }

        response
    }

    async fn set_functional_state(
        &self,
        group_name: &str,
        security_plugin: &DynamicPlugin,
        sid: u8,
        service_name: &str,
        params: Option<UdsPayloadData>,
        mode_expiration: Option<Duration>,
        map_to_json: bool,
    ) -> Result<HashMap<String, Result<Self::Response, DiagServiceError>>, DiagServiceError> {
        let func_group = self.uds_ecu_db(&self.functional_description_database)?;
        let service = func_group.read().await.lookup_service_by_sid_and_name(
            sid,
            service_name,
            Some(group_name),
        )?;

        let response = self
            .send_functional_group(group_name, service, security_plugin, params, map_to_json)
            .await;

        for (ecu, response) in &response {
            if let Ok(response) = response
                && response.response_type() == DiagServiceResponseType::Positive
                && let Some(ecu_manager) = self.ecus.get(ecu)
            {
                ecu_manager
                    .write()
                    .await
                    .set_service_state(sid, service_name.to_owned())
                    .await;
                self.start_reset_task(ecu, mode_expiration, ResetType::Session)
                    .await;
            }
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use cda_interfaces::{
        DiagCommType, DiagServiceError, EcuAddresses, EcuRuntimeState, FunctionalTransport,
        HashMap, HashMapExtensions, NetworkTopology, PhysicalTransport, ServicePayload,
        TransmissionParameters, TransportResponse, TransportType,
        datatypes::FaultConfig,
        request_authorization::{RequestLockContext, RequestLockProvider, UdsRequestTarget},
    };
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use tokio::sync::{Mutex, RwLock, Semaphore, mpsc};

    use super::*;
    use crate::{
        ListenerState, VariantDetectionState, state_coordinator::EcuStateCoordinator,
        test_helpers::TestEcuDb,
    };

    const GATEWAY_KEY: &str = "a-gateway";
    const CHILD_KEY: &str = "z-child";

    /// Transport and expected ECU names of one functional send.
    type SentRequest = (Option<TransportType>, Vec<String>);

    #[derive(Clone)]
    struct RecordingGateway {
        functional_sends: Arc<AtomicUsize>,
        functional_responses: Vec<(String, Result<ServicePayload, DiagServiceError>)>,
        /// Transport and ECU names of each functional send.
        sent_to: Arc<std::sync::Mutex<Vec<SentRequest>>>,
        /// Transport each ECU is bound to.
        ecu_transports: HashMap<String, TransportType>,
    }

    impl PhysicalTransport for RecordingGateway {
        async fn send(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            _response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
            _expect_uds_reply: bool,
        ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError> {
            unimplemented!()
        }

        fn ecu_online<T: EcuAddresses>(
            &self,
            _ecu_name: &str,
            _ecu_db: &RwLock<T>,
        ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
            std::future::ready(Ok(()))
        }
    }

    impl FunctionalTransport for RecordingGateway {
        fn send_functional(
            &self,
            transmission_params: TransmissionParameters,
            _message: ServicePayload,
            expected_ecu_logical_addrs: HashMap<u16, String>,
            _timeout: Duration,
            _expect_positive_response: bool,
        ) -> impl Future<
            Output = Result<
                HashMap<String, Result<ServicePayload, DiagServiceError>>,
                DiagServiceError,
            >,
        > + Send {
            self.functional_sends.fetch_add(1, Ordering::SeqCst);
            let mut targets: Vec<String> = expected_ecu_logical_addrs.into_values().collect();
            targets.sort();
            self.sent_to
                .lock()
                .expect("targets lock")
                .push((transmission_params.transport, targets));
            // Like the transport router: functional K-Line is not supported.
            if transmission_params.transport == Some(TransportType::KLine) {
                return std::future::ready(Err(DiagServiceError::RequestNotSupported(
                    "K-Line transport does not support functional communication".to_owned(),
                )));
            }
            std::future::ready(Ok(self.functional_responses.iter().cloned().collect()))
        }
    }

    impl NetworkTopology for RecordingGateway {
        fn get_gateway_network_address(
            &self,
            _logical_address: u16,
        ) -> impl Future<Output = Option<String>> + Send {
            std::future::ready(None)
        }

        fn ecu_transport(
            &self,
            ecu_name: &str,
        ) -> impl Future<Output = Option<TransportType>> + Send {
            std::future::ready(self.ecu_transports.get(ecu_name).copied())
        }
    }

    #[async_trait]
    impl cda_interfaces::Shutdown for RecordingGateway {
        async fn shutdown(&self) {}
    }

    fn manager() -> UdsManager<RecordingGateway, TestEcuDb> {
        manager_with(
            TestEcuDb::new(),
            Arc::new(cda_interfaces::request_authorization::NoRequestLockProvider),
        )
    }

    fn manager_with(
        functional_ecu: TestEcuDb,
        request_lock_provider: Arc<dyn RequestLockProvider>,
    ) -> UdsManager<RecordingGateway, TestEcuDb> {
        let ecus = Arc::new(HashMap::from_iter([(
            "functional".to_owned(),
            RwLock::new(functional_ecu),
        )]));
        UdsManager {
            ecus,
            gateway: RecordingGateway {
                functional_sends: Arc::new(AtomicUsize::new(0)),
                functional_responses: Vec::new(),
                sent_to: Arc::default(),
                ecu_transports: HashMap::new(),
            },
            data_transfers: Arc::new(Mutex::new(HashMap::new())),
            ecu_semaphores: Arc::new(Mutex::new(HashMap::new())),
            tester_present_tasks: Arc::new(RwLock::new(HashMap::new())),
            session_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            security_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            authentication_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            state_coordinator: EcuStateCoordinator::new(HashMap::<String, EcuRuntimeState>::new()),
            functional_description_database: Arc::from("functional"),
            fault_config: Arc::new(FaultConfig::default()),
            request_lock_provider,
            communication_access: enabled_communication_access_for_test(),
            communication_retry_after: Duration::from_secs(1),
            variant_detection: VariantDetectionState {
                listener: Arc::new(Mutex::new(ListenerState::Closed)),
                activity: cda_interfaces::VariantDetectionActivity::new(),
            },
        }
    }

    fn transmission_params() -> TransmissionParameters {
        TransmissionParameters {
            gateway_address: 1,
            timeout_ack: Duration::from_millis(10),
            ecu_name: "gateway".to_owned(),
            repeat_request_count_transmission: 0,
            transport: None,
        }
    }

    fn payload() -> ServicePayload {
        ServicePayload {
            data: vec![0x22],
            source_address: 0x0E00,
            target_address: 0xE400,
            new_session: None,
            new_security: None,
        }
    }

    async fn gate(manager: &UdsManager<RecordingGateway, TestEcuDb>, key: &str) -> Arc<Semaphore> {
        Arc::clone(
            manager
                .ecu_semaphores
                .lock()
                .await
                .entry(key.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(1))),
        )
    }

    async fn send(manager: UdsManager<RecordingGateway, TestEcuDb>) {
        manager
            .send_functional_to_gateway(
                transmission_params(),
                HashMap::from_iter([(1, "gateway".to_owned()), (2, "child".to_owned())]),
                DiagComm::new("read", DiagCommType::Data),
                payload(),
                false,
                Duration::from_millis(10),
                "group",
                vec![GATEWAY_KEY.to_owned(), CHILD_KEY.to_owned()],
                None,
            )
            .await;
    }

    #[tokio::test]
    async fn functional_send_waits_for_gateway_and_child_permits() {
        for held_key in [GATEWAY_KEY, CHILD_KEY] {
            let manager = manager();
            let sends = Arc::clone(&manager.gateway.functional_sends);
            let held = gate(&manager, held_key)
                .await
                .acquire_owned()
                .await
                .expect("gate must be open");
            let mut task = tokio::spawn(send(manager));

            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut task)
                    .await
                    .is_err(),
                "functional send should wait for held key: {held_key}"
            );
            assert_eq!(sends.load(Ordering::SeqCst), 0, "held key: {held_key}");

            drop(held);
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("functional send should resume after permit release")
                .expect("functional send task should complete");
            assert_eq!(sends.load(Ordering::SeqCst), 1, "held key: {held_key}");
        }
    }

    #[tokio::test]
    async fn cancelling_functional_send_releases_acquired_permits() {
        let manager = manager();
        let gateway_gate = gate(&manager, GATEWAY_KEY).await;
        let child_gate = gate(&manager, CHILD_KEY).await;
        let held_child = Arc::clone(&child_gate)
            .acquire_owned()
            .await
            .expect("child gate must be open");
        let task = tokio::spawn(send(manager));

        tokio::time::timeout(Duration::from_secs(1), async {
            while gateway_gate.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("functional send should acquire gateway permit before waiting on child");

        task.abort();
        let _ = task.await;
        assert_eq!(gateway_gate.available_permits(), 1);
        drop(held_child);
    }

    fn response(data: Vec<u8>) -> ServicePayload {
        ServicePayload {
            data,
            source_address: 0x0001,
            target_address: 0x0E00,
            new_session: None,
            new_security: None,
        }
    }

    /// Sends `request` functionally to the gateway and the child, which answer
    /// with `responses`, and returns whether `last_seen` of the gateway and of
    /// the child is set.
    async fn contact_after_functional_send(
        request: Vec<u8>,
        responses: &[(&str, Vec<u8>)],
    ) -> (bool, bool) {
        let mut manager = manager();
        manager.gateway.functional_responses = responses
            .iter()
            .map(|(ecu_name, data)| ((*ecu_name).to_owned(), Ok(response(data.clone()))))
            .collect();
        manager.state_coordinator = EcuStateCoordinator::new(HashMap::from_iter([
            ("gateway".to_owned(), EcuRuntimeState::new()),
            ("child".to_owned(), EcuRuntimeState::new()),
        ]));

        let results = manager
            .send_functional_to_gateway(
                transmission_params(),
                HashMap::from_iter([(1, "gateway".to_owned()), (2, "child".to_owned())]),
                DiagComm::new("read", DiagCommType::Data),
                ServicePayload {
                    data: request,
                    ..payload()
                },
                false,
                Duration::from_millis(10),
                "group",
                vec![GATEWAY_KEY.to_owned(), CHILD_KEY.to_owned()],
                None,
            )
            .await;

        assert_eq!(results.len(), responses.len());
        let seen = |ecu_name: &str| {
            manager
                .state_coordinator
                .get_handle(ecu_name)
                .expect("handle exists")
                .state
                .last_seen()
                .is_some()
        };
        (seen("gateway"), seen("child"))
    }

    /// Each responding ECU counts: the positive response updates the gateway's
    /// `last_seen`, the NRC updates the child's.
    #[tokio::test]
    async fn functional_every_response_updates_its_ecu() {
        let (gateway, child) = contact_after_functional_send(
            vec![0x22, 0xF1, 0x90],
            &[
                ("gateway", vec![0x62, 0xF1, 0x90]),
                ("child", vec![0x7F, 0x22, 0x31]),
            ],
        )
        .await;

        assert!(gateway);
        assert!(child);
    }

    /// A pending NRC counts even if no final response follows: the gateway
    /// returns the first frame of each ECU, here the child's 0x78.
    #[tokio::test]
    async fn functional_response_pending_updates_last_seen() {
        let (gateway, child) = contact_after_functional_send(
            vec![0x22, 0xF1, 0x90],
            &[
                ("gateway", vec![0x62, 0xF1, 0x90]),
                ("child", vec![0x7F, 0x22, 0x78]),
            ],
        )
        .await;

        assert!(gateway);
        assert!(child);
    }

    /// With a suppressed positive response, a response the CDA still receives
    /// (here the child's NRC) counts for the ECU that sent it; the silent
    /// gateway is not updated.
    #[tokio::test]
    async fn functional_suppressed_positive_response_counts_received_nrc() {
        let (gateway, child) =
            contact_after_functional_send(vec![0x10, 0x81], &[("child", vec![0x7F, 0x10, 0x22])])
                .await;

        assert!(!gateway);
        assert!(child);
    }

    #[tokio::test]
    async fn permit_acquisition_failure_is_returned_for_every_expected_ecu() {
        let manager = manager();
        gate(&manager, CHILD_KEY).await.close();

        let results = manager
            .send_functional_to_gateway(
                transmission_params(),
                HashMap::from_iter([(1, "gateway".to_owned()), (2, "child".to_owned())]),
                DiagComm::new("read", DiagCommType::Data),
                payload(),
                false,
                Duration::from_millis(10),
                "group",
                vec![GATEWAY_KEY.to_owned(), CHILD_KEY.to_owned()],
                None,
            )
            .await;

        assert_eq!(manager.gateway.functional_sends.load(Ordering::SeqCst), 0);
        assert_eq!(results.len(), 2);
        for ecu_name in ["gateway", "child"] {
            assert!(matches!(
                results.get(ecu_name),
                Some(Err(DiagServiceError::ResourceError(message)))
                    if message == "Request gate was closed"
            ));
        }
    }

    /// Target, request bytes and lock holder observed by a pre-send check.
    type SeenRequest = (UdsRequestTarget, Vec<u8>, Option<String>);

    struct FixedLock(Option<RequestLockContext>);

    #[async_trait]
    impl RequestLockProvider for FixedLock {
        async fn current_lock(&self, _target: &UdsRequestTarget) -> Option<RequestLockContext> {
            self.0.clone()
        }
    }

    async fn send_authorized(
        manager: &UdsManager<RecordingGateway, TestEcuDb>,
    ) -> HashMap<String, Result<<TestEcuDb as PayloadDecoder>::Response, DiagServiceError>> {
        let plugin: DynamicPlugin = Box::new("caller".to_owned());
        manager
            .send_functional_to_gateway(
                transmission_params(),
                HashMap::from_iter([(1, "gateway".to_owned()), (2, "child".to_owned())]),
                DiagComm::new("read", DiagCommType::Data),
                payload(),
                false,
                Duration::from_millis(10),
                "Group",
                vec![GATEWAY_KEY.to_owned(), CHILD_KEY.to_owned()],
                Some(&plugin),
            )
            .await
    }

    #[tokio::test]
    async fn authorized_functional_send_passes_group_target_and_lock() {
        let seen: Arc<std::sync::Mutex<Vec<SeenRequest>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let lock = RequestLockContext {
            holder: "holder".to_owned(),
            claims: serde_json::Map::new(),
            metadata: serde_json::Map::new(),
        };
        let manager = manager_with(
            TestEcuDb::new().with_request_send_policy(Arc::new(move |context| {
                recorder.lock().unwrap().push((
                    context.target.clone(),
                    context.payload.data.clone(),
                    context.lock.as_ref().map(|lock| lock.holder.clone()),
                ));
                Ok(())
            })),
            Arc::new(FixedLock(Some(lock))),
        );
        let sends = Arc::clone(&manager.gateway.functional_sends);

        send_authorized(&manager).await;

        assert_eq!(sends.load(Ordering::SeqCst), 1);
        let seen = seen.lock().unwrap();
        let [(target, data, holder)] = seen.as_slice() else {
            panic!("expected one authorization call, got {}", seen.len());
        };
        assert_eq!(
            *target,
            UdsRequestTarget::FunctionalGroup {
                name: "Group".to_owned(),
                ecus: vec!["child".to_owned(), "gateway".to_owned()],
            }
        );
        assert_eq!(*data, payload().data);
        assert_eq!(holder.as_deref(), Some("holder"));
    }

    #[tokio::test]
    async fn denied_functional_send_emits_no_frame_and_fails_every_ecu() {
        let manager = manager_with(
            TestEcuDb::new().with_request_send_policy(Arc::new(|_| {
                Err(DiagServiceError::request_not_allowed("denied"))
            })),
            Arc::new(cda_interfaces::request_authorization::NoRequestLockProvider),
        );
        let sends = Arc::clone(&manager.gateway.functional_sends);

        let results = send_authorized(&manager).await;

        assert_eq!(sends.load(Ordering::SeqCst), 0, "no frame may be emitted");
        let mut ecus: Vec<_> = results.keys().cloned().collect();
        ecus.sort();
        assert_eq!(ecus, ["child", "gateway"]);
        assert!(
            results
                .values()
                .all(|result| matches!(result, Err(DiagServiceError::RequestNotAllowed { .. })))
        );
    }

    /// CAN-only ECUs share the fallback logical address. They must still get
    /// one functional send together; an ECU with the same CAN IDs as another
    /// online ECU is reported instead of sent twice. The first ECU by name is
    /// sent, whatever the map order.
    ///
    /// [[ test~uds-functional-can-only-ecus-one-send, CAN-only ECUs share one functional send, test ]]
    #[tokio::test]
    async fn can_only_ecus_share_one_functional_send() {
        let mut manager = manager();
        let can_ecu = |key: &str| RwLock::new(TestEcuDb::new().with_functional_group("Group", key));
        manager.ecus = Arc::new(HashMap::from_iter([
            ("functional".to_owned(), RwLock::new(TestEcuDb::new())),
            ("front".to_owned(), can_ecu("can:0x7E0@0x7E8")),
            ("rear".to_owned(), can_ecu("can:0x7E1@0x7E9")),
            ("rear_twin".to_owned(), can_ecu("can:0x7E1@0x7E9")),
        ]));
        manager.gateway.ecu_transports = ["front", "rear", "rear_twin"]
            .into_iter()
            .map(|name| (name.to_owned(), TransportType::Can))
            .collect();
        let sends = Arc::clone(&manager.gateway.functional_sends);
        let targets = Arc::clone(&manager.gateway.sent_to);
        let plugin: DynamicPlugin = Box::new("caller".to_owned());

        let results = manager
            .send_functional_group(
                "Group",
                DiagComm::new("extended", DiagCommType::Modes),
                &plugin,
                None,
                false,
            )
            .await;

        assert_eq!(sends.load(Ordering::SeqCst), 1);
        let targets = targets.lock().unwrap();
        let [(transport, sent)] = targets.as_slice() else {
            panic!("expected one functional send, got {}", targets.len());
        };
        assert_eq!(*transport, Some(TransportType::Can));
        // "rear" comes first by name, so its twin is the one rejected.
        assert_eq!(sent, &["front".to_owned(), "rear".to_owned()]);
        assert!(matches!(
            results.get("rear_twin"),
            Some(Err(DiagServiceError::ResourceError(message)))
                if message.contains("same CAN addressing")
        ));
    }

    /// A group with a `DoIP` gateway, its child and two ECUs bound to CAN is
    /// sent twice: once to the `DoIP` gateway and once on CAN. The CAN group
    /// is built from the bound transport, also for an ECU whose database
    /// carries `DoIP` addressing, and the results of both sends are merged.
    ///
    /// [[ test~uds-functional-mixed-group, Mixed `DoIP` and CAN functional group, test ]]
    #[tokio::test]
    async fn mixed_group_is_sent_on_both_transports() {
        let mut manager = manager();
        let member = |logical: u16, gateway: u16, key: &str| {
            RwLock::new(
                TestEcuDb::new()
                    .with_functional_group("Group", key)
                    .with_logical_addresses(logical, gateway),
            )
        };
        manager.ecus = Arc::new(HashMap::from_iter([
            ("functional".to_owned(), RwLock::new(TestEcuDb::new())),
            ("gateway".to_owned(), member(0x10, 0x10, "logical:0x10")),
            ("child".to_owned(), member(0x11, 0x10, "logical:0x11")),
            // DoIP addressing in its database, but bound to CAN.
            ("pinned".to_owned(), member(0x20, 0x20, "logical:0x20")),
            ("can_only".to_owned(), member(0x0, 0x0, "can:0x7E0@0x7E8")),
        ]));
        manager.gateway.ecu_transports = HashMap::from_iter([
            ("pinned".to_owned(), TransportType::Can),
            ("can_only".to_owned(), TransportType::Can),
        ]);
        manager.gateway.functional_responses = ["gateway", "child", "pinned", "can_only"]
            .into_iter()
            .map(|name| (name.to_owned(), Ok(response(vec![0x50, 0x03]))))
            .collect();
        let targets = Arc::clone(&manager.gateway.sent_to);
        let plugin: DynamicPlugin = Box::new("caller".to_owned());

        let results = manager
            .send_functional_group(
                "Group",
                DiagComm::new("extended", DiagCommType::Modes),
                &plugin,
                None,
                false,
            )
            .await;

        let mut sends = targets.lock().unwrap().clone();
        sends.sort_by_key(|(transport, _)| *transport == Some(TransportType::Can));
        assert_eq!(
            sends,
            [
                (
                    Some(TransportType::DoIP),
                    vec!["child".to_owned(), "gateway".to_owned()]
                ),
                (
                    Some(TransportType::Can),
                    vec!["can_only".to_owned(), "pinned".to_owned()]
                ),
            ]
        );
        let mut answered: Vec<_> = results.keys().cloned().collect();
        answered.sort();
        assert_eq!(answered, ["can_only", "child", "gateway", "pinned"]);
    }

    /// An ECU bound to K-Line forms its own group, also when its database
    /// carries `DoIP` addressing, so it is never sent over `DoIP` or CAN. The
    /// transport rejects the K-Line group as not supported, which is
    /// reported for that ECU only.
    ///
    /// [[ test~uds-functional-kline-group, ECUs bound to K-Line are not sent over `DoIP` or CAN, test ]]
    #[tokio::test]
    async fn kline_ecus_are_grouped_by_their_transport() {
        let mut manager = manager();
        let member = |logical: u16, gateway: u16, key: &str| {
            RwLock::new(
                TestEcuDb::new()
                    .with_functional_group("Group", key)
                    .with_logical_addresses(logical, gateway),
            )
        };
        manager.ecus = Arc::new(HashMap::from_iter([
            ("functional".to_owned(), RwLock::new(TestEcuDb::new())),
            ("gateway".to_owned(), member(0x10, 0x10, "logical:0x10")),
            ("can_only".to_owned(), member(0x0, 0x0, "can:0x7E0@0x7E8")),
            // DoIP addressing in its database, but bound to K-Line.
            ("kline".to_owned(), member(0x30, 0x30, "logical:0x30")),
        ]));
        manager.gateway.ecu_transports = HashMap::from_iter([
            ("can_only".to_owned(), TransportType::Can),
            ("kline".to_owned(), TransportType::KLine),
        ]);
        manager.gateway.functional_responses = ["gateway", "can_only"]
            .into_iter()
            .map(|name| (name.to_owned(), Ok(response(vec![0x50, 0x03]))))
            .collect();
        let targets = Arc::clone(&manager.gateway.sent_to);
        let plugin: DynamicPlugin = Box::new("caller".to_owned());

        let results = manager
            .send_functional_group(
                "Group",
                DiagComm::new("extended", DiagCommType::Modes),
                &plugin,
                None,
                false,
            )
            .await;

        let mut sends = targets.lock().unwrap().clone();
        sends.sort_by_key(|(transport, _)| match transport {
            Some(TransportType::DoIP) => 0,
            Some(TransportType::Can) => 1,
            Some(TransportType::KLine) => 2,
            None => 3,
        });
        assert_eq!(
            sends,
            [
                (Some(TransportType::DoIP), vec!["gateway".to_owned()]),
                (Some(TransportType::Can), vec!["can_only".to_owned()]),
                (Some(TransportType::KLine), vec!["kline".to_owned()]),
            ]
        );
        assert!(matches!(
            results.get("kline"),
            Some(Err(DiagServiceError::RequestNotSupported(_)))
        ));
        assert!(matches!(results.get("gateway"), Some(Ok(_))));
        assert!(matches!(results.get("can_only"), Some(Ok(_))));
    }
}

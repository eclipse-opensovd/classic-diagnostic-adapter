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
    HashMapExtensions, PayloadDecoder, ServicePayload, TransmissionParameters, UdsFunctionalGroup,
    communication_control::CommunicationGuard,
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
        functional_description: &tokio::sync::RwLock<T>,
        data: &crate::VehicleEcuData<T>,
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
                    functional_description,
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
            .gateway()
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

                for (ecu_name, uds_result) in uds_responses {
                    match uds_result {
                        Ok(msg) => {
                            // Every response of this ECU is a reply: positive or negative,
                            // a pending NRC (the gateway returns the first frame of each
                            // ECU), one that does not answer this request, and also one
                            // to a request with a suppressed positive response.
                            data.state_coordinator()
                                .handle_ecu_responded(&ecu_name)
                                .await;
                            // Process the response using the ECU's convert_from_uds
                            let ecu_read = functional_description.read().await;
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
                                data.state_coordinator()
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
                        data.state_coordinator()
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
        bridge: &tokio::sync::RwLock<T>,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
        expected_ecus: &HashMap<u16, String>,
        payload: &ServicePayload,
    ) -> Result<(), DiagServiceError> {
        if crate::transport::is_void_plugin(security_plugin) {
            return Ok(());
        }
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

/// Per-ECU results of a functional request.
type FunctionalResults<R> = HashMap<String, Result<R, DiagServiceError>>;

/// A functional request resolved against one vehicle-data snapshot.
struct FunctionalGroupRequest<'a> {
    functional_group: &'a str,
    service: DiagComm,
    security_plugin: &'a DynamicPlugin,
    payload: Option<UdsPayloadData>,
    map_to_json: bool,
}

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    /// Checks the group before taking the communication guard, so an empty or
    /// unknown group neither requests activation nor reports an error. On
    /// failure returns the result map to hand back as is.
    fn functional_group_guard(
        &self,
        functional_group: &str,
        ecu_list: &[String],
    ) -> Result<CommunicationGuard, FunctionalResults<<T as PayloadDecoder>::Response>> {
        if ecu_list.is_empty() {
            tracing::warn!(
                functional_group = %functional_group,
                "No ECUs found in functional group"
            );
            return Err(HashMap::new());
        }
        self.acquire_communication_guard().map_err(|error| {
            ecu_list
                .iter()
                .map(|ecu_name| (ecu_name.clone(), Err(error.clone())))
                .collect()
        })
    }

    /// Sends `request` to the ECUs of `ecu_list`, all resolved from `data`.
    ///
    /// Does not read the vehicle data again, so a caller that looked up the
    /// service in `data` sends it against the same load.
    #[expect(
        clippy::too_many_lines,
        reason = "Body moved unchanged out of `send_functional_group`, which `async_trait` kept \
                  out of this lint"
    )]
    async fn send_functional_group_resolved(
        &self,
        _communication_guard: &CommunicationGuard,
        data: &crate::VehicleEcuData<T>,
        ecu_list: Vec<String>,
        request: FunctionalGroupRequest<'_>,
    ) -> FunctionalResults<<T as PayloadDecoder>::Response> {
        let FunctionalGroupRequest {
            functional_group,
            service,
            security_plugin,
            payload,
            map_to_json,
        } = request;
        let Some(globals_ecu) = data.ecus().get(data.functional_description_database()) else {
            tracing::warn!(
                functional_group = %functional_group,
                description_database = %data.functional_description_database(),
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

        let result_map: Arc<Mutex<FunctionalResults<<T as PayloadDecoder>::Response>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Group ECUs by their gateway address
        let mut ecus_by_gateway: HashMap<u16, PerGatewayInfo> = HashMap::new();
        let mut ecu_infos_by_gateway = HashMap::<u16, HashMap<u16, PendingEcuInfo>>::new();

        for ecu_name in &ecu_list {
            if let Some(ecu) = data.ecus().get(ecu_name) {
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
                // `ecu_send_params` re-locks this ECU; a queued writer would deadlock it.
                drop(ecu_lock);
                if gateway_addr == logical_addr {
                    let (uds_params, transmission_params) = Self::ecu_send_params(ecu).await;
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

        tracing::debug!(
            functional_group = %functional_group,
            gateway_count = ecus_by_gateway.len(),
            total_ecus = ecu_list.len(),
            "Sending functional request to gateways"
        );

        let mut futures = Vec::new();
        for gw_infos in ecus_by_gateway.into_values() {
            let service = service.clone();
            let mut service_payload = service_payload.clone();
            service_payload.source_address = gw_infos.source_address;
            service_payload.target_address = gw_infos.functional_address;
            let result_map = Arc::clone(&result_map);
            let manager = self;
            let fg_name = functional_group.to_owned();
            let functional_description = globals_ecu;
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
                        functional_description,
                        data,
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
}

#[async_trait]
impl<S: EcuGateway, T: EcuManager> UdsFunctionalGroup for UdsManager<S, T> {
    async fn get_functional_group_data_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError> {
        let data = self.ecu_data.read().await;
        Self::functional_db_lookup(&data)?
            .read()
            .await
            .get_functional_group_data_info(security_plugin, functional_group_name)
    }

    async fn get_functional_group_operations_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError> {
        let data = self.ecu_data.read().await;
        Self::functional_db_lookup(&data)?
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
        let data = self.ecu_data.read().await;
        Self::functional_db_lookup(&data)?
            .read()
            .await
            .get_functional_group_routine_subfunctions(
                security_plugin,
                functional_group_name,
                service_name,
            )
    }

    async fn ecu_functional_groups(&self, ecu_name: &str) -> Result<Vec<String>, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let groups = Self::db_lookup(&data, ecu_name)?
            .read()
            .await
            .functional_groups();
        Ok(groups)
    }

    async fn ecus_for_functional_group(
        &self,
        functional_group: &str,
        gateway_only: bool,
    ) -> Vec<String> {
        self.ecu_data
            .read()
            .await
            .ecus_for_functional_group(functional_group, gateway_only)
            .await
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
        let data = self.ecu_data.read().await;
        let ecu_list = data
            .ecus_for_functional_group(functional_group, false)
            .await;
        let communication_guard = match self.functional_group_guard(functional_group, &ecu_list) {
            Ok(guard) => guard,
            Err(result_map) => return result_map,
        };
        self.send_functional_group_resolved(
            &communication_guard,
            &data,
            ecu_list,
            FunctionalGroupRequest {
                functional_group,
                service,
                security_plugin,
                payload,
                map_to_json,
            },
        )
        .await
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
        let communication_guard = self.acquire_communication_guard()?;
        let data = self.ecu_data.read().await;
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        let service = ecu
            .read()
            .await
            .lookup_service_by_sid_and_name(sid, service_name, None)?;

        let response = self
            .send_service(
                &communication_guard,
                &ecu,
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
        // One read for the lookup, the send and the state update, so the service
        // is never sent against, or recorded in, a different load.
        let data = self.ecu_data.read().await;
        let service = Self::functional_db_lookup(&data)?
            .read()
            .await
            .lookup_service_by_sid_and_name(sid, service_name, Some(group_name))?;
        let ecu_list = data.ecus_for_functional_group(group_name, false).await;
        let communication_guard = match self.functional_group_guard(group_name, &ecu_list) {
            Ok(guard) => guard,
            Err(result_map) => return Ok(result_map),
        };

        let response = self
            .send_functional_group_resolved(
                &communication_guard,
                &data,
                ecu_list,
                FunctionalGroupRequest {
                    functional_group: group_name,
                    service,
                    security_plugin,
                    payload: params,
                    map_to_json,
                },
            )
            .await;

        let mut accepted = Vec::new();
        for (ecu, response) in &response {
            if let Ok(response) = response
                && response.response_type() == DiagServiceResponseType::Positive
                && let Ok(ecu_manager) = Self::db_lookup(&data, ecu)
            {
                ecu_manager
                    .write()
                    .await
                    .set_service_state(sid, service_name.to_owned())
                    .await;
                accepted.push(ecu);
            }
        }
        // Released before the reset tasks are replaced: removing one awaits the
        // aborted task, which may itself be waiting for the vehicle data.
        drop(communication_guard);
        drop(data);
        for ecu in accepted {
            self.start_reset_task(ecu, mode_expiration, ResetType::Session)
                .await;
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
        DiagCommType, DiagServiceError, EcuAddresses, FunctionalTransport, HashMap,
        NetworkTopology, PhysicalTransport, ServicePayload, TransmissionParameters,
        TransportResponse,
        communication_control::CommunicationAccess,
        datatypes::FaultConfig,
        request_authorization::{RequestLockContext, RequestLockProvider, UdsRequestTarget},
    };
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use tokio::sync::{RwLock, Semaphore, mpsc};

    use super::*;
    use crate::test_helpers::{TestEcuDb, build_uds_manager_with_lock_provider};

    const GATEWAY_KEY: &str = "a-gateway";
    const CHILD_KEY: &str = "z-child";

    #[derive(Clone)]
    struct RecordingGateway {
        functional_sends: Arc<AtomicUsize>,
        functional_responses: Vec<(String, Result<ServicePayload, DiagServiceError>)>,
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
            self.functional_sends.fetch_add(1, Ordering::SeqCst);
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
    }

    #[async_trait]
    impl cda_interfaces::Shutdown for RecordingGateway {
        async fn shutdown(&self) {}
    }

    fn manager() -> UdsManager<RecordingGateway, TestEcuDb> {
        manager_with(Arc::new(
            cda_interfaces::request_authorization::NoRequestLockProvider,
        ))
    }

    fn manager_with(
        request_lock_provider: Arc<dyn RequestLockProvider>,
    ) -> UdsManager<RecordingGateway, TestEcuDb> {
        build_uds_manager_with_lock_provider(
            RecordingGateway {
                functional_sends: Arc::new(AtomicUsize::new(0)),
                functional_responses: Vec::new(),
            },
            HashMap::from_iter([("functional".to_owned(), RwLock::new(TestEcuDb::new()))]),
            FaultConfig::default(),
            enabled_communication_access_for_test() as Arc<dyn CommunicationAccess>,
            request_lock_provider,
        )
        .manager
    }

    fn transmission_params() -> TransmissionParameters {
        TransmissionParameters {
            gateway_address: 1,
            timeout_ack: Duration::from_millis(10),
            ecu_name: "gateway".to_owned(),
            repeat_request_count_transmission: 0,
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
                &RwLock::new(TestEcuDb::new()),
                &*manager.ecu_data.read().await,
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
        let manager = build_uds_manager_with_lock_provider(
            RecordingGateway {
                functional_sends: Arc::new(AtomicUsize::new(0)),
                functional_responses: responses
                    .iter()
                    .map(|(ecu_name, data)| ((*ecu_name).to_owned(), Ok(response(data.clone()))))
                    .collect(),
            },
            HashMap::from_iter(
                ["functional", "gateway", "child"]
                    .map(|name| (name.to_owned(), RwLock::new(TestEcuDb::new()))),
            ),
            FaultConfig::default(),
            enabled_communication_access_for_test(),
            Arc::new(cda_interfaces::request_authorization::NoRequestLockProvider),
        )
        .manager;
        let data = manager.ecu_data.read().await;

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
                data.ecu("functional").expect("functional ECU"),
                &data,
            )
            .await;

        assert_eq!(results.len(), responses.len());
        let seen = |ecu_name: &str| {
            data.state_coordinator()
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
                &RwLock::new(TestEcuDb::new()),
                &*manager.ecu_data.read().await,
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
        functional_ecu: TestEcuDb,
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
                &RwLock::new(functional_ecu),
                &*manager.ecu_data.read().await,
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
        let manager = manager_with(Arc::new(FixedLock(Some(lock))));
        let sends = Arc::clone(&manager.gateway.functional_sends);

        send_authorized(
            &manager,
            TestEcuDb::new().with_request_send_policy(Arc::new(move |context| {
                recorder.lock().unwrap().push((
                    context.target.clone(),
                    context.payload.data.clone(),
                    context.lock.as_ref().map(|lock| lock.holder.clone()),
                ));
                Ok(())
            })),
        )
        .await;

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
        let manager = manager_with(Arc::new(
            cda_interfaces::request_authorization::NoRequestLockProvider,
        ));
        let sends = Arc::clone(&manager.gateway.functional_sends);

        let results = send_authorized(
            &manager,
            TestEcuDb::new().with_request_send_policy(Arc::new(|_| {
                Err(DiagServiceError::request_not_allowed("denied"))
            })),
        )
        .await;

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

    fn functional_group_data(ecus: Vec<(&str, TestEcuDb)>) -> crate::VehicleEcuData<TestEcuDb> {
        crate::VehicleEcuData::new(
            ecus.into_iter()
                .map(|(name, ecu)| (name.to_owned(), RwLock::new(ecu)))
                .collect(),
            &cda_interfaces::FunctionalDescriptionConfig::default(),
            FaultConfig::default(),
            Arc::new(crate::state_coordinator::EcuStateCoordinator::new(
                HashMap::new(),
            )),
        )
    }

    async fn sorted_members(
        data: &crate::VehicleEcuData<TestEcuDb>,
        group: &str,
        gateway_only: bool,
    ) -> Vec<String> {
        let mut members = data.ecus_for_functional_group(group, gateway_only).await;
        members.sort();
        members
    }

    #[tokio::test]
    async fn functional_group_members_match_ignoring_case() {
        let data = functional_group_data(vec![
            ("upper", TestEcuDb::new().with_functional_groups(&["DOORS"])),
            ("mixed", TestEcuDb::new().with_functional_groups(&["Doors"])),
            ("other", TestEcuDb::new().with_functional_groups(&["Seats"])),
        ]);

        assert_eq!(
            sorted_members(&data, "doors", false).await,
            ["mixed", "upper"]
        );
        assert_eq!(
            sorted_members(&data, "lights", false).await,
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn functional_group_gateway_only_keeps_gateways() {
        let data = functional_group_data(vec![
            (
                "gateway",
                TestEcuDb::with_identity("gateway", 0x1000)
                    .with_gateway_address(0x1000)
                    .with_functional_groups(&["doors"]),
            ),
            (
                "behind",
                TestEcuDb::with_identity("behind", 0x1001)
                    .with_gateway_address(0x1000)
                    .with_functional_groups(&["doors"]),
            ),
        ]);

        assert_eq!(sorted_members(&data, "doors", true).await, ["gateway"]);
        assert_eq!(
            sorted_members(&data, "doors", false).await,
            ["behind", "gateway"]
        );
    }

    #[tokio::test]
    async fn functional_group_skips_the_functional_description() {
        let data = functional_group_data(vec![
            (
                "physical",
                TestEcuDb::new().with_functional_groups(&["doors"]),
            ),
            (
                "description",
                TestEcuDb::new()
                    .with_functional_groups(&["doors"])
                    .into_functional_description(),
            ),
        ]);

        assert_eq!(sorted_members(&data, "doors", false).await, ["physical"]);
    }

    /// Disabled communication that counts activation requests.
    #[derive(Default)]
    struct DisabledAccess {
        activations: AtomicUsize,
    }

    impl CommunicationAccess for DisabledAccess {
        fn state(&self) -> cda_interfaces::communication_control::CommunicationState {
            cda_interfaces::communication_control::CommunicationState::Disabled
        }

        fn acquire(
            &self,
        ) -> Result<
            cda_interfaces::communication_control::CommunicationGuard,
            cda_interfaces::communication_control::CommunicationError,
        > {
            Err(cda_interfaces::communication_control::CommunicationError::Disabled)
        }

        fn request_activate(
            &self,
            _cause: cda_interfaces::communication_control::ActivationCause,
        ) -> cda_interfaces::communication_control::CommunicationState {
            self.activations.fetch_add(1, Ordering::SeqCst);
            cda_interfaces::communication_control::CommunicationState::Disabled
        }

        fn variant_detection(&self) -> cda_interfaces::communication_control::VariantDetectionMode {
            cda_interfaces::communication_control::VariantDetectionMode::Always
        }
    }

    /// A group without members has nothing to send: it neither requests
    /// activation nor reports an error while communication is disabled.
    #[tokio::test]
    async fn empty_functional_group_does_not_request_activation() {
        let access = Arc::new(DisabledAccess::default());
        let manager = build_uds_manager_with_lock_provider(
            RecordingGateway {
                functional_sends: Arc::new(AtomicUsize::new(0)),
                functional_responses: Vec::new(),
            },
            HashMap::from_iter([("ecu".to_owned(), RwLock::new(TestEcuDb::new()))]),
            FaultConfig::default(),
            Arc::clone(&access) as Arc<dyn CommunicationAccess>,
            Arc::new(cda_interfaces::request_authorization::NoRequestLockProvider),
        )
        .manager;

        let results = manager
            .send_functional_group(
                "unknown",
                DiagComm::new("read", DiagCommType::Data),
                &(Box::new(()) as DynamicPlugin),
                None,
                false,
            )
            .await;

        assert!(results.is_empty());
        assert_eq!(access.activations.load(Ordering::SeqCst), 0);
    }
}

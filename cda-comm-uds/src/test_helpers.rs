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

//! Shared fakes for `cda-comm-uds` tests.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use cda_interfaces::{
    DiagComm, DiagServiceError, EcuAddresses, EcuGateway, EcuManager, EcuRuntimeState, EcuState,
    EcuStateManager, FunctionalDescriptionConfig, FunctionalTransport, HashMap, HashMapExtensions,
    NetworkTopology, PhysicalTransport, ReloadComponent, ServicePayload, TransmissionParameters,
    TransportResponse, UdsComParams, VariantDetection, VariantDetectionReceiver,
    authentication::{AuthenticationState, AuthenticationSubFunction},
    communication_control::CommunicationAccess,
    datatypes::{AddressingMode, FaultConfig, RetryPolicy, TesterPresentSendType},
    diagservices::DiagServiceResponse,
    request_authorization::{NoRequestLockProvider, RequestLockProvider},
    service_ids,
};
use tokio::sync::{RwLock, mpsc};

use crate::{UdsManager, VehicleEcuData, state_coordinator::EcuStateCoordinator};

/// Policy invoked by [`TestEcuDb`] for every pre-send authorization check.
pub(crate) type RequestSendPolicy = dyn Fn(
        &cda_interfaces::request_authorization::UdsRequestSendContext<'_>,
    ) -> Result<(), DiagServiceError>
    + Send
    + Sync;

/// Minimal fake satisfying `UdsEcuDb + VariantDetection`.
pub(crate) struct TestEcuDb {
    /// Pre-send authorization policy; `None` allows every request.
    request_send_policy: Option<Arc<RequestSendPolicy>>,
    service_states: tokio::sync::Mutex<std::collections::HashMap<u8, String>>,
    authentication: std::sync::Mutex<AuthenticationState>,
    ecu_name: String,
    logical_address: u16,
    runtime_state: cda_interfaces::EcuRuntimeState,
    detection_requests: HashMap<String, DiagComm>,
    duplicate_ecus: cda_interfaces::HashSet<String>,
    detection_mutations: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Configurable `CP_P6Max`-backed timeout, so tests can verify that
    /// callers fall back to this comparam-derived value instead of using a
    /// hardcoded literal. Defaults to 5s to match the previous fixed value.
    timeout_default: Duration,
    /// Configurable `CP_RepeatReqCountApp`, so tests can verify the exact
    /// number of application-layer retries performed on timeout/transmission/
    /// receive errors. Defaults to 2 to match the `CP_RepeatReqCountApp`
    /// comparam default.
    repeat_req_count_app: u32,
    tester_present_message: Vec<u8>,
    tester_present_response_expected: bool,
    /// Set once [`VariantDetection::set_base_variant_online`] was called.
    pub(crate) base_variant_selected: AtomicBool,
    /// State applied by `detect_variant` for non-empty responses. `None`
    /// keeps the current state.
    detection_outcome: Option<EcuState>,
    functional_groups: Vec<String>,
    logical_gateway_address: u16,
    is_physical_ecu: bool,
}

impl TestEcuDb {
    /// Sets the pre-send authorization policy consulted before every authorized send.
    pub fn with_request_send_policy(mut self, policy: Arc<RequestSendPolicy>) -> Self {
        self.request_send_policy = Some(policy);
        self
    }

    pub fn new() -> Self {
        Self {
            request_send_policy: None,
            service_states: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            authentication: std::sync::Mutex::new(AuthenticationState::default()),
            ecu_name: "TestECU".to_owned(),
            logical_address: 0x0001,
            runtime_state: cda_interfaces::EcuRuntimeState::new(),
            detection_requests: HashMap::new(),
            duplicate_ecus: cda_interfaces::HashSet::default(),
            detection_mutations: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            timeout_default: Duration::from_secs(5),
            repeat_req_count_app: 2,
            tester_present_message: vec![0x3E, 0x00],
            tester_present_response_expected: true,
            base_variant_selected: AtomicBool::new(false),
            detection_outcome: None,
            functional_groups: Vec::new(),
            logical_gateway_address: 0x0000,
            is_physical_ecu: true,
        }
    }

    /// Makes this ECU a member of `groups`.
    pub fn with_functional_groups(mut self, groups: &[&str]) -> Self {
        self.functional_groups = groups.iter().map(|&group| group.to_owned()).collect();
        self
    }

    /// Routes this ECU through the gateway `address`.
    pub fn with_gateway_address(mut self, address: u16) -> Self {
        self.logical_gateway_address = address;
        self
    }

    /// Makes this the functional-description database instead of a physical ECU.
    pub fn into_functional_description(mut self) -> Self {
        self.is_physical_ecu = false;
        self
    }

    pub fn with_identity(ecu_name: impl Into<String>, logical_address: u16) -> Self {
        Self {
            ecu_name: ecu_name.into(),
            logical_address,
            ..Self::new()
        }
    }

    /// Online with a detected variant, so senders skip the pre-send variant
    /// detection guard (see `transport::needs_variant_detection`).
    pub fn with_detected_variant() -> Self {
        Self::new().detected()
    }

    /// Puts this ECU online with a detected variant, the state
    /// [`Self::with_detected_variant`] starts from.
    pub fn detected(self) -> Self {
        self.set_status(|state| {
            state.connectivity = cda_interfaces::Connectivity::Online;
            state.variant_state = cda_interfaces::VariantState::Detected {
                name: "TestVariant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            };
            state.variant_index = Some(0);
        });
        self
    }

    pub fn for_detection() -> Self {
        let runtime_state = cda_interfaces::EcuRuntimeState::new();
        {
            let mut state = runtime_state.ecu_state.write().unwrap();
            state.connectivity = cda_interfaces::Connectivity::Online;
        }
        Self {
            runtime_state,
            detection_requests: HashMap::from_iter([(
                "variant-request".to_owned(),
                DiagComm::new("variant-request", cda_interfaces::DiagCommType::Data),
            )]),
            timeout_default: Duration::from_millis(20),
            repeat_req_count_app: 0,
            ..Self::new()
        }
    }

    pub fn for_detection_with_identity(ecu_name: impl Into<String>, logical_address: u16) -> Self {
        Self {
            ecu_name: ecu_name.into(),
            logical_address,
            ..Self::for_detection()
        }
    }

    pub fn detection_mutations(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::clone(&self.detection_mutations)
    }

    /// Creates a `TestEcuDb` with a custom `timeout_default` (`CP_P6Max`).
    pub fn with_timeout_default(timeout_default: Duration) -> Self {
        Self {
            timeout_default,
            ..Self::new()
        }
    }

    /// Creates a `TestEcuDb` with a custom `timeout_default` (`CP_P6Max`) and
    /// `repeat_req_count_app` (`CP_RepeatReqCountApp`).
    pub fn with_timeout_default_and_repeat_req_count_app(
        timeout_default: Duration,
        repeat_req_count_app: u32,
    ) -> Self {
        Self {
            timeout_default,
            repeat_req_count_app,
            ..Self::new()
        }
    }

    /// Online with a detected variant and explicit tester-present communication parameters.
    pub fn with_tester_present_config(
        tester_present_message: Vec<u8>,
        tester_present_response_expected: bool,
    ) -> Self {
        Self {
            tester_present_message,
            tester_present_response_expected,
            ..Self::with_detected_variant()
        }
    }

    /// Online with a detected variant and one session-control request used for
    /// variant detection.
    pub fn with_variant_detection_request(timeout_default: Duration) -> Self {
        Self::with_variant_detection_session(timeout_default, SESSION_SUBFUNCTION)
    }

    /// Online with a detected variant and a detection request with a distinct
    /// service name and subfunction.
    pub fn with_variant_detection_session(timeout_default: Duration, subfunction: u8) -> Self {
        let (name, request) = detection_session(subfunction);
        Self {
            detection_requests: HashMap::from_iter([(name, request)]),
            timeout_default,
            repeat_req_count_app: 0,
            ..Self::with_detected_variant()
        }
    }

    pub fn with_additional_detection_session(mut self, subfunction: u8) -> Self {
        let (name, request) = detection_session(subfunction);
        self.detection_requests.insert(name, request);
        self
    }

    /// Makes this ECU part of a duplicate group with the given members.
    pub fn with_duplicates(mut self, names: &[&str]) -> Self {
        self.duplicate_ecus = names.iter().map(|name| (*name).to_owned()).collect();
        self
    }

    /// Sets the state `detect_variant` applies for non-empty responses.
    pub fn with_detection_outcome(mut self, outcome: EcuState) -> Self {
        self.detection_outcome = Some(outcome);
        self
    }

    /// Replaces the initial ECU state.
    pub fn with_status(self, status: EcuState) -> Self {
        self.set_status(|current| *current = status);
        self
    }

    fn set_status(&self, update: impl FnOnce(&mut EcuState)) {
        update(
            &mut self
                .runtime_state
                .ecu_state
                .write()
                .expect("test status lock"),
        );
    }
}

fn detection_session(subfunction: u8) -> (String, DiagComm) {
    let name = if subfunction == SESSION_SUBFUNCTION {
        "variant-detection-session".to_owned()
    } else {
        format!("variant-detection-session-{subfunction:02x}")
    };
    let request = DiagComm {
        name: name.clone(),
        type_: cda_interfaces::DiagCommType::Modes,
        lookup_name: Some(name.clone()),
        subfunction_id: Some(subfunction),
    };
    (name, request)
}

/// Name prefix of the authentication services returned by [`TestEcuDb`].
pub(crate) const AUTHENTICATION_SERVICE_PREFIX: &str = "Authentication_";

impl Default for TestEcuDb {
    fn default() -> Self {
        Self::new()
    }
}

impl EcuAddresses for TestEcuDb {
    fn tester_address(&self) -> u16 {
        0x0E00
    }
    fn logical_address(&self) -> u16 {
        self.logical_address
    }
    fn logical_gateway_address(&self) -> u16 {
        self.logical_gateway_address
    }
    fn logical_functional_address(&self) -> u16 {
        0xFFFF
    }
    fn ecu_name(&self) -> String {
        self.ecu_name.clone()
    }
    fn logical_address_eq<T: EcuAddresses>(&self, other: &T) -> bool {
        self.logical_address() == other.logical_address()
    }
}

cda_interfaces::impl_test_doip_com_params!(TestEcuDb);

impl UdsComParams for TestEcuDb {
    fn tester_present_retry_policy(&self) -> bool {
        false
    }
    fn tester_present_addr_mode(self) -> AddressingMode {
        unimplemented!()
    }
    fn tester_present_response_expected(&self) -> bool {
        self.tester_present_response_expected
    }
    fn tester_present_send_type(self) -> TesterPresentSendType {
        unimplemented!()
    }
    fn tester_present_message(&self) -> Vec<u8> {
        self.tester_present_message.clone()
    }
    fn tester_present_exp_pos_resp(self) -> Vec<u8> {
        unimplemented!()
    }
    fn tester_present_exp_neg_resp(self) -> Vec<u8> {
        unimplemented!()
    }
    fn tester_present_time(&self) -> Duration {
        Duration::from_secs(2)
    }
    fn repeat_req_count_app(&self) -> u32 {
        self.repeat_req_count_app
    }
    fn rc_21_retry_policy(&self) -> RetryPolicy {
        RetryPolicy::ContinueUntilTimeout
    }
    fn rc_21_completion_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn rc_21_repeat_request_time(&self) -> Duration {
        Duration::from_millis(10)
    }
    fn rc_78_retry_policy(&self) -> RetryPolicy {
        RetryPolicy::ContinueUntilTimeout
    }
    fn rc_78_completion_timeout(&self) -> Duration {
        Duration::from_secs(30)
    }
    fn rc_78_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
    fn rc_94_retry_policy(&self) -> RetryPolicy {
        RetryPolicy::ContinueUntilTimeout
    }
    fn rc_94_completion_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn rc_94_repeat_request_time(&self) -> Duration {
        Duration::from_millis(10)
    }
    fn timeout_default(&self) -> Duration {
        self.timeout_default
    }
}

impl EcuStateManager for TestEcuDb {
    fn set_service_state(&self, sid: u8, value: String) -> impl Future<Output = ()> + Send {
        let states = &self.service_states;
        async move {
            states.lock().await.insert(sid, value);
        }
    }

    fn get_service_state(&self, sid: u8) -> impl Future<Output = Option<String>> + Send {
        let states = &self.service_states;
        async move { states.lock().await.get(&sid).cloned() }
    }

    fn session(&self) -> impl Future<Output = Result<String, DiagServiceError>> + Send {
        let states = &self.service_states;
        async move {
            Ok(states
                .lock()
                .await
                .get(&service_ids::SESSION_CONTROL)
                .cloned()
                .unwrap_or_else(|| "default".to_string()))
        }
    }

    fn default_session(&self) -> Result<String, DiagServiceError> {
        Ok("default".to_string())
    }

    fn security_access(&self) -> impl Future<Output = Result<String, DiagServiceError>> + Send {
        let states = &self.service_states;
        async move {
            Ok(states
                .lock()
                .await
                .get(&service_ids::SECURITY_ACCESS)
                .cloned()
                .unwrap_or_else(|| "locked".to_string()))
        }
    }

    fn lookup_session_change(
        &self,
        session: &str,
    ) -> impl Future<Output = Result<DiagComm, DiagServiceError>> {
        std::future::ready(Ok(DiagComm {
            name: session.to_owned(),
            type_: cda_interfaces::DiagCommType::Modes,
            lookup_name: Some(session.to_owned()),
            subfunction_id: Some(SESSION_SUBFUNCTION),
        }))
    }

    fn set_default_states(&self) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(Ok(()))
    }

    fn authentication_state(&self) -> AuthenticationState {
        self.authentication
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    fn set_authentication_state(&self, state: AuthenticationState) {
        if let Ok(mut s) = self.authentication.lock() {
            *s = state;
        }
    }
}

#[async_trait]
impl VariantDetection for TestEcuDb {
    fn ecu_status(&self) -> EcuState {
        self.runtime_state.status()
    }

    async fn detect_variant<T: DiagServiceResponse + Sized>(
        &mut self,
        service_responses: HashMap<String, T>,
    ) -> Result<(), DiagServiceError> {
        self.detection_mutations.fetch_add(1, Ordering::SeqCst);
        if service_responses.is_empty() {
            self.set_status(|status| status.connectivity = cda_interfaces::Connectivity::Offline);
        } else if let Some(outcome) = self.detection_outcome.clone() {
            if service_responses
                .keys()
                .any(|name| self.detection_requests.contains_key(name))
            {
                self.set_status(|status| *status = outcome);
            } else {
                self.set_status(|status| {
                    status.variant_state = cda_interfaces::VariantState::NotDetected;
                });
            }
        }
        Ok(())
    }

    fn get_variant_detection_requests(&self) -> &HashMap<String, DiagComm> {
        &self.detection_requests
    }

    async fn mark_as_duplicate(&mut self) {
        self.runtime_state.ecu_state.write().unwrap().variant_state =
            cda_interfaces::VariantState::Duplicate;
    }

    async fn mark_as_no_variant_detected(&mut self) {
        self.runtime_state.ecu_state.write().unwrap().variant_state =
            cda_interfaces::VariantState::NotDetected;
    }

    async fn set_base_variant_online(&mut self) -> Result<(), DiagServiceError> {
        self.base_variant_selected.store(true, Ordering::SeqCst);
        self.set_status(|status| {
            status.connectivity = cda_interfaces::Connectivity::Online;
            status.variant_state = cda_interfaces::VariantState::Detected {
                name: "BaseVariant".to_owned(),
                is_base_variant: true,
                is_fallback: false,
            };
        });
        Ok(())
    }
}

/// Decoded response produced by [`TestEcuDb`]'s `PayloadDecoder`.
///
/// Classifies itself as negative purely from the raw bytes, so tests drive the
/// positive/negative distinction by choosing what their gateway replies.
#[derive(Clone, Debug)]
pub(crate) struct TestResponse {
    service: DiagComm,
    data: Vec<u8>,
}

impl DiagServiceResponse for TestResponse {
    fn empty_positive(service: DiagComm) -> Self {
        Self {
            service,
            data: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn service_name(&self) -> String {
        self.service.name.clone()
    }

    fn response_type(&self) -> cda_interfaces::diagservices::DiagServiceResponseType {
        if self.data.first() == Some(&cda_interfaces::service_ids::NEGATIVE_RESPONSE) {
            cda_interfaces::diagservices::DiagServiceResponseType::Negative
        } else {
            cda_interfaces::diagservices::DiagServiceResponseType::Positive
        }
    }

    fn get_raw(&self) -> &[u8] {
        &self.data
    }

    fn into_json(
        self,
        _binary_encoding: cda_interfaces::BinaryEncoding,
    ) -> Result<cda_interfaces::diagservices::DiagServiceJsonResponse, DiagServiceError> {
        unimplemented!()
    }

    fn as_nrc(&self) -> Result<cda_interfaces::diagservices::MappedNRC, DiagServiceError> {
        unimplemented!()
    }

    fn get_dtcs(
        &self,
    ) -> Result<
        Vec<(
            cda_interfaces::datatypes::DtcField,
            cda_interfaces::datatypes::DtcRecord,
        )>,
        DiagServiceError,
    > {
        unimplemented!()
    }
}

impl cda_interfaces::PayloadEncoder for TestEcuDb {
    fn check_genericservice(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        _rawdata: Vec<u8>,
    ) -> impl Future<Output = Result<cda_interfaces::ServicePayload, DiagServiceError>> + Send {
        std::future::ready(Err(DiagServiceError::NotFound(String::new())))
    }

    fn create_uds_payload(
        &self,
        diag_service: &DiagComm,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        _data: Option<cda_interfaces::diagservices::UdsPayloadData>,
        _functional_group_name: Option<&str>,
    ) -> impl Future<Output = Result<cda_interfaces::ServicePayload, DiagServiceError>> + Send {
        if let Some(sub_function) = diag_service
            .name
            .strip_prefix(AUTHENTICATION_SERVICE_PREFIX)
            .and_then(|sf| sf.parse::<AuthenticationSubFunction>().ok())
        {
            return std::future::ready(Ok(ServicePayload {
                data: vec![service_ids::AUTHENTICATION, sub_function.id()],
                source_address: self.tester_address(),
                target_address: self.logical_address(),
                new_session: None,
                new_security: None,
            }));
        }
        let (data, new_session) =
            if matches!(diag_service.type_, cda_interfaces::DiagCommType::Modes) {
                (
                    vec![
                        cda_interfaces::service_ids::SESSION_CONTROL,
                        diag_service.subfunction_id.unwrap_or(SESSION_SUBFUNCTION),
                    ],
                    // Session changes carry their canonical target so the
                    // transport layer updates the state after a positive
                    // response, as the real encoder does after resolving the
                    // state-chart transition.
                    Some(diag_service.name.clone()),
                )
            } else {
                (
                    vec![cda_interfaces::service_ids::READ_DATA_BY_IDENTIFIER],
                    None,
                )
            };
        std::future::ready(Ok(cda_interfaces::ServicePayload {
            data,
            source_address: self.tester_address(),
            target_address: self.logical_address(),
            new_session,
            new_security: None,
        }))
    }
}

impl cda_interfaces::PayloadDecoder for TestEcuDb {
    type Response = TestResponse;

    fn convert_from_uds(
        &self,
        diag_service: &DiagComm,
        payload: &cda_interfaces::ServicePayload,
        _map_to_json: bool,
        _functional_group_name: Option<&str>,
    ) -> impl Future<Output = Result<Self::Response, DiagServiceError>> + Send {
        std::future::ready(Ok(TestResponse {
            service: diag_service.clone(),
            data: payload.data.clone(),
        }))
    }

    fn convert_request_from_uds(
        &self,
        diag_service: &DiagComm,
        payload: &cda_interfaces::ServicePayload,
        _map_to_json: bool,
    ) -> impl Future<Output = Result<Self::Response, DiagServiceError>> + Send {
        std::future::ready(Ok(TestResponse {
            service: diag_service.clone(),
            data: payload.data.clone(),
        }))
    }

    fn convert_service_14_response(
        diag_comm: DiagComm,
        response: cda_interfaces::ServicePayload,
    ) -> Result<Self::Response, DiagServiceError> {
        Ok(TestResponse {
            service: diag_comm,
            data: response.data,
        })
    }
}

impl cda_interfaces::EcuSecurity for TestEcuDb {
    async fn lookup_security_access_change(
        &self,
        _level: &str,
        _has_key: bool,
    ) -> Result<cda_interfaces::SecurityAccess, DiagServiceError> {
        unimplemented!()
    }

    async fn get_send_key_parameter_info(
        &self,
        _diag_service: &DiagComm,
    ) -> Result<cda_interfaces::SendKeyParameterInfo, DiagServiceError> {
        unimplemented!()
    }

    async fn get_request_seed_response_data_size(
        &self,
        _diag_service: &DiagComm,
    ) -> Result<Option<usize>, DiagServiceError> {
        unimplemented!()
    }

    fn default_security_access(&self) -> Result<String, DiagServiceError> {
        Ok("locked".to_owned())
    }

    fn is_service_allowed(
        &self,
        _service: &DiagComm,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(Ok(()))
    }

    fn validate_request_send(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        context: &cda_interfaces::request_authorization::UdsRequestSendContext<'_>,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(
            self.request_send_policy
                .as_ref()
                .map_or(Ok(()), |policy| policy(context)),
        )
    }

    fn lookup_authentication_service(
        &self,
        sub_function: AuthenticationSubFunction,
    ) -> Result<DiagComm, DiagServiceError> {
        let name = format!("{AUTHENTICATION_SERVICE_PREFIX}{sub_function}");
        Ok(DiagComm {
            name: name.clone(),
            type_: cda_interfaces::DiagCommType::Modes,
            lookup_name: Some(name),
            subfunction_id: Some(sub_function.id()),
        })
    }

    /// The return parameter is the byte following SID and sub-function.
    fn authentication_return_value(
        &self,
        _sub_function: AuthenticationSubFunction,
        raw_response: &[u8],
    ) -> Result<Option<u64>, DiagServiceError> {
        Ok(raw_response.get(2).copied().map(u64::from))
    }
}

impl cda_interfaces::ComponentInfos for TestEcuDb {
    fn get_components_data_info(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> Vec<cda_interfaces::datatypes::ComponentDataInfo> {
        Vec::new()
    }

    fn get_functional_group_data_info(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        _functional_group_name: &str,
    ) -> Result<Vec<cda_interfaces::datatypes::ComponentDataInfo>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn get_components_configurations_info(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> Result<Vec<cda_interfaces::datatypes::ComponentConfigurationsInfo>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn get_components_operations_info(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> Vec<cda_interfaces::datatypes::ComponentOperationsInfo> {
        Vec::new()
    }

    fn get_routine_subfunctions(
        &self,
        _service_name: &str,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> Result<cda_interfaces::datatypes::RoutineSubfunctions, DiagServiceError> {
        unimplemented!()
    }

    fn get_io_control_service(
        &self,
        _service_name: &str,
        _security_plugin: &cda_interfaces::DynamicPlugin,
    ) -> Result<DiagComm, DiagServiceError> {
        unimplemented!()
    }

    fn get_functional_group_operations_info(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        _functional_group_name: &str,
    ) -> Result<Vec<cda_interfaces::datatypes::ComponentOperationsInfo>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn get_functional_group_routine_subfunctions(
        &self,
        _security_plugin: &cda_interfaces::DynamicPlugin,
        _functional_group_name: &str,
        _service_name: &str,
    ) -> Result<cda_interfaces::datatypes::RoutineSubfunctions, DiagServiceError> {
        unimplemented!()
    }

    fn get_components_single_ecu_jobs_info(
        &self,
    ) -> Vec<cda_interfaces::datatypes::ComponentDataInfo> {
        Vec::new()
    }

    fn get_request_parameter_metadata(
        &self,
        _service_name: &str,
    ) -> Result<Vec<cda_interfaces::ServiceParameterMetadata>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn get_response_parameter_metadata(
        &self,
        _service_name: &str,
    ) -> Result<Vec<cda_interfaces::ResponseParameterInfo>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn get_mux_cases_for_service(
        &self,
        _service_name: &str,
    ) -> Result<Vec<cda_interfaces::MuxCaseInfo>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn functional_groups(&self) -> Vec<String> {
        self.functional_groups.clone()
    }
}

impl cda_interfaces::Dtc for TestEcuDb {
    fn lookup_dtc_services(
        &self,
        _service_types: &[cda_interfaces::datatypes::DtcReadInformationFunction],
    ) -> Result<
        HashMap<
            cda_interfaces::datatypes::DtcReadInformationFunction,
            cda_interfaces::datatypes::DtcLookup,
        >,
        DiagServiceError,
    > {
        Ok(HashMap::new())
    }
}

impl cda_interfaces::DiagCommLookup for TestEcuDb {
    fn lookup_single_ecu_job(
        &self,
        _job_name: &str,
    ) -> Result<cda_interfaces::datatypes::single_ecu::Job, DiagServiceError> {
        unimplemented!()
    }

    fn lookup_service_through_func_class(
        &self,
        _func_class_name: &str,
        _service_id: u8,
    ) -> Result<DiagComm, DiagServiceError> {
        unimplemented!()
    }

    fn lookup_diagcomms_by_request_prefix(
        &self,
        _service_bytes: &[u8],
    ) -> Result<Vec<DiagComm>, DiagServiceError> {
        Ok(Vec::new())
    }

    fn lookup_service_by_sid_and_name(
        &self,
        _service_id: u8,
        _name: &str,
        _functional_group_name: Option<&str>,
    ) -> Result<DiagComm, DiagServiceError> {
        unimplemented!()
    }
}

impl cda_interfaces::EcuSchemas for TestEcuDb {
    async fn schema_for_request(
        &self,
        _service: &DiagComm,
    ) -> Result<cda_interfaces::SchemaDescription, DiagServiceError> {
        unimplemented!()
    }

    async fn schema_for_responses(
        &self,
        _service: &DiagComm,
    ) -> Result<cda_interfaces::SchemaDescription, DiagServiceError> {
        unimplemented!()
    }

    async fn schema_for_fg_request(
        &self,
        _service: &DiagComm,
        _functional_group_name: &str,
    ) -> Result<cda_interfaces::SchemaDescription, DiagServiceError> {
        unimplemented!()
    }
}

impl cda_interfaces::EcuManager for TestEcuDb {
    type Response = TestResponse;

    fn is_physical_ecu(&self) -> bool {
        self.is_physical_ecu
    }

    fn protocol(&self) -> &cda_interfaces::Protocol {
        static PROTOCOL: std::sync::OnceLock<cda_interfaces::Protocol> = std::sync::OnceLock::new();
        PROTOCOL.get_or_init(cda_interfaces::Protocol::default)
    }

    fn is_loaded(&self) -> bool {
        true
    }

    fn load(&mut self) -> Result<(), DiagServiceError> {
        Ok(())
    }

    fn comparams(
        &self,
    ) -> Result<cda_interfaces::datatypes::ComplexComParamValue, DiagServiceError> {
        unimplemented!()
    }

    fn sdgs(
        &self,
        _service: Option<&DiagComm>,
    ) -> impl Future<Output = Result<Vec<cda_interfaces::datatypes::SdSdg>, DiagServiceError>> + Send
    {
        std::future::ready(Ok(Vec::new()))
    }

    fn set_duplicating_ecu_names(&mut self, duplicate_ecus: cda_interfaces::HashSet<String>) {
        self.duplicate_ecus = duplicate_ecus;
    }

    fn duplicating_ecu_names(&self) -> Option<&cda_interfaces::HashSet<String>> {
        (!self.duplicate_ecus.is_empty()).then_some(&self.duplicate_ecus)
    }

    fn revision(&self) -> String {
        "0.0.0".to_owned()
    }

    fn runtime_state(&self) -> cda_interfaces::EcuRuntimeState {
        self.runtime_state.clone()
    }
}

/// Subfunction byte used for every session change encoded by [`TestEcuDb`].
const SESSION_SUBFUNCTION: u8 = 0x02;

/// Builds the positive response an ECU sends for a session change request.
pub(crate) fn positive_session_response() -> Vec<u8> {
    vec![
        cda_interfaces::service_ids::SESSION_CONTROL | cda_interfaces::UDS_ID_RESPONSE_BITMASK,
        SESSION_SUBFUNCTION,
    ]
}

/// Builds a negative response (NRC 0x22 `conditionsNotCorrect`) for a session
/// change request.
pub(crate) fn negative_session_response() -> Vec<u8> {
    vec![
        cda_interfaces::service_ids::NEGATIVE_RESPONSE,
        cda_interfaces::service_ids::SESSION_CONTROL,
        0x22,
    ]
}

/// The retry hint every test manager is built with, surfaced on
/// [`DiagServiceError::CommunicationNotReady`].
pub(crate) const TEST_COMMUNICATION_RETRY_AFTER: Duration = Duration::from_secs(2);

/// Everything [`build_uds_manager`] assembles, so a caller destructures only
/// the parts it needs.
pub(crate) struct UdsManagerParts<S: EcuGateway, T: EcuManager> {
    /// The manager under test, built by the production [`UdsManager::new`].
    pub(crate) manager: UdsManager<S, T>,
    /// The coordinator the manager's vehicle data was assembled with. Its
    /// per-ECU handles share their [`EcuRuntimeState`] with the ECU databases.
    pub(crate) coordinator: Arc<EcuStateCoordinator>,
    /// Installation authority over the manager's vehicle data, for tests that
    /// apply a runtime update.
    pub(crate) reloader: Arc<dyn ReloadComponent<VehicleEcuData<T>>>,
}

/// Assembles a [`UdsManager`] over `ecus` the way production assembles the
/// real one in `cda-main`'s `vehicle.rs`.
///
/// The manager comes out of the production [`UdsManager::new`], over vehicle
/// data prepared by [`crate::prepare_ecu_data`], so tests exercise the same
/// construction path the runtime takes rather than a hand-built struct.
///
/// The coordinator's runtime states are taken from the ECU databases
/// themselves via [`EcuManager::runtime_state`], exactly as production's
/// `build_runtime_states` does. [`EcuRuntimeState`] is `Arc`-backed, so the
/// coordinator's per-ECU handles and the ECU databases in `ecus` observe and
/// mutate one shared state - deriving the states any other way would leave the
/// two halves unable to ever agree.
///
/// The manager retains the detection receiver for the listener started by
/// [`CommunicationLifecycle::initialize`]. Transports request reconnect detection.
///
/// [`CommunicationLifecycle::initialize`]: cda_interfaces::communication_control::CommunicationLifecycle::initialize
pub(crate) fn build_uds_manager<S: EcuGateway, T: EcuManager>(
    gateway: S,
    ecus: HashMap<String, RwLock<T>>,
    fault_config: FaultConfig,
    communication_access: Arc<dyn CommunicationAccess>,
) -> UdsManagerParts<S, T> {
    build_uds_manager_with_lock_provider(
        gateway,
        ecus,
        fault_config,
        communication_access,
        Arc::new(NoRequestLockProvider),
    )
}

/// Like [`build_uds_manager`], with the lock provider sampled by the pre-send
/// authorization.
pub(crate) fn build_uds_manager_with_lock_provider<S: EcuGateway, T: EcuManager>(
    gateway: S,
    mut ecus: HashMap<String, RwLock<T>>,
    fault_config: FaultConfig,
    communication_access: Arc<dyn CommunicationAccess>,
    request_lock_provider: Arc<dyn RequestLockProvider>,
) -> UdsManagerParts<S, T> {
    // `get_mut` rather than production's `read().await`: the map is owned here
    // and not yet shared, so no lock has to be awaited.
    let runtime_states: HashMap<String, EcuRuntimeState> = ecus
        .iter_mut()
        .map(|(ecu_name, ecu)| (ecu_name.clone(), ecu.get_mut().runtime_state()))
        .collect();
    let (_redetect_tx, redetect_rx) = mpsc::channel(8);
    let coordinator = Arc::new(EcuStateCoordinator::new(runtime_states));
    let data = VehicleEcuData::new(
        ecus,
        &FunctionalDescriptionConfig::default(),
        fault_config,
        Arc::clone(&coordinator),
    );
    let (ecu_data, reloader) = crate::prepare_ecu_data(data);
    let manager = UdsManager::new(
        Arc::new(gateway),
        ecu_data,
        VariantDetectionReceiver::new(redetect_rx),
        request_lock_provider,
        communication_access,
        TEST_COMMUNICATION_RETRY_AFTER,
    );
    UdsManagerParts {
        manager,
        coordinator,
        reloader,
    }
}

/// The response channel a [`TestGateway`] hands to its send behavior.
pub(crate) type TestGatewayResponseSender =
    mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>;

/// The per-request behavior of a [`TestGateway`].
///
/// Runs synchronously inside `send`, before the returned future is polled, and
/// gets that call's `transmission_params`, the response channel and the
/// `expect_uds_reply` flag.
///
/// The closure owns `response_sender`, as the real gateways' per-request tasks
/// do: dropping it on return closes the channel (the caller's `recv()` sees
/// `None`), keeping it alive leaves the caller waiting until `rx_timeout`.
///
/// The returned `JoinHandle` stands in for the gateway's per-request task; the
/// caller awaits it - bounded by `RETRY_TEARDOWN_GRACE` - before the next
/// attempt. Return [`finished_task`] unless the fake models a task that is
/// slow (or refuses) to finish.
pub(crate) type TestGatewaySendFn = dyn Fn(
        &TransmissionParameters,
        TestGatewayResponseSender,
        bool,
    ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError>
    + Send
    + Sync;

/// A handle for a gateway task that is already finished when `send` returns,
/// i.e. one that resolves essentially instantly.
pub(crate) fn finished_task() -> tokio::task::JoinHandle<()> {
    tokio::task::spawn(std::future::ready(()))
}

/// A fake `EcuGateway` whose `send` behavior is configurable via a closure, so
/// tests express what a gateway does by capturing state in that closure instead
/// of declaring a struct (and its three boilerplate composite impls) per case.
#[derive(Clone)]
pub(crate) struct TestGateway {
    send_fn: Arc<TestGatewaySendFn>,
}

impl TestGateway {
    /// Creates a gateway driven by `send_fn`; see [`TestGatewaySendFn`] for the
    /// contract that closure must uphold.
    pub(crate) fn new<F>(send_fn: F) -> Self
    where
        F: Fn(
                &TransmissionParameters,
                TestGatewayResponseSender,
                bool,
            ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            send_fn: Arc::new(send_fn),
        }
    }
}

impl PhysicalTransport for TestGateway {
    fn send(
        &self,
        transmission_params: TransmissionParameters,
        _message: ServicePayload,
        response_sender: TestGatewayResponseSender,
        expect_uds_reply: bool,
    ) -> impl Future<Output = Result<tokio::task::JoinHandle<()>, DiagServiceError>> + Send {
        std::future::ready((self.send_fn)(
            &transmission_params,
            response_sender,
            expect_uds_reply,
        ))
    }

    fn ecu_online<T: EcuAddresses>(
        &self,
        _ecu_name: &str,
        _ecu_db: &RwLock<T>,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(Ok(()))
    }
}

impl FunctionalTransport for TestGateway {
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

impl NetworkTopology for TestGateway {
    fn get_gateway_network_address(
        &self,
        _logical_address: u16,
    ) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }
}

#[async_trait]
impl cda_interfaces::Shutdown for TestGateway {
    async fn shutdown(&self) {}
}

/*
 * SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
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

use std::time::Duration;

use async_trait::async_trait;

use crate::{
    DiagComm, DiagServiceError, DoipComParams, DynamicPlugin, EcuAddresses, EcuState,
    EcuStateManager, HashMap, SecurityAccess, SendKeyParameterInfo, TesterPresentType,
    UdsComParams, VariantState,
    authentication::{AuthenticationState, AuthenticationSubFunction},
    datatypes::{
        ComplexComParamValue, ComponentConfigurationsInfo, ComponentDataInfo,
        ComponentOperationsInfo, DataTransferMetaData, DtcCode, DtcExtendedInfo,
        DtcRecordAndStatus, NetworkStructure, RoutineSubfunctions, SdBoolMappings, SdSdg,
        single_ecu,
    },
    diagservices::{DiagServiceResponse, UdsPayloadData},
};

pub struct FlashTransferStartParams<'a> {
    pub file_path: &'a str,
    pub offset: u64,
    pub length: u64,
    /// Subject of the client starting the transfer. Only this client may exit the
    /// transfer, and releasing its lock aborts it.
    pub owner: &'a str,
    pub transfer_meta_data: DataTransferMetaData,
}

/// UDS transport interface for sending diagnostic messages to ECUs.
#[async_trait]
pub trait UdsTransport: Send + Sync + 'static {
    /// The response type returned by diagnostic service operations.
    type Response: DiagServiceResponse;

    /// Send a message via the given `DiagComm` and Payload to the ECU.
    /// The timeout is set to the given duration, instead of the default timeout.
    /// Can be used to override the default timeout for a specific request, especially
    /// for requests which expect to take longer.
    async fn send_with_timeout(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
        timeout: Duration,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Send a message via the given `DiagComm` and Payload to the ECU.
    /// The default timeouts of the ECU, read from the communication parameters, will be used.
    /// # Error
    /// Will return `Err` if the ECU does not exist or if the request fails.
    async fn send(
        &self,
        ecu_name: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Send a raw uds packet to the ECU
    /// The initial bytes of the packet are analyzed to resolve the diag-service,
    /// but the rest of the data is not validated / checked for consistency
    /// # Error
    /// Will return `Err` if the ECU does not exist, the diag-service cannot be
    /// resolved or if the request fails.
    async fn send_genericservice(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        payload: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, DiagServiceError>;
}

/// Outcome of resetting an ECU's session or security access to its default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetOutcome {
    /// The ECU is at its default: it already was, or the reset was sent and
    /// answered positively.
    Completed,
    /// Diagnostic communication is not enabled, so nothing was sent. The reset
    /// is sent once communication is enabled again, unless the session or
    /// security access is set again before that.
    Deferred,
}

/// UDS session management interface.
#[async_trait]
pub trait UdsSession: UdsTransport {
    /// Set the session for the given ECU.
    /// No authentication is done by the implementation itself, it is assumed that the
    /// caller has already set the appropriate security access if required.
    /// If not the ECU will return a negative response
    /// Expiration is used to reset the ECU to the default session after the given duration.
    /// Upon positive response, the internally tracked session is updated.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU or service lookup failed.
    ///
    /// Forwards errors from the `send` function.
    async fn set_ecu_session(
        &self,
        ecu_name: &str,
        session: &str,
        security_plugin: &DynamicPlugin,
        expiration: Option<Duration>,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Reset the session of the given ECU to default.
    ///
    /// While diagnostic communication is not enabled, nothing is sent and no
    /// activation is requested; the reset is deferred until communication is
    /// enabled again (see [`ResetOutcome::Deferred`]).
    ///
    /// A reset is housekeeping that must always be able to complete, so it is sent without
    /// service validation or pre-send authorization.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU does not
    ///     exist or the state chart/default session cannot be found.
    /// * `DiagServiceError::InvalidDatabase` if no start state is defined in the state chart.
    /// * `DiagServiceError::UnexpectedResponse` if the ECU returns a negative
    ///     response when resetting the session.
    ///
    /// Forwards errors from the `set_ecu_session` and `send` functions.
    async fn reset_ecu_session(&self, ecu_name: &str) -> Result<ResetOutcome, DiagServiceError>;
}

/// UDS security access interface.
#[async_trait]
pub trait UdsSecurity: UdsTransport {
    /// Set the security access for the given ECU.
    /// The returned `SecurityAccess` defines whether further authentication is required
    /// `SecurityAccess::RequestSeed` means that the reply contains a seed to calculate a key,
    ///  `SecurityAccess::SendKey` sends the key calculated by the seed, to the ECU.
    /// On a positive response after sending the key, the internally tracked session is updated.
    ///
    /// Expiration is used to reset the ECU to the default security access after the given duration
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU or service lookup failed.
    ///
    /// Forwards errors from the `send` function.
    async fn set_ecu_security_access(
        &self,
        ecu_name: &str,
        level: &str,
        authentication_data: Option<UdsPayloadData>,
        request_seed_data: Option<UdsPayloadData>,
        security_plugin: &DynamicPlugin,
        expiration: Option<Duration>,
    ) -> Result<(SecurityAccess, Self::Response), DiagServiceError>;

    /// Reset the security access of the given ECU to default.
    ///
    /// While diagnostic communication is not enabled, nothing is sent and no
    /// activation is requested; the reset is deferred until communication is
    /// enabled again (see [`ResetOutcome::Deferred`]).
    ///
    /// A reset is housekeeping that must always be able to complete, so it is sent without
    /// service validation or pre-send authorization.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU does not exist or
    ///     the state chart/default session cannot be found.
    /// * `DiagServiceError::InvalidDatabase` if no start state is defined in the state chart.
    /// * `DiagServiceError::UnexpectedResponse` if the ECU returns a negative
    ///     response when resetting the session.
    ///
    /// Forwards errors from the `set_ecu_security` and `send` functions.
    async fn reset_ecu_security_access(
        &self,
        ecu_name: &str,
    ) -> Result<ResetOutcome, DiagServiceError>;

    /// Get the `SendKey` DATA parameter name and fixed byte size for the ECU and security level.
    /// # Errors
    /// Returns an error if the ECU, security level, or DATA parameter cannot be resolved.
    async fn get_send_key_parameter_info(
        &self,
        ecu_name: &str,
        level: &str,
    ) -> Result<SendKeyParameterInfo, DiagServiceError>;

    /// Returns the fixed raw positive-response data length from the `RequestSeed` service definition.
    /// Returns `Ok(None)` when the response definition does not provide a fixed length.
    async fn get_request_seed_response_data_size(
        &self,
        ecu_name: &str,
        diag_service: &DiagComm,
    ) -> Result<Option<usize>, DiagServiceError>;
}

/// UDS Authentication (SID 0x29) interface.
///
/// Client-driven: every call results in exactly one UDS Authentication request.
/// Certificates, challenges and proofs of ownership are passed through as parameters.
#[async_trait]
pub trait UdsAuthentication: UdsTransport {
    /// Send the Authentication service for the given sub-function.
    ///
    /// The service is resolved by its sub-function coded constant, the request
    /// parameters are encoded and the response decoded via the diagnostic description.
    /// The tracked authentication state is updated from a positive response; a
    /// negative response leaves it and a running expiration unchanged. With
    /// `expiration`, `deAuthenticate` is sent once it elapses, if the request
    /// completed the authentication.
    /// # Errors
    /// * `DiagServiceError::InvalidRequest` if an expiration is given for `deAuthenticate`.
    /// * `DiagServiceError::NotFound` if the ECU or a matching service does not exist.
    ///
    /// Forwards errors from the `send` function.
    async fn authenticate(
        &self,
        ecu_name: &str,
        sub_function: AuthenticationSubFunction,
        parameters: Option<UdsPayloadData>,
        security_plugin: &DynamicPlugin,
        expiration: Option<Duration>,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Send `deAuthenticate` if the tracked state is authenticated. The tracked
    /// state is only reset on a positive response; otherwise it stays
    /// authenticated, so a later reset tries again.
    ///
    /// While diagnostic communication is not enabled, nothing is sent; the tracked state
    /// is kept and the reset is deferred (see [`ResetOutcome::Deferred`]).
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU or the `deAuthenticate` service
    ///   does not exist.
    /// * `DiagServiceError::UnexpectedResponse` on a negative response.
    ///
    /// Forwards errors from the `send` function.
    async fn reset_ecu_authentication(
        &self,
        ecu_name: &str,
    ) -> Result<ResetOutcome, DiagServiceError>;

    /// Returns the tracked authentication state of the ECU.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU does not exist.
    async fn get_ecu_authentication_state(
        &self,
        ecu_name: &str,
    ) -> Result<AuthenticationState, DiagServiceError>;

    /// Returns true if the diagnostic description of the ECU contains at least
    /// one Authentication service. Returns false until variant detection has
    /// concluded; `mode` controls whether communication is activated for that.
    async fn has_authentication_services(&self, ecu_name: &str, mode: VariantLookupMode) -> bool;
}

/// How a lookup that depends on the detected variant treats an ECU whose variant
/// has not been detected yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VariantLookupMode {
    /// Requests communication activation, and thereby variant detection, if
    /// communication is not enabled. Use for diagnostic requests.
    RequestActivation,
    /// Only evaluates the current state and never activates communication. Use for
    /// requests that must not have side effects on the vehicle, e.g. API documentation.
    Passive,
}

/// UDS tester present interface for keeping ECU sessions alive.
#[async_trait]
pub trait UdsTesterPresent: UdsTransport {
    /// Start sending periodic tester present messages to keep the session alive.
    /// The interval is defined per ECU in the communication parameters.
    async fn start_tester_present(&self, type_: TesterPresentType) -> Result<(), DiagServiceError>;

    /// Stop sending periodic tester present messages.
    async fn stop_tester_present(&self, type_: TesterPresentType) -> Result<(), DiagServiceError>;

    /// Check if a tester present is active for the given type.
    async fn check_tester_present_active(&self, type_: &TesterPresentType) -> bool;
}

/// UDS data transfer interface for flash/upload operations.
#[async_trait]
pub trait UdsDataTransfer {
    /// Start a flash transfer for the given ECU.
    /// Setting the ECU into the appropriate session and security access must be done
    /// before calling this function, otherwise the ECU will not accept the transfer.
    /// # Errors
    /// * `DiagServiceError::InvalidRequest`
    ///   * A transfer is already in progress for the given ECU.
    ///   * The given file path does not exist or is not readable.
    ///   * The offset and length do not match the file size.
    /// * `DiagServiceError::NotFound`
    ///   * The ECU with the given name does not exist.
    async fn ecu_flash_transfer_start(
        &self,
        ecu_name: &str,
        func_class_name: &str,
        security_plugin: &DynamicPlugin,
        parameters: FlashTransferStartParams<'_>,
    ) -> Result<(), DiagServiceError>;
    /// Once the transfer has finished transfer exit must be called to finalize the transfer.
    /// No new transfer can be started before this is called.
    /// # Errors
    /// * `DiagServiceError::NotFound`
    ///  * The ECU with the given name does not exist.
    ///  * The transfer with the given ID does not exist or was started by another `owner`.
    /// * `DiagServiceError::InvalidRequest`
    ///   * The transfer is not in a state where it can be exited, e.g. it is still in progress.
    ///   * Failures on retrieving the transfer exit status.
    async fn ecu_flash_transfer_exit(
        &self,
        ecu_name: &str,
        id: &str,
        owner: &str,
    ) -> Result<(), DiagServiceError>;
    /// Abort and remove the flash transfer of the given ECU if it was started by `owner`.
    /// Transfers of other owners are left untouched. Used when the lock under which the
    /// transfer was started ends, so no further `TransferData` blocks are sent.
    async fn ecu_flash_transfer_abort(&self, ecu_name: &str, owner: &str);
    /// Fetch all flash transfers for the given ECU.
    /// # Errors
    /// * `DiagServiceError::NotFound`
    ///   * The ECU with the given name does not exist.
    async fn ecu_flash_transfer_status(
        &self,
        ecu_name: &str,
    ) -> Result<Vec<DataTransferMetaData>, DiagServiceError>;
    /// Fetch the status of a specific flash transfer by its ID.
    /// # Errors
    /// * `DiagServiceError::NotFound`
    ///   * The ECU with the given name does not exist.
    ///   * The transfer with the given ID does not exist.
    async fn ecu_flash_transfer_status_id(
        &self,
        ecu_name: &str,
        id: &str,
    ) -> Result<DataTransferMetaData, DiagServiceError>;
}

/// UDS diagnostic trouble code (DTC) interface.
#[async_trait]
pub trait UdsDtc: UdsTransport {
    /// Retrieve all faults for the given ECU,
    /// with optional filtering by status, severity and scope.
    async fn ecu_dtc_by_mask(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        status: Option<HashMap<String, serde_json::Value>>,
        severity: Option<u32>,
        scope: Option<String>,
        memory_selection: Option<u8>,
    ) -> Result<HashMap<DtcCode, DtcRecordAndStatus>, DiagServiceError>;

    #[allow(
        clippy::too_many_arguments,
        reason = "Combining parameters into a struct would not improve readability here"
    )]
    async fn ecu_dtc_extended(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        sae_dtc: &str,
        include_extended_data: bool,
        include_snapshot: bool,
        include_schema: bool,
        memory_selection: Option<u8>,
        binary_encoding: crate::BinaryEncoding,
    ) -> Result<DtcExtendedInfo, DiagServiceError>;

    /// Clear the faults for the given ECU
    /// if the parameter `fault_code` is provided
    /// only that DTC is deleted
    async fn delete_dtcs(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        fault_code: Option<String>,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Clear DTCs using a user-defined scope
    async fn delete_dtcs_scoped(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        scope: &str,
    ) -> Result<Self::Response, DiagServiceError>;
}

/// UDS query/read interface for retrieving ECU metadata and configuration.
#[async_trait]
pub trait UdsQuery: UdsTransport {
    /// Returns a list of loaded ECUs.
    /// They are not necessarily online, but have been loaded from the database.
    async fn get_ecus(&self) -> Vec<String>;
    /// Returns a list of loaded ECUs, filtering out the functional description.
    /// The same constraints as [get_ecus](UdsQuery::get_ecus) apply.
    async fn get_physical_ecus(&self) -> Vec<String>;
    /// Returns a list of loaded ECUs, filtering by a specific SD
    /// Additionally it can be specified if all ecus or physical only should be returned.
    /// The same constraints as [get_ecus](UdsQuery::get_ecus) apply.
    async fn get_ecus_with_sds(
        &self,
        physical_only: bool,
        expected_sd: &SdBoolMappings,
    ) -> Vec<String>;
    /// Fetches the network structure of the ECUs, including their connections and addresses.
    async fn get_network_structure(&self) -> NetworkStructure;
    /// Retrieve the Special Data Groups (SDGs) for the given ECU.
    /// SDGs provide textual information.
    /// For example, they are used to provide meta information about the ECU, like the bus interface
    /// or the AUTOSAR version.
    /// # Errors
    /// Will return `Err` if the ECU does not exist or if the service is not available.
    async fn get_sdgs(
        &self,
        ecu: &str,
        service: Option<&DiagComm>,
    ) -> Result<Vec<SdSdg>, DiagServiceError>;
    /// Retrieves the communication parameters for a specific ECU.
    /// # Errors
    /// Will return `Err` if the ECU does not exist.
    async fn get_comparams(&self, ecu: &str) -> Result<ComplexComParamValue, DiagServiceError>;
    /// Retrieve all `read` services for the given ECU on the detected variant.
    /// Services are filtered through the security plugin.
    /// # Errors
    /// Will return `Err` if the ECU does not exist.
    async fn get_components_data_info(
        &self,
        ecu: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;
    /// Retrieve all configuration type services for the given ECU on the detected variant.
    /// Services are filtered through the security plugin.
    /// # Errors
    /// Will return `Err` if the ECU does not exist
    async fn get_components_configuration_info(
        &self,
        ecu: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<Vec<ComponentConfigurationsInfo>, DiagServiceError>;
    /// Retrieve all operation-type (routine, SID 0x31) services for the given ECU.
    /// Each entry carries flags indicating whether Stop (0x02) and/or
    /// `RequestResults` (0x03) subfunctions are defined.
    /// # Errors
    /// Will return `Err` if the ECU does not exist.
    async fn get_components_operations_info(
        &self,
        ecu: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError>;
    /// Check which `RoutineControl` subfunctions (Stop 0x02, `RequestResults` 0x03) are
    /// defined for a specific routine on the given ECU.
    /// Returns `Ok({ false, false })` if the Start service exists but defines no
    /// Stop or `RequestResults` subfunctions.
    /// # Errors
    /// Returns `Err(DiagServiceError::NotFound)` if the ECU does not exist or if the
    /// Start (0x01) subfunction for the given service name is not found in the ECU description.
    async fn get_routine_subfunctions(
        &self,
        ecu_name: &str,
        service_name: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<RoutineSubfunctions, DiagServiceError>;
    /// Returns the operation [`DiagComm`] for the `InputOutputControlByIdentifier` (SID 0x2F)
    /// service resolving to `service_name` on the given ECU's current variant, following the
    /// same naming-convention affix resolution as `get_routine_subfunctions` (falling back to
    /// an exact short-name match).
    /// # Errors
    /// Returns `Err(DiagServiceError::NotFound)` if the ECU does not exist or no matching IO
    /// Control service is defined.
    async fn get_io_control_service(
        &self,
        ecu_name: &str,
        service_name: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<DiagComm, DiagServiceError>;
    /// Retrieve all single ecu jobs for the given ECU on the detected variant.
    /// # Errors
    /// Will return `Err` if the ECU does not exist.
    async fn get_components_single_ecu_jobs_info(
        &self,
        ecu: &str,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;
    /// Retrieve a specific single ecu job for the given ECU.
    async fn get_single_ecu_job(
        &self,
        ecu: &str,
        job_name: &str,
    ) -> Result<single_ecu::Job, DiagServiceError>;
    /// Retrieve service to reset the ECU.
    async fn get_ecu_reset_services(&self, ecu_name: &str)
    -> Result<Vec<String>, DiagServiceError>;
    /// Get the stored value for a service state from a given ECU.
    ///
    /// # Arguments
    /// * `ecu_name` - The name of the ECU to query
    /// * `service` - The service identifier (UDS service ID)
    ///
    /// # Returns
    /// The stored service state value as a string.
    ///
    /// # Errors
    /// Returns an error if the ECU or service state is not found.
    async fn get_ecu_service_state(
        &self,
        ecu_name: &str,
        service: u8,
    ) -> Result<String, DiagServiceError>;
    /// Returns true if the diagnostic description of the ECU contains at least one
    /// service with the given service id. Returns false until variant detection has
    /// concluded; `mode` controls whether communication is activated for that.
    async fn has_services_for_sid(
        &self,
        ecu_name: &str,
        service_id: u8,
        mode: VariantLookupMode,
    ) -> bool;
    /// Lookup the service id on the ECU and restrict the result to the function class.
    /// After the successful lookup, the found service will be executed with the given payload.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU or service lookup failed.
    ///
    /// Furthermore, errors from the `send` function are forwarded.
    async fn ecu_exec_service_from_function_class(
        &self,
        ecu_name: &str,
        func_class_name: &str,
        service_id: u8,
        security_plugin: &DynamicPlugin,
        data: UdsPayloadData,
    ) -> Result<Self::Response, DiagServiceError>;
    /// Lookup a service on the ECU by a given function class name and service id.
    /// # Errors
    /// * `DiagServiceError::NotFound` if the ECU or service lookup failed.
    async fn ecu_lookup_service_through_func_class(
        &self,
        ecu_name: &str,
        func_class_name: &str,
        service_id: u8,
    ) -> Result<DiagComm, DiagServiceError>;
}

/// UDS functional group interface for multi-ECU functional communication.
#[async_trait]
pub trait UdsFunctionalGroup: UdsTransport {
    /// Retrieve all `read` services for a specific functional group.
    /// # Errors
    /// Will return `Err` if the description database ECU does not exist.
    async fn get_functional_group_data_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;

    /// Retrieve all `RoutineControl` (SID 0x31) operations for a functional group,
    /// with flags indicating available subfunctions.
    /// # Errors
    /// Returns `DiagServiceError` if the functional group cannot be found.
    async fn get_functional_group_operations_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError>;

    /// Check which `RoutineControl` subfunctions (Stop 0x02, `RequestResults` 0x03) are defined
    /// for a specific routine within a functional group.
    ///
    /// Returns `Ok(RoutineSubfunctions)` if the Start (0x01) subfunction for the given service
    /// name is found within the functional group.
    /// `has_stop` and `has_request_results` indicate whether those subfunctions are also defined.
    ///
    /// # Errors
    /// Returns `Err(DiagServiceError::NotFound)` if the functional group does not exist or if the
    /// Start service for the given name is not found within it.
    async fn get_functional_group_routine_subfunctions(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
        service_name: &str,
    ) -> Result<RoutineSubfunctions, DiagServiceError>;

    /// Get the functional groups an ECU belongs to.
    /// # Errors
    /// Returns `DiagServiceError::NotFound` if the ECU is not found.
    async fn ecu_functional_groups(&self, ecu_name: &str) -> Result<Vec<String>, DiagServiceError>;

    /// Get all ECUs that belong to a functional group.
    /// # Arguments
    /// * `functional_group` - Name of the functional group
    /// * `gateway_only` - Return only the gateway ECUs for the functional group
    /// # Returns
    /// A vector of ECU names that belong to the functional group
    async fn ecus_for_functional_group(
        &self,
        functional_group: &str,
        gateway_only: bool,
    ) -> Vec<String>;

    /// Send a functional group request using functional communication.
    /// This method groups ECUs by their gateway and sends one request per gateway using
    /// the functional address. It then waits for responses from all ECUs in the group.
    ///
    /// # Arguments
    /// * `functional_group` - Name of the functional group
    /// * `service` - The diagnostic service to execute
    /// * `security_plugin` - Security plugin to validate the request against
    /// * `payload` - Optional payload data for the service
    /// * `map_to_json` - Whether to map the response to JSON format
    ///
    /// # Returns
    /// A map of ECU names to their responses (or errors if the request failed)
    ///
    /// # Errors
    /// Returns error if the functional group doesn't exist or if all ECUs fail to respond
    async fn send_functional_group(
        &self,
        functional_group: &str,
        service: DiagComm,
        security_plugin: &DynamicPlugin,
        payload: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> HashMap<String, Result<Self::Response, DiagServiceError>>;

    /// Sets the state of a single ECU by sending a diagnostic service request.
    ///
    /// This method sends a diagnostic service with the specified parameters to change
    /// the state of an ECU (e.g., changing diagnostic sessions, resetting the ECU, etc.).
    /// On positive response the internally tracked state for the ECU is updated.
    ///
    /// # Arguments
    /// * `ecu_name` - Name of the target ECU
    /// * `security_plugin` - Security plugin to validate the request against
    /// * `sid` - Service identifier (SID) for the diagnostic service
    /// * `service_name` - Human-readable name of the service
    /// * `params` - Optional parameters for the service
    /// * `map_to_json` - Whether to map the response to JSON format
    ///
    /// # Returns
    /// The response from the ECU
    ///
    /// # Errors
    /// Returns error if the ECU doesn't exist, the service is not supported,
    /// or the request fails
    async fn set_ecu_state(
        &self,
        ecu_name: &str,
        security_plugin: &DynamicPlugin,
        sid: u8,
        service_name: &str,
        params: Option<UdsPayloadData>,
        map_to_json: bool,
    ) -> Result<Self::Response, DiagServiceError>;

    /// Sets the state of multiple ECUs in a functional group
    /// by sending a diagnostic service request to each ECU.
    ///
    /// This method sends a diagnostic service with the specified parameters to change
    /// the state of all ECUs in a functional group simultaneously (e.g., changing diagnostic
    /// sessions, resetting multiple ECUs, etc.).
    ///
    /// On positive response from an ECU, the internally tracked state for that ECU is updated.
    ///
    /// # Arguments
    /// * `group_name` - Name of the functional group containing target ECUs
    /// * `security_plugin` - Security plugin to validate the request against
    /// * `sid` - Service identifier (SID) for the diagnostic service
    /// * `service_name` - Human-readable name of the service
    /// * `params` - Optional parameters for the service
    /// * `map_to_json` - Whether to map the response to JSON format
    ///
    /// # Returns
    /// A map of ECU names to their responses (or errors if the request failed for that ECU)
    ///
    /// # Errors
    /// Returns error if the functional group doesn't exist or if the request cannot be sent
    #[allow(
        clippy::too_many_arguments,
        reason = "Passing a struct would not benefit readability here"
    )]
    async fn set_functional_state(
        &self,
        group_name: &str,
        security_plugin: &DynamicPlugin,
        sid: u8,
        service_name: &str,
        params: Option<UdsPayloadData>,
        mode_expiration: Option<Duration>,
        map_to_json: bool,
    ) -> Result<HashMap<String, Result<Self::Response, DiagServiceError>>, DiagServiceError>;
}

/// UDS variant detection interface.
#[async_trait]
pub trait UdsVariant {
    /// Trigger variant detection for the given ECU.
    /// # Errors
    /// Will return `Err` if the variant detection cannot be triggered, e.g. if the given ECU
    /// does not exist or no service for variant detection is available.
    async fn detect_variant(&self, ecu_name: &str) -> Result<(), DiagServiceError>;

    /// Get the ECU state (connectivity + variant state) for the given ECU.
    /// # Errors
    /// Will return Err if the ECU does not exist.
    async fn get_ecu_state(&self, ecu_name: &str) -> Result<EcuState, DiagServiceError>;

    /// Make sure the ECU state reflects its actual reachability and return it.
    ///
    /// If the ECU is currently marked offline, variant detection is run as a
    /// reachability probe (coalesced with any detection already in flight),
    /// so an ECU that came back is reported online. ECUs that are already
    /// online or flagged as duplicates are returned unchanged.
    /// # Errors
    /// Will return Err if the ECU does not exist or communication is not
    /// enabled yet (activation is requested in that case).
    async fn ensure_ecu_online(&self, ecu_name: &str) -> Result<EcuState, DiagServiceError>;

    /// Get the logical address of the given ECU.
    /// # Errors
    /// Will return Err if the ECU does not exist.
    async fn get_logical_address(&self, ecu_name: &str) -> Result<u16, DiagServiceError>;

    /// Subscribes to the given ECU's variant-detection state.
    ///
    /// Seeded with the ECU's current state, so a subscriber arriving after
    /// detection concluded observes it immediately. Returns `None` if the ECU
    /// does not exist.
    async fn variant_state_rx(
        &self,
        ecu_name: &str,
    ) -> Option<tokio::sync::watch::Receiver<VariantState>>;

    /// Get the time of the last reply of the given ECU,
    /// from the current or, if restored from a persisted topology, a previous
    /// session. `None` if the ECU was never contacted.
    /// # Errors
    /// Will return Err if the ECU does not exist.
    async fn get_last_seen(
        &self,
        ecu_name: &str,
    ) -> Result<Option<std::time::SystemTime>, DiagServiceError>;
}

/// UDS communication interface - composite supertrait combining all UDS subtraits.
#[async_trait]
pub trait UdsEcu:
    UdsTransport
    + UdsSession
    + UdsSecurity
    + UdsAuthentication
    + UdsTesterPresent
    + UdsDataTransfer
    + UdsDtc
    + UdsFunctionalGroup
    + UdsQuery
    + UdsVariant
{
}

/// Minimum trait bound for the ECU type `T` in `UdsManager`.
///
/// This covers the traits used directly by the raw UDS transport layer
/// (`send_with_raw_payload`, `ecu_send_params`).  Higher-level operations
/// add `EcuManager` bounds on their impl blocks.
///
/// Note: This uses a blanket-implemented marker trait as a workaround because
/// trait aliases (`trait UdsEcuDb = A + B + ...;`) are not yet stable:
/// <https://github.com/rust-lang/rust/issues/41517>
pub trait UdsEcuDb:
    EcuStateManager + UdsComParams + DoipComParams + EcuAddresses + Send + Sync + 'static
{
}

/// Blanket implementation so that any type satisfying the super-traits
/// automatically implements `UdsEcuDb` without an explicit `impl` block.
impl<T> UdsEcuDb for T where
    T: EcuStateManager + UdsComParams + DoipComParams + EcuAddresses + Send + Sync + 'static
{
}

#[cfg(feature = "test-utils")]
// `mockall::mock!` expands into a struct whose fields all share the
// `ecu_flash_transfer` prefix (triggering `struct_field_names`) and into
// function signatures with `&Option<&T>` parameters (triggering
// `ref_option_ref`). Both are artefacts of the generated code that we cannot
// change; the allow must be on the enclosing module because attributes on
// macro invocations are ignored for lints that fire inside the expansion.
#[allow(
    clippy::struct_field_names,
    clippy::ref_option_ref,
    reason = "mockall macro generates struct field names and Option references that cannot be \
              controlled"
)]
pub mod mock {
    use std::{sync::Arc, time::Duration};

    use async_trait::async_trait;

    use super::{FlashTransferStartParams, ResetOutcome, VariantLookupMode};
    use crate::{
        Connectivity, DiagComm, DiagServiceError, DynamicPlugin, EcuState, HashMap, SecurityAccess,
        SendKeyParameterInfo, TesterPresentType, UdsAuthentication, UdsDataTransfer, UdsDtc,
        UdsEcu, UdsFunctionalGroup, UdsQuery, UdsSecurity, UdsSession, UdsTesterPresent,
        UdsTransport, UdsVariant, VariantState,
        authentication::{AuthenticationState, AuthenticationSubFunction},
        datatypes::{
            ComplexComParamValue, ComponentConfigurationsInfo, ComponentDataInfo,
            ComponentOperationsInfo, DataTransferMetaData, DtcCode, DtcExtendedInfo,
            DtcRecordAndStatus, NetworkStructure, RoutineSubfunctions, SdBoolMappings, SdSdg,
            single_ecu,
        },
        diagservices::UdsPayloadData,
    };

    /// A detected `VariantState` so `ensure_variant_ready` serves
    /// immediately instead of waiting on the (unconfigured, in these
    /// tests) variant-state watch channel.
    #[must_use]
    pub fn mock_ecu_state_online_variant_detected() -> EcuState {
        EcuState {
            connectivity: Connectivity::Online,
            variant_state: VariantState::Detected {
                name: "TestVariant".to_owned(),
                is_base_variant: true,
                is_fallback: false,
            },
            variant_index: Some(0),
        }
    }

    mockall::mock! {
        pub UdsEcu {
            pub fn embedded_file_store(
                &self,
                ecu_name: &str,
            ) -> Result<Arc<MockEmbeddedFiles>, DiagServiceError>;
        }

        impl Clone for UdsEcu {
            fn clone(&self) -> Self;
        }

        #[async_trait]
        impl UdsTransport for UdsEcu {
            type Response = crate::diagservices::mock::MockDiagServiceResponse;

            async fn send_with_timeout(
                &self,
                ecu_name: &str,
                service: DiagComm,
                security_plugin: &DynamicPlugin,
                payload: Option<UdsPayloadData>,
                map_to_json: bool,
                timeout: Duration,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn send(
                &self,
                ecu_name: &str,
                service: DiagComm,
                security_plugin: &DynamicPlugin,
                payload: Option<UdsPayloadData>,
                map_to_json: bool,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn send_genericservice(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                payload: Vec<u8>,
                timeout: Option<Duration>,
            ) -> Result<Vec<u8>, DiagServiceError>;
        }

        #[async_trait]
        impl crate::Shutdown for UdsEcu {
            async fn shutdown(&self);
        }

        #[async_trait]
        impl UdsSession for UdsEcu {
            async fn set_ecu_session(
                &self,
                ecu_name: &str,
                session: &str,
                security_plugin: &DynamicPlugin,
                expiration: Option<Duration>,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn reset_ecu_session(
                &self,
                ecu_name: &str,
            ) ->  Result<ResetOutcome, DiagServiceError>;
        }

        #[async_trait]
        impl UdsSecurity for UdsEcu {
            async fn reset_ecu_security_access(
                &self,
                ecu_name: &str,
            ) ->  Result<ResetOutcome, DiagServiceError>;
            #[mockall::concretize]
            async fn set_ecu_security_access(
                &self,
                ecu_name: &str,
                level: &str,
                authentication_data: Option<UdsPayloadData>,
                request_seed_data: Option<UdsPayloadData>,
                security_plugin: &DynamicPlugin,
                expiration: Option<Duration>,
            ) -> Result<(SecurityAccess, <MockUdsEcu as UdsTransport>::Response), DiagServiceError>;
            async fn get_send_key_parameter_info(
                &self,
                ecu_name: &str,
                level: &str,
            ) -> Result<SendKeyParameterInfo, DiagServiceError>;
            async fn get_request_seed_response_data_size(
                &self,
                ecu_name: &str,
                diag_service: &DiagComm,
            ) -> Result<Option<usize>, DiagServiceError>;
        }

        #[async_trait]
        impl UdsAuthentication for UdsEcu {
            #[mockall::concretize]
            async fn authenticate(
                &self,
                ecu_name: &str,
                sub_function: AuthenticationSubFunction,
                parameters: Option<UdsPayloadData>,
                security_plugin: &DynamicPlugin,
                expiration: Option<Duration>,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn reset_ecu_authentication(
                &self,
                ecu_name: &str,
            ) -> Result<ResetOutcome, DiagServiceError>;
            async fn get_ecu_authentication_state(
                &self,
                ecu_name: &str,
            ) -> Result<AuthenticationState, DiagServiceError>;
            async fn has_authentication_services(
                &self,
                ecu_name: &str,
                mode: VariantLookupMode,
            ) -> bool;
        }

        #[async_trait]
        impl UdsTesterPresent for UdsEcu {
            async fn start_tester_present(
                &self,
                type_: TesterPresentType,
            ) -> Result<(), DiagServiceError>;
            async fn stop_tester_present(
                &self,
                type_: TesterPresentType,
            ) -> Result<(), DiagServiceError>;
            async fn check_tester_present_active(
                &self,
                type_: &TesterPresentType,
            ) -> bool;
        }

        #[async_trait]
        impl UdsDataTransfer for UdsEcu {
            #[mockall::concretize]
            async fn ecu_flash_transfer_start(
                &self,
                ecu_name: &str,
                func_class_name: &str,
                security_plugin: &DynamicPlugin,
                parameters: FlashTransferStartParams<'_>,
            ) -> Result<(), DiagServiceError>;
            async fn ecu_flash_transfer_exit(
                &self,
                ecu_name: &str,
                id: &str,
                owner: &str,
            ) -> Result<(), DiagServiceError>;
            async fn ecu_flash_transfer_abort(&self, ecu_name: &str, owner: &str);
            async fn ecu_flash_transfer_status(
                &self,
                ecu_name: &str,
            ) -> Result<Vec<DataTransferMetaData>, DiagServiceError>;
            async fn ecu_flash_transfer_status_id(
                &self,
                ecu_name: &str,
                id: &str,
            ) -> Result<DataTransferMetaData, DiagServiceError>;
        }

        #[async_trait]
        impl UdsDtc for UdsEcu {
            async fn ecu_dtc_by_mask(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                status: Option<HashMap<String, serde_json::Value>>,
                severity: Option<u32>,
                scope: Option<String>,
                memory_selection: Option<u8>,
            ) -> Result<HashMap<DtcCode, DtcRecordAndStatus>, DiagServiceError>;
            async fn ecu_dtc_extended(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                sae_dtc: &str,
                include_extended_data: bool,
                include_snapshot: bool,
                include_schema: bool,
                memory_selection: Option<u8>,
                binary_encoding: crate::BinaryEncoding,
            ) -> Result<DtcExtendedInfo, DiagServiceError>;
            async fn delete_dtcs(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                fault_code: Option<String>,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn delete_dtcs_scoped(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                scope: &str,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
        }

        #[async_trait]
        impl UdsQuery for UdsEcu {
            async fn get_ecus(&self) -> Vec<String>;
            async fn get_physical_ecus(&self) -> Vec<String>;
            async fn get_ecus_with_sds(
                &self,
                physical_only: bool,
                sd: &SdBoolMappings) -> Vec<String>;
            async fn get_network_structure(&self) -> NetworkStructure;
            #[mockall::concretize]
            async fn get_sdgs(
                &self,
                ecu: &str,
                service: Option<&DiagComm>,
            ) -> Result<Vec<SdSdg>, DiagServiceError>;
            async fn get_comparams(
                &self,
                ecu: &str,
            ) -> Result<ComplexComParamValue, DiagServiceError>;
            async fn get_components_data_info(
                &self,
                ecu: &str,
                security_plugin: &DynamicPlugin,
            ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;
            async fn get_components_configuration_info(
                &self,
                ecu: &str,
                security_plugin: &DynamicPlugin,
            ) -> Result<Vec<ComponentConfigurationsInfo>, DiagServiceError>;
            async fn get_components_operations_info(
                &self,
                ecu: &str,
                security_plugin: &DynamicPlugin,
            ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError>;
            async fn get_routine_subfunctions(
                &self,
                ecu_name: &str,
                service_name: &str,
                security_plugin: &DynamicPlugin,
            ) -> Result<RoutineSubfunctions, DiagServiceError>;
            async fn get_io_control_service(
                &self,
                ecu_name: &str,
                service_name: &str,
                security_plugin: &DynamicPlugin,
            ) -> Result<DiagComm, DiagServiceError>;
            async fn get_components_single_ecu_jobs_info(
                &self,
                ecu: &str,
            ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;
            async fn get_single_ecu_job(
                &self,
                ecu: &str,
                job_name: &str,
            ) -> Result<single_ecu::Job, DiagServiceError>;
            async fn get_ecu_reset_services(
                &self,
                ecu_name: &str,
            ) -> Result<Vec<String>, DiagServiceError>;
            async fn get_ecu_service_state(
                &self,
                ecu_name: &str,
                service: u8,
            ) -> Result<String, DiagServiceError>;
            async fn has_services_for_sid(
                &self,
                ecu_name: &str,
                service_id: u8,
                mode: VariantLookupMode,
            ) -> bool;
            async fn ecu_exec_service_from_function_class(
                &self,
                ecu_name: &str,
                func_class_name: &str,
                service_id: u8,
                security_plugin: &DynamicPlugin,
                data: UdsPayloadData,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
            async fn ecu_lookup_service_through_func_class(
                &self,
                ecu_name: &str,
                func_class_name: &str,
                service_id: u8,
            ) -> Result<DiagComm, DiagServiceError>;
        }

        #[async_trait]
        impl UdsFunctionalGroup for UdsEcu {
            async fn get_functional_group_data_info(
                &self,
                security_plugin: &DynamicPlugin,
                functional_group_name: &str,
            ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;
            async fn get_functional_group_operations_info(
                &self,
                security_plugin: &DynamicPlugin,
                functional_group_name: &str,
            ) -> Result<Vec<ComponentOperationsInfo>, DiagServiceError>;
            async fn get_functional_group_routine_subfunctions(
                &self,
                security_plugin: &DynamicPlugin,
                functional_group_name: &str,
                service_name: &str,
            ) -> Result<RoutineSubfunctions, DiagServiceError>;
            async fn ecu_functional_groups(
                &self,
                ecu_name: &str,
            ) -> Result<Vec<String>, DiagServiceError>;
            async fn ecus_for_functional_group(
                &self,
                functional_group: &str,
                gateway_only: bool,
            ) -> Vec<String>;
            async fn send_functional_group(
                &self,
                functional_group: &str,
                service: DiagComm,
                security_plugin: &DynamicPlugin,
                payload: Option<UdsPayloadData>,
                map_to_json: bool,
            ) -> HashMap<String, Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>>;
            async fn set_ecu_state(
                &self,
                ecu_name: &str,
                security_plugin: &DynamicPlugin,
                sid: u8,
                service_name: &str,
                params: Option<UdsPayloadData>,
                map_to_json: bool,
            ) -> Result<<MockUdsEcu as UdsTransport>::Response, DiagServiceError>;
             async fn set_functional_state(
                &self,
                group_name: &str,
                security_plugin: &DynamicPlugin,
                sid: u8,
                service_name: &str,
                params: Option<UdsPayloadData>,
                mode_expiration: Option<Duration>,
                map_to_json: bool,
            ) -> Result<HashMap<String, Result<<MockUdsEcu as UdsTransport>::Response,
                    DiagServiceError>>, DiagServiceError>;
        }

        #[async_trait]
        impl UdsVariant for UdsEcu {
            async fn detect_variant(
                &self,
                ecu_name: &str,
            ) -> Result<(), DiagServiceError>;
            async fn get_ecu_state(
                &self,
                ecu_name: &str,
            ) -> Result<EcuState, DiagServiceError>;
            async fn ensure_ecu_online(
                &self,
                ecu_name: &str,
            ) -> Result<EcuState, DiagServiceError>;
            async fn get_logical_address(
                &self,
                ecu_name: &str,
            ) -> Result<u16, DiagServiceError>;
            async fn variant_state_rx(
                &self,
                ecu_name: &str,
            ) -> Option<tokio::sync::watch::Receiver<crate::VariantState>>;
            async fn get_last_seen(
                &self,
                ecu_name: &str,
            ) -> Result<Option<std::time::SystemTime>, DiagServiceError>;
        }

        #[async_trait]
        impl UdsEcu for UdsEcu {}
    }

    use crate::schema::{SchemaDescription, SchemaProvider};

    impl SchemaProvider for MockUdsEcu {
        fn schema_for_request(
            &self,
            _ecu: &str,
            _service: &crate::DiagComm,
        ) -> impl std::future::Future<Output = Result<SchemaDescription, DiagServiceError>> + Send
        {
            std::future::ready(Err(DiagServiceError::NotFound(String::new())))
        }

        fn schema_for_responses(
            &self,
            _ecu: &str,
            _service: &crate::DiagComm,
        ) -> impl std::future::Future<Output = Result<SchemaDescription, DiagServiceError>> + Send
        {
            std::future::ready(Err(DiagServiceError::NotFound(String::new())))
        }

        fn schema_for_fg_request(
            &self,
            _service: &crate::DiagComm,
            _functional_group_name: &str,
        ) -> impl std::future::Future<Output = Result<SchemaDescription, DiagServiceError>> + Send
        {
            std::future::ready(Err(DiagServiceError::NotFound(String::new())))
        }
    }

    use crate::mdd_chunks::{ChunkMetaData, EmbeddedFiles, EmbeddedFilesProvider, MddError};

    /// An in-memory store for tests of embedded-file handlers.
    pub struct MockEmbeddedFiles {
        files: HashMap<String, (ChunkMetaData, bytes::Bytes)>,
    }

    impl MockEmbeddedFiles {
        #[must_use]
        pub fn new(files: HashMap<String, (ChunkMetaData, bytes::Bytes)>) -> Self {
            Self { files }
        }
    }

    impl EmbeddedFiles for MockEmbeddedFiles {
        fn list(&self) -> impl Future<Output = HashMap<String, ChunkMetaData>> + Send {
            std::future::ready(
                self.files
                    .iter()
                    .map(|(id, (meta, _))| (id.clone(), meta.clone()))
                    .collect(),
            )
        }

        fn get(
            &self,
            id: &str,
        ) -> impl Future<Output = Result<(ChunkMetaData, bytes::Bytes), MddError>> + Send {
            std::future::ready(
                self.files.get(id).cloned().ok_or_else(|| {
                    MddError::InvalidParameter(format!("No file with name {id} found"))
                }),
            )
        }
    }

    impl EmbeddedFilesProvider for MockUdsEcu {
        type Files = MockEmbeddedFiles;

        fn embedded_files(
            &self,
            ecu_name: &str,
        ) -> impl Future<Output = Result<Arc<Self::Files>, DiagServiceError>> + Send {
            std::future::ready(self.embedded_file_store(ecu_name))
        }
    }
}

#[cfg(all(test, feature = "test-utils"))]
mod tests {
    use super::{UdsQuery, mock::MockUdsEcu};
    use crate::service_ids;

    #[tokio::test]
    async fn test_get_ecus() {
        let mut mock = MockUdsEcu::new();

        mock.expect_get_ecus()
            .times(1)
            .returning(|| vec!["ECU1".to_string(), "ECU2".to_string()]);

        let ecus = mock.get_ecus().await;
        assert_eq!(ecus.len(), 2);
    }

    #[tokio::test]
    async fn test_get_ecu_service_state() {
        let mut mock = MockUdsEcu::new();

        mock.expect_get_ecu_service_state()
            .with(
                mockall::predicate::eq("ECU1"),
                mockall::predicate::eq(service_ids::SESSION_CONTROL),
            )
            .times(1)
            .returning(|_, _| Ok("DefaultSession".to_string()));

        let state = mock
            .get_ecu_service_state("ECU1", service_ids::SESSION_CONTROL)
            .await
            .unwrap();
        assert_eq!(state, "DefaultSession");
    }
}

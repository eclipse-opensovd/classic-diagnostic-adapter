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

use async_trait::async_trait;
use serde::Serialize;
use strum_macros::Display;

use crate::{
    DiagComm, DiagServiceError, DoipComParams, DynamicPlugin, EcuSchemas, HashMap,
    HashMapExtensions, HashSet, SecurityAccess, UDS_ID_RESPONSE_BITMASK, UdsComParams,
    authentication::{AuthenticationState, AuthenticationSubFunction},
    datatypes::{
        ComplexComParamValue, ComponentConfigurationsInfo, ComponentDataInfo,
        ComponentOperationsInfo, DtcLookup, DtcReadInformationFunction, RoutineSubfunctions, SdSdg,
        single_ecu,
    },
    diagservices::{DiagServiceResponse, UdsPayloadData},
    service_ids,
    util::std_ext,
};

/// Metadata for a service parameter, including constant values for discovery
#[derive(Debug, Clone, Serialize)]
pub struct ServiceParameterMetadata {
    /// Parameter short name (e.g., "`RDBI_DID`", "SESSION")
    pub name: String,
    /// Parameter semantic (e.g., "DATA-IDENTIFIER", "SESSION")
    pub semantic: Option<String>,
    /// Parameter type and constant value if applicable
    pub param_type: ParameterTypeMetadata,
}

/// Metadata for a POS-RESPONSE parameter, including byte layout information
/// needed for encoding response payloads.
#[derive(Debug, Clone, Serialize)]
pub struct ResponseParameterInfo {
    /// Parameter short name
    pub name: String,
    /// Parameter semantic (e.g., "DATA", "SERVICEIDRQ", "DATA-IDENTIFIER")
    pub semantic: Option<String>,
    /// Parameter type and constant value
    pub param_type: ParameterTypeMetadata,
    /// Byte offset in the response payload (0-based)
    pub byte_position: u32,
    /// Bit offset within the byte (0-based)
    pub bit_position: u32,
    /// Fixed byte size for `StandardLength` parameters, `None` for variable-length
    pub byte_size: Option<u32>,
}

/// Metadata for the `SendKey` request's DATA parameter.
#[derive(Debug, Clone)]
pub struct SendKeyParameterInfo {
    /// Parameter short name used when building the request parameter map.
    pub name: String,
    /// Fixed byte size, or `None` when the request definition is variable-sized.
    pub byte_size: Option<usize>,
}

/// Information about a single scale in a DOP `CompuMethod`.
///
/// For TEXTTABLE DOPs the lower/upper limits define the coded (internal)
/// value range that maps to the label in `compu_const_vt`.
#[derive(Debug, Clone, Serialize)]
pub struct CompuScaleInfo {
    /// Short label for this scale
    pub short_label: Option<String>,
    /// Lower coded limit (closed bound)
    pub lower_limit: Option<u64>,
    /// Upper coded limit (closed bound); equals `lower_limit` for single-value scales.
    pub upper_limit: Option<u64>,
    /// COMPU-CONST textual value (VT or VT-TI)
    pub compu_const_vt: Option<String>,
}

/// Parameter type with constant value metadata
#[derive(Debug, Clone, Serialize)]
pub enum ParameterTypeMetadata {
    /// CODED-CONST parameter with fixed value from MDD
    CodedConst { coded_value: String },
    /// PHYS-CONST parameter with constant value from MDD.
    /// If the DOP uses a TEXTTABLE `CompuMethod`, `coded_value` contains
    /// the numeric (internal/coded) value resolved from the text table.
    PhysConst {
        phys_constant_value: String,
        coded_value: Option<u64>,
    },
    /// MATCHING-REQUEST-PARAM: value copied from the corresponding request parameter.
    /// `byte_length` is the number of bytes to copy from the request.
    MatchingRequestParam { byte_length: u32 },
    /// VALUE or other dynamic parameter types.
    ///
    /// When the DOP is available, `physical_default_value` carries the ODX
    /// default, `coded_default_value` is its resolved coded equivalent, and
    /// `compu_scales` lists the TEXTTABLE / LINEAR scales from the DOP
    /// `CompuMethod` (empty for IDENTICAL DOPs).
    Value {
        /// ODX `PHYSICAL-DEFAULT-VALUE` (textual)
        physical_default_value: Option<String>,
        /// Coded (internal) form of the default value, resolved via the DOP
        coded_default_value: Option<u64>,
        /// Scales from the DOP `CompuMethod` (TEXTTABLE entries with limits)
        compu_scales: Vec<CompuScaleInfo>,
    },
}

impl Default for ParameterTypeMetadata {
    fn default() -> Self {
        Self::Value {
            physical_default_value: None,
            coded_default_value: None,
            compu_scales: Vec::new(),
        }
    }
}

/// MUX case information for service response routing
#[derive(Debug, Clone, Serialize)]
pub struct MuxCaseInfo {
    /// Case short name (e.g., "`RDBI_DID_VIN`", "`RDBI_DID_FTP`")
    pub short_name: String,
    /// Case long name (e.g., "VIN", "flashTimingParameter")
    pub long_name: Option<String>,
    /// Lower limit value for this case (DID value for `ReadDataByIdentifier`)
    pub lower_limit: Option<String>,
    /// Upper limit value for this case
    pub upper_limit: Option<String>,
}

/// Combined ECU state as exposed in the SOVD API.
///
/// Derived from [`Connectivity`] + [`VariantState`] via [`EcuStatus::to_ecu_state()`].
///
/// ECU connectivity state, eg. reachable via underlying transport
#[derive(Clone, Copy, Debug, Display, Serialize, PartialEq, Eq)]
pub enum Connectivity {
    /// ECU responded to the last communication attempt.
    Online,
    /// ECU was registered from a persisted topology with a last known state of
    /// Online, but has not been contacted in the current session yet. Reported
    /// as Online externally.
    AssumedOnline,
    /// ECU is currently unreachable (never connected, or lost connection).
    Offline,
}

impl Connectivity {
    /// Returns `true` for [`Online`](Self::Online) and
    /// [`AssumedOnline`](Self::AssumedOnline).
    #[must_use]
    pub fn is_online(self) -> bool {
        matches!(self, Self::Online | Self::AssumedOnline)
    }
}

/// ECU variant detection result.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub enum VariantState {
    /// Never attempted detection.
    NotTested,
    /// Successfully detected variant.
    Detected {
        /// Variant name from the database.
        name: String,
        /// Whether this is the base (top-level) variant.
        is_base_variant: bool,
        /// Whether this variant was selected as a fallback when no specific variant matched.
        is_fallback: bool,
    },
    /// Ambiguous among duplicate ECUs sharing the same logical address.
    /// Overrides connectivity in SOVD API mapping.
    Duplicate,
    /// Detection attempted but no variant matched (and no fallback available).
    NotDetected,
}

/// Short form for logs: the variant name, or the state if no variant is detected.
impl std::fmt::Display for VariantState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VariantState::NotTested => f.write_str("not tested"),
            VariantState::Detected { name, .. } => f.write_str(name),
            VariantState::Duplicate => f.write_str("duplicate"),
            VariantState::NotDetected => f.write_str("not detected"),
        }
    }
}

impl VariantState {
    /// Returns the variant name if detected, `None` otherwise.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Detected { name, .. } => Some(name),
            _ => None,
        }
    }

    /// Returns `true` if the variant is the base variant.
    #[must_use]
    pub fn is_base_variant(&self) -> bool {
        matches!(
            self,
            Self::Detected {
                is_base_variant: true,
                ..
            }
        )
    }

    /// Returns `true` if the variant was selected as a fallback.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        matches!(
            self,
            Self::Detected {
                is_fallback: true,
                ..
            }
        )
    }
}

/// Combined ECU status snapshot (connectivity + variant + detection index).
#[derive(Clone, Debug)]
pub struct EcuState {
    /// Whether the ECU is currently reachable.
    pub connectivity: Connectivity,
    /// Variant detection result.
    pub variant_state: VariantState,
    /// Index into the diagnostic database's variant list. `None` until detection succeeds.
    pub variant_index: Option<usize>,
}

impl EcuState {
    /// Returns the variant name if detected, `None` otherwise.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.variant_state.name()
    }

    /// Returns `true` if the variant is the base variant.
    #[must_use]
    pub fn is_base_variant(&self) -> bool {
        self.variant_state.is_base_variant()
    }

    /// Returns `true` if the variant was selected as a fallback.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        self.variant_state.is_fallback()
    }

    /// Returns `true` if the ECU is (assumed) online with a successfully detected
    /// variant.
    #[must_use]
    pub fn is_online_and_detected(&self) -> bool {
        self.connectivity.is_online() && matches!(self.variant_state, VariantState::Detected { .. })
    }

    /// Marks the ECU as unreachable by setting its connectivity to
    /// [`Offline`](Connectivity::Offline).
    ///
    /// An ECU that was online in the current session keeps its variant and is
    /// thus reported as Disconnected. An [`AssumedOnline`](Connectivity::AssumedOnline)
    /// ECU was never confirmed in the current session: its restored variant is
    /// discarded, so it is reported as Offline and detected again once reachable.
    ///
    /// Returns `true` if the variant state was reset and must be published.
    /// [[ dimpl~ecu-state-assumed-online-unreachable, An unreachable assumed online ECU becomes Offline and loses its restored variant, dimpl ]]
    pub fn mark_unreachable(&mut self) -> bool {
        let was_assumed_online = self.connectivity == Connectivity::AssumedOnline;
        self.connectivity = Connectivity::Offline;
        if was_assumed_online {
            self.variant_state = VariantState::NotTested;
            self.variant_index = None;
        }
        was_assumed_online
    }
}

impl Default for EcuState {
    fn default() -> Self {
        Self {
            connectivity: Connectivity::Offline,
            variant_state: VariantState::NotTested,
            variant_index: None,
        }
    }
}

/// Shared ECU runtime state, held by both `EcuManager` and the coordinator actor.
///
/// Cheap to clone (two `Arc` handles). The split into separate locks ensures that
/// variant-identity reads (needed for DB lookups) never deadlock with service-state
/// writes (session/security mutations).
/// `std::sync::RwLock` is used intentionally here rather than a tokio async lock:
/// all critical sections are short-lived (field reads/writes only, no I/O),
/// so blocking is negligible and the sync lock avoids pervasive `.await` at every state access.
#[derive(Debug, Clone)]
pub struct EcuRuntimeState {
    /// ECU identity: connectivity + variant detection result.
    pub ecu_state: std::sync::Arc<std::sync::RwLock<EcuState>>,
    /// Active service states keyed by SID (0x10 = session, 0x27 = security, etc.).
    pub service_states: std::sync::Arc<std::sync::RwLock<HashMap<u8, String>>>,
    /// Authentication state (SID 0x29), tracked separately because it is
    /// independent of session and security access (ISO 14229-1 clause 10.6.4).
    pub authentication: std::sync::Arc<std::sync::RwLock<AuthenticationState>>,
    /// Publishes every write to `ecu_state.variant_state`, so callers can await
    /// variant detection's conclusion instead of polling. `Arc`-wrapped so that
    /// cloning `EcuRuntimeState` shares one channel, like `ecu_state` itself.
    variant_state_tx: std::sync::Arc<tokio::sync::watch::Sender<VariantState>>,
    /// Time of the last reply of the ECU. See [`LastSeen`].
    last_seen: std::sync::Arc<std::sync::Mutex<LastSeen>>,
}

/// Time of the last reply of the ECU.
///
/// The newest write always wins, even if it is older than the previous value:
/// vehicle clocks are often wrong at boot and corrected later, so keeping the
/// maximum would pin a bogus future timestamp forever.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LastSeen {
    /// The timestamp, `None` if the ECU was never contacted.
    at: Option<std::time::SystemTime>,
    /// Set on contact, cleared once the value has been persisted.
    dirty: bool,
}

impl LastSeen {
    /// The timestamp, `None` if the ECU was never contacted.
    #[must_use]
    pub fn at(&self) -> Option<std::time::SystemTime> {
        self.at
    }

    /// `true` if the value has not been persisted yet.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
}

impl EcuRuntimeState {
    /// Create initial state for a newly constructed ECU (not yet variant-detected).
    #[must_use]
    pub fn new() -> Self {
        let (variant_state_tx, _rx) = tokio::sync::watch::channel(VariantState::NotTested);
        Self {
            ecu_state: std::sync::Arc::new(std::sync::RwLock::new(EcuState::default())),
            service_states: std::sync::Arc::new(std::sync::RwLock::new(HashMap::new())),
            authentication: std::sync::Arc::new(std::sync::RwLock::new(
                AuthenticationState::default(),
            )),
            variant_state_tx: std::sync::Arc::new(variant_state_tx),
            last_seen: std::sync::Arc::new(std::sync::Mutex::new(LastSeen::default())),
        }
    }

    /// Records a reply of the ECU now.
    pub fn update_last_seen(&self) {
        let mut last_seen = std_ext::lock_mutex(&self.last_seen);
        last_seen.at = Some(std::time::SystemTime::now());
        last_seen.dirty = true;
    }

    /// Restores a persisted timestamp. The value is not marked dirty, since it
    /// is already persisted.
    pub fn restore_last_seen(&self, at: std::time::SystemTime) {
        let mut last_seen = std_ext::lock_mutex(&self.last_seen);
        last_seen.at = Some(at);
        last_seen.dirty = false;
    }

    /// Returns the time of the last reply of the ECU.
    #[must_use]
    pub fn last_seen(&self) -> Option<std::time::SystemTime> {
        std_ext::lock_mutex(&self.last_seen).at
    }

    /// Snapshots the timestamp and its dirty flag without acknowledging it.
    #[must_use]
    pub fn last_seen_snapshot(&self) -> LastSeen {
        *std_ext::lock_mutex(&self.last_seen)
    }

    /// Acknowledges the saved timestamp. A contact during storage that changed
    /// the timestamp remains dirty.
    ///
    /// Known limitation: a newer contact that stores the exact same
    /// `SystemTime` as `saved` is treated as persisted.
    pub fn mark_last_seen_persisted(&self, saved: LastSeen) {
        let mut last_seen = std_ext::lock_mutex(&self.last_seen);
        if last_seen.at == saved.at {
            last_seen.dirty = false;
        }
    }

    /// Convenience: get an [`EcuState`] snapshot.
    #[must_use]
    pub fn status(&self) -> EcuState {
        std_ext::lock_read(&self.ecu_state).clone()
    }

    /// Subscribes to variant-state changes, seeded with the current value, so a
    /// subscriber arriving after detection concluded observes it immediately.
    #[must_use]
    pub fn variant_state_rx(&self) -> tokio::sync::watch::Receiver<VariantState> {
        self.variant_state_tx.subscribe()
    }

    /// Publishes a new variant-state value to subscribers.
    ///
    /// Always notifies, even when the value is unchanged, so a detection attempt
    /// that settles into the same terminal state still wakes anything blocked on
    /// `changed()`.
    pub fn publish_variant_state(&self, state: VariantState) {
        self.variant_state_tx.send_replace(state);
    }
}

impl Default for EcuRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct Protocol(String);

impl Protocol {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    #[must_use]
    pub fn str(&self) -> &str {
        &self.0
    }
}

impl Default for Protocol {
    fn default() -> Self {
        Self("UDS_Ethernet_DoIP_DOBT".to_owned())
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct ServicePayload {
    pub data: Vec<u8>,
    pub source_address: u16,
    pub target_address: u16,
    pub new_session: Option<String>,
    pub new_security: Option<String>,
}

impl ServicePayload {
    #[must_use]
    pub fn is_positive_response_for_sid(&self, sent_sid: u8) -> bool {
        self.data.first() == Some(&sent_sid.saturating_add(UDS_ID_RESPONSE_BITMASK))
    }

    #[must_use]
    pub fn is_negative_response_for_sid(&self, sent_sid: u8) -> bool {
        self.data.first() == Some(&service_ids::NEGATIVE_RESPONSE)
            && self.data.get(1) == Some(&sent_sid)
    }

    #[must_use]
    pub fn is_response_for_sid(&self, sent_sid: u8) -> bool {
        self.is_negative_response_for_sid(sent_sid) || self.is_positive_response_for_sid(sent_sid)
    }

    /// Returns `true` if this request's SID uses a subfunction byte (byte index 1) with
    /// `suppressPosRspMsgIndicationBit` (SPRMIB) semantics per ISO 14229-1, and that bit
    /// (bit 7) is set. When set, the ECU is not expected to send a positive response, so
    /// callers should not treat the absence of a positive response as an error.
    ///
    /// Only a subset of services actually carry a subfunction byte with SPRMIB semantics
    /// (`DiagnosticSessionControl`, `ECUReset`, `ReadDTCInformation`, `CommunicationControl`,
    /// `SecurityAccess`, `Authentication`, `DynamicallyDefineDataIdentifier`, `RoutineControl`,
    /// `ControlDTCSetting`, `ResponseOnEvent`, `LinkControl`, `TesterPresent`). Other services
    /// either have no subfunction byte at all, or use byte index 1 for something else entirely -
    /// most notably `ReadDataByIdentifier`/`WriteDataByIdentifier`, where byte index 1 is the
    /// *high byte of the 2-byte data identifier* and can legitimately have bit 7 set (e.g. any
    /// DID in the `0xF1xx`-`0xFFxx` range), which must never be misread as SPRMIB.
    #[must_use]
    pub fn is_suppress_positive_response(&self) -> bool {
        let Some(&sid) = self.data.first() else {
            return false;
        };
        let sprmib_capable = matches!(
            sid,
            service_ids::SESSION_CONTROL
                | service_ids::ECU_RESET
                | service_ids::READ_DTC_INFORMATION
                | service_ids::COMMUNICATION_CONTROL
                | service_ids::SECURITY_ACCESS
                | service_ids::AUTHENTICATION
                | service_ids::DYNAMICALLY_DEFINE_DATA_IDENTIFIER
                | service_ids::ROUTINE_CONTROL
                | service_ids::CONTROL_DTC_SETTING
                | service_ids::RESPONSE_ON_EVENT
                | service_ids::LINK_CONTROL
                | service_ids::TESTER_PRESENT
        );
        sprmib_capable && self.data.get(1).is_some_and(|&b| b & 0x80 != 0)
    }

    /// Validates that a positive response echoes back the expected identifier bytes
    /// from the original request, as required by ISO 14229-1.
    ///
    /// Per ISO 14229-1, a positive response "parameter is an echo of [the identifier]
    /// from the request message." Specifically:
    /// - `ReadDataByIdentifier` (0x22): 2-byte `dataIdentifier` echo (Table 189)
    /// - `WriteDataByIdentifier` (0x2E): 2-byte `dataIdentifier` echo (Table 280)
    /// - `InputOutputControlByIdentifier` (0x2F): 2-byte `dataIdentifier` echo (Table 401)
    /// - `RoutineControl` (0x31): 1-byte `routineControlType` (bits 6-0 of `SubFunction`,
    ///   suppress-positive-response bit masked out) + 2-byte `routineIdentifier` (Table 428)
    /// - `Authentication` (0x29): 1-byte `authenticationTask` (bits 6-0 of `SubFunction`,
    ///   suppress-positive-response bit masked out)
    ///
    /// Returns `true` if:
    /// - The service does not require echo validation (no echo bytes defined), or
    /// - The echoed bytes in the response match those in the request.
    ///
    /// Returns `false` if the echoed bytes do not match.
    #[must_use]
    pub fn has_matching_echo_bytes(&self, request_data: &[u8]) -> bool {
        let Some(&sent_sid) = request_data.first() else {
            return true;
        };

        // Only validate positive responses; negative responses are handled separately.
        if !self.is_positive_response_for_sid(sent_sid) {
            return true;
        }

        let echo_len = Self::echo_byte_count(sent_sid);
        if echo_len == 0 {
            return true;
        }

        // Check that we have enough bytes in both request and response.
        // Echo bytes start at index 1 (after SID/response SID byte).
        let Some(request_echo) = request_data.get(1..1usize.saturating_add(echo_len)) else {
            return true; // Request too short to have echo bytes; skip validation.
        };
        let Some(response_echo) = self.data.get(1..1usize.saturating_add(echo_len)) else {
            return false; // Response too short to contain expected echo bytes.
        };

        // For RoutineControl and Authentication, the subfunction byte (index 1 of the
        // request) may have the suppress-positive-response bit (0x80) set; the response
        // never includes this bit. We mask it out for comparison.
        if sent_sid == service_ids::ROUTINE_CONTROL || sent_sid == service_ids::AUTHENTICATION {
            let request_subfn =
                request_echo.first().copied().unwrap_or(0) & crate::DEFAULT_SUBFUNCTION_MASK;
            let response_subfn = response_echo.first().copied().unwrap_or(0);
            if request_subfn != response_subfn {
                return false;
            }
            // Compare remaining bytes (routine identifier) directly.
            return request_echo.get(1..) == response_echo.get(1..);
        }

        request_echo == response_echo
    }

    /// Returns the number of echo bytes (after the response SID) that a positive response
    /// for the given request SID must echo back from the request, per ISO 14229-1.
    ///
    /// The echo byte counts are derived from the positive response message definitions in
    /// ISO 14229-1 (Tables 188, 279, 401, 428). Returns 0 for services where the spec does
    /// not define echoed identifier bytes.
    #[must_use]
    pub const fn echo_byte_count(sent_sid: u8) -> usize {
        match sent_sid {
            // ReadDataByIdentifier, WriteDataByIdentifier,
            // InputOutputControlByIdentifier: 2-byte DID
            service_ids::READ_DATA_BY_IDENTIFIER
            | service_ids::WRITE_DATA_BY_IDENTIFIER
            | service_ids::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER => 2,
            // RoutineControl: 1-byte subfunction + 2-byte RoutineIdentifier
            service_ids::ROUTINE_CONTROL => 3,
            // Authentication: 1-byte authenticationTask (sub-function, Table 75 ff.)
            // TransferData: 1-byte blockSequenceCounter (ISO 14229-1 clause 14.5)
            service_ids::AUTHENTICATION | service_ids::TRANSFER_DATA => 1,
            _ => 0,
        }
    }
}

/// Trait to provide communication parameters for an ECU.
/// It might be the case, that not all functions are needed for
/// every protocol. (I.e. gateway address for CAN).
pub trait EcuAddresses: Send + Sync + 'static {
    #[must_use]
    fn tester_address(&self) -> u16;
    #[must_use]
    fn logical_address(&self) -> u16;
    #[must_use]
    fn logical_gateway_address(&self) -> u16;
    #[must_use]
    fn logical_functional_address(&self) -> u16;
    #[must_use]
    fn ecu_name(&self) -> String;
    #[must_use]
    fn logical_address_eq<T: EcuAddresses>(&self, other: &T) -> bool;

    /// Stable key used to serialize requests that must not overlap on the same
    /// transport target; see [`request_lock_key_for`] for the semantics.
    ///
    /// This default assumes the gateway/logical address pair is genuinely
    /// resolved. Implementations that can carry unresolved fallback addresses
    /// (all ECUs of a CAN-only database share the com-param default) must
    /// override it with [`request_lock_key_for`], their resolved-ness flag
    /// and their CAN IDs, otherwise unrelated ECUs end up serialized behind
    /// one semaphore.
    #[must_use]
    fn request_lock_key(&self) -> String {
        request_lock_key_for(
            true,
            self.logical_gateway_address(),
            self.logical_address(),
            None,
            "",
        )
    }
}

/// Builds the key under which requests to the same transport target are
/// serialized (the per-ECU request semaphore).
///
/// A transport target is shared by every candidate description of the same
/// physical node (a duplicate group), and concurrent requests to one node
/// must never overlap - on CAN they would even corrupt each other's
/// segmented transfers via doubled flow control. In priority order:
///
/// 1. Resolved `DoIP` gateway/logical address pair - the established key;
///    duplicate-group ECUs share their pair on purpose.
/// 2. The CAN arbitration ID pair from the MDD com-params - the target
///    identity for ECUs without `DoIP` addressing (CAN-only databases);
///    candidate models sharing one pair share the key.
/// 3. The unique ECU name - when nothing identifies the target, the shared
///    com-param fallback addresses must NOT collapse unrelated ECUs onto one
///    semaphore.
#[must_use]
pub fn request_lock_key_for(
    addresses_resolved: bool,
    logical_gateway_address: u16,
    logical_address: u16,
    can_ids: Option<crate::CanIds>,
    ecu_name: &str,
) -> String {
    if addresses_resolved {
        format!("logical:0x{logical_gateway_address:04X}@0x{logical_address:04X}")
    } else if let Some(ids) = can_ids {
        format!("can:{:#X}@{:#X}", ids.request.raw(), ids.response.raw())
    } else {
        format!("ecu:{}", ecu_name.to_lowercase())
    }
}

/// Encodes UDS request payloads from structured data.
pub trait PayloadEncoder: Send + Sync + 'static {
    /// Creates a `ServicePayload` and processes transitions based on raw UDS data,
    /// as received from a generic data endpoint.
    ///
    /// Returns the `ServicePayload` with resolved transitions.
    ///
    /// # Errors
    /// Returns `Err` if the payload cannot be matched to any diagnostic service.
    fn check_genericservice(
        &self,
        security_plugin: &DynamicPlugin,
        rawdata: Vec<u8>,
    ) -> impl Future<Output = Result<ServicePayload, DiagServiceError>> + Send;

    /// Converts given `UdsPayloadData` into a UDS request payload for the given `DiagService`.
    ///
    /// When `functional_group_name` is `Some`, the service is looked up in the
    /// named functional group instead of the ECU variant.
    ///
    /// # Errors
    /// Will return `Err` in cases where the `UdsPayloadData` doesn't provide required parameters
    /// for the `DiagService` request or if elements of the `UdsPayloadData` cannot be mapped to
    /// the raw UDS bytestream.
    fn create_uds_payload(
        &self,
        diag_service: &DiagComm,
        security_plugin: &DynamicPlugin,
        data: Option<UdsPayloadData>,
        functional_group_name: Option<&str>,
    ) -> impl Future<Output = Result<ServicePayload, DiagServiceError>> + Send;
}

/// Decodes UDS response payloads into structured data.
pub trait PayloadDecoder: Send + Sync + 'static {
    /// The type of decoded response produced by this decoder.
    type Response: DiagServiceResponse;

    /// Convert a UDS payload given as `u8` slice into a `DiagServiceResponse`.
    ///
    /// When `functional_group_name` is `Some`, the service is looked up in the
    /// named functional group instead of the ECU variant.
    ///
    /// # Errors
    /// Will return `Err` in cases where the payload doesn't match the expected UDS response, or if
    /// elements of the response cannot be correctly mapped from the raw data.
    fn convert_from_uds(
        &self,
        diag_service: &DiagComm,
        payload: &ServicePayload,
        map_to_json: bool,
        functional_group_name: Option<&str>,
    ) -> impl Future<Output = Result<Self::Response, DiagServiceError>> + Send;

    /// Convert a UDS REQUEST payload into a `DiagServiceResponse` using the
    /// REQUEST definition in MDD. This function parses incoming REQUEST payloads
    /// (not responses) for bidirectional UDS-to-SOVD conversion scenarios.
    ///
    /// # Errors
    /// Returns `Err` in the following cases:
    /// - **Service not supported**: The service has no REQUEST definition in the database
    ///   (returns `RequestNotSupported`). This indicates the MDD database doesn't define
    ///   how to parse request payloads for this service.
    /// - **Invalid database**: Required parameter metadata (short names) is missing from
    ///   the database structure (returns `InvalidDatabase`). This is a database integrity issue.
    /// - **Data mapping errors**: Individual parameters cannot be decoded from the raw UDS bytes
    ///   due to type mismatches, invalid values, or insufficient payload length
    ///   (returns `DataError`).
    ///   These errors are collected and included in the response structure for debugging.
    fn convert_request_from_uds(
        &self,
        diag_service: &DiagComm,
        payload: &ServicePayload,
        map_to_json: bool,
    ) -> impl Future<Output = Result<Self::Response, DiagServiceError>> + Send;

    /// Convert a response to service 0x14 according to
    /// ISO-14229-1 12.2.3 and 12.2.4
    /// # Errors
    /// - `DiagServiceError::UnexpectedResponse` if the SID for the positive response doesn't
    ///   match 0x54
    /// - `DiagServiceError::BadPayload` if the SID is missing
    fn convert_service_14_response(
        diag_comm: DiagComm,
        response: ServicePayload,
    ) -> Result<Self::Response, DiagServiceError>
    where
        Self: Sized;
}

/// Manages ECU session and security state, and state machine transitions.
pub trait EcuStateManager: Send + Sync + 'static {
    /// Sets the service state for a given service identifier.
    ///
    /// # Parameters
    /// * `sid` - The service identifier (SID) as a byte value
    /// * `value` - The state value to associate with this service
    ///   (e.g., session name, security level)
    fn set_service_state(&self, sid: u8, value: String) -> impl Future<Output = ()> + Send;

    /// Retrieves the current service state for a given service identifier.
    ///
    /// # Returns
    /// * `Some(String)` - The stored state value if it exists
    /// * `None` - If no state has been set for this service identifier
    fn get_service_state(&self, sid: u8) -> impl Future<Output = Option<String>> + Send;

    /// Retrieves the name of the current ECU session, i.e. 'extended', 'programming' or
    /// 'default'.
    /// # Errors
    /// Will return `DiagServiceError` if the session cannot be found in the database
    /// or no session is currently set or no variant is loaded.
    fn session(&self) -> impl Future<Output = Result<String, DiagServiceError>> + Send;

    /// Retrieves the name of the default ECU session.
    /// # Errors
    /// Will return `DiagServiceError` if no default session is found in the database.
    fn default_session(&self) -> Result<String, DiagServiceError>;

    /// Retrieves the name of the current ECU security level, i.e. `level_42`.
    /// # Errors
    /// Will return `DiagServiceError` if the security access cannot be found in the database
    /// or no security access is currently set or no variant is loaded.
    fn security_access(&self) -> impl Future<Output = Result<String, DiagServiceError>> + Send;

    /// Lookup the transition between the active session and the requested one.
    /// # Errors
    /// * `DiagServiceError::AccessDenied` if no transition exists
    /// * `DiagServiceError::NotFound` on various lookup errors.
    fn lookup_session_change(
        &self,
        session: &str,
    ) -> impl Future<Output = Result<DiagComm, DiagServiceError>> + Send;

    /// Set default states for diagnostic services if not already set.
    /// This prevents overriding the actual session/security state during re-detection.
    /// # Errors
    /// Will return `DiagServiceError` if the default states cannot be resolved from the database.
    fn set_default_states(&self) -> impl Future<Output = Result<(), DiagServiceError>> + Send;

    /// Returns the tracked authentication state (SID 0x29).
    fn authentication_state(&self) -> AuthenticationState;

    /// Replaces the tracked authentication state (SID 0x29).
    fn set_authentication_state(&self, state: AuthenticationState);
}

/// Validates security access and service preconditions.
pub trait EcuSecurity: Send + Sync + 'static {
    /// Lookup the transition from the current security state to the given one.
    /// As switching to a new security state might need authentication.
    /// * `RequestSeed(DiagComm)`: A seed needs to be requested via the provided diag comm.
    /// * `SendKey((Id, DiagComm))`: Send the key calculated by the previously requested seed.
    ///
    /// # Errors
    /// * `DiagServiceError::AccessDenied` if no transition exists
    /// * `DiagServiceError::NotFound` on various lookup errors.
    fn lookup_security_access_change(
        &self,
        level: &str,
        has_key: bool,
    ) -> impl Future<Output = Result<SecurityAccess, DiagServiceError>> + Send;

    /// Retrieves the name and fixed byte size of the `SendKey` DATA parameter.
    /// # Errors
    /// Will return `DiagServiceError` if the service or DATA parameter cannot be found.
    fn get_send_key_parameter_info(
        &self,
        diag_service: &DiagComm,
    ) -> impl Future<Output = Result<SendKeyParameterInfo, DiagServiceError>> + Send;

    /// Returns the fixed byte length of the raw positive response data for a `RequestSeed` service.
    ///
    /// Returns `Ok(None)` when the response definition does not provide a fixed length.
    /// # Errors
    /// Returns `DiagServiceError` if the response definition cannot be read.
    fn get_request_seed_response_data_size(
        &self,
        diag_service: &DiagComm,
    ) -> impl Future<Output = Result<Option<usize>, DiagServiceError>> + Send;

    /// Retrieves the name of the default ECU security level.
    /// # Errors
    /// Will return `DiagServiceError` if no default security level is found in the database.
    fn default_security_access(&self) -> Result<String, DiagServiceError>;

    /// Check whether the given service is allowed for the current ECU state and security plugin.
    /// # Errors
    /// Returns `DiagServiceError` if the service is not allowed.
    fn is_service_allowed(
        &self,
        service: &DiagComm,
        security_plugin: &DynamicPlugin,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send;

    /// Authorizes a fully resolved UDS request immediately before transmission.
    ///
    /// Unlike [`Self::is_service_allowed`], which validates the MDD service definition,
    /// this runs at the transport boundary on the final request bytes. The default
    /// implementation allows every request.
    ///
    /// # Errors
    /// Returns [`DiagServiceError::RequestNotAllowed`] when the request must not be sent.
    fn validate_request_send(
        &self,
        _security_plugin: &DynamicPlugin,
        _context: &crate::request_authorization::UdsRequestSendContext<'_>,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(Ok(()))
    }

    /// Looks up the Authentication (SID 0x29) service of the current variant whose
    /// request contains the given sub-function as coded constant.
    /// # Errors
    /// * `DiagServiceError::NotFound` if no such service exists.
    fn lookup_authentication_service(
        &self,
        sub_function: AuthenticationSubFunction,
    ) -> Result<DiagComm, DiagServiceError>;

    /// Extracts the `authenticationReturnParameter` from a raw positive response of the
    /// Authentication service for `sub_function`. `raw_response` is the payload as returned
    /// by `DiagServiceResponse::get_raw`, which starts at the first DATA parameter. The parameter is located via the positive response
    /// of the service in the diagnostic description: it is the first value parameter
    /// following the response SID and sub-function.
    /// Returns `None` if the description defines no such parameter.
    /// # Errors
    /// Returns `DiagServiceError` if the service cannot be found or the value
    /// cannot be decoded from the payload.
    fn authentication_return_value(
        &self,
        sub_function: AuthenticationSubFunction,
        raw_response: &[u8],
    ) -> Result<Option<u64>, DiagServiceError>;
}

/// Provides component metadata: data identifiers, routines, configurations, and jobs.
pub trait ComponentInfos: Send + Sync + 'static {
    /// Retrieve all `read` services for the current ECU variant.
    fn get_components_data_info(&self, security_plugin: &DynamicPlugin) -> Vec<ComponentDataInfo>;

    /// Retrieve all `read` services for a specific functional group's diag layer.
    /// # Errors
    /// Will return `Err` if the functional group cannot be found.
    fn get_functional_group_data_info(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
    ) -> Result<Vec<ComponentDataInfo>, DiagServiceError>;

    /// Retrieve all configuration type services for the current ECU variant.
    /// # Errors
    /// Returns `DiagServiceError` if the lookup failed.
    fn get_components_configurations_info(
        &self,
        security_plugin: &DynamicPlugin,
    ) -> Result<Vec<ComponentConfigurationsInfo>, DiagServiceError>;

    /// Retrieve all `RoutineControl` (SID 0x31) operations for the current ECU variant,
    /// with flags indicating available subfunctions (Stop/RequestResults).
    fn get_components_operations_info(
        &self,
        security_plugin: &DynamicPlugin,
    ) -> Vec<ComponentOperationsInfo>;

    /// Check which `RoutineControl` subfunctions (Stop 0x02, `RequestResults` 0x03) are defined
    /// for the given routine service name.
    ///
    /// Returns `Ok(RoutineSubfunctions)` if the Start (0x01) service exists.
    /// `has_stop` and `has_request_results` indicate whether those subfunctions are also defined.
    ///
    /// # Errors
    /// Returns `Err(DiagServiceError::NotFound)` if the Start service for the given name is not
    /// found in the ECU description.
    fn get_routine_subfunctions(
        &self,
        service_name: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<RoutineSubfunctions, DiagServiceError>;

    /// Returns the operation [`DiagComm`] for the `InputOutputControlByIdentifier` (SID 0x2F)
    /// service resolving to `service_name` on the current ECU variant, following the same
    /// naming-convention affix resolution as `get_routine_subfunctions` (falling back to an
    /// exact short-name match).
    ///
    /// Used to resolve an operation-id to its underlying UDS service type independently of
    /// [`ComponentInfos::get_routine_subfunctions`], so IO Control operations are identified
    /// directly rather than inferred from the absence of a `RoutineControl` service.
    ///
    /// # Errors
    /// Returns `Err(DiagServiceError::NotFound)` if no matching IO Control service is defined.
    fn get_io_control_service(
        &self,
        service_name: &str,
        security_plugin: &DynamicPlugin,
    ) -> Result<DiagComm, DiagServiceError>;

    /// Retrieve all `RoutineControl` (SID 0x31) operations for a specific functional group,
    /// with flags indicating available subfunctions (Stop/RequestResults).
    /// # Errors
    /// Returns `DiagServiceError` if the functional group cannot be found.
    fn get_functional_group_operations_info(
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
    fn get_functional_group_routine_subfunctions(
        &self,
        security_plugin: &DynamicPlugin,
        functional_group_name: &str,
        service_name: &str,
    ) -> Result<RoutineSubfunctions, DiagServiceError>;

    /// Retrieve all 'single ecu' jobs for the current ECU variant.
    fn get_components_single_ecu_jobs_info(&self) -> Vec<ComponentDataInfo>;

    /// Get parameter metadata for a specific service, including constant values for PHYS-CONST and
    /// CODED-CONST parameters.
    /// # Errors
    /// Will return `Err` if the service cannot be found or parameter metadata cannot be extracted.
    fn get_request_parameter_metadata(
        &self,
        service_name: &str,
    ) -> Result<Vec<ServiceParameterMetadata>, DiagServiceError>;

    /// Get parameter metadata for the POS-RESPONSE of a service.
    /// # Errors
    /// Will return `Err` if the service cannot be found or metadata cannot be extracted.
    fn get_response_parameter_metadata(
        &self,
        service_name: &str,
    ) -> Result<Vec<ResponseParameterInfo>, DiagServiceError>;

    /// Get MUX case information for services using multiplexed responses.
    /// # Errors
    /// Will return `Err` if MUX case information cannot be retrieved.
    fn get_mux_cases_for_service(
        &self,
        service_name: &str,
    ) -> Result<Vec<MuxCaseInfo>, DiagServiceError>;

    /// Returns the list of functional group short names for the configured protocol.
    #[must_use]
    fn functional_groups(&self) -> Vec<String>;
}

/// Provides DTC (Diagnostic Trouble Code) service lookup.
pub trait Dtc: Send + Sync + 'static {
    /// Lookup DTC services for the given service types in the current ECU variant.
    /// # Errors
    /// Returns `DiagServiceError` if the lookup failed.
    fn lookup_dtc_services(
        &self,
        service_types: &[DtcReadInformationFunction],
    ) -> Result<HashMap<DtcReadInformationFunction, DtcLookup>, DiagServiceError>;
}

/// Provides variant detection and ECU variant identity.
#[async_trait]
pub trait VariantDetection: Send + Sync + 'static {
    /// Returns the current ECU status (connectivity + variant state).
    #[must_use]
    fn ecu_status(&self) -> EcuState;

    /// Runs variant detection against the provided service responses.
    /// # Errors
    /// Returns `DiagServiceError` if no matching variant is found and fallback is disabled.
    async fn detect_variant<T: DiagServiceResponse + Sized>(
        &mut self,
        service_responses: HashMap<String, T>,
    ) -> Result<(), DiagServiceError>;

    /// Returns the map of service requests used for variant detection.
    #[must_use]
    fn get_variant_detection_requests(&self) -> &HashMap<String, DiagComm>;

    /// Mark this ECU as duplicate. Sets the variant state to [`VariantState::Duplicate`] and
    /// unloads the database. Database will be reloaded before next variant detection.
    async fn mark_as_duplicate(&mut self);

    /// Mark this ECU as having no variant detected. Sets the variant state to
    /// [`VariantState::NotDetected`] and unloads the database.
    async fn mark_as_no_variant_detected(&mut self);

    /// Select the base variant without evaluating detection patterns and mark
    /// the ECU online. Used for ECUs that define no variant detection services
    /// once an online probe got a response.
    /// # Errors
    /// Returns `DiagServiceError` if the database has no base variant.
    async fn set_base_variant_online(&mut self) -> Result<(), DiagServiceError>;
}

/// Outcome of [`EcuConnectivityHandler::on_gateway_connected`].
///
/// Both lists use the ECU names exactly as the caller passed them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayConnectReport {
    /// ECUs this call took from `Offline` to `Online` (the ones to revert).
    pub brought_online: Vec<String>,
    /// ECUs that need a variant detection after this connect.
    pub needs_detection: Vec<String>,
}

/// Callback interface of the transports: connectivity changes for ECUs behind a
/// `DoIP` gateway, and replies of ECUs that the transport does not pass on.
///
/// Implementations match ECU names case-insensitively, so a transport may pass
/// a name in any casing, e.g. the one of the database.
#[async_trait]
pub trait EcuConnectivityHandler: Send + Sync + 'static {
    /// Called when a `DoIP` gateway connection is established or re-established.
    ///
    /// Notifies for all ECUs behind (and including) the gateway.
    ///
    /// Only changes the connectivity state; it does not request a variant
    /// detection itself. Requesting detection for
    /// [`GatewayConnectReport::needs_detection`] is the job of the caller.
    /// Both lists of the report use the names exactly as passed in
    /// `ecu_names`.
    async fn on_gateway_connected(&self, ecu_names: &[String]) -> GatewayConnectReport;

    /// Called when a `DoIP` gateway connection is lost.
    ///
    /// Notifies for all ECUs behind (and including) the gateway.
    async fn on_gateway_disconnected(&self, ecu_names: &[String]);

    /// Called when the transport receives a UDS frame of the ECU that it does
    /// not pass on as the answer to a request, e.g. a frame with another SID
    /// or a tester present NRC. The frame still counts as a reply of the ECU.
    ///
    /// Called from the transport's receive path; implementations must return
    /// promptly and must not wait on requests to the ECU.
    async fn on_ecu_replied(&self, ecu_name: &str);
}

/// Resolves `DiagComm` handles from the database by various search criteria.
pub trait DiagCommLookup: Send + Sync + 'static {
    /// Looks up a single ECU job by name for the current ECU variant.
    /// # Errors
    /// Will return `Err` if the job cannot be found in the database.
    fn lookup_single_ecu_job(&self, job_name: &str) -> Result<single_ecu::Job, DiagServiceError>;

    /// Lookup a service by a given function class name and service id.
    /// # Errors
    /// Will return `Err` if the lookup failed.
    fn lookup_service_through_func_class(
        &self,
        func_class_name: &str,
        service_id: u8,
    ) -> Result<DiagComm, DiagServiceError>;

    /// Lookup services by matching a service request prefix.
    ///
    /// Finds diagnostic services where the request parameters match a sequence of bytes.
    /// This is useful for finding services based on their complete service identifier,
    /// including service ID, subfunction, and additional coded constant parameters.
    /// Partial parameters won't match and the prefix must be aligned to parameter boundaries.
    ///
    /// # Errors
    /// Returns `DiagServiceError::NotFound` if no services match the given request prefix,
    /// or `DiagServiceError::InvalidParameter` if the `service_bytes` slice is empty.
    fn lookup_diagcomms_by_request_prefix(
        &self,
        service_bytes: &[u8],
    ) -> Result<Vec<DiagComm>, DiagServiceError>;

    /// Lookup a service by its service id and name.
    ///
    /// When `functional_group_name` is `Some`, the search is scoped to the
    /// given functional group (and its parent refs) instead of the ECU variant.
    /// # Errors
    /// Will return `Err` if the lookup failed.
    fn lookup_service_by_sid_and_name(
        &self,
        service_id: u8,
        name: &str,
        functional_group_name: Option<&str>,
    ) -> Result<DiagComm, DiagServiceError>;
}

pub trait EcuManager:
    PayloadEncoder
    + PayloadDecoder
    + EcuStateManager
    + EcuSecurity
    + ComponentInfos
    + Dtc
    + VariantDetection
    + DiagCommLookup
    + DoipComParams
    + UdsComParams
    + EcuAddresses
    + EcuSchemas
    + Send
    + Sync
    + 'static
{
    /// Convenience alias for the response type provided by [`PayloadDecoder`].
    type Response: DiagServiceResponse;

    /// This indicates whether the `EcuManager` is representing an ECU or
    /// a functional description only.
    #[must_use]
    fn is_physical_ecu(&self) -> bool;

    #[must_use]
    fn protocol(&self) -> &Protocol;

    #[must_use]
    fn is_loaded(&self) -> bool;

    /// This allows to (re)load a database after unloading it during runtime, which could happen
    /// if initially the ECU wasn't responding but later another request
    /// for reprobing the ECU happens.
    ///
    /// # Errors
    /// Will return `Err` if during runtime the ECU file has been removed or changed
    /// in a way that the error causes mentioned in `Self::new` occur.
    fn load(&mut self) -> Result<(), DiagServiceError>;

    /// Communication parameters for the ECU.
    /// # Errors
    /// Will return `DiagServiceError` if the communication
    /// parameters cannot be found in the database.
    fn comparams(&self) -> Result<ComplexComParamValue, DiagServiceError>;

    fn sdgs(
        &self,
        service: Option<&DiagComm>,
    ) -> impl Future<Output = Result<Vec<SdSdg>, DiagServiceError>> + Send;

    /// Set the list of ECU names that share the same logical address.
    fn set_duplicating_ecu_names(&mut self, duplicate_ecus: HashSet<String>);

    /// Get the list of ECU names that share the same logical address.
    #[must_use]
    fn duplicating_ecu_names(&self) -> Option<&HashSet<String>>;

    /// Retrieve the revision of the ECU variant if available, otherwise return 0.0.0.
    fn revision(&self) -> String;

    /// Returns a clone of the shared runtime state.
    ///
    /// Cheap (two `Arc` clones). Used by the coordinator actor to share access to
    /// the same underlying locks for connectivity/variant and service states.
    #[must_use]
    fn runtime_state(&self) -> EcuRuntimeState;
}

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum EcuManagerType {
    Ecu,
    FunctionalDescription,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_ids;

    fn make_payload(data: Vec<u8>) -> ServicePayload {
        ServicePayload {
            data,
            source_address: 0x1000,
            target_address: 0x0001,
            new_session: None,
            new_security: None,
        }
    }

    // echo_byte_count

    #[test]
    fn echo_byte_count_read_data_by_identifier() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::READ_DATA_BY_IDENTIFIER),
            2
        );
    }

    #[test]
    fn echo_byte_count_write_data_by_identifier() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::WRITE_DATA_BY_IDENTIFIER),
            2
        );
    }

    #[test]
    fn echo_byte_count_io_control_by_identifier() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER),
            2
        );
    }

    #[test]
    fn echo_byte_count_routine_control() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::ROUTINE_CONTROL),
            3
        );
    }

    #[test]
    fn echo_byte_count_authentication() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::AUTHENTICATION),
            1
        );
    }

    #[test]
    fn authentication_matching_sub_function_returns_true() {
        let request = vec![0x29, 0x07, 0x00];
        let response = make_payload(vec![0x69, 0x07, 0x12]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn authentication_mismatched_sub_function_returns_false() {
        // deAuthenticate request answered with a verifyProofOfOwnershipBidirectional response
        let request = vec![0x29, 0x00];
        let response = make_payload(vec![0x69, 0x07, 0x12]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn authentication_suppress_bit_is_masked() {
        let request = vec![0x29, 0x88];
        let response = make_payload(vec![0x69, 0x08, 0x02]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn transfer_data_matching_block_sequence_counter_returns_true() {
        let request = vec![0x36, 0x05, 0xAA, 0xBB];
        let response = make_payload(vec![0x76, 0x05]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn transfer_data_mismatched_block_sequence_counter_returns_false() {
        // late answer to the previous block
        let request = vec![0x36, 0x05, 0xAA, 0xBB];
        let response = make_payload(vec![0x76, 0x04]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn transfer_data_missing_block_sequence_counter_returns_false() {
        let request = vec![0x36, 0x05, 0xAA];
        let response = make_payload(vec![0x76]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn transfer_data_negative_response_is_not_echo_checked() {
        let request = vec![0x36, 0x05, 0xAA];
        let response = make_payload(vec![0x7F, 0x36, 0x71]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn echo_byte_count_other_services_returns_zero() {
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::SESSION_CONTROL),
            0
        );
        assert_eq!(ServicePayload::echo_byte_count(service_ids::ECU_RESET), 0);
        assert_eq!(
            ServicePayload::echo_byte_count(service_ids::TESTER_PRESENT),
            0
        );
    }

    // has_matching_echo_bytes: ReadDataByIdentifier

    #[test]
    fn rdbi_matching_did_returns_true() {
        // Request: ReadDataByIdentifier DID 0xF190
        let request = vec![0x22, 0xF1, 0x90];
        // Response: positive (0x62) with matching DID
        let response = make_payload(vec![0x62, 0xF1, 0x90, 0x01, 0x02, 0x03]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn rdbi_mismatched_did_returns_false() {
        // Request: ReadDataByIdentifier DID 0xF190
        let request = vec![0x22, 0xF1, 0x90];
        // Response: positive (0x62) with WRONG DID (0xF200 instead of 0xF190)
        let response = make_payload(vec![0x62, 0xF2, 0x00, 0x01, 0x02, 0x03]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn rdbi_mismatched_did_single_byte_difference_returns_false() {
        // Request: ReadDataByIdentifier DID 0xF190
        let request = vec![0x22, 0xF1, 0x90];
        // Response: DID 0xF191 (off by one)
        let response = make_payload(vec![0x62, 0xF1, 0x91, 0xAA]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn rdbi_response_too_short_for_echo_returns_false() {
        // Request: ReadDataByIdentifier DID 0xF190
        let request = vec![0x22, 0xF1, 0x90];
        // Response: only has SID + 1 byte (missing second DID byte)
        let response = make_payload(vec![0x62, 0xF1]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    // has_matching_echo_bytes: negative response passthrough

    #[test]
    fn negative_response_always_returns_true() {
        // Negative responses are validated by is_negative_response_for_sid, not echo bytes.
        let request = vec![0x22, 0xF1, 0x90];
        // Negative response: 0x7F, original SID, NRC
        let response = make_payload(vec![0x7F, 0x22, 0x31]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    // has_matching_echo_bytes: services without echo validation

    #[test]
    fn session_control_no_echo_validation() {
        let request = vec![0x10, 0x03]; // DiagnosticSessionControl - extendedSession
        // Response has different subfunction - but no echo validation for this SID
        let response = make_payload(vec![0x50, 0x01, 0x00, 0x19]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    // has_matching_echo_bytes: RoutineControl

    #[test]
    fn routine_control_matching_returns_true() {
        // Request: RoutineControl Start (0x01) + RoutineID 0x1001
        let request = vec![0x31, 0x01, 0x10, 0x01];
        // Response: positive (0x71) with matching subfunction and RoutineID
        let response = make_payload(vec![0x71, 0x01, 0x10, 0x01, 0xAA]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn routine_control_suppress_positive_response_bit_masked() {
        // Request: RoutineControl Start with suppressPosRsp (0x81) + RoutineID 0x1001
        let request = vec![0x31, 0x81, 0x10, 0x01];
        // Response: positive (0x71) with subfunction 0x01 (bit 7 cleared)
        let response = make_payload(vec![0x71, 0x01, 0x10, 0x01]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn routine_control_wrong_routine_id_returns_false() {
        // Request: RoutineControl Start + RoutineID 0x1001
        let request = vec![0x31, 0x01, 0x10, 0x01];
        // Response: correct subfunction but wrong RoutineID (0x2002)
        let response = make_payload(vec![0x71, 0x01, 0x20, 0x02]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn routine_control_wrong_subfunction_returns_false() {
        // Request: RoutineControl Start (0x01) + RoutineID 0x1001
        let request = vec![0x31, 0x01, 0x10, 0x01];
        // Response: subfunction 0x02 (Stop) with correct RoutineID
        let response = make_payload(vec![0x71, 0x02, 0x10, 0x01]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    // has_matching_echo_bytes: edge cases

    #[test]
    fn empty_request_data_returns_true() {
        let response = make_payload(vec![0x62, 0xF1, 0x90, 0x01]);
        assert!(response.has_matching_echo_bytes(&[]));
    }

    #[test]
    fn request_too_short_for_echo_returns_true() {
        // Request has SID but no DID bytes (malformed, but we don't fail)
        let request = vec![0x22];
        let response = make_payload(vec![0x62, 0xF1, 0x90, 0x01]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    // has_matching_echo_bytes: WriteDataByIdentifier

    #[test]
    fn wdbi_matching_did_returns_true() {
        // Request: WriteDataByIdentifier DID 0xF190 + data
        let request = vec![0x2E, 0xF1, 0x90, 0xAA, 0xBB];
        // Response: positive (0x6E) with matching DID
        let response = make_payload(vec![0x6E, 0xF1, 0x90]);
        assert!(response.has_matching_echo_bytes(&request));
    }

    #[test]
    fn wdbi_mismatched_did_returns_false() {
        // Request: WriteDataByIdentifier DID 0xF190
        let request = vec![0x2E, 0xF1, 0x90, 0xAA];
        // Response: positive with wrong DID
        let response = make_payload(vec![0x6E, 0xF2, 0x00]);
        assert!(!response.has_matching_echo_bytes(&request));
    }

    // is_suppress_positive_response

    #[test]
    fn rdbi_with_did_high_byte_f1_is_not_suppress_positive_response() {
        // Regression test: ReadDataByIdentifier's byte index 1 is the high byte of the
        // 2-byte DID, not a subfunction byte. DID 0xF100 ("Identification") has bit 7 set
        // in its high byte and must NOT be misread as suppressPosRspMsgIndicationBit.
        let request = make_payload(vec![service_ids::READ_DATA_BY_IDENTIFIER, 0xF1, 0x00]);
        assert!(!request.is_suppress_positive_response());
    }

    #[test]
    fn wdbi_with_did_high_byte_set_is_not_suppress_positive_response() {
        let request = make_payload(vec![
            service_ids::WRITE_DATA_BY_IDENTIFIER,
            0xF1,
            0x90,
            0xAA,
        ]);
        assert!(!request.is_suppress_positive_response());
    }

    #[test]
    fn session_control_with_sprmib_bit_set_is_suppress_positive_response() {
        // DiagnosticSessionControl subfunction 0x03 with SPRMIB (bit 7) set.
        let request = make_payload(vec![service_ids::SESSION_CONTROL, 0x83]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn session_control_without_sprmib_bit_is_not_suppress_positive_response() {
        let request = make_payload(vec![service_ids::SESSION_CONTROL, 0x03]);
        assert!(!request.is_suppress_positive_response());
    }

    #[test]
    fn ecu_reset_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::ECU_RESET, 0x81]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn communication_control_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::COMMUNICATION_CONTROL, 0x83, 0x01]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn tester_present_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::TESTER_PRESENT, 0x80]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn control_dtc_setting_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::CONTROL_DTC_SETTING, 0x81]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn link_control_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::LINK_CONTROL, 0x83]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn routine_control_with_high_bit_set_is_suppress_positive_response() {
        // RoutineControl (0x31) does carry SPRMIB semantics per ISO 14229-1: bits 6-0 of
        // the subfunction byte are the routineControlType, and bit 7 is SPRMIB.
        let request = make_payload(vec![service_ids::ROUTINE_CONTROL, 0x81, 0xF1, 0x90]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn routine_control_without_high_bit_is_not_suppress_positive_response() {
        let request = make_payload(vec![service_ids::ROUTINE_CONTROL, 0x01, 0xF1, 0x90]);
        assert!(!request.is_suppress_positive_response());
    }

    #[test]
    fn read_dtc_information_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::READ_DTC_INFORMATION, 0x82]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn security_access_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::SECURITY_ACCESS, 0x81]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn dynamically_define_data_identifier_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::DYNAMICALLY_DEFINE_DATA_IDENTIFIER, 0x81]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn response_on_event_with_sprmib_bit_set_is_suppress_positive_response() {
        let request = make_payload(vec![service_ids::RESPONSE_ON_EVENT, 0x80]);
        assert!(request.is_suppress_positive_response());
    }

    #[test]
    fn empty_payload_is_not_suppress_positive_response() {
        let request = make_payload(vec![]);
        assert!(!request.is_suppress_positive_response());
    }

    // request_lock_key_for: the per-ECU request-serialization key

    #[test]
    fn resolved_addresses_share_the_key_per_target() {
        // Duplicate-group ECUs share their resolved address pair on purpose:
        // both names map onto the same key, serializing requests to the
        // shared physical node.
        let a = request_lock_key_for(true, 0x1000, 0x0712, None, "R0_13_453");
        let b = request_lock_key_for(true, 0x1000, 0x0712, None, "R_MID453");
        assert_eq!(a, b);
        assert_eq!(a, "logical:0x1000@0x0712");
        // Distinct resolved addresses keep distinct keys.
        assert_ne!(a, request_lock_key_for(true, 0x1000, 0x0713, None, "OTHER"));
        // Resolved DoIP addressing outranks CAN IDs: the established key
        // stays stable when an MDD carries both.
        assert_eq!(
            request_lock_key_for(
                true,
                0x1000,
                0x0712,
                Some(crate::CanIds::try_from_raw(0x712, 0x732).expect("valid pair")),
                "R0_13_453"
            ),
            a
        );
    }

    #[test]
    fn can_ids_share_the_key_per_node() {
        // CAN-only duplicate group: R0_13_453 and R_MID453 both derive
        // 0x712/0x732 from their MDDs - one physical radio, two candidate
        // descriptions. They must share the key so their requests serialize.
        let a = request_lock_key_for(
            false,
            0,
            0,
            Some(crate::CanIds::try_from_raw(0x712, 0x732).expect("valid pair")),
            "R0_13_453",
        );
        let b = request_lock_key_for(
            false,
            0,
            0,
            Some(crate::CanIds::try_from_raw(0x712, 0x732).expect("valid pair")),
            "R_MID453",
        );
        assert_eq!(a, b);
        assert_eq!(a, "can:0x712@0x732");
        // Distinct nodes keep distinct keys.
        assert_ne!(
            a,
            request_lock_key_for(
                false,
                0,
                0,
                Some(crate::CanIds::try_from_raw(0x79B, 0x7BB).expect("valid pair")),
                "BMS453"
            )
        );
    }

    #[test]
    fn unresolved_addresses_without_can_ids_key_by_name() {
        // Neither resolved DoIP addressing nor CAN IDs: the shared com-param
        // fallback addresses must not collapse unrelated ECUs onto one
        // semaphore, so the unique name is the key.
        let a = request_lock_key_for(false, 0, 0, None, "BMS453");
        let b = request_lock_key_for(false, 0, 0, None, "BIC453");
        assert_ne!(a, b);
        assert_eq!(a, "ecu:bms453");
        // Case-insensitive: the ECU map is lowercase-keyed, config casing may
        // differ.
        assert_eq!(
            request_lock_key_for(false, 0, 0, None, "Bms453"),
            request_lock_key_for(false, 0, 0, None, "BMS453")
        );
        // The three key namespaces can never collide.
        assert_ne!(
            request_lock_key_for(false, 0x1000, 0x0712, None, "ecu1"),
            request_lock_key_for(true, 0x1000, 0x0712, None, "ecu1")
        );
        assert_ne!(
            request_lock_key_for(
                false,
                0,
                0,
                Some(crate::CanIds::try_from_raw(0x1000, 0x0712).expect("valid pair")),
                "ecu1"
            ),
            request_lock_key_for(true, 0x1000, 0x0712, None, "ecu1")
        );
    }
}

#[cfg(test)]
mod last_seen_tests {
    use std::time::{Duration, SystemTime};

    use super::EcuRuntimeState;

    /// [[ test~ecu-last-seen, `last_seen` keeps the newest write and tracks persistence, test ]]
    #[test]
    fn last_seen_newest_write_wins_and_tracks_dirty() {
        let state = EcuRuntimeState::new();
        assert_eq!(state.last_seen(), None);
        assert!(!state.last_seen_snapshot().is_dirty());

        // A restored value is already persisted.
        let future = SystemTime::now()
            .checked_add(Duration::from_secs(3600))
            .unwrap();
        state.restore_last_seen(future);
        assert_eq!(state.last_seen(), Some(future));
        assert!(!state.last_seen_snapshot().is_dirty());

        // A contact after a clock correction replaces the (future) value.
        state.update_last_seen();
        let touched = state.last_seen().unwrap();
        assert!(touched < future);
        let saved = state.last_seen_snapshot();
        assert_eq!(saved.at(), Some(touched));
        assert!(saved.is_dirty());
        state.mark_last_seen_persisted(saved);
        assert!(!state.last_seen_snapshot().is_dirty());

        // A newer contact with a different timestamp is not acknowledged by the older save.
        {
            let mut last_seen = state.last_seen.lock().unwrap();
            last_seen.at = Some(touched + Duration::from_secs(1));
            last_seen.dirty = true;
        }
        state.mark_last_seen_persisted(saved);
        assert!(
            state.last_seen_snapshot().is_dirty(),
            "a newer contact is not acknowledged"
        );
        state.mark_last_seen_persisted(state.last_seen_snapshot());
        assert!(!state.last_seen_snapshot().is_dirty());
    }
}

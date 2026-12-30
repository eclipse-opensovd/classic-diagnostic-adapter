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

use std::{sync::Arc, time::Duration};

use cda_database::datatypes;
use cda_interfaces::{
    Connectivity, DiagServiceError, EcuManagerType, EcuRuntimeState, EcuStateManager, HashMap,
    HashMapExtensions, HashSet, PayloadDecoder, Protocol, VariantState,
    datatypes::{
        AddressingMode, ComParamConfig, ComParamPrecedence, ComParamValue, ComParams,
        ComplexComParamValue, DatabaseNamingConvention, DiagnosticServiceAffixPosition,
        RetryPolicy, SdSdg, TesterPresentSendType,
    },
    dlt_ctx,
    mdd_chunks::EmbeddedFileAccess,
    topology::PersistedVariant,
    util::std_ext,
};
use cda_plugin_security::SecurityPlugin;

use super::service_lookup::DbCache;
use crate::diag_kernel::{
    into_db_protocol,
    variant_detection::{self, VariantDetection},
};

// Helper struct to extract variant data without lifetime dependencies
// Necessary to de-couple set_variant lifetimes and prevent borrow issues,
// we would have when using Variant<'_> from database.
// Not using EcuVariant instead because contains additional fields we're looking up in
// set_variant
pub(crate) struct VariantData {
    name: String,
    is_base_variant: bool,
    is_fallback: bool,
}

impl VariantData {
    pub(crate) fn from_variant_and_fallback(v: &datatypes::Variant<'_>, is_fallback: bool) -> Self {
        Self {
            name: (*v)
                .diag_layer()
                .and_then(|d| d.short_name())
                .unwrap_or_default()
                .to_owned(),
            is_base_variant: v.is_base_variant(),
            is_fallback,
        }
    }
}

/// Configuration options passed to [`EcuManager::new`].
///
/// Grouping these together keeps the constructor signature manageable and
/// makes call sites self-documenting.
#[derive(Copy, Clone)]
pub struct EcuManagerConfig {
    /// Whether this ECU represents a physical ECU (`Ecu`) or a functional
    /// group description (`FunctionalDescription`).
    pub type_: EcuManagerType,
    /// When `true`, variant detection failures fall back to the base variant
    /// instead of returning an error.
    pub fallback_to_base_variant: bool,
    /// When `true`, requests containing parameters not defined in the service
    /// are rejected with a `BadPayload` error (400 Bad Request).
    pub strict_parameter_validation: bool,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Struct holds multiple independent boolean config flags"
)]
pub struct EcuManager<S: SecurityPlugin> {
    pub(in crate::diag_kernel) diag_database: datatypes::DiagnosticDatabase,
    pub(in crate::diag_kernel) db_cache: DbCache,
    pub(in crate::diag_kernel) ecu_name: String,
    pub(in crate::diag_kernel) description_type: EcuManagerType,
    pub(in crate::diag_kernel) database_naming_convention: DatabaseNamingConvention,
    pub(in crate::diag_kernel) tester_address: u16,
    pub(in crate::diag_kernel) logical_address: u16,
    pub(in crate::diag_kernel) logical_gateway_address: u16,
    pub(in crate::diag_kernel) logical_functional_address: u16,
    /// See [`Self::doip_addresses_resolved`] for the semantics.
    pub(in crate::diag_kernel) doip_addresses_resolved: bool,
    /// CAN arbitration ID pair from the MDD com-params (or config override),
    /// when present; see [`Self::resolve_can_id`] for the resolution order.
    /// `None` when the ECU has no CAN addressing (e.g. a pure `DoIP` ECU);
    /// when `Some`, both IDs are present and range-validated.
    pub(in crate::diag_kernel) can_ids: Option<cda_interfaces::CanIds>,
    pub(in crate::diag_kernel) can_functional_id: Option<cda_interfaces::CanId>,
    pub(in crate::diag_kernel) kline_addressing: Option<cda_interfaces::KLineAddressing>,
    /// ISO-TP flow control values from the MDD com-params `CP_BlockSize` and
    /// `CP_STmin` (or config override); see [`Self::resolve_can_flow_control`].
    pub(in crate::diag_kernel) can_flow_control: cda_interfaces::CanFlowControl,

    pub(in crate::diag_kernel) nack_number_of_retries: HashMap<u8, u32>,
    pub(in crate::diag_kernel) diagnostic_ack_timeout: Duration,
    pub(in crate::diag_kernel) retry_period: Duration,
    pub(in crate::diag_kernel) routing_activation_timeout: Duration,
    pub(in crate::diag_kernel) repeat_request_count_transmission: u32,
    pub(in crate::diag_kernel) connection_timeout: Duration,
    pub(in crate::diag_kernel) connection_retry_delay: Duration,
    pub(in crate::diag_kernel) connection_retry_attempts: u32,

    pub(in crate::diag_kernel) variant_detection: variant_detection::VariantDetection,
    pub(in crate::diag_kernel) fallback_to_base_variant: bool,
    pub(in crate::diag_kernel) strict_parameter_validation: bool,
    pub(in crate::diag_kernel) duplicating_ecu_names: Option<HashSet<String>>,
    /// Filters of the configured `/components` additional fields; see [`super::additional_fields`].
    pub(in crate::diag_kernel) additional_field_filters:
        super::additional_fields::AdditionalFieldFilters,
    /// Matched additional fields for the currently detected variant, shared across tasks.
    pub(in crate::diag_kernel) additional_fields_cache:
        std::sync::Mutex<Option<super::additional_fields::AdditionalFieldsCache>>,

    pub(in crate::diag_kernel) protocol: Protocol,
    // functional group: protocol prefixed or postfixed
    pub(in crate::diag_kernel) fg_protocol_position: DiagnosticServiceAffixPosition,

    /// Shared runtime state.
    /// Also held by the coordinator actor for external event-driven mutations.
    pub(in crate::diag_kernel) runtime_state: EcuRuntimeState,

    pub(in crate::diag_kernel) tester_present_retry_policy: bool,
    pub(in crate::diag_kernel) tester_present_addr_mode: AddressingMode,
    pub(in crate::diag_kernel) tester_present_response_expected: bool,
    pub(in crate::diag_kernel) tester_present_send_type: TesterPresentSendType,
    pub(in crate::diag_kernel) tester_present_message: Vec<u8>,
    pub(in crate::diag_kernel) tester_present_exp_pos_resp: Vec<u8>,
    pub(in crate::diag_kernel) tester_present_exp_neg_resp: Vec<u8>,
    pub(in crate::diag_kernel) tester_present_time: Duration,
    pub(in crate::diag_kernel) repeat_req_count_app: u32,
    pub(in crate::diag_kernel) rc_21_retry_policy: RetryPolicy,
    pub(in crate::diag_kernel) rc_21_completion_timeout: Duration,
    pub(in crate::diag_kernel) rc_21_repeat_request_time: Duration,
    pub(in crate::diag_kernel) rc_78_retry_policy: RetryPolicy,
    pub(in crate::diag_kernel) rc_78_completion_timeout: Duration,
    pub(in crate::diag_kernel) rc_78_timeout: Duration,
    pub(in crate::diag_kernel) rc_94_retry_policy: RetryPolicy,
    pub(in crate::diag_kernel) rc_94_completion_timeout: Duration,
    pub(in crate::diag_kernel) rc_94_repeat_request_time: Duration,
    pub(in crate::diag_kernel) timeout_default: Duration,
    pub(in crate::diag_kernel) embedded_files: Arc<cda_database::EmbeddedFileStore>,

    security_plugin_phantom: std::marker::PhantomData<S>,
}

impl<S: SecurityPlugin> cda_interfaces::EcuAddresses for EcuManager<S> {
    fn tester_address(&self) -> u16 {
        self.tester_address
    }

    fn logical_address(&self) -> u16 {
        self.logical_address
    }

    fn logical_gateway_address(&self) -> u16 {
        self.logical_gateway_address
    }

    fn logical_functional_address(&self) -> u16 {
        self.logical_functional_address
    }

    fn ecu_name(&self) -> String {
        self.ecu_name.clone()
    }

    fn logical_address_eq<T: cda_interfaces::EcuAddresses>(&self, other: &T) -> bool {
        self.logical_address == other.logical_address()
            && self.logical_gateway_address() == other.logical_gateway_address()
    }

    fn request_lock_key(&self) -> String {
        // CAN-only MDDs carry no DoIP addressing: their ECUs all share the
        // com-param fallback addresses, which must not collapse them onto one
        // request semaphore. Observed on a real vehicle where every ECU
        // resolved to 0x0000@0x0000 and all requests serialized globally.
        // The CAN ID pair is the target identity there - shared by the
        // candidate descriptions of one physical node (duplicate group).
        cda_interfaces::request_lock_key_for(
            self.doip_addresses_resolved,
            self.logical_gateway_address,
            self.logical_address,
            self.can_ids,
            &self.ecu_name,
        )
    }
}

/// CAN addressing extracted from the MDD com-params (`CP_CanPhysReqId` /
/// `CP_CanRespUSDTId` / `CP_CanFuncReqId`, preferring the per-ECU
/// `CP_UniqueRespIdTable` entries), implementing #415.
/// `None` when neither the database nor the config provides a value; the CAN
/// gateway then relies on the explicit `[[can.ecu_mappings]]` config block,
/// which always takes precedence over these values anyway.
impl<S: SecurityPlugin> cda_interfaces::CanComParamProvider for EcuManager<S> {
    fn can_ids(&self) -> Option<cda_interfaces::CanIds> {
        self.can_ids
    }

    fn can_functional_id(&self) -> Option<cda_interfaces::CanId> {
        self.can_functional_id
    }

    fn can_flow_control(&self) -> cda_interfaces::CanFlowControl {
        self.can_flow_control
    }
}

/// K-Line addressing from the com-params `CP_PhysReqTargetAddr`,
/// `CP_FuncReqTargetAddr` and `CP_TesterSourceAddress` of the selected protocol.
impl<S: SecurityPlugin> cda_interfaces::KLineComParamProvider for EcuManager<S> {
    fn kline_addressing(&self) -> Option<cda_interfaces::KLineAddressing> {
        self.kline_addressing
    }
}

impl<S: SecurityPlugin> cda_interfaces::EcuManager for EcuManager<S> {
    type Response = <Self as PayloadDecoder>::Response;
    fn is_physical_ecu(&self) -> bool {
        self.description_type == EcuManagerType::Ecu
    }

    fn protocol(&self) -> &Protocol {
        &self.protocol
    }

    fn is_loaded(&self) -> bool {
        self.diag_database.is_loaded()
    }

    /// This allows to (re)load a database after unloading it during runtime, which could happen
    /// if initially the ECU wasn't responding but later another request
    /// for reprobing the ECU happens.
    ///
    /// # Errors
    /// Will return `Err` if during runtime the ECU file has been removed or changed
    /// in a way that the error causes mentioned in `Self::new` occur.
    fn load(&mut self) -> Result<(), DiagServiceError> {
        self.diag_database.load()
    }

    #[tracing::instrument(skip(self),
        fields(
            ecu_name = self.ecu_name,
            dlt_context = dlt_ctx!("CORE"),
        )
    )]
    fn comparams(&self) -> Result<ComplexComParamValue, DiagServiceError> {
        Ok(self
            .get_diag_layers_from_variant_and_parent_refs()
            .into_iter()
            .filter_map(|dl| dl.com_param_refs())
            .flat_map(|cp_ref_vec| cp_ref_vec.iter())
            .filter(|cp_ref| {
                cp_ref.protocol().is_some_and(|p| {
                    p.diag_layer().is_some_and(|dl| {
                        dl.short_name()
                            .is_some_and(|name| name.eq_ignore_ascii_case(self.protocol.str()))
                    })
                })
            })
            .filter_map(|cp_ref| datatypes::resolve_comparam(&cp_ref).ok())
            // Layers are ordered from most to least specific, so the first value
            // found for a comparam must not be overwritten by a parent layer.
            .fold(ComplexComParamValue::new(), |mut acc, (name, value)| {
                acc.entry(name).or_insert(value);
                acc
            }))
    }

    #[tracing::instrument(level = "trace", skip_all,
        fields(
            dlt_context = dlt_ctx!("CORE"),
        )
    )]
    async fn sdgs(
        &self,
        service: Option<&cda_interfaces::DiagComm>,
    ) -> Result<Vec<SdSdg>, DiagServiceError> {
        fn map_sd_sdg(sd_or_sdg: &datatypes::SdOrSdg) -> Option<SdSdg> {
            if let Some(sd) = (*sd_or_sdg).sd_or_sdg_as_sd() {
                Some(SdSdg::Sd {
                    value: sd.value().map(ToOwned::to_owned),
                    si: sd.si().map(ToOwned::to_owned),
                    ti: sd.ti().map(ToOwned::to_owned),
                })
            } else if let Some(sdg) = (*sd_or_sdg).sd_or_sdg_as_sdg() {
                Some(SdSdg::Sdg {
                    caption: sdg.caption_sn().map(ToOwned::to_owned),
                    si: sdg.si().map(ToOwned::to_owned),
                    sdgs: sdg
                        .sds()
                        .map(|sds| {
                            sds.iter()
                                .map(datatypes::SdOrSdg)
                                .filter_map(|sd_or_sdg| map_sd_sdg(&sd_or_sdg))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            } else {
                tracing::warn!("SDOrSDG has no value");
                None
            }
        }

        let sdgs = if let Some(service) = service {
            self.lookup_diag_service(service, None, None)
                .await?
                .diag_comm()
                .and_then(|sdg| sdg.sdgs())
                .map(datatypes::Sdgs)
        } else {
            self.get_diag_layers_from_variant_and_parent_refs()
                .into_iter()
                .find_map(|dl| dl.sdgs())
                .or_else(|| {
                    self.diag_database
                        .base_variant()
                        .ok()
                        .and_then(|v| v.diag_layer())
                        .and_then(|dl| dl.sdgs())
                })
                .map(datatypes::Sdgs)
        }
        .ok_or_else(|| DiagServiceError::InvalidDatabase("No SDG found in DB".to_owned()))?;

        let mapped = sdgs
            .sdgs()
            .map(|sdgs| {
                sdgs.iter()
                    .map(|sdg| SdSdg::Sdg {
                        caption: sdg.caption_sn().map(ToOwned::to_owned),
                        si: sdg.si().map(ToOwned::to_owned),
                        sdgs: sdg
                            .sds()
                            .map(|sds| {
                                sds.iter()
                                    .filter_map(|sd_or_sdg| map_sd_sdg(&sd_or_sdg.into()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Ok(mapped)
    }

    fn set_duplicating_ecu_names(&mut self, duplicate_ecus: HashSet<String>) {
        self.duplicating_ecu_names = Some(duplicate_ecus);
    }

    fn duplicating_ecu_names(&self) -> Option<&HashSet<String>> {
        self.duplicating_ecu_names.as_ref()
    }

    fn revision(&self) -> String {
        #[allow(
            clippy::redundant_closure_for_method_calls,
            reason = "Cannot remove closure: underlying flatbuf type is not exported from the \
                      database crate"
        )]
        self.diag_database
            .ecu_data()
            .ok()
            .and_then(|s| s.revision())
            .map_or_else(|| "0.0.0".to_owned(), ToOwned::to_owned)
    }

    fn runtime_state(&self) -> EcuRuntimeState {
        self.runtime_state.clone()
    }
}

impl<S: SecurityPlugin> EmbeddedFileAccess for EcuManager<S> {
    type Files = cda_database::EmbeddedFileStore;

    fn embedded_files(&self) -> Arc<Self::Files> {
        Arc::clone(&self.embedded_files)
    }
}

/// Reads a CAN arbitration ID sub-parameter out of a resolved
/// unique-response-ID table. Values appear as decimal or `0x`-prefixed hex
/// strings depending on the authoring tool; unparseable values are treated
/// as absent (with a warning) so the scalar com-param fallback still runs.
fn can_id_from_table(entries: &ComplexComParamValue, param_name: &str) -> Option<u32> {
    let ComParamValue::Simple(simple) = entries.get(param_name)? else {
        return None;
    };
    match cda_interfaces::util::parse_u32_maybe_hex(simple.value.trim()) {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::warn!(
                param_name,
                value = %simple.value,
                error = %e,
                "Unparseable CAN ID in unique-response-ID table, treating as absent"
            );
            None
        }
    }
}

/// Narrows a K-Line address com-param to its byte; out-of-range values are
/// treated as absent (with a warning) so one bad value cannot fail the ECU
/// load.
fn kline_address_byte(value: Option<u32>, param_name: &str) -> Option<u8> {
    value.and_then(|raw| {
        u8::try_from(raw)
            .inspect_err(|_| {
                tracing::warn!(
                    param_name,
                    value = raw,
                    "K-Line address com-param does not fit in one byte, treating as absent"
                );
            })
            .ok()
    })
}

/// A `DoIP` logical address plus the provenance duplicate detection needs.
struct DoipLogicalAddress {
    /// The address value to use.
    address: u16,
    /// `true` when the database lookup failed and `address` is merely the
    /// com-param default, not an address actually assigned to this ECU.
    /// CAN-only MDDs carry no `DoIP` addressing, so all their ECUs share the
    /// default value - which must not be mistaken for an address collision.
    is_comparam_default: bool,
}

impl<S: SecurityPlugin> EcuManager<S> {
    /// Whether gateway and ECU logical address come from the database (or an
    /// explicit config override) rather than the com-param default fallback.
    ///
    /// ECUs whose MDDs carry no `DoIP` addressing (e.g. CAN-only databases) all
    /// share the fallback values; address-based logic such as duplicate
    /// detection must not treat that as a real address collision.
    pub fn doip_addresses_resolved(&self) -> bool {
        self.doip_addresses_resolved
    }

    /// Looks up the unique-response-ID table (`CP_UniqueRespIdTable` by
    /// default) that carries the per-ECU CAN addressing as sub-parameters.
    /// `None` when the database has no such table for the protocol (the
    /// scalar com-param fallback in [`Self::resolve_can_id`] still applies).
    ///
    /// A multi-row table collapses to one entry per sub-parameter name here
    /// (per-ECU MDDs carry a single row; shared multi-ECU descriptions are
    /// out of scope).
    fn resolve_can_id_table(
        database: &datatypes::DiagnosticDatabase,
        data_protocol: Option<&datatypes::Protocol<'_>>,
        com_params: &ComParams,
    ) -> Option<ComplexComParamValue> {
        match datatypes::lookup(
            database,
            data_protocol.map(|v| &**v),
            &com_params.can.unique_resp_id_table_name,
        ) {
            Ok(ComParamValue::Complex(entries)) => Some(entries),
            Ok(ComParamValue::Simple(_)) => {
                tracing::warn!(
                    table = %com_params.can.unique_resp_id_table_name,
                    "Unique-response-ID table is a simple com-param, expected a complex table; \
                     ignoring it for CAN addressing"
                );
                None
            }
            // Most commonly NotFound (no CAN addressing in this database).
            Err(_) => None,
        }
    }

    /// Resolves one CAN arbitration ID with the precedence
    /// config override (`precedence = "Config"`) > unique-response-ID-table
    /// sub-parameter > top-level scalar com-param > `None`.
    fn resolve_can_id(
        database: &datatypes::DiagnosticDatabase,
        data_protocol: Option<&datatypes::Protocol<'_>>,
        table: Option<&ComplexComParamValue>,
        config: &ComParamConfig<Option<u32>>,
    ) -> Option<u32> {
        if config.precedence == ComParamPrecedence::Config {
            tracing::debug!(
                param_name = %config.name,
                "Using config value (precedence = Config), DB lookup skipped"
            );
            return config.value;
        }

        if let Some(id) = table.and_then(|entries| can_id_from_table(entries, &config.name)) {
            return Some(id);
        }

        // Top-level scalar com-param; a missing entry falls back to the
        // config value (`None` by default) inside find_com_param.
        Self::resolve_optional_com_param(database, data_protocol, config)
    }

    /// Resolves one optional scalar com-param: config override
    /// (`precedence = "Config"`) > database com-param > config value. A value
    /// that cannot be read is treated as absent, so it cannot fail the ECU load.
    fn resolve_optional_com_param(
        database: &datatypes::DiagnosticDatabase,
        data_protocol: Option<&datatypes::Protocol<'_>>,
        config: &ComParamConfig<Option<u32>>,
    ) -> Option<u32> {
        database
            .find_com_param(data_protocol, config)
            .unwrap_or_else(|e| {
                tracing::warn!(
                    param_name = %config.name,
                    error = %e,
                    "Failed to read com-param, treating as absent"
                );
                None
            })
    }

    /// Resolves the ISO-TP flow control values from `CP_BlockSize` and
    /// `CP_STmin`: config override (`precedence = "Config"`) > database
    /// com-param > config value. A value that cannot be read falls back to the
    /// configured value; a block size that does not fit one byte is capped at
    /// 255, which still paces the ECU.
    ///
    /// # Errors
    /// `ParameterConversionError` if `STmin` is above
    /// [`CanFlowControl::MAX_ST_MIN_MICROS`](cda_interfaces::CanFlowControl::MAX_ST_MIN_MICROS):
    /// ISO 15765-2 cannot encode it, and any encodable value would let the ECU
    /// send faster than the configured minimum, so the ECU is not loaded.
    ///
    /// [[ dimpl~can-isotp-flow-control-resolution, ISO-TP flow control is resolved per ECU from the com-params, dimpl ]]
    fn resolve_can_flow_control(
        database: &datatypes::DiagnosticDatabase,
        data_protocol: Option<&datatypes::Protocol<'_>>,
        com_params: &ComParams,
    ) -> Result<cda_interfaces::CanFlowControl, DiagServiceError> {
        let can = &com_params.can;
        let block_size = database
            .find_com_param(data_protocol, &can.block_size)
            .unwrap_or_else(|e| {
                tracing::warn!(
                    param_name = %can.block_size.name,
                    error = %e,
                    "Failed to read com-param, using the configured value"
                );
                can.block_size.value
            });
        // A block size that does not fit is capped at the largest one, which
        // still paces the ECU; 0 would mean no limit, the opposite of what a
        // configured block size asks for.
        let block_size = u8::try_from(block_size).unwrap_or_else(|_| {
            tracing::warn!(
                param_name = %can.block_size.name,
                value = block_size,
                "Block size does not fit in one byte, using 255"
            );
            u8::MAX
        });
        let st_min = database
            .find_com_param(data_protocol, &can.st_min)
            .unwrap_or_else(|e| {
                tracing::warn!(
                    param_name = %can.st_min.name,
                    error = %e,
                    "Failed to read com-param, using the configured value"
                );
                can.st_min.value
            });
        let st_min =
            cda_interfaces::CanFlowControl::st_min_from_micros(st_min.0).ok_or_else(|| {
                DiagServiceError::ParameterConversionError(format!(
                    "{} of {} us is above the largest encodable STmin of {} us",
                    can.st_min.name,
                    st_min.0,
                    cda_interfaces::CanFlowControl::MAX_ST_MIN_MICROS
                ))
            })?;
        Ok(cda_interfaces::CanFlowControl { block_size, st_min })
    }

    /// Resolve a logical address, keeping track of whether it was actually
    /// resolved (config override or database hit) as opposed to falling back
    /// to the com-param default.
    fn resolve_logical_address(
        database: &datatypes::DiagnosticDatabase,
        data_protocol: Option<&datatypes::Protocol<'_>>,
        config: &ComParamConfig<u16>,
        addr_type: &datatypes::LogicalAddressType,
    ) -> DoipLogicalAddress {
        if config.precedence == ComParamPrecedence::Config {
            tracing::debug!(
                param_name = %config.name,
                "Using config value (precedence = Config), DB lookup skipped"
            );
            return DoipLogicalAddress {
                address: config.value,
                is_comparam_default: false,
            };
        }

        match database.find_logical_address(addr_type, database, data_protocol.map(|v| &**v)) {
            Ok(address) => DoipLogicalAddress {
                address,
                is_comparam_default: false,
            },
            Err(e) => {
                #[allow(
                    clippy::redundant_closure_for_method_calls,
                    reason = "Cannot remove closure: underlying flatbuf type is not exported from \
                              the database crate"
                )]
                let ecu = database
                    .ecu_data()
                    .ok()
                    .and_then(|data| data.ecu_name())
                    .unwrap_or_default();
                let address = format!("{:#06x}", config.value);
                // Without a gateway or ECU address the ECU is likely not reachable over
                // DoIP, while a missing functional address only affects functional requests.
                if matches!(addr_type, datatypes::LogicalAddressType::Functional(_)) {
                    tracing::debug!(
                        ecu,
                        param_name = %config.name,
                        %address,
                        "Functional address not in database, using the configured value"
                    );
                } else {
                    tracing::warn!(
                        ecu,
                        param_name = %config.name,
                        %address,
                        error = %e,
                        "Logical address not in database, using the configured value"
                    );
                }
                DoipLogicalAddress {
                    address: config.value,
                    is_comparam_default: true,
                }
            }
        }
    }

    /// Load diagnostic database for given path
    ///
    /// The created `DiagServiceManager` stores the loaded database as well as some
    /// frequently used values like the tester/logical addresses and required information
    /// for variant detection.
    ///
    /// `com_params` are used to extract settings from the database.
    /// Each com param is using `ComParamSetting<T>` which has two fields:
    /// * `name`: The name of the com param, used to look up the value in the database.
    /// * `default`: The default value of the com param, used if
    ///     * `name` is not found in the database.
    ///     * the value could not be converted to the expected type.
    ///
    /// # Errors
    ///
    /// Will return `Err` if the ECU database cannot be loaded correctly due to different reasons,
    /// like the format being incompatible or required information missing from the database.
    #[tracing::instrument(skip_all,
        fields(
            dlt_context = dlt_ctx!("CORE"),
        )
    )]
    pub fn new(
        database: datatypes::DiagnosticDatabase,
        protocol: Protocol,
        com_params: &ComParams,
        database_naming_convention: DatabaseNamingConvention,
        config: EcuManagerConfig,
        func_description_config: &cda_interfaces::FunctionalDescriptionConfig,
        embedded_files: Arc<cda_database::EmbeddedFileStore>,
    ) -> Result<Self, DiagServiceError> {
        match config.type_ {
            EcuManagerType::Ecu => Self::new_ecu_description(
                database,
                protocol,
                com_params,
                database_naming_convention,
                config,
                func_description_config,
                embedded_files,
            ),
            EcuManagerType::FunctionalDescription => Self::new_functional_description(
                database,
                protocol,
                com_params,
                database_naming_convention,
                config,
                func_description_config,
                embedded_files,
            ),
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keeping the function together makes structural sense"
    )]
    fn new_ecu_description(
        database: datatypes::DiagnosticDatabase,
        protocol: Protocol,
        com_params: &ComParams,
        database_naming_convention: DatabaseNamingConvention,
        config: EcuManagerConfig,
        func_description_config: &cda_interfaces::FunctionalDescriptionConfig,
        embedded_files: Arc<cda_database::EmbeddedFileStore>,
    ) -> Result<Self, DiagServiceError> {
        let variant_detection =
            variant_detection::prepare_variant_detection(&database, &database_naming_convention)?;

        // Resolve the database protocol. When ignore_protocol is enabled and
        // the database contains zero protocol definitions, skip protocol-based
        // lookups entirely and fall back to config/default values for all
        // com-params.
        let data_protocol: Option<datatypes::Protocol<'_>> = {
            let protocols = database.protocols()?;
            if protocols.is_empty() && database.config().ignore_protocol {
                tracing::info!(
                    "No protocols in database with ignore_protocol enabled; all com-params will \
                     use config/default values"
                );
                None
            } else {
                Some(into_db_protocol(&database, &protocol)?)
            }
        };
        // Get reference to Protocol wrapper; Deref will convert to inner type where needed
        let data_protocol_ref = data_protocol.as_ref();

        let logical_gateway_address = Self::resolve_logical_address(
            &database,
            data_protocol_ref,
            &com_params.doip.logical_gateway_address,
            &datatypes::LogicalAddressType::Gateway(
                com_params.doip.logical_gateway_address.name.clone(),
            ),
        );

        let logical_ecu_address = Self::resolve_logical_address(
            &database,
            data_protocol_ref,
            &com_params.doip.logical_ecu_address,
            &datatypes::LogicalAddressType::Ecu(
                com_params.doip.logical_response_id_table_name.clone(),
                com_params.doip.logical_ecu_address.name.clone(),
            ),
        );

        let logical_functional_address = Self::resolve_logical_address(
            &database,
            data_protocol_ref,
            &com_params.doip.logical_functional_address,
            &datatypes::LogicalAddressType::Functional(
                com_params.doip.logical_functional_address.name.clone(),
            ),
        );

        let nack_number_of_retries = database
            .find_com_param(data_protocol_ref, &com_params.doip.nack_number_of_retries)?
            .iter()
            .map(datatypes::map_nack_number_of_retries)
            .collect::<Result<HashMap<u8, u32>, DiagServiceError>>()?;

        // Per-ECU CAN addressing lives in the unique-response-ID table (one
        // row per ECU description); resolve it once and let all three ID
        // lookups read from it before falling back to scalar com-params.
        let can_id_table = Self::resolve_can_id_table(&database, data_protocol_ref, com_params);
        let can_request_id = Self::resolve_can_id(
            &database,
            data_protocol_ref,
            can_id_table.as_ref(),
            &com_params.can.physical_request_id,
        );
        let can_response_id = Self::resolve_can_id(
            &database,
            data_protocol_ref,
            can_id_table.as_ref(),
            &com_params.can.physical_response_id,
        );
        // Out-of-range IDs are treated as absent (with a warning) so one
        // bad value cannot fail the ECU load; [[can.ecu_mappings]] overrides.
        let can_ids = can_request_id
            .zip(can_response_id)
            .and_then(|(request, response)| {
                cda_interfaces::CanIds::try_from_raw(request, response)
                    .inspect_err(|e| {
                        tracing::warn!(
                            error = %e,
                            "Invalid CAN addressing in MDD com-params, treating as absent"
                        );
                    })
                    .ok()
            });
        let can_functional_id = Self::resolve_can_id(
            &database,
            data_protocol_ref,
            can_id_table.as_ref(),
            &com_params.can.functional_id,
        )
        .and_then(|id| {
            cda_interfaces::CanId::try_from(id)
                .inspect_err(|e| {
                    tracing::warn!(
                        error = %e,
                        "Invalid functional CAN ID in MDD com-params, treating as absent"
                    );
                })
                .ok()
        });

        let can_flow_control =
            Self::resolve_can_flow_control(&database, data_protocol_ref, com_params)?;

        let kline = &com_params.kline;
        let kline_address = |config: &ComParamConfig<Option<u32>>| {
            kline_address_byte(
                Self::resolve_optional_com_param(&database, data_protocol_ref, config),
                &config.name,
            )
        };
        let kline_addressing = kline_address(&kline.physical_target_address)
            .zip(kline_address(&kline.tester_source_address))
            .map(|(target, tester)| cda_interfaces::KLineAddressing {
                target,
                functional: kline_address(&kline.functional_target_address),
                tester,
            });

        let ecu_name = database
            .ecu_data()?
            .ecu_name()
            .map(ToOwned::to_owned)
            .ok_or_else(|| DiagServiceError::InvalidDatabase("ECU name not found".to_owned()))?;

        Ok(Self {
            db_cache: DbCache::default(),
            ecu_name,
            description_type: config.type_,
            database_naming_convention,
            tester_address: database
                .find_com_param(data_protocol_ref, &com_params.doip.logical_tester_address)?,
            logical_address: logical_ecu_address.address,
            logical_gateway_address: logical_gateway_address.address,
            logical_functional_address: logical_functional_address.address,
            doip_addresses_resolved: !logical_gateway_address.is_comparam_default
                && !logical_ecu_address.is_comparam_default,
            can_ids,
            can_functional_id,
            kline_addressing,
            can_flow_control,
            nack_number_of_retries,
            diagnostic_ack_timeout: database
                .find_com_param(data_protocol_ref, &com_params.doip.diagnostic_ack_timeout)?,
            retry_period: database
                .find_com_param(data_protocol_ref, &com_params.doip.retry_period)?,
            routing_activation_timeout: database.find_com_param(
                data_protocol_ref,
                &com_params.doip.routing_activation_timeout,
            )?,
            repeat_request_count_transmission: database.find_com_param(
                data_protocol_ref,
                &com_params.doip.repeat_request_count_transmission,
            )?,
            connection_timeout: database
                .find_com_param(data_protocol_ref, &com_params.doip.connection_timeout)?,
            connection_retry_delay: database
                .find_com_param(data_protocol_ref, &com_params.doip.connection_retry_delay)?,
            connection_retry_attempts: database.find_com_param(
                data_protocol_ref,
                &com_params.doip.connection_retry_attempts,
            )?,
            variant_detection,
            fallback_to_base_variant: config.fallback_to_base_variant,
            strict_parameter_validation: config.strict_parameter_validation,
            duplicating_ecu_names: None,
            additional_field_filters: std::sync::Arc::new(HashMap::new()),
            additional_fields_cache: std::sync::Mutex::new(None),
            protocol,
            fg_protocol_position: func_description_config.protocol_position.clone(),
            runtime_state: EcuRuntimeState::new(),
            tester_present_retry_policy: database
                .find_com_param(
                    data_protocol_ref,
                    &com_params.uds.tester_present_retry_policy,
                )?
                .into(),
            tester_present_addr_mode: database
                .find_com_param(data_protocol_ref, &com_params.uds.tester_present_addr_mode)?,
            tester_present_response_expected: database
                .find_com_param(
                    data_protocol_ref,
                    &com_params.uds.tester_present_response_expected,
                )?
                .into(),
            tester_present_send_type: database
                .find_com_param(data_protocol_ref, &com_params.uds.tester_present_send_type)?,
            tester_present_message: database
                .find_com_param(data_protocol_ref, &com_params.uds.tester_present_message)?,
            tester_present_exp_pos_resp: database.find_com_param(
                data_protocol_ref,
                &com_params.uds.tester_present_exp_pos_resp,
            )?,
            tester_present_exp_neg_resp: database.find_com_param(
                data_protocol_ref,
                &com_params.uds.tester_present_exp_neg_resp,
            )?,
            tester_present_time: database
                .find_com_param(data_protocol_ref, &com_params.uds.tester_present_time)?,
            repeat_req_count_app: database
                .find_com_param(data_protocol_ref, &com_params.uds.repeat_req_count_app)?,
            rc_21_retry_policy: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_21_retry_policy)?,
            rc_21_completion_timeout: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_21_completion_timeout)?,
            rc_21_repeat_request_time: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_21_repeat_request_time)?,
            rc_78_retry_policy: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_78_retry_policy)?,
            rc_78_completion_timeout: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_78_completion_timeout)?,
            rc_78_timeout: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_78_timeout)?,
            rc_94_retry_policy: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_94_retry_policy)?,
            rc_94_completion_timeout: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_94_completion_timeout)?,
            rc_94_repeat_request_time: database
                .find_com_param(data_protocol_ref, &com_params.uds.rc_94_repeat_request_time)?,
            timeout_default: database
                .find_com_param(data_protocol_ref, &com_params.uds.timeout_default)?,
            embedded_files,
            security_plugin_phantom: std::marker::PhantomData::<S>,
            diag_database: database, // note: initialize this field last as it moves database
        })
    }

    fn new_functional_description(
        database: datatypes::DiagnosticDatabase,
        protocol: Protocol,
        com_params: &ComParams,
        database_naming_convention: DatabaseNamingConvention,
        config: EcuManagerConfig,
        func_description_config: &cda_interfaces::FunctionalDescriptionConfig,
        embedded_files: Arc<cda_database::EmbeddedFileStore>,
    ) -> Result<Self, DiagServiceError> {
        // Functional group description: use defaults for all com params
        let logical_ecu_address = com_params.doip.logical_ecu_address.value;
        let nack_number_of_retries = com_params
            .doip
            .nack_number_of_retries
            .value
            .iter()
            .map(datatypes::map_nack_number_of_retries)
            .collect::<Result<HashMap<u8, u32>, DiagServiceError>>()?;

        let ecu_name = database
            .ecu_data()?
            .ecu_name()
            .map(ToOwned::to_owned)
            .ok_or_else(|| DiagServiceError::InvalidDatabase("ECU name not found".to_owned()))?;

        Ok(Self {
            diag_database: database,
            db_cache: DbCache::default(),
            ecu_name,
            description_type: config.type_,
            database_naming_convention,
            tester_address: com_params.doip.logical_tester_address.value,
            logical_address: logical_ecu_address,
            logical_gateway_address: com_params.doip.logical_gateway_address.value,
            logical_functional_address: com_params.doip.logical_functional_address.value,
            // Functional descriptions use the com-param defaults verbatim.
            doip_addresses_resolved: false,
            // Functional descriptions are not physical CAN nodes.
            can_ids: None,
            can_functional_id: com_params
                .can
                .functional_id
                .value
                .and_then(|id| cda_interfaces::CanId::try_from(id).ok()),
            // Functional descriptions are not physical K-Line nodes.
            kline_addressing: None,
            // Functional descriptions receive no physical CAN responses.
            can_flow_control: cda_interfaces::CanFlowControl::default(),
            nack_number_of_retries,
            diagnostic_ack_timeout: com_params.doip.diagnostic_ack_timeout.value,
            retry_period: com_params.doip.retry_period.value,
            routing_activation_timeout: com_params.doip.routing_activation_timeout.value,
            repeat_request_count_transmission: com_params
                .doip
                .repeat_request_count_transmission
                .value,
            connection_timeout: com_params.doip.connection_timeout.value,
            connection_retry_delay: com_params.doip.connection_retry_delay.value,
            connection_retry_attempts: com_params.doip.connection_retry_attempts.value,
            variant_detection: VariantDetection {
                diag_service_requests: HashMap::new(),
            },
            fallback_to_base_variant: config.fallback_to_base_variant,
            strict_parameter_validation: config.strict_parameter_validation,
            duplicating_ecu_names: None,
            additional_field_filters: std::sync::Arc::new(HashMap::new()),
            additional_fields_cache: std::sync::Mutex::new(None),
            protocol,
            fg_protocol_position: func_description_config.protocol_position.clone(),
            runtime_state: EcuRuntimeState::new(),
            tester_present_retry_policy: com_params
                .uds
                .tester_present_retry_policy
                .value
                .clone()
                .into(),
            tester_present_addr_mode: com_params.uds.tester_present_addr_mode.value.clone(),
            tester_present_response_expected: com_params
                .uds
                .tester_present_response_expected
                .value
                .clone()
                .into(),
            tester_present_send_type: com_params.uds.tester_present_send_type.value.clone(),
            tester_present_message: com_params.uds.tester_present_message.value.clone(),
            tester_present_exp_pos_resp: com_params.uds.tester_present_exp_pos_resp.value.clone(),
            tester_present_exp_neg_resp: com_params.uds.tester_present_exp_neg_resp.value.clone(),
            tester_present_time: com_params.uds.tester_present_time.value,
            repeat_req_count_app: com_params.uds.repeat_req_count_app.value,
            rc_21_retry_policy: com_params.uds.rc_21_retry_policy.value.clone(),
            rc_21_completion_timeout: com_params.uds.rc_21_completion_timeout.value,
            rc_21_repeat_request_time: com_params.uds.rc_21_repeat_request_time.value,
            rc_78_retry_policy: com_params.uds.rc_78_retry_policy.value.clone(),
            rc_78_completion_timeout: com_params.uds.rc_78_completion_timeout.value,
            rc_78_timeout: com_params.uds.rc_78_timeout.value,
            rc_94_retry_policy: com_params.uds.rc_94_retry_policy.value.clone(),
            rc_94_completion_timeout: com_params.uds.rc_94_completion_timeout.value,
            rc_94_repeat_request_time: com_params.uds.rc_94_repeat_request_time.value,
            timeout_default: com_params.uds.timeout_default.value,
            embedded_files,
            security_plugin_phantom: std::marker::PhantomData::<S>,
        })
    }

    pub(crate) fn variant(&self) -> Option<datatypes::Variant<'_>> {
        let idx = std_ext::lock_read(&self.runtime_state.ecu_state).variant_index?;
        let variants = self.diag_database.ecu_data().ok()?.variants()?;
        Some(variants.get(idx).into())
    }

    /// Returns a clone of the shared runtime state.
    ///
    /// Used by the coordinator actor to share access to the same underlying state.
    #[must_use]
    pub fn runtime_state(&self) -> EcuRuntimeState {
        self.runtime_state.clone()
    }

    pub(crate) async fn set_variant(&self, variant: VariantData) -> Result<(), DiagServiceError> {
        let variant_index = self.variant_index(&variant.name);
        self.apply_variant(variant, Connectivity::Online, variant_index)
            .await
    }

    /// Restores a variant from a persisted topology, without contacting the ECU.
    ///
    /// The ECU is registered as [`Connectivity::AssumedOnline`]: reported Online,
    /// but confirmed only by its first reply. Returns `false` (and changes
    /// nothing) if the variant is not part of the loaded database, e.g. after a
    /// database update, so the ECU gets a regular variant detection.
    ///
    /// # Errors
    /// Returns an error if the database cannot be loaded or the default service
    /// states cannot be set.
    /// [[ dimpl~ecu-state-restore, Restore an ECU variant as assumed online, dimpl ]]
    pub async fn restore_persisted_variant(
        &mut self,
        variant: &PersistedVariant,
    ) -> Result<bool, DiagServiceError> {
        if !self.diag_database.is_loaded() {
            self.diag_database.load()?;
        }
        let Some(variant_index) = self.variant_index(&variant.name) else {
            return Ok(false);
        };
        self.apply_variant(
            VariantData {
                name: variant.name.clone(),
                is_base_variant: variant.is_base_variant,
                is_fallback: variant.is_fallback,
            },
            Connectivity::AssumedOnline,
            Some(variant_index),
        )
        .await?;
        Ok(true)
    }

    fn variant_index(&self, variant_name: &str) -> Option<usize> {
        self.diag_database.ecu_data().ok().and_then(|ecu_data| {
            ecu_data.variants().and_then(|variants| {
                variants.iter().position(|variant| {
                    variant
                        .diag_layer()
                        .and_then(|dl| dl.short_name())
                        .is_some_and(|name| name == variant_name)
                })
            })
        })
    }

    async fn apply_variant(
        &self,
        variant: VariantData,
        connectivity: Connectivity,
        variant_index: Option<usize>,
    ) -> Result<(), DiagServiceError> {
        let variant_name = &variant.name;

        let current_variant_index = std_ext::lock_read(&self.runtime_state.ecu_state).variant_index;
        if current_variant_index != variant_index {
            // reset cache, because services may have the same lookup names
            // but differ in parameters etc. between variants
            self.db_cache.reset().await;
        }

        let variant_state = {
            let mut ecu_state = std_ext::lock_write(&self.runtime_state.ecu_state);

            if variant_index.is_some() {
                let changed = !matches!(
                    &ecu_state.variant_state,
                    VariantState::Detected { name, .. } if name == variant_name
                );
                if changed {
                    tracing::info!(
                        ecu_name = %self.ecu_name,
                        previous = %ecu_state.variant_state,
                        "Variant detected: {variant_name}"
                    );
                } else {
                    tracing::debug!(ecu_name = %self.ecu_name, "Variant unchanged: {variant_name}");
                }
                if ecu_state.connectivity == Connectivity::Offline
                    && connectivity != Connectivity::Offline
                {
                    tracing::info!(ecu_name = %self.ecu_name, "ECU online, it answered variant detection");
                }
                ecu_state.connectivity = connectivity;
                ecu_state.variant_state = VariantState::Detected {
                    name: variant.name.clone(),
                    is_base_variant: variant.is_base_variant,
                    is_fallback: variant.is_fallback,
                };
            } else {
                tracing::warn!("Variant '{variant_name}' not found in database variants");
                ecu_state.variant_state = VariantState::NotDetected;
            }
            ecu_state.variant_index = variant_index;
            ecu_state.variant_state.clone()
        };

        // Outside the write lock, to keep the lock scope small.
        self.runtime_state.publish_variant_state(variant_state);

        self.set_default_states().await
    }
}

#[cfg(test)]
mod tests {
    use cda_database::datatypes::DataType;
    use cda_interfaces::{
        DiagCommType, HashMapExtensions, VariantDetection, diagservices::DiagServiceResponseType,
    };
    use cda_plugin_security::DefaultSecurityPluginData;

    use super::*;
    use crate::{
        MappedResponseData,
        diag_kernel::{
            diagservices::{
                DiagDataTypeContainer, DiagDataTypeContainerRaw, DiagServiceResponseStruct,
            },
            test_utils::ecu_manager_builder::create_ecu_manager_variant_detection,
        },
    };

    /// Helper to create a variant detection response with specified parameters.
    fn create_variant_response(
        service_name: &str,
        params: HashMap<String, u8>,
    ) -> DiagServiceResponseStruct {
        let service_comm =
            cda_interfaces::DiagComm::new(service_name, DiagCommType::Configurations);

        let data_map: HashMap<String, DiagDataTypeContainer> = params
            .into_iter()
            .map(|(key, value)| {
                (
                    key,
                    DiagDataTypeContainer::RawContainer(DiagDataTypeContainerRaw {
                        data: vec![value],
                        bit_len: 8,
                        data_type: DataType::UInt32,
                        compu_method: None,
                        physical_type: None,
                    }),
                )
            })
            .collect();

        DiagServiceResponseStruct {
            service: service_comm,
            data: vec![0x62, 0x01],
            mapped_data: Some(MappedResponseData {
                data: data_map,
                errors: vec![],
            }),
            response_type: DiagServiceResponseType::Positive,
            has_application_data: true,
        }
    }

    async fn detect_variant(
        variant_id: u8,
        ecu_manger: Option<super::EcuManager<DefaultSecurityPluginData>>,
        connectivity_state: Connectivity,
        variant_state: VariantState,
    ) {
        let mut ecu_manager = ecu_manger.unwrap_or(create_ecu_manager_variant_detection(true));

        let response = create_variant_response(
            "ReadVariantData",
            [("variant_code".to_owned(), variant_id)]
                .into_iter()
                .collect(),
        );

        let mut service_responses = HashMap::new();
        service_responses.insert("ReadVariantData".to_owned(), response);

        ecu_manager.detect_variant(service_responses).await.unwrap();
        let rs = ecu_manager.runtime_state.ecu_state.read().unwrap();
        assert_eq!(rs.variant_state.name(), variant_state.name());
        assert_eq!(
            rs.variant_state.is_base_variant(),
            variant_state.is_base_variant()
        );
        assert_eq!(rs.connectivity, connectivity_state);
        assert_eq!(rs.variant_state, variant_state);
    }

    #[tokio::test]
    async fn test_detect_base_variant() {
        detect_variant(
            0,
            None,
            Connectivity::Online,
            VariantState::Detected {
                name: "BaseVariant".to_owned(),
                is_base_variant: true,
                is_fallback: false,
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_detect_specific_variant() {
        detect_variant(
            1,
            None,
            Connectivity::Online,
            VariantState::Detected {
                name: "SpecificVariant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            },
        )
        .await;
    }

    /// A watcher subscribed before detection concludes observes the published
    /// `VariantState`. One subscribing afterwards sees it immediately via the
    /// seeded initial value.
    #[tokio::test]
    async fn variant_state_watch_channel_publishes_on_detection() {
        let mut ecu_manager = create_ecu_manager_variant_detection(true);
        let mut early_rx = ecu_manager.runtime_state.variant_state_rx();
        assert_eq!(*early_rx.borrow(), VariantState::NotTested);

        let response = create_variant_response(
            "ReadVariantData",
            [("variant_code".to_owned(), 0)].into_iter().collect(),
        );
        let mut service_responses = HashMap::new();
        service_responses.insert("ReadVariantData".to_owned(), response);
        ecu_manager.detect_variant(service_responses).await.unwrap();

        early_rx
            .changed()
            .await
            .expect("sender must not be dropped");
        let published = early_rx.borrow().clone();
        assert_eq!(
            published,
            VariantState::Detected {
                name: "BaseVariant".to_owned(),
                is_base_variant: true,
                is_fallback: false,
            }
        );

        // A subscriber arriving after detection concluded observes the
        // current value immediately, without awaiting a change.
        let late_rx = ecu_manager.runtime_state.variant_state_rx();
        assert_eq!(*late_rx.borrow(), published);
    }

    #[tokio::test]
    async fn test_detect_unknown_variant_fallback_disabled() {
        let mut ecu_manager = create_ecu_manager_variant_detection(false);
        let response = create_variant_response(
            "ReadVariantData",
            [("variant_code".to_owned(), 42)].into_iter().collect(),
        );

        let mut service_responses = HashMap::new();
        service_responses.insert("ReadVariantData".to_owned(), response);

        assert_eq!(
            ecu_manager
                .detect_variant(service_responses)
                .await
                .err()
                .unwrap(),
            DiagServiceError::VariantDetectionError(
                "No variant found for ECU VariantDetectionEcu".to_owned()
            )
        );

        assert!(
            ecu_manager
                .runtime_state
                .ecu_state
                .read()
                .unwrap()
                .variant_state
                .name()
                .is_none()
        );
        assert!(!ecu_manager.diag_database.is_loaded());
        assert!(
            !ecu_manager
                .runtime_state
                .ecu_state
                .read()
                .unwrap()
                .variant_state
                .is_base_variant()
        );
        assert_eq!(
            ecu_manager.runtime_state.status().variant_state,
            VariantState::NotDetected
        );
    }

    #[tokio::test]
    async fn test_detect_variant_with_response_from_offline_to_online() {
        let ecu_manager = create_ecu_manager_variant_detection(true);
        ecu_manager
            .runtime_state
            .ecu_state
            .write()
            .unwrap()
            .connectivity = Connectivity::Offline;
        detect_variant(
            0,
            Some(ecu_manager),
            Connectivity::Online,
            VariantState::Detected {
                name: "BaseVariant".to_owned(),
                is_base_variant: true,
                is_fallback: false,
            },
        )
        .await;
    }

    /// A detection without responses keeps the variant of an ECU that was online
    /// in this session (reported Disconnected), but discards the restored variant
    /// of an `AssumedOnline` ECU (reported Offline).
    /// [[ test~ecu-state-assumed-online-failed-detection-is-offline, A failed detection of an assumed online ECU makes it Offline without variant, test ]]
    #[tokio::test]
    async fn test_detect_variant_without_responses_marks_unreachable() {
        let detected = VariantState::Detected {
            name: "BaseVariant".to_owned(),
            is_base_variant: true,
            is_fallback: false,
        };
        for (connectivity, expected_variant) in [
            (Connectivity::Online, detected.clone()),
            (Connectivity::AssumedOnline, VariantState::NotTested),
        ] {
            let mut ecu_manager = create_ecu_manager_variant_detection(true);
            {
                let mut ecu_state = ecu_manager.runtime_state.ecu_state.write().unwrap();
                ecu_state.connectivity = connectivity;
                ecu_state.variant_state = detected.clone();
            }

            ecu_manager
                .detect_variant(HashMap::<String, DiagServiceResponseStruct>::new())
                .await
                .unwrap();

            let status = ecu_manager.runtime_state.status();
            assert_eq!(
                status.connectivity,
                Connectivity::Offline,
                "{connectivity:?}"
            );
            assert_eq!(status.variant_state, expected_variant, "{connectivity:?}");
            assert_eq!(
                *ecu_manager.runtime_state.variant_state_rx().borrow(),
                expected_variant,
                "{connectivity:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_detect_unknown_variant_fallback_to_base() {
        let mut ecu_manager = create_ecu_manager_variant_detection(true);
        ecu_manager.fallback_to_base_variant = true;

        let response = create_variant_response(
            "ReadVariantData",
            [("variant_code".to_owned(), 42)].into_iter().collect(),
        );

        let mut service_responses = HashMap::new();
        service_responses.insert("ReadVariantData".to_owned(), response);

        ecu_manager.detect_variant(service_responses).await.unwrap();

        let rs = ecu_manager.runtime_state.ecu_state.read().unwrap();
        assert_eq!(
            rs.variant_state.name().map(ToOwned::to_owned),
            Some("BaseVariant".to_owned())
        );
        assert!(rs.variant_state.is_base_variant());
        assert_eq!(rs.connectivity, Connectivity::Online);
        drop(rs);
        assert!(ecu_manager.diag_database.is_loaded());
        assert!(
            ecu_manager
                .runtime_state
                .ecu_state
                .read()
                .unwrap()
                .variant_index
                .is_some()
        );
    }

    // can_id_from_table: reading CAN IDs out of a resolved
    // unique-response-ID table

    fn table_with(entries: &[(&str, &str)]) -> ComplexComParamValue {
        entries
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    ComParamValue::Simple(cda_interfaces::datatypes::ComParamSimpleValue {
                        value: (*value).to_owned(),
                        unit: None,
                    }),
                )
            })
            .collect()
    }

    #[test]
    fn can_id_from_table_parses_hex_and_decimal() {
        // Real smart453 values: request 0x79B, response 0x7BB. Authoring
        // tools emit either 0x-prefixed hex or plain decimal.
        let table = table_with(&[
            ("CP_CanPhysReqId", "0x79B"),
            ("CP_CanRespUSDTId", "1979"),
            ("CP_Padded", " 0x7DF "),
        ]);
        assert_eq!(can_id_from_table(&table, "CP_CanPhysReqId"), Some(0x79B));
        assert_eq!(can_id_from_table(&table, "CP_CanRespUSDTId"), Some(1979));
        assert_eq!(can_id_from_table(&table, "CP_Padded"), Some(0x7DF));
    }

    #[test]
    fn can_id_from_table_treats_missing_and_invalid_as_absent() {
        let table = table_with(&[("CP_CanPhysReqId", "not-a-number")]);
        // Unparseable value: absent, so the scalar com-param fallback runs.
        assert_eq!(can_id_from_table(&table, "CP_CanPhysReqId"), None);
        assert_eq!(can_id_from_table(&table, "CP_CanRespUSDTId"), None);

        // A nested complex sub-value is not an ID either.
        let mut nested = table_with(&[]);
        nested.insert(
            "CP_CanPhysReqId".to_owned(),
            ComParamValue::Complex(table_with(&[("inner", "0x123")])),
        );
        assert_eq!(can_id_from_table(&nested, "CP_CanPhysReqId"), None);
    }

    #[tokio::test]
    async fn comparams_prefer_most_specific_layer() {
        use cda_database::datatypes::database_builder::{
            DataFormatParentRefType, DiagLayerParams, EcuDataBuilder, EcuDataParams,
        };

        use crate::diag_kernel::test_utils::ecu_manager_builder::{
            TEST_DIAG_LAYER, new_ecu_manager,
        };

        let mut b = EcuDataBuilder::new();
        let protocol_name = Protocol::default().to_string();
        let protocol = b.create_protocol(&protocol_name, None, None, None);
        let com_param = b.create_com_param("CP_Test");

        let parent_value = b.create_simple_value("1");
        let parent_cp_ref = b.create_com_param_ref(
            Some(parent_value),
            None,
            Some(com_param),
            Some(protocol),
            None,
        );
        let fg_dl = b.create_diag_layer(DiagLayerParams {
            short_name: "FgLayer",
            com_param_refs: Some(vec![parent_cp_ref]),
            ..Default::default()
        });
        let fg = b.create_functional_group(fg_dl, None);
        let fg_pr = b.create_parent_ref(
            DataFormatParentRefType::FunctionalGroup,
            Some(DataFormatParentRefType::tag_as_functional_group(fg)),
        );

        let variant_value = b.create_simple_value("2");
        let variant_cp_ref = b.create_com_param_ref(
            Some(variant_value),
            None,
            Some(com_param),
            Some(protocol),
            None,
        );
        let variant_dl = b.create_diag_layer(DiagLayerParams {
            short_name: TEST_DIAG_LAYER,
            com_param_refs: Some(vec![variant_cp_ref]),
            ..Default::default()
        });
        let variant = b.create_variant(variant_dl, true, None, Some(vec![fg_pr]));
        let db = b.finish(EcuDataParams {
            ecu_name: "TestEcu",
            revision: "1",
            version: "1.0.0",
            variants: Some(vec![variant]),
            ..Default::default()
        });

        let ecu_manager = new_ecu_manager(db);
        let comparams = cda_interfaces::EcuManager::comparams(&ecu_manager).unwrap();
        let Some(ComParamValue::Simple(value)) = comparams.get("CP_Test") else {
            panic!("CP_Test missing or not a simple value");
        };
        assert_eq!(value.value, "2");
    }

    fn ecu_manager_with_com_param_refs(
        entries: &[(&str, &str)],
        com_params: &ComParams,
    ) -> EcuManager<DefaultSecurityPluginData> {
        ecu_manager_from_com_param_refs(entries, com_params, EcuManagerType::Ecu)
    }

    fn ecu_manager_from_com_param_refs(
        entries: &[(&str, &str)],
        com_params: &ComParams,
        type_: EcuManagerType,
    ) -> EcuManager<DefaultSecurityPluginData> {
        try_ecu_manager_from_com_param_refs(entries, com_params, type_)
            .expect("EcuManager from the test database")
    }

    fn try_ecu_manager_from_com_param_refs(
        entries: &[(&str, &str)],
        com_params: &ComParams,
        type_: EcuManagerType,
    ) -> Result<EcuManager<DefaultSecurityPluginData>, DiagServiceError> {
        use cda_database::datatypes::database_builder::{
            DiagLayerParams, EcuDataBuilder, EcuDataParams,
        };

        let protocol_name = Protocol::default().to_string();
        let mut builder = EcuDataBuilder::new();
        let protocol = builder.create_protocol(&protocol_name, None, None, None);
        let mut cp_refs =
            vec![builder.create_com_param_ref(None, None, None, Some(protocol), None)];
        for (name, value) in entries {
            let com_param = builder.create_com_param(name);
            let simple_value = builder.create_simple_value(value);
            cp_refs.push(builder.create_com_param_ref(
                Some(simple_value),
                None,
                Some(com_param),
                Some(protocol),
                None,
            ));
        }
        let diag_layer = builder.create_diag_layer(DiagLayerParams {
            short_name: crate::diag_kernel::test_utils::ecu_manager_builder::TEST_DIAG_LAYER,
            com_param_refs: Some(cp_refs),
            ..Default::default()
        });
        let variant = builder.create_variant(diag_layer, true, None, None);
        let db = builder.finish(EcuDataParams {
            ecu_name: "TestEcu",
            revision: "1",
            version: "1.0.0",
            variants: Some(vec![variant]),
            ..Default::default()
        });
        EcuManager::new(
            db,
            Protocol::default(),
            com_params,
            DatabaseNamingConvention::default(),
            EcuManagerConfig {
                type_,
                fallback_to_base_variant: true,
                strict_parameter_validation: false,
            },
            &cda_interfaces::FunctionalDescriptionConfig {
                description_database: "functional_groups".to_owned(),
                enabled_functional_groups: None,
                protocol_position:
                    cda_interfaces::datatypes::DiagnosticServiceAffixPosition::Suffix,
            },
            Arc::new(cda_database::EmbeddedFileStore::new(
                String::new(),
                Vec::new(),
            )),
        )
    }

    #[tokio::test]
    async fn kline_addressing_is_read_from_the_mdd_com_params() {
        use cda_interfaces::{KLineAddressing, KLineComParamProvider as _};

        let ecu = ecu_manager_with_com_param_refs(
            &[
                ("CP_PhysReqTargetAddr", "0x10"),
                ("CP_FuncReqTargetAddr", "0x33"),
                ("CP_TesterSourceAddress", "241"),
            ],
            &ComParams::default(),
        );
        assert_eq!(
            ecu.kline_addressing(),
            Some(KLineAddressing {
                target: 0x10,
                functional: Some(0x33),
                tester: 0xF1,
            })
        );
    }

    #[tokio::test]
    async fn kline_addressing_needs_no_functional_address() {
        use cda_interfaces::{KLineAddressing, KLineComParamProvider as _};

        let ecu = ecu_manager_with_com_param_refs(
            &[
                ("CP_PhysReqTargetAddr", "0x10"),
                ("CP_TesterSourceAddress", "0xF1"),
            ],
            &ComParams::default(),
        );
        assert_eq!(
            ecu.kline_addressing(),
            Some(KLineAddressing {
                target: 0x10,
                functional: None,
                tester: 0xF1,
            })
        );
    }

    #[tokio::test]
    async fn kline_addressing_is_absent_without_a_target_or_tester_or_when_out_of_range() {
        use cda_interfaces::KLineComParamProvider as _;

        for entries in [
            &[][..],
            &[("CP_PhysReqTargetAddr", "0x10")][..],
            &[("CP_TesterSourceAddress", "0xF1")][..],
            &[
                ("CP_PhysReqTargetAddr", "0x110"),
                ("CP_TesterSourceAddress", "0xF1"),
            ][..],
        ] {
            let ecu = ecu_manager_with_com_param_refs(entries, &ComParams::default());
            assert_eq!(ecu.kline_addressing(), None, "{entries:?}");
        }
    }

    #[tokio::test]
    async fn kline_config_value_wins_with_config_precedence() {
        use cda_interfaces::KLineComParamProvider as _;

        let mut com_params = ComParams::default();
        com_params.kline.physical_target_address.value = Some(0x12);
        com_params.kline.physical_target_address.precedence = ComParamPrecedence::Config;
        let ecu = ecu_manager_with_com_param_refs(
            &[
                ("CP_PhysReqTargetAddr", "0x10"),
                ("CP_TesterSourceAddress", "0xF1"),
            ],
            &com_params,
        );
        assert_eq!(ecu.kline_addressing().map(|a| a.target), Some(0x12));
    }

    #[tokio::test]
    async fn a_functional_description_has_no_kline_addressing() {
        use cda_interfaces::KLineComParamProvider as _;

        let mut com_params = ComParams::default();
        com_params.kline.physical_target_address.value = Some(0x10);
        com_params.kline.functional_target_address.value = Some(0x33);
        com_params.kline.tester_source_address.value = Some(0xF1);
        let ecu = ecu_manager_from_com_param_refs(
            &[],
            &com_params,
            EcuManagerType::FunctionalDescription,
        );
        assert_eq!(ecu.kline_addressing(), None);
    }

    /// [[ test~can-isotp-flow-control-from-mdd, Flow control is read from the MDD com-params, test ]]
    #[tokio::test]
    async fn can_flow_control_is_read_from_the_mdd_com_params() {
        use cda_interfaces::{CanComParamProvider as _, CanFlowControl};

        let ecu = ecu_manager_with_com_param_refs(
            &[("CP_BlockSize", "8"), ("CP_STmin", "20000")],
            &ComParams::default(),
        );
        assert_eq!(
            ecu.can_flow_control(),
            CanFlowControl {
                block_size: 8,
                st_min: 0x14,
            }
        );
    }

    /// [[ test~can-isotp-flow-control-defaults, Flow control defaults to no limit and no pause, test ]]
    #[tokio::test]
    async fn can_flow_control_defaults_to_no_limit_and_no_pause() {
        use cda_interfaces::{CanComParamProvider as _, CanFlowControl};

        let ecu = ecu_manager_with_com_param_refs(&[], &ComParams::default());
        assert_eq!(ecu.can_flow_control(), CanFlowControl::default());
    }

    /// [[ test~can-isotp-flow-control-config-precedence, Configured flow control wins with config precedence, test ]]
    #[tokio::test]
    async fn can_flow_control_config_value_wins_with_config_precedence() {
        use cda_interfaces::{CanComParamProvider as _, CanFlowControl, datatypes::ComParamMicros};

        let mut com_params = ComParams::default();
        com_params.can.block_size.value = 4;
        com_params.can.block_size.precedence = ComParamPrecedence::Config;
        com_params.can.st_min.value = ComParamMicros(500);
        com_params.can.st_min.precedence = ComParamPrecedence::Config;
        let ecu = ecu_manager_with_com_param_refs(
            &[("CP_BlockSize", "8"), ("CP_STmin", "20000")],
            &com_params,
        );
        assert_eq!(
            ecu.can_flow_control(),
            CanFlowControl {
                block_size: 4,
                st_min: 0xF5,
            }
        );
    }

    /// A block size above 255 is capped at 255, so the ECU is still paced.
    ///
    /// [[ test~can-isotp-flow-control-out-of-range, Out-of-range block size is capped at 255, test ]]
    #[tokio::test]
    async fn can_flow_control_block_size_above_255_is_capped() {
        use cda_interfaces::{CanComParamProvider as _, CanFlowControl};

        let ecu =
            ecu_manager_with_com_param_refs(&[("CP_BlockSize", "300")], &ComParams::default());
        assert_eq!(
            ecu.can_flow_control(),
            CanFlowControl {
                block_size: u8::MAX,
                st_min: 0,
            }
        );
    }

    /// An `STmin` above 127 ms, from the MDD or from the configuration, cannot
    /// be encoded without pacing the ECU faster; the ECU is not loaded.
    ///
    /// [[ test~can-isotp-flow-control-stmin-rejected, `STmin` above 127 ms rejects the ECU, test ]]
    #[tokio::test]
    async fn can_flow_control_st_min_above_127_ms_rejects_the_ecu() {
        use cda_interfaces::{CanFlowControl, datatypes::ComParamMicros};

        let rejected = |result: Result<EcuManager<DefaultSecurityPluginData>, DiagServiceError>| {
            matches!(
                result,
                Err(DiagServiceError::ParameterConversionError(message))
                    if message.contains("CP_STmin")
            )
        };
        assert!(rejected(try_ecu_manager_from_com_param_refs(
            &[("CP_STmin", "127001")],
            &ComParams::default(),
            EcuManagerType::Ecu,
        )));

        let mut com_params = ComParams::default();
        com_params.can.st_min.value = ComParamMicros(200_000);
        com_params.can.st_min.precedence = ComParamPrecedence::Config;
        assert!(rejected(try_ecu_manager_from_com_param_refs(
            &[],
            &com_params,
            EcuManagerType::Ecu,
        )));

        // The largest encodable value is still accepted.
        let ecu = try_ecu_manager_from_com_param_refs(
            &[("CP_STmin", "127000")],
            &ComParams::default(),
            EcuManagerType::Ecu,
        )
        .expect("127 ms is encodable");
        assert_eq!(
            cda_interfaces::CanComParamProvider::can_flow_control(&ecu),
            CanFlowControl {
                block_size: 0,
                st_min: 0x7F,
            }
        );
    }
}

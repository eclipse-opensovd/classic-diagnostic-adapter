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

use std::collections::HashSet;

use cda_database::datatypes;
use cda_interfaces::{
    BinaryEncoding, DiagServiceError, DynamicPlugin, HashMap, PayloadEncoder, ServicePayload,
    diagservices::UdsPayloadData, dlt_ctx, util,
};
use cda_plugin_security::SecurityPlugin;

use super::ecumanager::EcuManager;
use crate::diag_kernel::{
    operations::{json_value_to_uds_data, validate_normal_dop_internal_value},
    payload::str_to_json_value,
    security::check_raw_service_plugin,
};

fn encode_normal_dop_value(
    normal_dop: &datatypes::NormalDop<'_>,
    diag_type: &datatypes::DiagCodedType,
    uds_data: Vec<u8>,
    payload: &mut Vec<u8>,
    param: &datatypes::Parameter,
    parent_byte_pos: usize,
) -> Result<(), DiagServiceError> {
    validate_normal_dop_internal_value(
        normal_dop,
        diag_type.base_datatype(),
        &uds_data,
        param.short_name().unwrap_or_default(),
    )?;
    diag_type.encode(
        uds_data,
        payload,
        parent_byte_pos.saturating_add(param.byte_position() as usize),
        param.bit_position() as usize,
    )
}

impl<S: SecurityPlugin> PayloadEncoder for EcuManager<S> {
    async fn check_genericservice(
        &self,
        security_plugin: &DynamicPlugin,
        rawdata: Vec<u8>,
    ) -> Result<ServicePayload, DiagServiceError> {
        let raw_data_sid = rawdata.first().copied().ok_or_else(|| {
            DiagServiceError::BadPayload("Expected at least 1 byte to read SID".to_owned())
        })?;

        // First narrow down to all services matching the SID (first byte), then
        // further narrow down by comparing the full sequence of coded-constant
        // bytes (SID, sub-function, DID, ...) against the provided raw payload.
        // This is required because multiple services commonly share the same
        // SID (e.g. every WriteDataByIdentifier DID is typically its own
        // service entry, all sharing SID 0x2E), so matching on the SID alone is
        // not sufficient to identify the correct service - doing so would pick
        // an arbitrary service with that SID, causing the wrong service to be
        // used for the access check (and thus reported in any resulting error).
        // If no service with a matching prefix can be found, the security plugin
        // is asked via `SecurityApi::check_raw_service` whether the raw request
        // may be sent anyway. By default (and for the void plugin) this yields
        // DiagServiceError::NotFound. Requests allowed this way are passed through
        // without state transitions; `validate_request_send` still runs before sending.
        let sid_matched_services = self.lookup_services_by_sid(raw_data_sid)?;
        let mapped_service = sid_matched_services
            .iter()
            .find(|service| service.matches_request_prefix(&rawdata));
        let Some(mapped_service) = mapped_service else {
            check_raw_service_plugin::<S>(security_plugin, &rawdata)?;
            return Ok(ServicePayload {
                data: rawdata,
                new_session: None,
                new_security: None,
                source_address: self.tester_address,
                target_address: self.logical_address,
            });
        };
        let mapped_dc = mapped_service.diag_comm().map(datatypes::DiagComm).ok_or(
            DiagServiceError::InvalidDatabase("Service is missing DiagComm".to_owned()),
        )?;

        self.check_service_access(security_plugin, mapped_service)
            .await?;

        let (new_session, new_security) =
            self.lookup_state_transition_by_diagcomm_for_active(&mapped_dc);

        Ok(ServicePayload {
            data: rawdata,
            new_session,
            new_security,
            source_address: self.tester_address,
            target_address: self.logical_address,
        })
    }

    #[tracing::instrument(
        skip(self, diag_service, security_plugin, data),
        fields(
            ecu_name = self.ecu_name,
            service = diag_service.name,
            action = diag_service.action().to_string(),
            input = data.as_ref().map_or_else(|| "None".to_owned(), ToString::to_string),
            output = tracing::field::Empty,
            dlt_context = dlt_ctx!("CORE"),
        ),
    )]
    async fn create_uds_payload(
        &self,
        diag_service: &cda_interfaces::DiagComm,
        security_plugin: &DynamicPlugin,
        data: Option<UdsPayloadData>,
        functional_group_name: Option<&str>,
    ) -> Result<ServicePayload, DiagServiceError> {
        let mapped_service = self
            .lookup_diag_service(diag_service, functional_group_name, None)
            .await?;
        let mapped_dc = mapped_service
            .diag_comm()
            .ok_or(DiagServiceError::InvalidDatabase(
                "No DiagComm found".to_owned(),
            ))?;
        let request = mapped_service
            .request()
            .ok_or(DiagServiceError::RequestNotSupported(format!(
                "Service '{}' is not supported",
                diag_service.name
            )))?;

        // Skip the service access check for functional calls
        if functional_group_name.is_none() {
            self.check_service_access(security_plugin, &mapped_service)
                .await?;
        }

        // Params are encoded in database order. A param without BYTE-POSITION
        // (ISO 22901-1 §7.4.8) is placed at the current end of the payload,
        // i.e. after the preceding param. This covers both a leading param at
        // byte 0 whose position was omitted and a param following a
        // variable-length field.
        let mapped_params = request
            .params()
            .map(|params| {
                params
                    .iter()
                    .map(datatypes::Parameter)
                    .collect::<Vec<datatypes::Parameter>>()
            })
            .unwrap_or_default();

        // If no input data was provided, fall back to an empty parameter map
        // this allows for a streamlined handling where some values might
        // have defaults that can be used when no data is provided, while returning
        // errors if the request expects input data but it is not provided.
        let data = match data {
            Some(d) => d,
            None => UdsPayloadData::ParameterMap(HashMap::default(), BinaryEncoding::default()),
        };
        let mut uds = Vec::new();
        match data {
            UdsPayloadData::Raw(bytes) => encode_raw_payload(&mapped_params, bytes, &mut uds)?,
            UdsPayloadData::ParameterMap(json_values, binary_encoding) => {
                self.process_parameter_map(
                    &mapped_params,
                    &json_values,
                    &mut uds,
                    binary_encoding,
                )?;
            }
        }

        let (new_session, new_security) =
            self.lookup_state_transition_by_diagcomm_for_active(&(mapped_dc.into()));
        let span = tracing::Span::current();
        if !span.is_disabled() {
            span.record(
                "output",
                tracing::field::display(util::tracing::UdsHex::new(&uds)),
            );
        }
        Ok(ServicePayload {
            data: uds,
            source_address: self.tester_address,
            target_address: self.logical_address,
            new_session,
            new_security,
        })
    }
}

impl<S: SecurityPlugin> EcuManager<S> {
    fn map_param_to_uds(
        &self,
        param: &datatypes::Parameter,
        value: Option<&serde_json::Value>,
        payload: &mut Vec<u8>,
        parent_byte_pos: usize,
        sibling_values: Option<&HashMap<String, serde_json::Value>>,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        //  ISO_22901-1:2008-11 7.3.5.4
        //  MATCHING-REQUEST-PARAM, DYNAMIC and NRC-CONST are only allowed in responses
        match param.param_type()? {
            datatypes::ParamType::CodedConst => encode_coded_const(param, payload, parent_byte_pos),
            datatypes::ParamType::MatchingRequestParam => Err(DiagServiceError::InvalidRequest(
                "MatchingRequestParam only supported for responses".to_owned(),
            )),
            datatypes::ParamType::Value => {
                self.map_param_value_to_uds(param, value, payload, parent_byte_pos, enc)
            }
            datatypes::ParamType::Reserved => Self::map_reserved_param_to_uds(param, payload),
            datatypes::ParamType::TableStruct => self.map_table_struct_to_uds(
                param,
                value,
                payload,
                parent_byte_pos,
                sibling_values,
                enc,
            ),
            datatypes::ParamType::Dynamic => Err(DiagServiceError::ParameterConversionError(
                "Mapping Dynamic DoP to UDS payload not implemented".to_owned(),
            )),
            datatypes::ParamType::LengthKey => {
                Self::map_param_length_key_to_uds(param, value, payload, parent_byte_pos, enc)
            }
            datatypes::ParamType::NrcConst => Err(DiagServiceError::ParameterConversionError(
                "Mapping NrcConst DoP to UDS payload not implemented".to_owned(),
            )),
            datatypes::ParamType::PhysConst => {
                self.map_phys_const_param_to_uds(param, payload, value, enc)
            }
            datatypes::ParamType::System => Err(DiagServiceError::ParameterConversionError(
                "Mapping System DoP to UDS payload not implemented".to_owned(),
            )),
            datatypes::ParamType::TableEntry => Err(DiagServiceError::ParameterConversionError(
                "Mapping TableEntry DoP to UDS payload not implemented".to_owned(),
            )),
            datatypes::ParamType::TableKey => {
                Self::map_table_key_to_uds(param, value, payload, parent_byte_pos, enc)
            }
        }
    }

    fn map_param_value_to_uds(
        &self,
        param: &datatypes::Parameter,
        value: Option<&serde_json::Value>,
        payload: &mut Vec<u8>,
        parent_byte_pos: usize,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let value_data =
            param
                .specific_data_as_value()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "Expected Value specific data".to_owned(),
                ))?;

        let Some(dop) = value_data.dop().map(datatypes::DataOperation) else {
            return Err(DiagServiceError::InvalidDatabase(
                "DoP lookup failed".to_owned(),
            ));
        };

        // Check the DOP class before resolving the value, so a forbidden DOP is
        // reported as such and not as a missing parameter.
        reject_dop_forbidden_in_request(&dop, param)?;

        let (value, enc) = resolve_required_param(
            value,
            &dop,
            || value_data.physical_default_value(),
            param.short_name().unwrap_or_default(),
            enc,
        )?;

        match dop.variant()? {
            datatypes::DataOperationVariant::Normal(normal_dop) => {
                let diag_type = normal_dop.diag_coded_type()?;
                let uds_data = json_value_to_uds_data(
                    &diag_type,
                    normal_dop.compu_method().map(Into::into),
                    normal_dop.physical_type().map(Into::into),
                    &value,
                    enc,
                )?;
                encode_normal_dop_value(
                    &normal_dop,
                    &diag_type,
                    uds_data,
                    payload,
                    param,
                    parent_byte_pos,
                )
            }
            datatypes::DataOperationVariant::EndOfPdu(end_of_pdu_dop) => {
                let Some(value) = value.as_array() else {
                    return Err(DiagServiceError::InvalidRequest(
                        "Expected array value".to_owned(),
                    ));
                };
                // Check length of provided array
                if value.len() < end_of_pdu_dop.min_number_of_items().unwrap_or(0) as usize
                    || end_of_pdu_dop.max_number_of_items().is_some_and(|max| {
                        #[allow(
                            clippy::cast_possible_truncation,
                            reason = "Truncation is safe; overflow is checked below"
                        )]
                        let value_len_u32 = value.len() as u32;

                        value.len() > u32::MAX as usize || value_len_u32 > max
                    })
                {
                    return Err(DiagServiceError::InvalidRequest(
                        "EndOfPdu expected different amount of items".to_owned(),
                    ));
                }

                let structure = match end_of_pdu_dop.field().and_then(|s| {
                    s.basic_structure()
                        .map(|s| s.specific_data_as_structure().map(datatypes::StructureDop))
                }) {
                    Some(s) => s,
                    None => {
                        return Err(DiagServiceError::InvalidDatabase(
                            "EndOfPdu has no basic structure".to_owned(),
                        ));
                    }
                }
                .ok_or(DiagServiceError::InvalidDatabase(
                    "EndOfPdu basic structure lookup failed".to_owned(),
                ))?;

                // The EndOfPdu field's own BYTE-POSITION only anchors the *first*
                // repeated structure. Each subsequent item must be appended directly
                // after the previously encoded one, because `DiagCodedType::encode`
                // writes at an absolute byte offset (resizing/overwriting `payload`),
                // rather than appending. Reusing a single fixed offset for every item
                // would make each item overwrite the previous one instead of
                // following it, silently discarding all but the last array element.
                let field_start_pos =
                    (param.byte_position() as usize).saturating_add(parent_byte_pos);
                for v in value {
                    // Use the current end of the payload as the position for this
                    // item, but never go backwards past the field's own start
                    // position (relevant for the very first item, in case earlier
                    // padding/reserved bits have not extended `payload` that far).
                    let item_byte_pos = payload.len().max(field_start_pos);
                    self.map_struct_to_uds(&structure, item_byte_pos, v, payload, enc)?;
                }
                Ok(())
            }
            datatypes::DataOperationVariant::Structure(structure_dop) => self.map_struct_to_uds(
                &structure_dop,
                (param.byte_position() as usize).saturating_add(parent_byte_pos),
                &value,
                payload,
                enc,
            ),
            datatypes::DataOperationVariant::Dtc(_) => Err(DiagServiceError::InvalidDatabase(
                "DTC DoPs cannot be mapped via parameters to request, but handled via a dedicated \
                 'faults' endpoint"
                    .to_owned(),
            )),
            datatypes::DataOperationVariant::StaticField(_)
            | datatypes::DataOperationVariant::Mux(_)
            | datatypes::DataOperationVariant::EnvDataDesc(_)
            | datatypes::DataOperationVariant::EnvData(_)
            | datatypes::DataOperationVariant::DynamicLengthField(_) => {
                // Already rejected by `reject_dop_forbidden_in_request` above.
                Err(forbidden_in_request_error(
                    forbidden_request_dop_class(&dop)?.unwrap_or("complex DOP"),
                    param,
                ))
            }
        }
    }

    fn map_param_length_key_to_uds(
        param: &datatypes::Parameter,
        value: Option<&serde_json::Value>,
        payload: &mut Vec<u8>,
        parent_byte_pos: usize,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let length_key =
            param
                .specific_data_as_length_key_ref()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "Expected LengthKeyRef specific data".to_owned(),
                ))?;

        let dop = length_key.dop().map(datatypes::DataOperation).ok_or(
            DiagServiceError::InvalidDatabase("LengthKey DoP is None".to_owned()),
        )?;

        let value = value.ok_or_else(|| {
            DiagServiceError::InvalidRequest(format!(
                "Required LengthKey parameter '{}' missing",
                param.short_name().unwrap_or_default()
            ))
        })?;

        match dop.variant()? {
            datatypes::DataOperationVariant::Normal(normal_dop) => {
                let diag_type = normal_dop.diag_coded_type()?;
                let uds_data = json_value_to_uds_data(
                    &diag_type,
                    normal_dop.compu_method().map(Into::into),
                    normal_dop.physical_type().map(Into::into),
                    value,
                    enc,
                )?;
                encode_normal_dop_value(
                    &normal_dop,
                    &diag_type,
                    uds_data,
                    payload,
                    param,
                    parent_byte_pos,
                )
            }
            _ => Err(DiagServiceError::ParameterConversionError(format!(
                "Unsupported DOP variant for LengthKey parameter '{}'",
                param.short_name().unwrap_or_default()
            ))),
        }
    }

    fn map_reserved_param_to_uds(
        param: &datatypes::Parameter,
        payload: &mut Vec<u8>,
    ) -> Result<(), DiagServiceError> {
        let reserved_param =
            param
                .specific_data_as_reserved()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "Expected Reserved specific data".to_owned(),
                ))?;
        let bit_length = reserved_param.bit_length();
        let data_type = super::reserved_param_data_type(bit_length);
        let coded_type = datatypes::DiagCodedType::new_high_low_byte_order(
            data_type,
            datatypes::DiagCodedTypeVariant::StandardLength(datatypes::StandardLengthType {
                bit_length,
                bit_mask: None,
                condensed: false,
            }),
        )?;
        coded_type.encode(
            vec![0; bit_length as usize],
            payload,
            param.byte_position() as usize,
            param.bit_position() as usize,
        )?;

        Ok(())
    }

    fn map_phys_const_param_to_uds(
        &self,
        param: &datatypes::Parameter,
        uds_payload_data: &mut Vec<u8>,
        param_data: Option<&serde_json::Value>,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let p = param
            .specific_data_as_phys_const()
            .ok_or(DiagServiceError::InvalidDatabase(
                "Expected PhysConst specific data".to_owned(),
            ))?;

        let dop =
            p.dop()
                .map(datatypes::DataOperation)
                .ok_or(DiagServiceError::InvalidDatabase(
                    "PhysConst has no DOP".to_owned(),
                ))?;

        reject_dop_forbidden_in_request(&dop, param)?;

        let (value, enc) = resolve_required_param(
            param_data,
            &dop,
            || p.phys_constant_value(),
            param.short_name().unwrap_or_default(),
            enc,
        )?;

        // Handle different DOP variants - PhysConst can have Normal or Structure DOPs
        match dop.variant()? {
            datatypes::DataOperationVariant::Normal(normal_dop) => {
                let diag_type = normal_dop.diag_coded_type()?;
                let uds_data = json_value_to_uds_data(
                    &diag_type,
                    normal_dop.compu_method().map(Into::into),
                    normal_dop.physical_type().map(Into::into),
                    &value,
                    enc,
                )?;
                encode_normal_dop_value(
                    &normal_dop,
                    &diag_type,
                    uds_data,
                    uds_payload_data,
                    param,
                    0,
                )?;
            }
            datatypes::DataOperationVariant::Structure(structure_dop) => {
                self.map_struct_to_uds(
                    &structure_dop,
                    param.byte_position() as usize,
                    &value,
                    uds_payload_data,
                    enc,
                )?;
            }
            _ => {
                return Err(DiagServiceError::InvalidDatabase(format!(
                    "PhysConst has unsupported DOP variant: {:?}",
                    dop.specific_data_type().variant_name().unwrap_or("Unknown")
                )));
            }
        }

        Ok(())
    }

    fn reject_unexpected_keys<'e, 'k>(
        &self,
        expected: impl Iterator<Item = &'e str>,
        provided: impl Iterator<Item = &'k str>,
    ) -> Result<(), DiagServiceError> {
        if self.strict_parameter_validation {
            let expected_names: HashSet<&str> = expected.collect();
            let unexpected: Vec<&str> = provided.filter(|k| !expected_names.contains(k)).collect();
            if !unexpected.is_empty() {
                return Err(DiagServiceError::BadPayload(format!(
                    "Unexpected parameters in request: {unexpected:?}"
                )));
            }
        }
        Ok(())
    }

    /// Encode a TABLE-KEY parameter: resolve the key string to its wire
    /// representation using the table's key DOP and compu method.
    fn map_table_key_to_uds(
        param: &datatypes::Parameter,
        value: Option<&serde_json::Value>,
        payload: &mut Vec<u8>,
        parent_byte_pos: usize,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let value = value.ok_or_else(|| {
            DiagServiceError::InvalidRequest(format!(
                "Required TABLE-KEY parameter '{}' missing",
                param.short_name().unwrap_or_default()
            ))
        })?;

        let key_str = value.as_str().ok_or_else(|| {
            DiagServiceError::InvalidRequest(format!(
                "TABLE-KEY parameter '{}' must be a string, got: {value}",
                param.short_name().unwrap_or_default()
            ))
        })?;

        let table_key_data =
            param
                .specific_data_as_table_key()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "TABLE-KEY param missing TableKey specific data".to_owned(),
                ))?;

        let table_dop = table_key_data.table_key_reference_as_table_dop().ok_or(
            DiagServiceError::InvalidDatabase("TABLE-KEY has no TableDop reference".to_owned()),
        )?;

        let key_dop = table_dop.key_dop().map(datatypes::DataOperation).ok_or(
            DiagServiceError::InvalidDatabase("TableDop missing key_dop".to_owned()),
        )?;

        let rows = table_dop.rows().ok_or(DiagServiceError::InvalidDatabase(
            "TableDop missing rows".to_owned(),
        ))?;

        // Verify the row exists (validates the key value)
        let row_exists = rows.iter().any(|row| {
            row.short_name().is_some_and(|name| name == key_str)
                || row.key().is_some_and(|k| k == key_str)
        });
        if !row_exists {
            let available: Vec<&str> = rows.iter().filter_map(|r| r.short_name()).collect();
            return Err(DiagServiceError::InvalidRequest(format!(
                "TABLE-KEY value '{key_str}' does not match any row. Available: {available:?}"
            )));
        }

        // Encode the key value using the key DOP's compu method
        match key_dop.variant()? {
            datatypes::DataOperationVariant::Normal(normal_dop) => {
                let diag_type = normal_dop.diag_coded_type()?;
                let uds_data = json_value_to_uds_data(
                    &diag_type,
                    normal_dop.compu_method().map(Into::into),
                    normal_dop.physical_type().map(Into::into),
                    value,
                    enc,
                )?;
                encode_normal_dop_value(
                    &normal_dop,
                    &diag_type,
                    uds_data,
                    payload,
                    param,
                    parent_byte_pos,
                )
            }
            _ => Err(DiagServiceError::InvalidDatabase(
                "TABLE-KEY key_dop must be a NormalDOP".to_owned(),
            )),
        }
    }

    /// Encode a TABLE-STRUCT parameter: look up which row was selected by the
    /// companion TABLE-KEY, then encode that row's structure (if any).
    fn map_table_struct_to_uds(
        &self,
        param: &datatypes::Parameter,
        value: Option<&serde_json::Value>,
        payload: &mut Vec<u8>,
        parent_byte_pos: usize,
        sibling_values: Option<&HashMap<String, serde_json::Value>>,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let table_struct_data =
            param
                .specific_data_as_table_struct()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "TABLE-STRUCT param missing TableStruct specific data".to_owned(),
                ))?;

        // Follow back-reference to the TABLE-KEY param
        let table_key_param =
            table_struct_data
                .table_key()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "TABLE-STRUCT missing table_key back-reference".to_owned(),
                ))?;
        let table_key_param = datatypes::Parameter(table_key_param);

        // Get the TABLE-KEY's short_name so we can look up the selected key
        // value from the sibling parameters
        let key_param_name =
            table_key_param
                .short_name()
                .ok_or(DiagServiceError::InvalidDatabase(
                    "TABLE-KEY param referenced by TABLE-STRUCT has no short_name".to_owned(),
                ))?;

        // Look up the selected key value from the sibling JSON values
        let sibling_values = sibling_values.ok_or_else(|| {
            DiagServiceError::InvalidRequest(
                "TABLE-STRUCT requires sibling parameter context to resolve the TABLE-KEY value"
                    .to_owned(),
            )
        })?;
        let key_value = sibling_values.get(key_param_name).ok_or_else(|| {
            DiagServiceError::InvalidRequest(format!(
                "TABLE-STRUCT references TABLE-KEY '{key_param_name}' but it is not in the \
                 request parameters"
            ))
        })?;
        let key_str = key_value.as_str().ok_or_else(|| {
            DiagServiceError::InvalidRequest(format!(
                "TABLE-KEY '{key_param_name}' must be a string, got: {key_value}"
            ))
        })?;

        // Resolve the TableDop and find the selected row
        let table_key_data = table_key_param.specific_data_as_table_key().ok_or(
            DiagServiceError::InvalidDatabase(
                "TABLE-KEY param missing TableKey specific data".to_owned(),
            ),
        )?;
        let table_dop = table_key_data.table_key_reference_as_table_dop().ok_or(
            DiagServiceError::InvalidDatabase("TABLE-KEY has no TableDop reference".to_owned()),
        )?;
        let rows = table_dop.rows().ok_or(DiagServiceError::InvalidDatabase(
            "TableDop missing rows".to_owned(),
        ))?;
        let selected_row = rows
            .iter()
            .find(|row| {
                row.short_name().is_some_and(|name| name == key_str)
                    || row.key().is_some_and(|k| k == key_str)
            })
            .ok_or_else(|| {
                DiagServiceError::InvalidRequest(format!(
                    "TABLE-KEY value '{key_str}' does not match any table row"
                ))
            })?;

        // Get the row's structure DOP (may be None for rows with no struct data)
        let structure_dop = selected_row.structure();

        match structure_dop {
            None => {
                // No structure for this row - accept empty input or None
                if let Some(v) = value
                    && !v.as_object().is_some_and(serde_json::Map::is_empty)
                {
                    return Err(DiagServiceError::InvalidRequest(format!(
                        "TABLE-STRUCT for row '{}' has no structure, but non-empty data was \
                         provided: {v}",
                        selected_row.short_name().unwrap_or_default()
                    )));
                }
                Ok(())
            }
            Some(structure_dop_ref) => {
                let structure_dop = datatypes::DataOperation(structure_dop_ref);
                match structure_dop.variant()? {
                    datatypes::DataOperationVariant::Structure(struct_dop) => {
                        // The JSON value should be either:
                        // - {<row_short_name>: {<params>}} (full form)
                        // - {} (acceptable if structure has no required params)
                        let row_name = selected_row.short_name().unwrap_or_default();
                        let struct_value = value.and_then(|v| v.as_object()).and_then(|obj| {
                            if obj.is_empty() {
                                // Empty object - treat as empty struct data
                                None
                            } else {
                                obj.get(row_name)
                            }
                        });

                        let struct_json = match struct_value {
                            Some(v) => v.clone(),
                            None => serde_json::Value::Object(serde_json::Map::new()),
                        };

                        self.map_struct_to_uds(
                            &struct_dop,
                            parent_byte_pos.saturating_add(param.byte_position() as usize),
                            &struct_json,
                            payload,
                            enc,
                        )
                    }
                    _ => Err(DiagServiceError::InvalidDatabase(format!(
                        "TABLE-STRUCT row '{}' structure DOP is not a Structure variant",
                        selected_row.short_name().unwrap_or_default()
                    ))),
                }
            }
        }
    }

    fn map_struct_to_uds(
        &self,
        structure: &datatypes::StructureDop,
        struct_byte_pos: usize,
        value: &serde_json::Value,
        payload: &mut Vec<u8>,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        let Some(value) = value.as_object() else {
            return Err(DiagServiceError::InvalidRequest(format!(
                "Expected value to be object type, but it was: {value:#?}"
            )));
        };

        let params: Vec<_> = structure
            .params()
            .into_iter()
            .flatten()
            .map(datatypes::Parameter)
            .collect();

        if self.strict_parameter_validation {
            self.reject_unexpected_keys(
                params.iter().filter_map(|p| p.short_name()),
                value.keys().map(String::as_str),
            )?;
        }

        params.into_iter().try_for_each(|param| {
            let short_name = param.short_name().ok_or_else(|| {
                DiagServiceError::InvalidDatabase("Unable to find short name for param".to_owned())
            })?;

            self.map_param_to_uds(
                &param,
                value.get(short_name),
                payload,
                struct_byte_pos,
                None,
                enc,
            )
        })
    }

    fn process_parameter_map(
        &self,
        mapped_params: &[datatypes::Parameter],
        json_values: &HashMap<String, serde_json::Value>,
        uds: &mut Vec<u8>,
        enc: BinaryEncoding,
    ) -> Result<(), DiagServiceError> {
        self.reject_unexpected_keys(
            mapped_params.iter().filter_map(|p| p.short_name()),
            json_values.keys().map(String::as_str),
        )?;

        for param in mapped_params {
            // When BYTE-POSITION is omitted (ISO 22901-1 §7.4.8) the parameter
            // is appended at the current end of the payload.
            let effective_byte_pos = effective_byte_pos(param, uds);

            if uds.len() < effective_byte_pos {
                uds.extend(vec![0x0; effective_byte_pos.saturating_sub(uds.len())]);
            }
            let short_name = param.short_name().ok_or_else(|| {
                DiagServiceError::InvalidDatabase(format!(
                    "Unable to find short name for param: {}",
                    param.short_name().unwrap_or_default()
                ))
            })?;

            // When BYTE-POSITION is absent, pass effective_byte_pos as
            // parent_byte_pos so that the inner encode writes at the
            // correct absolute position (param.byte_position() returns 0).
            let parent_byte_pos = if param.has_byte_position() {
                0
            } else {
                effective_byte_pos
            };

            self.map_param_to_uds(
                param,
                json_values.get(short_name),
                uds,
                parent_byte_pos,
                Some(json_values),
                enc,
            )?;
        }
        Ok(())
    }
}

/// Convert a *physical* value string (e.g. a `PHYSICAL-DEFAULT-VALUE` or
/// `PHYS-CONSTANT-VALUE`) into a [`serde_json::Value`] for compu-method encoding.
///
/// Unlike [`str_to_json_value`], which parses a value against the *coded*
/// datatype, physical values may be text-table keys (e.g. `"ACTIVE"`).
/// Numeric strings become `Value::Number`; all other strings are kept as
/// `Value::String` so a downstream `TEXTTABLE` compu method can resolve them
/// to the coded value.
fn resolve_required_param<S: AsRef<str>>(
    provided_value: Option<&serde_json::Value>,
    dop: &datatypes::DataOperation,
    default_value: impl FnOnce() -> Option<S>,
    param_name: &str,
    request_encoding: BinaryEncoding,
) -> Result<(serde_json::Value, BinaryEncoding), DiagServiceError> {
    // Values provided by the client use the request encoding, while defaults
    // from the database are always hex coded.
    if let Some(value) = provided_value {
        return Ok((value.clone(), request_encoding));
    }
    match dop.variant()? {
        datatypes::DataOperationVariant::Normal(_) => {
            let str_val = default_value().ok_or_else(|| {
                DiagServiceError::InvalidRequest(format!(
                    "Required parameter '{param_name}' missing",
                ))
            })?;
            Ok((
                phys_value_str_to_json(str_val.as_ref()),
                BinaryEncoding::Hex,
            ))
        }
        _ => Err(DiagServiceError::InvalidRequest(format!(
            "Required parameter '{param_name}' missing",
        ))),
    }
}

fn phys_value_str_to_json(value: &str) -> serde_json::Value {
    if let Ok(number) = try_parse_str_as_json_number(value) {
        number
    } else {
        serde_json::Value::from(value)
    }
}

fn try_parse_str_as_json_number(value: &str) -> Result<serde_json::Value, DiagServiceError> {
    if let Ok(number) = value.parse::<i64>() {
        Ok(serde_json::Value::Number(number.into()))
    } else if let Ok(number) = value.parse::<u64>() {
        Ok(serde_json::Value::Number(number.into()))
    } else if let Ok(number) = value.parse::<f64>() {
        let float = serde_json::Number::from_f64(number).ok_or_else(|| {
            DiagServiceError::ParameterConversionError(format!(
                "Failed to parse string '{value}' as a number"
            ))
        })?;

        Ok(serde_json::Value::Number(float))
    } else {
        Err(DiagServiceError::ParameterConversionError(format!(
            "Failed to parse string '{value}' as a number"
        )))
    }
}

/// Returns the ODX class name of `dop` if it must not be used in a REQUEST.
///
/// ISO 22901-1:2008 7.3.6.10.1: "Only STRUCTURE and END-OF-PDU-FIELD are usable
/// directly or indirectly inside a REQUEST." ASAM MCD-2D ODX 2.2 additionally forbids
/// an END-OF-PDU-FIELD referencing an ENV-DATA-DESC inside a REQUEST.
/// DTC-DOPs are simple DOPs and therefore not covered here.
fn forbidden_request_dop_class(
    dop: &datatypes::DataOperation,
) -> Result<Option<&'static str>, DiagServiceError> {
    Ok(match dop.variant()? {
        datatypes::DataOperationVariant::StaticField(_) => Some("STATIC-FIELD"),
        datatypes::DataOperationVariant::DynamicLengthField(_) => Some("DYNAMIC-LENGTH-FIELD"),
        datatypes::DataOperationVariant::Mux(_) => Some("MUX"),
        datatypes::DataOperationVariant::EnvDataDesc(_) => Some("ENV-DATA-DESC"),
        datatypes::DataOperationVariant::EnvData(_) => Some("ENV-DATA"),
        datatypes::DataOperationVariant::EndOfPdu(end_of_pdu)
            if end_of_pdu
                .field()
                .is_some_and(|f| f.env_data_desc().is_some()) =>
        {
            Some("END-OF-PDU-FIELD referencing an ENV-DATA-DESC")
        }
        _ => None,
    })
}

fn forbidden_in_request_error(class: &str, param: &datatypes::Parameter) -> DiagServiceError {
    DiagServiceError::InvalidDatabase(format!(
        "Parameter '{}' references a {class}, which is not allowed in a REQUEST (ISO 22901-1:2008 \
         7.3.6.10.1)",
        param.short_name().unwrap_or_default()
    ))
}

/// Rejects DOPs that ODX does not allow inside a REQUEST, see
/// [`forbidden_request_dop_class`].
fn reject_dop_forbidden_in_request(
    dop: &datatypes::DataOperation,
    param: &datatypes::Parameter,
) -> Result<(), DiagServiceError> {
    match forbidden_request_dop_class(dop)? {
        Some(class) => Err(forbidden_in_request_error(class, param)),
        None => Ok(()),
    }
}

/// Absolute byte position of a top-level request param. Without
/// BYTE-POSITION the param follows the data encoded so far.
fn effective_byte_pos(param: &datatypes::Parameter, uds: &[u8]) -> usize {
    if param.has_byte_position() {
        param.byte_position() as usize
    } else {
        uds.len()
    }
}

/// Builds a request from caller-provided raw bytes.
///
/// The raw bytes replace all non-constant params. CODED-CONSTs before the
/// first non-constant param (in database order) and all positioned
/// CODED-CONSTs form the header in front of the raw bytes. CODED-CONSTs
/// without BYTE-POSITION after it follow the raw bytes.
fn encode_raw_payload(
    mapped_params: &[datatypes::Parameter],
    raw: Vec<u8>,
    uds: &mut Vec<u8>,
) -> Result<(), DiagServiceError> {
    let first_non_const = mapped_params
        .iter()
        .position(|p| p.specific_data_as_coded_const().is_none())
        .unwrap_or(mapped_params.len());

    let (trailing, header): (Vec<_>, Vec<_>) = mapped_params
        .iter()
        .enumerate()
        .filter(|(_, p)| p.specific_data_as_coded_const().is_some())
        .partition(|(i, p)| *i > first_non_const && !p.has_byte_position());

    for (_, param) in header {
        let base = if param.has_byte_position() {
            0
        } else {
            uds.len()
        };
        encode_coded_const(param, uds, base)?;
    }
    uds.extend(raw);
    for (_, param) in trailing {
        let pos = uds.len();
        encode_coded_const(param, uds, pos)?;
    }
    Ok(())
}

/// Encodes a CODED-CONST param at `base_byte_pos + BYTE-POSITION`.
fn encode_coded_const(
    param: &datatypes::Parameter,
    uds: &mut Vec<u8>,
    base_byte_pos: usize,
) -> Result<(), DiagServiceError> {
    let coded_const = param.specific_data_as_coded_const().ok_or_else(|| {
        DiagServiceError::InvalidDatabase(format!(
            "Param '{}' is not a CodedConst",
            param.short_name().unwrap_or_default()
        ))
    })?;
    let diag_type: datatypes::DiagCodedType = coded_const
        .diag_coded_type()
        .and_then(|t| {
            let type_: Option<datatypes::DiagCodedType> = t.try_into().ok();
            type_
        })
        .ok_or(DiagServiceError::InvalidDatabase(format!(
            "Param '{}' is missing DiagCodedType",
            param.short_name().unwrap_or_default()
        )))?;
    let coded_const_value = coded_const
        .coded_value()
        .ok_or(DiagServiceError::InvalidDatabase(format!(
            "Param '{}' is missing coded value",
            param.short_name().unwrap_or_default()
        )))?;

    let const_json_value = if let Ok(number) = try_parse_str_as_json_number(coded_const_value) {
        number
    } else {
        str_to_json_value(coded_const_value, diag_type.base_datatype())?
    };

    let uds_val = json_value_to_uds_data(
        &diag_type,
        None,
        None,
        &const_json_value,
        BinaryEncoding::Hex,
    )
    .inspect_err(|e| {
        tracing::error!(
            error = ?e,
            "Failed to convert CodedConst coded value to UDS data for parameter '{}'",
            param.short_name().unwrap_or_default()
        );
    })?;

    diag_type.encode(
        uds_val,
        uds,
        base_byte_pos.saturating_add(param.byte_position() as usize),
        param.bit_position() as usize,
    )
}

#[cfg(test)]
mod tests {
    fn hex_param_map(values: HashMap<String, serde_json::Value>) -> UdsPayloadData {
        UdsPayloadData::ParameterMap(values, BinaryEncoding::Hex)
    }

    use cda_interfaces::{
        PayloadDecoder, PayloadEncoder, diagservices::UdsPayloadData, service_ids, util::std_ext,
    };
    use cda_plugin_security::{DefaultSecurityPluginData, mock::StrictRawTestSecurityPlugin};
    use serde_json::json;

    use super::*;
    use crate::diag_kernel::test_utils::ecu_manager_builder::{
        ForbiddenRequestDop, InvalidInternalConstrServiceOptions,
        create_ecu_manager_with_bytefield_invalid_internal_constr_service,
        create_ecu_manager_with_coded_const_in_struct_service,
        create_ecu_manager_with_end_pdu_request_service,
        create_ecu_manager_with_forbidden_request_dop,
        create_ecu_manager_with_invalid_internal_constr_service,
        create_ecu_manager_with_length_key_request_service,
        create_ecu_manager_with_multiple_routine_control_services,
        create_ecu_manager_with_multiple_write_did_services, create_ecu_manager_with_mux_service,
        create_ecu_manager_with_mux_service_and_default_case,
        create_ecu_manager_with_param_length_info_service,
        create_ecu_manager_with_phys_const_normal_dop_service,
        create_ecu_manager_with_phys_const_structure_dop_service,
        create_ecu_manager_with_phys_const_text_table_service,
        create_ecu_manager_with_struct_service,
        create_ecu_manager_with_trailing_coded_const_after_leading_length_service,
        create_ecu_manager_with_trailing_param_after_param_length_info_service,
        create_ecu_manager_with_value_default_text_table_service,
        create_ecu_manager_with_write_did_services_and_plugin,
    };

    macro_rules! skip_sec_plugin {
        () => {{
            let skip_sec_plugin: DynamicPlugin = Box::new(());
            skip_sec_plugin
        }};
    }

    fn create_payload(data: Vec<u8>) -> cda_interfaces::ServicePayload {
        cda_interfaces::ServicePayload {
            data,
            source_address: 0,
            target_address: 0,
            new_session: None,
            new_security: None,
        }
    }

    async fn test_mux_from_uds_and_rejected_to_uds(
        ecu_manager: super::super::ecumanager::EcuManager<DefaultSecurityPluginData>,
        service: &cda_interfaces::DiagComm,
        sid: u8,
        data: &[u8],
        mux_1_json: serde_json::Value,
    ) {
        let response = ecu_manager
            .convert_from_uds(service, &create_payload(data.to_owned()), true, None)
            .await
            .unwrap();

        let expected_response_json = {
            let mut merged = mux_1_json.clone();
            merged
                .as_object_mut()
                .unwrap()
                .insert("test_service_pos_sid".to_string(), json!(sid));
            merged
        };

        assert_eq!(
            response
                .serialize_to_json(cda_interfaces::BinaryEncoding::Hex)
                .unwrap()
                .data,
            expected_response_json
        );

        // MUX is not allowed in a REQUEST (ISO 22901-1:2008 7.3.6.10.1)
        let payload_data = hex_param_map(serde_json::from_value(mux_1_json).unwrap());
        let err = ecu_manager
            .create_uds_payload(service, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DiagServiceError::InvalidDatabase(msg) if msg.contains("MUX")),
            "{err:?}"
        );
    }

    async fn validate_struct_payload(struct_byte_pos: u32) {
        let (ecu_manager, service, sid, struct_byte_len) =
            create_ecu_manager_with_struct_service(struct_byte_pos);

        let test_value = json!({
            "param1": 0x1234,
            "param2": 42.42,
            "param3": "test"
        });

        let payload_data = hex_param_map(
            [("main_param".to_string(), test_value)]
                .into_iter()
                .collect(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        let service_payload = result.unwrap();

        assert_eq!(
            service_payload.data.len(),
            struct_byte_pos.saturating_add(struct_byte_len) as usize
        );

        assert_eq!(service_payload.data.first().copied(), Some(sid));

        let payload = service_payload
            .data
            .get(struct_byte_pos as usize..)
            .unwrap();

        assert_eq!(payload.first().copied(), Some(0x12));
        assert_eq!(payload.get(1).copied(), Some(0x34));

        let float_bytes = 42.42f32.to_be_bytes();
        assert_eq!(payload.get(2..6), Some(&float_bytes[..]));

        assert_eq!(payload.get(6..10), Some(&b"test"[..]));
    }

    #[tokio::test]
    async fn test_map_struct_to_uds() {
        validate_struct_payload(1).await;
    }

    #[tokio::test]
    async fn test_map_struct_to_uds_with_gap_in_payload() {
        validate_struct_payload(5).await;
    }

    #[tokio::test]
    async fn test_map_struct_to_uds_missing_parameter() {
        let (ecu_manager, service, _, _) = create_ecu_manager_with_struct_service(1);

        let test_value = json!({
            "param1": 0x1234
        });

        let payload_data = hex_param_map(
            [("main_param".to_string(), test_value)]
                .into_iter()
                .collect(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(
                e.to_string()
                    .contains("Required parameter 'param2' missing")
            );
        }
    }

    #[tokio::test]
    async fn test_map_struct_to_uds_invalid_json_type() {
        let (ecu_manager, service, _, _) = create_ecu_manager_with_struct_service(1);

        let test_value = json!([1, 2, 3]);

        let payload_data = hex_param_map(
            [("main_param".to_string(), test_value)]
                .into_iter()
                .collect(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("Expected value to be object type"));
        }
    }

    #[tokio::test]
    async fn test_convert_to_uds_value_exceeds_bit_len() {
        let struct_byte_pos = 1;
        let (ecu_manager, service, _sid, _struct_byte_len) =
            create_ecu_manager_with_struct_service(struct_byte_pos);

        let test_value = json!({
            "param1": 0x0012_3456,  // exceeds 16 bits
            "param2": 42.42,
            "param3": "test"
        });

        let payload_data = hex_param_map(
            [("main_param".to_string(), test_value)]
                .into_iter()
                .collect(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        let conversion_error = result.unwrap_err();
        assert!(
            conversion_error
                .to_string()
                .contains("1193046 exceeds maximum 65535 for bit length 16")
        );
    }

    #[tokio::test]
    async fn test_normal_dop_internal_not_valid_range_is_rejected() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_invalid_internal_constr_service(
            InvalidInternalConstrServiceOptions {
                interval_type: datatypes::IntervalType::Closed,
                linear: false,
                length_key: false,
            },
        );

        let invalid_payload = hex_param_map([("value".to_owned(), json!(7))].into_iter().collect());
        let error = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(invalid_payload), None)
            .await
            .expect_err("value in NOT_VALID range should be rejected");
        assert!(
            matches!(&error, DiagServiceError::InvalidRequest(message) if message.contains("value") && message.contains("NOT-VALID")),
            "{error:?}"
        );

        for value in [4, 11] {
            let valid_payload =
                hex_param_map([("value".to_owned(), json!(value))].into_iter().collect());
            let uds_payload = ecu_manager
                .create_uds_payload(&service, &skip_sec_plugin!(), Some(valid_payload), None)
                .await
                .expect("value outside NOT_VALID range should encode");
            assert_eq!(uds_payload.data, vec![sid, value]);
        }
    }

    #[tokio::test]
    async fn test_normal_dop_internal_not_valid_open_range() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_invalid_internal_constr_service(
            InvalidInternalConstrServiceOptions {
                interval_type: datatypes::IntervalType::Open,
                linear: false,
                length_key: false,
            },
        );

        for value in [5, 10] {
            let payload = hex_param_map([("value".to_owned(), json!(value))].into_iter().collect());
            let result = ecu_manager
                .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
                .await
                .expect("open endpoint should encode");
            assert_eq!(result.data, vec![sid, value]);
        }
        let payload = hex_param_map([("value".to_owned(), json!(7))].into_iter().collect());
        let error = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
            .await
            .expect_err("value inside open range should be rejected");
        assert!(
            matches!(error, DiagServiceError::InvalidRequest(message) if message.contains("NOT-VALID"))
        );
    }

    #[tokio::test]
    async fn test_bytefield_internal_not_valid_open_range() {
        let (ecu_manager, service, sid) =
            create_ecu_manager_with_bytefield_invalid_internal_constr_service();

        // The NOT-VALID interval is open, so both byte-field endpoints are accepted.
        for (physical, internal) in [("0x05", 5), ("0x0a", 10)] {
            let payload = hex_param_map(
                [("value".to_owned(), json!(physical))]
                    .into_iter()
                    .collect(),
            );
            let result = ecu_manager
                .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
                .await
                .expect("open byte-field endpoint should encode");
            assert_eq!(result.data, vec![sid, internal]);
        }

        // An interior byte-field value must still be rejected.
        let payload = hex_param_map([("value".to_owned(), json!("0x07"))].into_iter().collect());
        let error = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
            .await
            .expect_err("byte field inside open range should be rejected");
        assert!(
            matches!(error, DiagServiceError::InvalidRequest(message) if message.contains("NOT-VALID"))
        );
    }

    #[tokio::test]
    async fn test_normal_dop_internal_not_valid_infinite_range() {
        let (ecu_manager, service, _) = create_ecu_manager_with_invalid_internal_constr_service(
            InvalidInternalConstrServiceOptions {
                interval_type: datatypes::IntervalType::Infinite,
                linear: false,
                length_key: false,
            },
        );

        for value in [0, 7, 255] {
            let payload = hex_param_map([("value".to_owned(), json!(value))].into_iter().collect());
            let error = ecu_manager
                .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
                .await
                .expect_err("value in unbounded range should be rejected");
            assert!(
                matches!(error, DiagServiceError::InvalidRequest(message) if message.contains("NOT-VALID"))
            );
        }
    }

    #[tokio::test]
    async fn test_normal_dop_internal_not_valid_range_after_linear_conversion() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_invalid_internal_constr_service(
            InvalidInternalConstrServiceOptions {
                interval_type: datatypes::IntervalType::Closed,
                linear: true,
                length_key: false,
            },
        );

        // The fixture uses internal = (physical - 10) / 2 and rejects internal values in [5, 10].
        // Physical 10 is in that range, but its internal value 0 must still be accepted.
        for (physical, internal) in [(10, 0), (32, 11)] {
            let payload = hex_param_map(
                [("value".to_owned(), json!(physical))]
                    .into_iter()
                    .collect(),
            );
            let result = ecu_manager
                .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
                .await
                .expect("internal value outside range should encode");
            assert_eq!(result.data, vec![sid, internal]);
        }
        // Physical 24 is outside [5, 10], but its internal value 7 must be rejected.
        let payload = hex_param_map([("value".to_owned(), json!(24))].into_iter().collect());
        let error = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
            .await
            .expect_err("internal value inside range should be rejected");
        assert!(
            matches!(error, DiagServiceError::InvalidRequest(message) if message.contains("NOT-VALID"))
        );
    }

    #[tokio::test]
    async fn test_length_key_internal_not_valid_range() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_invalid_internal_constr_service(
            InvalidInternalConstrServiceOptions {
                interval_type: datatypes::IntervalType::Closed,
                linear: false,
                length_key: true,
            },
        );

        let payload = hex_param_map([("value".to_owned(), json!(7))].into_iter().collect());
        let error = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
            .await
            .expect_err("length key inside range should be rejected");
        assert!(
            matches!(error, DiagServiceError::InvalidRequest(message) if message.contains("NOT-VALID"))
        );

        let payload = hex_param_map([("value".to_owned(), json!(4))].into_iter().collect());
        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload), None)
            .await
            .expect("length key outside range should encode");
        assert_eq!(result.data, vec![sid, 4]);
    }

    #[tokio::test]
    async fn test_phys_const_normal_dop_to_uds() {
        let (ecu_manager, dc, _sid) = create_ecu_manager_with_phys_const_normal_dop_service();

        let json_payload = json!({
            "DID": 61840
        });

        let payload_data = hex_param_map(serde_json::from_value(json_payload).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_ok());
        let service_payload = result.unwrap();
        let uds_bytes = &service_payload.data;

        assert_eq!(
            uds_bytes.first().copied().unwrap(),
            0x22,
            "First byte should be RDBI SID 0x22"
        );
        assert_eq!(
            uds_bytes.get(1).copied().unwrap(),
            0xF1,
            "DID high byte should be 0xF1"
        );
        assert_eq!(
            uds_bytes.get(2).copied().unwrap(),
            0x90,
            "DID low byte should be 0x90"
        );
    }

    #[tokio::test]
    async fn test_phys_const_structure_dop_to_uds() {
        let (ecu_manager, dc, _sid) = create_ecu_manager_with_phys_const_structure_dop_service();

        let json_payload = json!({
            "DID": 61840,
            "DREC": {
                "sub_param1": 0x1234,
                "sub_param2": 0xAB
            }
        });

        let payload_data = hex_param_map(serde_json::from_value(json_payload).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_ok());
        let service_payload = result.unwrap();
        let uds_bytes = &service_payload.data;

        assert_eq!(uds_bytes.first().copied().unwrap(), 0x2E);
        assert_eq!(uds_bytes.get(1).copied().unwrap(), 0xF1);
        assert_eq!(uds_bytes.get(2).copied().unwrap(), 0x90);
        assert_eq!(uds_bytes.get(3).copied().unwrap(), 0x12);
        assert_eq!(uds_bytes.get(4).copied().unwrap(), 0x34);
        assert_eq!(uds_bytes.get(5).copied().unwrap(), 0xAB);
    }

    #[tokio::test]
    async fn test_phys_const_structure_dop_roundtrip() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_phys_const_structure_dop_service();

        let json_payload = json!({
            "DID": 61840,
            "DREC": {
                "sub_param1": 10,
                "sub_param2": 255
            }
        });

        let payload_data = hex_param_map(serde_json::from_value(json_payload).unwrap());

        let encode_result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;
        assert!(encode_result.is_ok());
        let mut service_payload = encode_result.unwrap();

        if let Some(byte) = service_payload.data.get_mut(0) {
            *byte = sid;
        }

        let decode_result = ecu_manager
            .convert_from_uds(&dc, &service_payload, true, None)
            .await;

        assert!(decode_result.is_ok());
        let mapped = decode_result.unwrap();

        assert!(mapped.mapped_data.is_some());
        let mapped_data = mapped.mapped_data.unwrap();

        assert!(
            mapped_data.data.contains_key("DID"),
            "DID should survive roundtrip"
        );
        assert!(
            matches!(mapped_data.data.get("DREC").map(crate::diag_kernel::diagservices::DiagDataTypeContainer::decoded_value), Some(crate::diag_kernel::diagservices::DiagDataTypeContainer::Struct(fields)) if fields.contains_key("sub_param1")),
            "sub_param1 should survive roundtrip"
        );
        assert!(
            matches!(mapped_data.data.get("DREC").map(crate::diag_kernel::diagservices::DiagDataTypeContainer::decoded_value), Some(crate::diag_kernel::diagservices::DiagDataTypeContainer::Struct(fields)) if fields.contains_key("sub_param2")),
            "sub_param2 should survive roundtrip"
        );
    }

    #[tokio::test]
    async fn test_mux_from_uds_and_rejected_to_uds_case_1() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_mux_service(None, None, None);
        let param_1_value: f32 = 13.37;
        let param_1_bytes = param_1_value.to_be_bytes();
        #[rustfmt::skip]
        let data = [
            sid,
            0xff,
            0x00,
            0x05,
            param_1_bytes[0], param_1_bytes[1], param_1_bytes[2], param_1_bytes[3],
            0x07,
        ];

        let mux_1_json = json!({
           "mux_1_param": {
                "Selector": 5,
                "mux_1_case_1": {
                    "mux_1_case_1_param_1": param_1_value,
                    "mux_1_case_1_param_2": 7
                }
            },
        });

        test_mux_from_uds_and_rejected_to_uds(ecu_manager, &service, sid, &data, mux_1_json).await;
    }

    #[tokio::test]
    async fn test_mux_from_uds_and_rejected_to_uds_case_2() {
        let (ecu_manager, service, sid) = create_ecu_manager_with_mux_service(None, None, None);
        #[rustfmt::skip]
        let data = [
            sid,
            0xff,
            0x00,
            0xaa,
            0xff,
            0x42,
            0x42,
            0x00,
            0x74, 0x65, 0x73, 0x74
        ];

        let mux_1_json = json!({
            "mux_1_param": {
                "Selector": 0xaa,
                "mux_1_case_2": {
                    "mux_1_case_2_param_1": 0x4242,
                    "mux_1_case_2_param_2": "test"
                }
            }
        });

        test_mux_from_uds_and_rejected_to_uds(ecu_manager, &service, sid, &data, mux_1_json).await;
    }

    #[tokio::test]
    async fn test_mux_from_uds_and_rejected_to_uds_case_3() {
        use cda_database::datatypes::{DataType, database_builder::EcuDataBuilder};

        let mut db_builder = EcuDataBuilder::new();
        let ascii_string_diag_type =
            db_builder.create_diag_coded_type_standard_length(32, DataType::AsciiString);
        let compu_identical =
            db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
        let switch_key_dop = db_builder.create_regular_normal_dop(
            "switch_key_dop",
            ascii_string_diag_type,
            compu_identical,
        );
        let switch_key = db_builder.create_switch_key(0, Some(0), Some(switch_key_dop));

        let (ecu_manager, service, sid) =
            create_ecu_manager_with_mux_service(Some(db_builder), Some(switch_key), None);
        #[rustfmt::skip]
        let data = [
            sid,
            0xff,
            0x74, 0x65, 0x73, 0x74,
        ];

        let mux_1_json = json!({
            "mux_1_param": {
                "Selector": "test",
            }
        });

        test_mux_from_uds_and_rejected_to_uds(ecu_manager, &service, sid, &data, mux_1_json).await;
    }

    #[tokio::test]
    async fn test_length_key_request_to_uds() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_length_key_request_service();

        let payload_data = hex_param_map(
            serde_json::from_value(json!({
                "length_indicator": 4,
                "value_param": 500
            }))
            .unwrap(),
        );

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();

        assert_eq!(result.data, vec![sid, 0x04, 0x01, 0xF4]);
    }

    #[tokio::test]
    async fn test_length_key_request_missing_value_fails() {
        let (ecu_manager, dc, _sid) = create_ecu_manager_with_length_key_request_service();

        let payload_data =
            hex_param_map(serde_json::from_value(json!({"value_param": 500})).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_err(), "Missing LENGTH-KEY input must fail");
    }

    #[tokio::test]
    async fn test_length_key_param_encode_zero_length() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_param_length_info_service();

        let payload_data =
            hex_param_map(serde_json::from_value(json!({"len_key": 0, "var_data": ""})).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();

        assert_eq!(result.data, vec![sid, 0x00]);
    }

    #[tokio::test]
    async fn test_length_key_param_encode_nonzero_length() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_param_length_info_service();

        let payload_data = hex_param_map(
            serde_json::from_value(json!({"len_key": 3, "var_data": "0xAA 0xBB 0xCC"})).unwrap(),
        );

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();

        assert_eq!(result.data, vec![sid, 0x03, 0xAA, 0xBB, 0xCC]);
    }

    #[tokio::test]
    async fn test_length_key_param_roundtrip() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_param_length_info_service();
        let pos_sid = sid.saturating_add(cda_interfaces::UDS_ID_RESPONSE_BITMASK);

        let payload_data = hex_param_map(
            serde_json::from_value(json!({"len_key": 3, "var_data": "0xAA 0xBB 0xCC"})).unwrap(),
        );
        let encoded = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();

        assert_eq!(encoded.data, vec![sid, 0x03, 0xAA, 0xBB, 0xCC]);

        let response_bytes = vec![pos_sid, 0x03, 0xAA, 0xBB, 0xCC];
        let decoded = ecu_manager
            .convert_from_uds(&dc, &create_payload(response_bytes), true, None)
            .await
            .unwrap();

        let json_out = decoded
            .serialize_to_json(cda_interfaces::BinaryEncoding::Hex)
            .unwrap()
            .data;
        assert_eq!(json_out.get("var_data"), Some(&json!("0xAA 0xBB 0xCC")));
        assert_eq!(json_out.get("len_key"), Some(&json!(3)));
    }

    #[tokio::test]
    async fn test_length_key_param_roundtrip_base64() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_param_length_info_service();
        let pos_sid = sid.saturating_add(cda_interfaces::UDS_ID_RESPONSE_BITMASK);

        let payload_data = UdsPayloadData::ParameterMap(
            serde_json::from_value(json!({"len_key": 3, "var_data": "qrvM"})).unwrap(),
            BinaryEncoding::Base64,
        );
        let encoded = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();
        assert_eq!(encoded.data, vec![sid, 0x03, 0xAA, 0xBB, 0xCC]);

        // Hex input must be rejected when base64 is selected.
        let hex_payload = UdsPayloadData::ParameterMap(
            serde_json::from_value(json!({"len_key": 3, "var_data": "0xAA 0xBB 0xCC"})).unwrap(),
            BinaryEncoding::Base64,
        );
        assert!(
            ecu_manager
                .create_uds_payload(&dc, &skip_sec_plugin!(), Some(hex_payload), None)
                .await
                .is_err()
        );

        let response_bytes = vec![pos_sid, 0x03, 0xAA, 0xBB, 0xCC];
        let decoded = ecu_manager
            .convert_from_uds(&dc, &create_payload(response_bytes), true, None)
            .await
            .unwrap();
        let json_out = decoded
            .serialize_to_json(BinaryEncoding::Base64)
            .unwrap()
            .data;
        assert_eq!(json_out.get("var_data"), Some(&json!("qrvM")));
        assert_eq!(json_out.get("len_key"), Some(&json!(3)));
    }

    #[tokio::test]
    async fn test_trailing_param_after_param_length_info_roundtrip() {
        let (ecu_manager, dc, sid) =
            create_ecu_manager_with_trailing_param_after_param_length_info_service();
        let pos_sid = sid.saturating_add(cda_interfaces::UDS_ID_RESPONSE_BITMASK);

        let payload_data = hex_param_map(
            serde_json::from_value(json!({
                "len_key": 3,
                "var_data": "0xAA 0xBB 0xCC",
                "suffix": 500,
            }))
            .unwrap(),
        );

        let encoded = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();

        assert_eq!(
            encoded.data,
            vec![sid, 0x03, 0xAA, 0xBB, 0xCC, 0x01, 0xF4],
            "suffix must be placed after the variable-length data, not at byte 0"
        );

        let response_bytes = vec![pos_sid, 0x03, 0xAA, 0xBB, 0xCC, 0x01, 0xF4];
        let decoded = ecu_manager
            .convert_from_uds(&dc, &create_payload(response_bytes), true, None)
            .await
            .unwrap();

        let json_out = decoded
            .serialize_to_json(cda_interfaces::BinaryEncoding::Hex)
            .unwrap()
            .data;
        assert_eq!(json_out.get("len_key"), Some(&json!(3)));
        assert_eq!(json_out.get("var_data"), Some(&json!("0xAA 0xBB 0xCC")));
        assert_eq!(
            json_out.get("suffix"),
            Some(&json!(500)),
            "suffix must be decoded from bytes after var_data, not from the (absent) static byte \
             position"
        );
    }

    #[tokio::test]
    async fn test_coded_const_in_struct_is_encoded() {
        let (ecu_manager, dc, sid) = create_ecu_manager_with_coded_const_in_struct_service();
        let payload_data = hex_param_map(
            serde_json::from_value(json!({ "main_param": { "value": 0x1234 } })).unwrap(),
        );
        let encoded = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap();
        assert_eq!(encoded.data, vec![sid, 0xAB, 0x12, 0x34]);
    }

    #[tokio::test]
    async fn test_trailing_coded_const_after_leading_length_param() {
        // 0x1234 instead of 0x0000 ensures the constant is not ORed into bytes 0..2.
        // A SID without BYTE-POSITION must still be encoded at byte 0.
        for (trailer, trailer_bytes, sid_without_byte_pos) in [
            ("0", [0x00, 0x00], false),
            ("4660", [0x12, 0x34], false),
            ("0", [0x00, 0x00], true),
            ("4660", [0x12, 0x34], true),
        ] {
            let (ecu_manager, dc, sid) =
                create_ecu_manager_with_trailing_coded_const_after_leading_length_service(
                    trailer,
                    sid_without_byte_pos,
                );
            let mut expected = vec![sid, 0x01, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC];
            expected.extend(trailer_bytes);

            let payload_data =
                hex_param_map(serde_json::from_value(json!({ "cert": "0xAA 0xBB 0xCC" })).unwrap());
            let encoded = ecu_manager
                .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
                .await
                .unwrap();
            assert_eq!(
                encoded.data, expected,
                "trailing coded const must follow the leading-length param \
                 (sid_without_byte_pos={sid_without_byte_pos})"
            );

            let raw = UdsPayloadData::Raw(vec![0x00, 0x03, 0xAA, 0xBB, 0xCC]);
            let encoded = ecu_manager
                .create_uds_payload(&dc, &skip_sec_plugin!(), Some(raw), None)
                .await
                .unwrap();
            assert_eq!(
                encoded.data, expected,
                "trailing coded const must follow raw payload data \
                 (sid_without_byte_pos={sid_without_byte_pos})"
            );

            let mut response = vec![
                sid.saturating_add(cda_interfaces::UDS_ID_RESPONSE_BITMASK),
                0x01,
                0x00,
                0x03,
                0xAA,
                0xBB,
                0xCC,
            ];
            response.extend(trailer_bytes);
            let decoded = ecu_manager
                .convert_from_uds(&dc, &create_payload(response), true, None)
                .await
                .unwrap_or_else(|e| {
                    panic!("decode failed (sid_without_byte_pos={sid_without_byte_pos}): {e}")
                });
            let json_out = decoded
                .serialize_to_json(cda_interfaces::BinaryEncoding::Hex)
                .unwrap()
                .data;
            assert_eq!(json_out.get("challenge"), Some(&json!("0xAA 0xBB 0xCC")));

            // MATCHING-REQUEST-PARAM: the request SID is read from response byte 1,
            // also when it has no BYTE-POSITION in the request.
            let decoded = ecu_manager
                .convert_from_uds(&dc, &create_payload(vec![0x7F, sid, 0x34]), true, None)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "negative response decode failed \
                         (sid_without_byte_pos={sid_without_byte_pos}): {e}"
                    )
                });
            assert_eq!(
                decoded.response_type,
                cda_interfaces::diagservices::DiagServiceResponseType::Negative
            );
        }
    }

    #[tokio::test]
    async fn test_process_parameter_map_unexpected_params_strict() {
        let (mut ecu_manager, service, _, _) = create_ecu_manager_with_struct_service(1);
        ecu_manager.strict_parameter_validation = true;

        let struct_value = json!({"param1": 0x1234u32, "param2": 1.0f32, "param3": "hello"});
        // bogus_param is at the top-level service parameter map, not defined in the service
        let payload_data = hex_param_map(
            [
                ("main_param".to_string(), struct_value),
                ("bogus_param".to_string(), json!("should be rejected")),
            ]
            .into_iter()
            .collect(),
        );

        // Strict mode: unexpected params cause a BadPayload error
        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(
                e.to_string().contains("Unexpected parameters in request"),
                "Expected unexpected parameter error, got: {e}"
            );
        }
    }

    #[tokio::test]
    async fn test_process_parameter_map_nested_unexpected_params_strict() {
        let (mut ecu_manager, service, _, _) = create_ecu_manager_with_struct_service(1);
        ecu_manager.strict_parameter_validation = true;

        // bogus_nested is inside the struct value, not defined in the struct's sub-params
        let struct_value = json!({"param1": 0x1234u32, "param2": 1.0f32, "param3": "hello", "bogus_nested": "reject me"});
        let payload_data = hex_param_map(
            [("main_param".to_string(), struct_value)]
                .into_iter()
                .collect(),
        );

        // Strict mode: unexpected nested params cause a BadPayload error
        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(
                e.to_string().contains("Unexpected parameters in request"),
                "Expected unexpected parameter error for nested param, got: {e}"
            );
        }
    }

    /// Verifies that `map_phys_const_param_to_uds` correctly handles a
    /// `PHYS-CONST` parameter whose `phys_constant_value` is a text-table key
    /// (e.g. "ACTIVE") rather than a numeric literal.
    ///
    /// Regression test: previously, calling `str_to_json_value("ACTIVE", UInt32)`
    /// tried to parse the text-table key as a numeric value and failed with
    /// "cannot parse as u32". The fix wraps non-numeric values as JSON strings,
    /// allowing the `TextTable` compu method to resolve them to the coded value.
    #[tokio::test]
    async fn test_phys_const_text_table_value_encodes_correctly() {
        let (ecu_manager, dc, _sid) = create_ecu_manager_with_phys_const_text_table_service();

        // No user-provided parameters - the PHYS-CONST "MODE" uses its
        // embedded phys_constant_value "ACTIVE" which maps to coded value 1
        // via the TextTable compu method.
        let payload_data = hex_param_map(serde_json::from_value(json!({})).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(
            result.is_ok(),
            "Encoding failed (text-table phys const value not resolved): {:?}",
            result.unwrap_err()
        );

        let service_payload = result.unwrap();
        let uds_bytes = &service_payload.data;

        // byte 0: SID coded const = 0x22 (ReadDataByIdentifier)
        assert_eq!(
            uds_bytes.first().copied().unwrap(),
            service_ids::READ_DATA_BY_IDENTIFIER,
            "SID byte should be 0x22 (ReadDataByIdentifier)"
        );
        // byte 1: MODE phys const "ACTIVE" -> text-table maps to coded value 1
        assert_eq!(
            uds_bytes.get(1).copied().unwrap(),
            0x01,
            "MODE byte should be 0x01 (text-table key 'ACTIVE' resolved to coded value 1)"
        );
    }

    /// Verifies that `map_param_value_to_uds` correctly handles a VALUE
    /// parameter whose `physical_default_value` is a text-table key
    /// (e.g. "ACTIVE") rather than a numeric literal.
    ///
    /// Regression test: currently, calling `str_to_json_value("ACTIVE", UInt32)`
    /// tries to parse the text-table key as a numeric value and fails with
    /// "cannot parse as u32". The fix should wrap non-numeric values as JSON
    /// strings, allowing the `TextTable` compu method to resolve them to the
    /// coded value.
    #[tokio::test]
    async fn test_value_default_text_table_value_encodes_correctly() {
        let (ecu_manager, dc, _sid) = create_ecu_manager_with_value_default_text_table_service();

        // No user-provided parameters - the VALUE param "MODE" uses its
        // embedded physical_default_value "ACTIVE" which should map to coded
        // value 1 via the TextTable compu method.
        let payload_data = hex_param_map(serde_json::from_value(json!({})).unwrap());

        let result = ecu_manager
            .create_uds_payload(&dc, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(
            result.is_ok(),
            "Encoding failed (text-table VALUE default value not resolved): {:?}",
            result.unwrap_err()
        );

        let service_payload = result.unwrap();
        let uds_bytes = &service_payload.data;

        // byte 0: SID coded const = 0x22 (ReadDataByIdentifier)
        assert_eq!(
            uds_bytes.first().copied().unwrap(),
            service_ids::READ_DATA_BY_IDENTIFIER,
            "SID byte should be 0x22 (ReadDataByIdentifier)"
        );
        // byte 1: MODE VALUE default "ACTIVE" -> text-table maps to coded value 1
        assert_eq!(
            uds_bytes.get(1).copied().unwrap(),
            0x01,
            "MODE byte should be 0x01 (text-table key 'ACTIVE' resolved to coded value 1)"
        );
    }

    /// Regression test for a fixed-count `EndOfPdu` array parameter (`min_items ==
    /// max_items == 2`), where each item is a struct containing a single
    /// leading-length-prefixed byte field (`RepeatedItem { leading_length_field:
    /// <leading-length ByteField> }`).
    ///
    /// Each `leading_length_field` value is encoded as `[len_byte, ...data]`. With
    /// two distinct 1-byte values (`0xAA` and `0xBB`), the correctly encoded
    /// request must contain BOTH items back-to-back:
    /// `SID, 0x01, 0xAA,  0x01, 0xBB` (6 bytes total).
    ///
    /// Before the fix, `map_param_value_to_uds`'s `EndOfPdu` handling computed the
    /// struct byte position once, outside the loop over array items, and reused it
    /// for every item. Since `DiagCodedType::encode` writes at an *absolute* byte
    /// offset (overwriting, not appending), every item after the first one clobbers
    /// the bytes of the previous item at the same offset. The resulting payload only
    /// contains the last-encoded item, i.e. `SID, 0x01, 0xBB` (3 bytes) - the first
    /// `RepeatedItem` entry (and its leading-length field) is silently lost.
    #[tokio::test]
    async fn test_end_of_pdu_request_encodes_all_items_not_just_last() {
        let (ecu_manager, service, sid) =
            create_ecu_manager_with_end_pdu_request_service(2, Some(2));

        let payload_data = hex_param_map(
            serde_json::from_value(json!({
                "repeated_items": [
                    { "leading_length_field": "AA" },
                    { "leading_length_field": "BB" }
                ]
            }))
            .unwrap(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        let service_payload = result
            .unwrap_or_else(|e| panic!("Encoding the two-item EndOfPdu request failed: {e:?}"));
        let uds_bytes = &service_payload.data;

        assert_eq!(
            uds_bytes.as_slice(),
            &[sid, 0x01, 0xAA, 0x01, 0xBB][..],
            "Expected both RepeatedItem entries to be appended sequentially, but the second item \
             overwrote the first at the same absolute byte offset"
        );
    }

    /// Regression test for the `EndOfPdu` item-count validation bug where the
    /// comparison `max > value_len` was used instead of `value_len > max`.
    ///
    /// With `min_items = 1` and `max_items = Some(20)`, providing a single item is valid
    /// (`1` is within `[1, 20]`), but the buggy comparison (`20 > 1` => `true`) incorrectly
    /// rejected the request with "`EndOfPdu` expected different amount of items".
    #[tokio::test]
    async fn test_end_of_pdu_accepts_item_count_within_min_max_range() {
        let (ecu_manager, service, sid) =
            create_ecu_manager_with_end_pdu_request_service(1, Some(20));

        let payload_data = hex_param_map(
            serde_json::from_value(json!({
                "repeated_items": [
                    { "leading_length_field": "AA" }
                ]
            }))
            .unwrap(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        let service_payload = result.unwrap_or_else(|e| {
            panic!(
                "Encoding a single-item EndOfPdu request (within min/max range) should succeed, \
                 but failed with: {e:?}"
            )
        });

        assert_eq!(service_payload.data.as_slice(), &[sid, 0x01, 0xAA][..]);
    }

    /// Regression test ensuring that providing MORE items than `max_number_of_items`
    /// is still correctly rejected after fixing the comparison direction.
    #[tokio::test]
    async fn test_end_of_pdu_rejects_item_count_above_max() {
        let (ecu_manager, service, _sid) =
            create_ecu_manager_with_end_pdu_request_service(1, Some(1));

        let payload_data = hex_param_map(
            serde_json::from_value(json!({
                "repeated_items": [
                    { "leading_length_field": "AA" },
                    { "leading_length_field": "BB" }
                ]
            }))
            .unwrap(),
        );

        let result = ecu_manager
            .create_uds_payload(&service, &skip_sec_plugin!(), Some(payload_data), None)
            .await;

        assert!(
            result.is_err(),
            "Expected an error when providing more items than max_number_of_items allows"
        );
    }

    /// Unmatched raw prefix with the default plugin keeps the `NotFound` behavior.
    #[tokio::test]
    async fn test_check_genericservice_unmatched_prefix_default_plugin_not_found() {
        let ecu_manager =
            create_ecu_manager_with_write_did_services_and_plugin::<StrictRawTestSecurityPlugin>();
        let plugin: DynamicPlugin = Box::new(StrictRawTestSecurityPlugin);
        let result = ecu_manager
            .check_genericservice(&plugin, vec![0x2E, 0x01, 0xFE])
            .await;
        assert!(matches!(result, Err(DiagServiceError::NotFound(_))));
    }

    /// Unmatched raw prefix with the void plugin keeps the `NotFound` behavior.
    #[tokio::test]
    async fn test_check_genericservice_unmatched_prefix_void_plugin_not_found() {
        let ecu_manager =
            create_ecu_manager_with_write_did_services_and_plugin::<StrictRawTestSecurityPlugin>();
        let result = ecu_manager
            .check_genericservice(&skip_sec_plugin!(), vec![0x2E, 0x01, 0xFE])
            .await;
        assert!(matches!(result, Err(DiagServiceError::NotFound(_))));
    }

    /// A plugin allowing the raw request lets it pass without state transitions.
    #[tokio::test]
    async fn test_check_genericservice_unmatched_prefix_permissive_plugin_ok() {
        use cda_plugin_security::mock::TestSecurityPlugin;
        let ecu_manager =
            create_ecu_manager_with_write_did_services_and_plugin::<TestSecurityPlugin>();
        let plugin: DynamicPlugin = Box::new(TestSecurityPlugin);
        let payload = ecu_manager
            .check_genericservice(&plugin, vec![0x2E, 0x01, 0xFE])
            .await
            .expect("permissive plugin must allow raw request");
        assert_eq!(payload.data, vec![0x2E, 0x01, 0xFE]);
        assert!(payload.new_session.is_none());
        assert!(payload.new_security.is_none());
    }

    /// Regression test for `check_genericservice` incorrectly matching services
    /// by SID alone. When multiple services share the same SID (e.g. several
    /// `WriteDataByIdentifier` services, each for a different DID, all sharing
    /// SID `0x2E`), the raw payload bytes *following* the SID (the DID) must
    /// also be compared, otherwise an arbitrary same-SID service can be
    /// selected - resulting in the wrong service being used for the
    /// precondition/access check (and thus the wrong service name being
    /// reported in any resulting error).
    #[tokio::test]
    async fn test_check_genericservice_matches_correct_did_not_first_same_sid_service() {
        let (
            ecu_manager,
            unrestricted_did,
            unrestricted_name,
            programming_only_did,
            programming_only_name,
        ) = create_ecu_manager_with_multiple_write_did_services();

        // Default state: LockedSecurity / DefaultSession - does NOT satisfy the
        // ProgrammingSecurity precondition of the second service.
        {
            let mut guard = std_ext::lock_write(&ecu_manager.runtime_state.service_states);
            guard.insert(service_ids::SESSION_CONTROL, "DefaultSession".to_string());
            guard.insert(service_ids::SECURITY_ACCESS, "LockedSecurity".to_string());
        }

        let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
        let did_hi = |did: u16| (did >> 8) as u8;
        let did_lo = |did: u16| (did & 0xFF) as u8;

        // Raw payload for the unrestricted DID must succeed, regardless of
        // which same-SID service happens to be evaluated first.
        let unrestricted_payload = vec![sid, did_hi(unrestricted_did), did_lo(unrestricted_did)];
        let unrestricted_result = ecu_manager
            .check_genericservice(&skip_sec_plugin!(), unrestricted_payload)
            .await;
        assert!(
            unrestricted_result.is_ok(),
            "Expected genericservice call for unrestricted DID {unrestricted_did:#06X} \
             ({unrestricted_name}) to succeed, got: {:?}",
            unrestricted_result.err()
        );

        // Raw payload for the DID that requires ProgrammingSecurity must be
        // rejected, and the error must reference the *actually matched*
        // service, not an arbitrary same-SID service.
        let programming_only_payload = vec![
            sid,
            did_hi(programming_only_did),
            did_lo(programming_only_did),
        ];
        let programming_only_result = ecu_manager
            .check_genericservice(&skip_sec_plugin!(), programming_only_payload)
            .await;
        let err = programming_only_result.expect_err(&format!(
            "Expected genericservice call for restricted DID {programming_only_did:#06X} \
             ({programming_only_name}) to fail due to unmet ProgrammingSecurity precondition"
        ));
        let err_msg = err.to_string();
        assert!(
            err_msg.contains(&programming_only_name),
            "Expected error message to reference the actually matched service \
             '{programming_only_name}', got: {err_msg}"
        );
        assert!(
            !err_msg.contains(&unrestricted_name),
            "Error message should not reference the unrelated service '{unrestricted_name}', got: \
             {err_msg}"
        );
    }

    /// Regression test for `check_genericservice` incorrectly matching services
    /// by SID alone, for a service (`RoutineControl`, SID `0x31`) whose
    /// disambiguating bytes span a sub-function byte *and* a routine
    /// identifier, rather than a single DID immediately following the SID.
    /// Matching by SID alone would arbitrarily pick a same-SID service,
    /// resulting in the wrong service being used for the precondition/access
    /// check (and thus the wrong service name being reported in any resulting
    /// error).
    #[tokio::test]
    async fn test_check_genericservice_matches_correct_routine_not_first_same_sid_service() {
        let (
            ecu_manager,
            unrestricted_routine_id,
            unrestricted_name,
            programming_only_routine_id,
            programming_only_name,
        ) = create_ecu_manager_with_multiple_routine_control_services();

        // Default state: LockedSecurity / DefaultSession - does NOT satisfy the
        // ProgrammingSecurity precondition of the second service.
        {
            let mut guard = std_ext::lock_write(&ecu_manager.runtime_state.service_states);
            guard.insert(service_ids::SESSION_CONTROL, "DefaultSession".to_string());
            guard.insert(service_ids::SECURITY_ACCESS, "LockedSecurity".to_string());
        }

        let sid = service_ids::ROUTINE_CONTROL;
        let subfunction = cda_interfaces::subfunction_ids::routine::REQUEST_RESULTS;
        let id_hi = |id: u16| (id >> 8) as u8;
        let id_lo = |id: u16| (id & 0xFF) as u8;

        // Raw payload for the unrestricted routine ID must succeed, regardless
        // of which same-SID service happens to be evaluated first.
        let unrestricted_payload = vec![
            sid,
            subfunction,
            id_hi(unrestricted_routine_id),
            id_lo(unrestricted_routine_id),
        ];
        let unrestricted_result = ecu_manager
            .check_genericservice(&skip_sec_plugin!(), unrestricted_payload)
            .await;
        assert!(
            unrestricted_result.is_ok(),
            "Expected genericservice call for unrestricted routine ID \
             {unrestricted_routine_id:#06X} ({unrestricted_name}) to succeed, got: {:?}",
            unrestricted_result.err()
        );

        // Raw payload for the routine ID that requires ProgrammingSecurity must
        // be rejected, and the error must reference the *actually matched*
        // service, not an arbitrary same-SID service.
        let programming_only_payload = vec![
            sid,
            subfunction,
            id_hi(programming_only_routine_id),
            id_lo(programming_only_routine_id),
        ];
        let programming_only_result = ecu_manager
            .check_genericservice(&skip_sec_plugin!(), programming_only_payload)
            .await;
        let err = programming_only_result.expect_err(&format!(
            "Expected genericservice call for restricted routine ID \
             {programming_only_routine_id:#06X} ({programming_only_name}) to fail due to unmet \
             ProgrammingSecurity precondition"
        ));
        let err_msg = err.to_string();
        assert!(
            err_msg.contains(&programming_only_name),
            "Expected error message to reference the actually matched service \
             '{programming_only_name}', got: {err_msg}"
        );
        assert!(
            !err_msg.contains(&unrestricted_name),
            "Error message should not reference the unrelated service '{unrestricted_name}', got: \
             {err_msg}"
        );
    }

    async fn assert_forbidden_in_request(
        ecu_manager: &super::super::ecumanager::EcuManager<DefaultSecurityPluginData>,
        service: &cda_interfaces::DiagComm,
        value: serde_json::Value,
        class: &str,
    ) {
        let payload_data = hex_param_map(serde_json::from_value(value).unwrap());
        let err = ecu_manager
            .create_uds_payload(service, &skip_sec_plugin!(), Some(payload_data), None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DiagServiceError::InvalidDatabase(msg)
                if msg.contains(class) && msg.contains("not allowed in a REQUEST")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn test_dops_forbidden_in_request_are_rejected() {
        for (kind, class) in [
            (ForbiddenRequestDop::StaticField, "STATIC-FIELD"),
            (
                ForbiddenRequestDop::DynamicLengthField,
                "DYNAMIC-LENGTH-FIELD",
            ),
            (ForbiddenRequestDop::EnvDataDesc, "ENV-DATA-DESC"),
            (ForbiddenRequestDop::EnvData, "ENV-DATA"),
            (
                ForbiddenRequestDop::EndOfPduWithEnvDataDesc,
                "END-OF-PDU-FIELD referencing an ENV-DATA-DESC",
            ),
        ] {
            let (ecu_manager, service) = create_ecu_manager_with_forbidden_request_dop(kind, false);
            // with a value
            assert_forbidden_in_request(
                &ecu_manager,
                &service,
                json!({"forbidden": [{"val": 1}]}),
                class,
            )
            .await;
            // without a value the DOP class is reported, not a missing parameter
            assert_forbidden_in_request(&ecu_manager, &service, json!({}), class).await;

            // nested in a STRUCTURE
            let (ecu_manager, service) = create_ecu_manager_with_forbidden_request_dop(kind, true);
            assert_forbidden_in_request(
                &ecu_manager,
                &service,
                json!({"outer": {"forbidden": [{"val": 1}]}}),
                class,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn test_mux_in_request_is_rejected() {
        let (ecu_manager, service, _) = create_ecu_manager_with_mux_service(None, None, None);
        assert_forbidden_in_request(
            &ecu_manager,
            &service,
            json!({"mux_1_param": {"Selector": 5}}),
            "MUX",
        )
        .await;
        assert_forbidden_in_request(&ecu_manager, &service, json!({}), "MUX").await;

        let (ecu_manager, service, _) = create_ecu_manager_with_mux_service_and_default_case();
        assert_forbidden_in_request(
            &ecu_manager,
            &service,
            json!({"mux_1_param": {"default_case": {"default_structure_param_1": 0x42}}}),
            "MUX",
        )
        .await;
    }
}

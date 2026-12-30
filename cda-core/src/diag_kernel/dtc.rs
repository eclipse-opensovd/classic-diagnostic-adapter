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

use cda_database::datatypes;
use cda_interfaces::{
    DiagCommType, DiagServiceError, Dtc, HashMap,
    datatypes::{DtcLookup, DtcReadInformationFunction, DtcSnapshotLayout},
    service_ids,
};
use cda_plugin_security::SecurityPlugin;

use super::{
    diagservices::{DiagDataTypeContainer, MappedDiagServiceResponsePayload},
    ecumanager::EcuManager,
    param_metadata::{effective_byte_positions, resolve_phys_const_coded_value},
};

impl<S: SecurityPlugin> Dtc for EcuManager<S> {
    fn lookup_dtc_services(
        &self,
        service_types: &[DtcReadInformationFunction],
    ) -> Result<HashMap<DtcReadInformationFunction, DtcLookup>, DiagServiceError> {
        self.lookup_services_by_sid(service_ids::READ_DTC_INFORMATION)?
            .into_iter()
            .filter_map(|service| {
                let (sub_function_id, _) = service.request_sub_function_id()?;
                service_types
                    .iter()
                    .find(|st| (**st as u32) == sub_function_id)
                    .map(|st| (service, st))
            })
            .map(|(service, dtc_service_type)| {
                let scope = *dtc_service_type;

                let service_short_name = service
                    .diag_comm()
                    .and_then(|dc| dc.short_name().map(ToOwned::to_owned))
                    .ok_or_else(|| {
                        DiagServiceError::InvalidDatabase("No DiagComm found".to_owned())
                    })?;

                let params: Vec<datatypes::Parameter> = service
                    .pos_responses()
                    .map(|responses| {
                        responses
                            .iter()
                            .flat_map(|r| r.params().into_iter().flatten())
                            .map(datatypes::Parameter)
                            .collect()
                    })
                    .ok_or_else(|| {
                        DiagServiceError::ParameterConversionError(
                            "No positive response found for DTC service".to_owned(),
                        )
                    })?;

                let dtcs: Vec<cda_interfaces::datatypes::DtcRecord> =
                    find_dtc_dop_in_params(&params)?
                        .and_then(|dtc_dop| {
                            dtc_dop.dtcs().map(|dtcs| {
                                dtcs.iter()
                                    .map(|dtc| {
                                        let record: cda_interfaces::datatypes::DtcRecord =
                                            dtc.into();
                                        record
                                    })
                                    .collect()
                            })
                        })
                        .unwrap_or_default();

                Ok((
                    *dtc_service_type,
                    DtcLookup {
                        scope,
                        service: cda_interfaces::DiagComm {
                            name: service_short_name.clone(),
                            type_: DiagCommType::Faults,
                            lookup_name: Some(service_short_name),
                            subfunction_id: None,
                        },
                        dtcs,
                    },
                ))
            })
            .collect()
    }
}

fn find_dtc_dop_in_params<'a>(
    params: &Vec<datatypes::Parameter<'a>>,
) -> Result<Option<datatypes::DtcDop<'a>>, DiagServiceError> {
    for p in params {
        let Some(value) = p.specific_data_as_value() else {
            continue;
        };
        let Some(dop) = value.dop() else { continue };

        if let Some(dtc_dop) = dop.specific_data_as_dtcdop() {
            return Ok(Some(datatypes::DtcDop(dtc_dop)));
        }

        // Recursively search in nested structures
        let nested_params = extract_nested_params(&dop.into())?;
        if let Some(result) = find_dtc_dop_in_params(&nested_params)? {
            return Ok(Some(result));
        }
    }
    Ok(None)
}

fn extract_nested_params<'a>(
    dop: &datatypes::DataOperation<'a>,
) -> Result<Vec<datatypes::Parameter<'a>>, DiagServiceError> {
    if let Some(end_of_pdu_dop) = dop.specific_data_as_end_of_pdu_field() {
        let struct_ = end_of_pdu_dop
            .field()
            .and_then(|f| f.basic_structure())
            .and_then(|s| s.specific_data_as_structure())
            .ok_or_else(|| {
                DiagServiceError::InvalidDatabase("EndOfPdu does not contain a struct".to_owned())
            })?;

        return Ok(struct_
            .params()
            .map(|params| params.iter().map(datatypes::Parameter).collect())
            .unwrap_or_default());
    }

    if let Some(structure_dop) = dop.specific_data_as_structure() {
        return Ok(structure_dop
            .params()
            .map(|params| params.iter().map(datatypes::Parameter).collect())
            .unwrap_or_default());
    }

    Ok(Vec::new())
}

pub(super) fn is_snapshot(service: &datatypes::DiagService<'_>) -> bool {
    use DtcReadInformationFunction::{
        FaultMemorySnapshotRecordByDtcNumber, UserMemoryDtcSnapshotRecordByDtcNumber,
    };
    service.request_id() == Some(service_ids::READ_DTC_INFORMATION)
        && service.request_sub_function_id().is_some_and(|(id, _)| {
            id == FaultMemorySnapshotRecordByDtcNumber as u32
                || id == UserMemoryDtcSnapshotRecordByDtcNumber as u32
        })
}

pub(super) fn snapshot_layout(
    params: &[datatypes::Parameter<'_>],
) -> Result<Option<DtcSnapshotLayout>, DiagServiceError> {
    let mut layout = None;
    for param in params {
        let Some(record) = param
            .specific_data_as_value()
            .and_then(|v| v.dop())
            .and_then(|dop| dop.specific_data_as_end_of_pdu_field())
            .and_then(|field| field.field())
            .and_then(|field| field.basic_structure())
            .and_then(|dop| dop.specific_data_as_structure())
            .and_then(|structure| structure.params())
        else {
            continue;
        };
        let fields: Vec<_> = record.iter().map(datatypes::Parameter).collect();
        if let Some(candidate) = record_layout(param, &fields)?
            && layout.replace(candidate).is_some()
        {
            return Err(DiagServiceError::InvalidDatabase(
                "Multiple snapshot record arrays".to_owned(),
            ));
        }
    }
    Ok(layout)
}

fn record_layout(
    records: &datatypes::Parameter<'_>,
    fields: &[datatypes::Parameter<'_>],
) -> Result<Option<DtcSnapshotLayout>, DiagServiceError> {
    let mut number = None;
    let mut count = None;
    let mut entries = None;
    for (param, position) in effective_byte_positions(fields) {
        let Some(dop) = param.specific_data_as_value().and_then(|value| value.dop()) else {
            continue;
        };
        let Some(name) = param.short_name() else {
            continue;
        };
        // A dynamic array can overlap the count byte that determines its length.
        if dop.specific_data_as_dynamic_length_field().is_some() && matches!(position, Some(1 | 2))
        {
            if entries.replace(name.to_owned()).is_some() {
                return Err(DiagServiceError::InvalidDatabase(
                    "Multiple snapshot entry arrays".to_owned(),
                ));
            }
            continue;
        }
        let Some(normal) = dop.specific_data_as_normal_dop() else {
            continue;
        };
        if param.bit_position() != 0
            || !matches!(datatypes::NormalDop(normal).diag_coded_type()?.type_(),
            datatypes::DiagCodedTypeVariant::StandardLength(length) if length.bit_length == 8)
        {
            continue;
        }
        let target = match position {
            Some(0) => &mut number,
            Some(1) => &mut count,
            _ => continue,
        };
        if target.replace(name.to_owned()).is_some() {
            return Err(DiagServiceError::InvalidDatabase(
                "Ambiguous snapshot record header".to_owned(),
            ));
        }
    }
    let (Some(records), Some(record_number), Some(number_of_identifiers)) =
        (records.short_name(), number, count)
    else {
        return Ok(None);
    };
    Ok(Some(DtcSnapshotLayout {
        records: records.to_owned(),
        record_number,
        number_of_identifiers,
        entries,
    }))
}

pub(super) fn snapshot_marker<'a>(
    group: &datatypes::Parameter<'a>,
) -> Option<datatypes::Parameter<'a>> {
    let marker = group
        .specific_data_as_value()?
        .dop()?
        .specific_data_as_structure()?
        .params()?
        .iter()
        .next()
        .map(datatypes::Parameter)?;
    (marker.short_name() == group.short_name() && marker.specific_data_as_phys_const().is_some())
        .then_some(marker)
}

pub(super) fn check_marker(
    marker: &datatypes::Parameter<'_>,
    payload: &[u8],
    start: usize,
) -> Result<(), DiagServiceError> {
    let name = marker.short_name().unwrap_or_default();
    let invalid =
        || DiagServiceError::InvalidDatabase(format!("Cannot resolve snapshot DID for {name}"));
    let constant = marker.specific_data_as_phys_const().ok_or_else(invalid)?;
    let normal = constant
        .dop()
        .and_then(|dop| dop.specific_data_as_normal_dop())
        .ok_or_else(invalid)?;
    let coded = datatypes::NormalDop(normal).diag_coded_type()?;
    if marker.bit_position() != 0
        || marker.byte_position() != 0
        || !matches!(coded.type_(), datatypes::DiagCodedTypeVariant::StandardLength(length) if length.bit_length == 16)
    {
        return Err(invalid());
    }
    let value = constant.phys_constant_value().ok_or_else(invalid)?;
    let expected = if coded.base_datatype() == datatypes::DataType::ByteField {
        let bytes = cda_interfaces::BinaryEncoding::Hex
            .decode(value)
            .map_err(|_| invalid())?;
        u16::from_be_bytes(bytes.try_into().map_err(|_| invalid())?)
    } else {
        resolve_phys_const_coded_value(marker, value)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(invalid)?
    };
    let end = start.saturating_add(2);
    let bytes = payload
        .get(start..end)
        .ok_or(DiagServiceError::NotEnoughData {
            expected: end,
            actual: payload.len(),
        })?;
    if bytes != expected.to_be_bytes() {
        return Err(DiagServiceError::BadPayload(format!(
            "Snapshot group {name} expected DID {expected:#06X}, got {bytes:02X?}"
        )));
    }
    Ok(())
}

pub(super) fn check_group_counts(
    layout: &DtcSnapshotLayout,
    data: &MappedDiagServiceResponsePayload,
) -> Result<(), DiagServiceError> {
    let Some(DiagDataTypeContainer::RepeatingStruct(records)) = data.get(&layout.records) else {
        return Ok(());
    };
    for record in records {
        let groups = record
            .iter()
            .filter(|(name, value)| {
                matches!(value, DiagDataTypeContainer::Struct(fields)
                if matches!(fields.get(*name), Some(DiagDataTypeContainer::PhysicalConstant(_))))
            })
            .count();
        if groups == 0 {
            continue;
        }
        let Some(DiagDataTypeContainer::RawContainer(count)) =
            record.get(&layout.number_of_identifiers)
        else {
            return Err(DiagServiceError::BadPayload(
                "Missing snapshot identifier count".to_owned(),
            ));
        };
        let [count] = count.data.as_slice() else {
            return Err(DiagServiceError::BadPayload(
                "Invalid snapshot identifier count".to_owned(),
            ));
        };
        if usize::from(*count) != groups {
            return Err(DiagServiceError::BadPayload(format!(
                "Snapshot declares {count} identifiers but contains {groups} DID groups"
            )));
        }
    }
    Ok(())
}

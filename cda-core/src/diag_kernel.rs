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

use std::fmt::Debug;

use cda_database::{
    datatypes,
    datatypes::{DataType, IntervalType, Limit},
};
use cda_interfaces::{BinaryEncoding, DiagServiceError, HashMap};
use serde::{Serialize, Serializer};

mod additional_fields;
mod authentication;
pub(crate) mod comparam;
pub(crate) mod component_info;
pub(crate) mod diag_comm_lookup;
pub(crate) mod diagservices;
pub(crate) mod dtc;
pub(crate) mod ecumanager;
pub(crate) use cda_interfaces::iso_14229_nrc;
pub(crate) mod offline;
mod operations;
pub(crate) mod param_metadata;
pub(crate) mod payload;
pub(crate) mod payload_decode;
pub(crate) mod payload_encode;
mod schema;
pub(crate) mod security;
pub(crate) mod service_lookup;
pub(crate) mod state;
pub(crate) mod variant;

#[cfg(test)]
pub(crate) mod test_utils;

mod variant_detection;

#[derive(Debug)]
pub enum DiagDataValue {
    Int32(i32),
    UInt32(u32),
    Float32(f32),
    String(String),
    ByteField(Vec<u8>),
    Float64(f64),
    Struct(HashMap<String, DiagDataValue>),
    RepeatingStruct(Vec<HashMap<String, DiagDataValue>>),
}

impl DiagDataValue {
    fn new(diag_type: DataType, data: &[u8]) -> Result<Self, DiagServiceError> {
        match diag_type {
            DataType::Int32 | DataType::UInt32 | DataType::Float32 => {
                let bytes = cda_interfaces::util::u32_padded_bytes(data)?;
                match diag_type {
                    DataType::Int32 => Ok(DiagDataValue::Int32(i32::from_be_bytes(bytes))),
                    DataType::UInt32 => Ok(DiagDataValue::UInt32(u32::from_be_bytes(bytes))),
                    DataType::Float32 => Ok(DiagDataValue::Float32(f32::from_be_bytes(bytes))),
                    _ => unreachable!(),
                }
            }
            DataType::AsciiString | DataType::Utf8String | DataType::Unicode2String => {
                let outval = if diag_type == DataType::AsciiString {
                    data.iter().map(|&b| b as char).collect::<String>()
                } else {
                    String::from_utf8(data.to_vec())
                        .map_err(|e| DiagServiceError::ParameterConversionError(e.to_string()))?
                };
                Ok(DiagDataValue::String(outval))
            }
            DataType::ByteField => Ok(DiagDataValue::ByteField(data.to_vec())),
            DataType::Float64 => {
                let bytes = cda_interfaces::util::f64_padded_bytes(data)?;
                Ok(DiagDataValue::Float64(f64::from_be_bytes(bytes)))
            }
        }
    }

    fn from_number<T: num_traits::ToPrimitive + num_traits::ToBytes + ToString + Debug>(
        value: &T,
        diag_type: DataType,
    ) -> Result<Self, DiagServiceError> {
        match diag_type {
            DataType::Int32 => value.to_i32().map(DiagDataValue::Int32),
            DataType::UInt32 => value.to_u32().map(DiagDataValue::UInt32),
            DataType::Float32 => value.to_f32().map(DiagDataValue::Float32),
            DataType::Float64 => value.to_f64().map(DiagDataValue::Float64),
            DataType::ByteField => Some(DiagDataValue::ByteField(
                value.to_be_bytes().as_ref().to_vec(),
            )),
            DataType::AsciiString | DataType::Utf8String | DataType::Unicode2String => {
                Some(DiagDataValue::String(value.to_string()))
            }
        }
        .ok_or_else(|| {
            DiagServiceError::ParameterConversionError(format!(
                "Failed to convert number {value:?} to DiagDataValue"
            ))
        })
    }

    fn within_limits(&self, upper: Option<&Limit>, lower: Option<&Limit>) -> bool {
        fn check_numeric_limits<T>(value: &T, upper: Option<&Limit>, lower: Option<&Limit>) -> bool
        where
            T: PartialOrd,
            for<'a> &'a Limit: TryInto<T>,
        {
            let upper_ok = upper.is_none_or(|u| {
                u.try_into().is_ok_and(|u_val| {
                    if u.interval_type == IntervalType::Open {
                        value < &u_val
                    } else {
                        value <= &u_val
                    }
                })
            });
            let lower_ok = lower.is_none_or(|l| {
                l.try_into().is_ok_and(|l_val| {
                    if l.interval_type == IntervalType::Open {
                        value > &l_val
                    } else {
                        value >= &l_val
                    }
                })
            });
            upper_ok && lower_ok
        }

        match self {
            DiagDataValue::Int32(v) => check_numeric_limits(v, upper, lower),
            DiagDataValue::UInt32(v) => check_numeric_limits(v, upper, lower),
            DiagDataValue::Float32(v) => check_numeric_limits(v, upper, lower),
            DiagDataValue::Float64(v) => check_numeric_limits(v, upper, lower),
            DiagDataValue::ByteField(v) => {
                let upper_bytes =
                    upper.and_then(|u| <&Limit as TryInto<Vec<u8>>>::try_into(u).ok());
                let lower_bytes =
                    lower.and_then(|l| <&Limit as TryInto<Vec<u8>>>::try_into(l).ok());
                let upper_open =
                    upper.is_some_and(|limit| limit.interval_type == IntervalType::Open);
                let lower_open =
                    lower.is_some_and(|limit| limit.interval_type == IntervalType::Open);

                // Determine max length for padding
                let max_len = [
                    v.len(),
                    upper_bytes.as_ref().map_or(0, std::vec::Vec::len),
                    lower_bytes.as_ref().map_or(0, std::vec::Vec::len),
                ]
                .into_iter()
                .max()
                .unwrap_or(0);

                let padded_v = pad_msb_to_len(v, max_len);

                // Check upper limit
                let upper_ok = upper_bytes.is_none_or(|u| {
                    let padded_u = pad_msb_to_len(&u, max_len);
                    if upper_open {
                        padded_v < padded_u
                    } else {
                        padded_v <= padded_u
                    }
                });

                // Check lower limit
                let lower_ok = lower_bytes.is_none_or(|l| {
                    let padded_l = pad_msb_to_len(&l, max_len);
                    if lower_open {
                        padded_v > padded_l
                    } else {
                        padded_v >= padded_l
                    }
                });

                upper_ok && lower_ok
            }
            DiagDataValue::String(v) => {
                // In accordance with the ODX spec, string limits are only checked
                // for equality.
                let upper_ok = upper.is_none_or(|u| &u.value == v);
                let lower_ok = lower.is_none_or(|l| &l.value == v);
                upper_ok && lower_ok
            }
            _ => false,
        }
    }
}

pub(crate) fn pad_msb_to_len(bytes: &[u8], target_len: usize) -> Vec<u8> {
    let mut padded = vec![0u8; target_len.saturating_sub(bytes.len())];
    padded.extend_from_slice(bytes);
    padded
}

impl TryInto<f64> for DiagDataValue {
    type Error = DiagServiceError;

    fn try_into(self) -> Result<f64, Self::Error> {
        match self {
            DiagDataValue::Int32(i) => Ok(f64::from(i)),
            DiagDataValue::UInt32(i) => Ok(f64::from(i)),
            DiagDataValue::Float32(f) => Ok(f64::from(f)),
            DiagDataValue::Float64(f) => Ok(f),
            _ => Err(DiagServiceError::ParameterConversionError(
                "Cannot convert DiagDataValue to f64".to_owned(),
            )),
        }
    }
}

impl TryInto<u32> for DiagDataValue {
    type Error = DiagServiceError;

    fn try_into(self) -> Result<u32, Self::Error> {
        match self {
            DiagDataValue::Int32(i) => i.try_into().map_err(|_| {
                DiagServiceError::ParameterConversionError(
                    "Int32 value out of u32 range".to_owned(),
                )
            }),
            DiagDataValue::UInt32(i) => Ok(i),
            DiagDataValue::Float32(f) => {
                if f < 0.0 || f64::from(f) > f64::from(u32::MAX) {
                    return Err(DiagServiceError::ParameterConversionError(
                        "Float32 value out of u32 range".to_owned(),
                    ));
                }
                #[allow(
                    clippy::cast_possible_truncation,
                    reason = "Value range validated above"
                )]
                #[allow(clippy::cast_sign_loss, reason = "Value range validated above")]
                Ok(f as u32)
            }
            DiagDataValue::Float64(f) => {
                if f < 0.0 || f > f64::from(u32::MAX) {
                    return Err(DiagServiceError::ParameterConversionError(
                        "Float64 value out of u32 range".to_owned(),
                    ));
                }
                #[allow(
                    clippy::cast_possible_truncation,
                    reason = "Value range validated above"
                )]
                #[allow(clippy::cast_sign_loss, reason = "Value range validated above")]
                Ok(f as u32)
            }
            _ => Err(DiagServiceError::ParameterConversionError(
                "Cannot convert DiagDataValue to u32".to_owned(),
            )),
        }
    }
}

/// Data type used to expose a RESERVED parameter, which has no semantic type
/// of its own: blocks up to 32 bits are exposed as `UInt32`; anything wider
/// cannot be represented numerically and is treated as raw bytes instead.
/// Shared between the encode and decode paths so they cannot drift.
pub(in crate::diag_kernel) fn reserved_param_data_type(bit_length: u32) -> datatypes::DataType {
    if bit_length > 32 {
        datatypes::DataType::ByteField
    } else {
        datatypes::DataType::UInt32
    }
}

pub fn into_db_protocol<'db>(
    database: &'db datatypes::DiagnosticDatabase,
    protocol: &cda_interfaces::Protocol,
) -> Result<datatypes::Protocol<'db>, DiagServiceError> {
    let protocol_name = protocol.to_string();
    let all_protocols = database.protocols()?;

    let find_by_name = |name: &str| {
        all_protocols
            .iter()
            .find(|p| {
                datatypes::protocol_short_name(p).is_some_and(|sn| sn.eq_ignore_ascii_case(name))
            })
            .map(|p| datatypes::Protocol(*p))
    };
    // CAN protocol naming is OEM-specific and therefore configurable via the
    // database naming convention (database.naming_convention.can_protocol_*).
    let naming_convention = &database.config().naming_convention;

    // CAN handling, part 1: auto-detection. The sentinel `"auto-can"` scans
    // the MDD's protocols for a CAN-named one (per the configured markers).
    // This lets a CAN-only setup work without a per-ECU `[ecu.<name>]
    // protocol = "UDS_CAN"` override. There is deliberately no silent
    // fallback: using an arbitrary protocol would run the ECU with the wrong
    // com-param set (timings, addressing) and produce failures far from the
    // root cause.
    if protocol_name == "auto-can" {
        if let Some(p) = all_protocols.iter().find(|p| {
            datatypes::protocol_short_name(p).is_some_and(|sn| {
                let up = sn.to_ascii_uppercase();
                naming_convention
                    .can_protocol_markers
                    .iter()
                    .any(|marker| up.contains(&marker.to_ascii_uppercase()))
            })
        }) {
            tracing::info!("Auto-detected CAN protocol from MDD; using it as the default");
            return Ok(datatypes::Protocol(*p));
        }
        return Err(DiagServiceError::InvalidDatabase(
            "Protocol auto-detection found no CAN protocol in the database; configure an explicit \
             protocol name for this ECU"
                .to_owned(),
        ));
    }

    // Exact match against the configured protocol name.
    if let Some(p) = find_by_name(&protocol_name) {
        return Ok(p);
    }

    // CAN handling, part 2: when the configured name is one of the known CAN
    // protocol names but the database uses a sibling name, try the other
    // aliases in order. On a miss, fall through to the strict handling below
    // instead of picking an arbitrary protocol.
    if naming_convention
        .can_protocol_aliases
        .iter()
        .any(|alias| alias.eq_ignore_ascii_case(&protocol_name))
        && let Some(p) = naming_convention
            .can_protocol_aliases
            .iter()
            .find_map(|alias| find_by_name(alias))
    {
        return Ok(p);
    }

    // Fallback: when ignore_protocol is enabled and only one distinct protocol
    // exists in the database, use it regardless of name.
    if database.config().ignore_protocol {
        // Safe: ignore_protocol validity is checked at database construction time,
        // guaranteeing at most one distinct protocol in the database.
        return all_protocols
            .first()
            .map(|p| datatypes::Protocol(*p))
            .ok_or_else(|| {
                DiagServiceError::InvalidDatabase("No protocols found in database".to_owned())
            });
    }

    Err(DiagServiceError::InvalidDatabase(format!(
        "Protocol {protocol_name} not found in database",
    )))
}

/// Serializable view of a [`DiagDataValue`] that represents binary data
/// (`ByteField`) as string in the given [`BinaryEncoding`].
pub(crate) struct EncodedDiagDataValue<'a> {
    pub(crate) value: &'a DiagDataValue,
    pub(crate) encoding: BinaryEncoding,
}

impl DiagDataValue {
    pub(crate) fn encoded(&self, encoding: BinaryEncoding) -> EncodedDiagDataValue<'_> {
        EncodedDiagDataValue {
            value: self,
            encoding,
        }
    }
}

impl Serialize for EncodedDiagDataValue<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        fn serialize_map<S: Serializer>(
            map: &HashMap<String, DiagDataValue>,
            encoding: BinaryEncoding,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.collect_map(map.iter().map(|(k, v)| (k, v.encoded(encoding))))
        }

        struct EncodedMap<'a> {
            map: &'a HashMap<String, DiagDataValue>,
            encoding: BinaryEncoding,
        }
        impl Serialize for EncodedMap<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serialize_map(self.map, self.encoding, serializer)
            }
        }

        match self.value {
            DiagDataValue::Int32(v) => v.serialize(serializer),
            DiagDataValue::UInt32(v) => v.serialize(serializer),
            DiagDataValue::Float32(v) => v.serialize(serializer),
            DiagDataValue::String(v) => v.serialize(serializer),
            DiagDataValue::ByteField(v) => self.encoding.encode(v).serialize(serializer),
            DiagDataValue::Float64(v) => v.serialize(serializer),
            DiagDataValue::Struct(v) => serialize_map(v, self.encoding, serializer),
            DiagDataValue::RepeatingStruct(v) => {
                serializer.collect_seq(v.iter().map(|map| EncodedMap {
                    map,
                    encoding: self.encoding,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use cda_database::datatypes::IntervalType;
    use cda_interfaces::HashMapExtensions;

    use super::*;

    #[test]
    fn test_encoded_byte_field_serialization() {
        let mut inner = HashMap::new();
        inner.insert("raw".to_owned(), DiagDataValue::ByteField(vec![0x01, 0x02]));
        let mut outer = HashMap::new();
        outer.insert("nested".to_owned(), DiagDataValue::Struct(inner));
        outer.insert("num".to_owned(), DiagDataValue::UInt32(7));
        let mut rep = HashMap::new();
        rep.insert("b".to_owned(), DiagDataValue::ByteField(vec![0xFF]));
        outer.insert("rep".to_owned(), DiagDataValue::RepeatingStruct(vec![rep]));
        let value = DiagDataValue::Struct(outer);

        assert_eq!(
            serde_json::to_value(value.encoded(BinaryEncoding::Base64)).unwrap(),
            serde_json::json!({"nested": {"raw": "AQI="}, "num": 7, "rep": [{"b": "/w=="}]})
        );
        assert_eq!(
            serde_json::to_value(value.encoded(BinaryEncoding::Hex)).unwrap(),
            serde_json::json!({"nested": {"raw": "0x01 0x02"}, "num": 7, "rep": [{"b": "0xFF"}]})
        );
    }

    #[test]
    fn test_int32_within_limits() {
        let value = DiagDataValue::Int32(50);
        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        let value_out_of_range = DiagDataValue::Int32(150);
        assert!(!value_out_of_range.within_limits(Some(&upper), Some(&lower)));

        let value_below_range = DiagDataValue::Int32(-10);
        assert!(!value_below_range.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_optional_limits() {
        let value = DiagDataValue::Int32(50);
        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };

        // Test with no upper limit
        assert!(value.within_limits(None, Some(&lower)));

        // Test with no lower limit
        assert!(value.within_limits(Some(&upper), None));

        // Test with no limits at all
        assert!(value.within_limits(None, None));

        // Test value that would be out of range with upper limit
        let high_value = DiagDataValue::Int32(150);
        assert!(high_value.within_limits(None, Some(&lower)));
        assert!(!high_value.within_limits(Some(&upper), None));
    }

    #[test]
    fn test_uint32_within_limits() {
        let value = DiagDataValue::UInt32(50);
        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        let value_out_of_range = DiagDataValue::UInt32(150);
        assert!(!value_out_of_range.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_float32_within_limits() {
        let value = DiagDataValue::Float32(50.5);
        let upper = Limit {
            value: "100.0".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0.0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        let value_out_of_range = DiagDataValue::Float32(150.5);
        assert!(!value_out_of_range.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_float64_within_limits() {
        let value = DiagDataValue::Float64(50.5);
        let upper = Limit {
            value: "100.0".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0.0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        let value_out_of_range = DiagDataValue::Float64(150.5);
        assert!(!value_out_of_range.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_bytefield_within_limits() {
        // Test equal length byte arrays
        let value = DiagDataValue::ByteField(vec![0x01, 0x50]);
        let upper = Limit {
            value: "0x02 0x00".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0x01 0x00".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        // Test value out of range
        let value = DiagDataValue::ByteField(vec![0x02, 0x00]);
        let upper = Limit {
            value: "0x01 0xFF".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0x01 0x00".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(!value.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_bytefield_open_and_closed_bounds() {
        // Check each combination independently so mixed bounds cannot mask each other.
        for (lower_type, upper_type, lower_included, upper_included) in [
            (IntervalType::Open, IntervalType::Open, false, false),
            (IntervalType::Open, IntervalType::Closed, false, true),
            (IntervalType::Closed, IntervalType::Open, true, false),
            (IntervalType::Closed, IntervalType::Closed, true, true),
        ] {
            let lower = Limit {
                value: "0x05".to_owned(),
                interval_type: lower_type,
            };
            // A leading zero tests equality after padding, not just identical byte lengths.
            let upper = Limit {
                value: "0x00 0x0a".to_owned(),
                interval_type: upper_type,
            };

            // Include both endpoints, an interior value, and values on either side.
            for (value, expected) in [
                (4, false),
                (5, lower_included),
                (7, true),
                (10, upper_included),
                (11, false),
            ] {
                let value = DiagDataValue::ByteField(vec![value]);
                assert_eq!(value.within_limits(Some(&upper), Some(&lower)), expected);
            }
        }
    }

    #[test]
    fn test_bytefield_optional_limits() {
        let value = DiagDataValue::ByteField(vec![0x01, 0x50]);
        let upper = Limit {
            value: "0x02 0x00".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0x01 0x00".to_string(),
            interval_type: IntervalType::Closed,
        };

        // Test with no upper limit
        assert!(value.within_limits(None, Some(&lower)));

        // Test with no lower limit
        assert!(value.within_limits(Some(&upper), None));

        // Test with no limits
        assert!(value.within_limits(None, None));
    }

    #[test]
    fn test_bytefield_padding() {
        // Test that shorter arrays are properly padded with leading zeros
        let value = DiagDataValue::ByteField(vec![0x42]);
        let upper = Limit {
            value: "0xff".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0x00 0x10".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_invalid_limits() {
        let value = DiagDataValue::Int32(50);
        let invalid_upper = Limit {
            value: "invalid".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(!value.within_limits(Some(&invalid_upper), Some(&lower)));

        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let invalid_lower = Limit {
            value: "invalid".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(!value.within_limits(Some(&upper), Some(&invalid_lower)));
    }

    #[test]
    fn test_string_within_limits() {
        let value = DiagDataValue::String("test".to_string());
        let upper = Limit {
            value: "test".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "test".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));
        assert!(value.within_limits(None, Some(&lower)));
        assert!(value.within_limits(Some(&upper), None));

        let value = DiagDataValue::String("test_not_within".to_string());
        assert!(!value.within_limits(Some(&upper), Some(&lower)));
        assert!(!value.within_limits(None, Some(&lower)));
        assert!(!value.within_limits(Some(&upper), None));
    }

    #[test]
    fn test_non_supported_types() {
        // repeating structs are not supported
        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };
        assert!(
            !DiagDataValue::RepeatingStruct(vec![HashMap::new()])
                .within_limits(Some(&upper), Some(&lower))
        );
        assert!(!DiagDataValue::Struct(HashMap::new()).within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_boundary_values() {
        // Test exact boundary values
        let value = DiagDataValue::Int32(100);
        let upper = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper), Some(&lower)));

        let value = DiagDataValue::Int32(0);
        assert!(value.within_limits(Some(&upper), Some(&lower)));
    }

    #[test]
    fn test_open_intervals() {
        let value = DiagDataValue::Int32(50);
        let upper_open = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Open,
        };
        let lower_open = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Open,
        };

        // Value should be within open interval (0, 100)
        assert!(value.within_limits(Some(&upper_open), Some(&lower_open)));

        // Test boundary values - should be excluded in open intervals
        let boundary_upper = DiagDataValue::Int32(100);
        assert!(!boundary_upper.within_limits(Some(&upper_open), Some(&lower_open)));

        let boundary_lower = DiagDataValue::Int32(0);
        assert!(!boundary_lower.within_limits(Some(&upper_open), Some(&lower_open)));

        // Test mixed open/closed intervals
        let upper_closed = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Closed,
        };
        let boundary_value = DiagDataValue::Int32(100);
        assert!(boundary_value.within_limits(Some(&upper_closed), Some(&lower_open)));
        assert!(!boundary_value.within_limits(Some(&upper_open), Some(&lower_open)));
    }

    #[test]
    fn test_oversized_numeric_payload_is_an_error() {
        // Numeric decode must stay strict: a payload longer than the numeric
        // type indicates a malformed response (or an MDD defect that has to
        // be handled at the declaration layer), never a silent type change.
        for data_type in [DataType::UInt32, DataType::Int32, DataType::Float32] {
            assert!(
                DiagDataValue::new(data_type, &[0u8; 5]).is_err(),
                "5 bytes must not decode as {data_type:?}"
            );
        }
        assert!(DiagDataValue::new(DataType::Float64, &[0u8; 9]).is_err());
    }

    #[test]
    fn test_short_numeric_payload_is_padded() {
        match DiagDataValue::new(DataType::UInt32, &[0x00, 0x01, 0x01]) {
            Ok(DiagDataValue::UInt32(v)) => assert_eq!(v, 0x0101),
            other => panic!("expected UInt32, got {other:?}"),
        }
    }

    #[test]
    fn test_mixed_interval_types() {
        let value = DiagDataValue::Int32(50);

        // Open upper, closed lower
        let upper_open = Limit {
            value: "100".to_string(),
            interval_type: IntervalType::Open,
        };
        let lower_closed = Limit {
            value: "50".to_string(),
            interval_type: IntervalType::Closed,
        };

        assert!(value.within_limits(Some(&upper_open), Some(&lower_closed)));

        // Closed upper, open lower
        let upper_closed = Limit {
            value: "50".to_string(),
            interval_type: IntervalType::Closed,
        };
        let lower_open = Limit {
            value: "0".to_string(),
            interval_type: IntervalType::Open,
        };

        assert!(value.within_limits(Some(&upper_closed), Some(&lower_open)));

        // Test boundary behavior with mixed types
        let boundary_value = DiagDataValue::Int32(50);
        assert!(boundary_value.within_limits(Some(&upper_closed), Some(&lower_open)));
        assert!(boundary_value.within_limits(Some(&upper_open), Some(&lower_closed)));
    }
}

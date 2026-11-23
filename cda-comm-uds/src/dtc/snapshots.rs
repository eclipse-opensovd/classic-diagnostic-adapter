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

use cda_interfaces::{
    BinaryEncoding, DataParseError, DiagServiceError, HashMap, SchemaDescription,
    datatypes::{DtcSnapshot, ExtendedSnapshots},
    diagservices::{DiagServiceJsonResponse, FieldParseError},
};
use serde_json::{Map, Value, json};

const RECORD_NAMES: &[&str] = &["DTCSnapshotRecordNumber", "Record_Numbers"];
const COUNT: &str = "DTCSnapshotRecordNumberOfIdentifiers";

fn field<'a>(obj: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    obj.iter().find_map(|(name, value)| {
        names
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
            .then_some(value)
    })
}

fn is_metadata(name: &str) -> bool {
    RECORD_NAMES
        .iter()
        .chain([&COUNT])
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn data_fields(obj: &Map<String, Value>) -> Map<String, Value> {
    obj.iter()
        .filter(|(name, _)| !is_metadata(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn array_data(
    fields: &Map<String, Value>,
    is_array: impl Fn(&Value) -> bool,
) -> Result<Option<&Value>, &'static str> {
    match fields.values().find(|value| is_array(value)) {
        Some(array) if fields.len() == 1 => Ok(Some(array)),
        Some(_) => Err("Ambiguous snapshot data: An array must be the only data field"),
        None => Ok(None),
    }
}

fn identifier_count(value: &Value, encoding: BinaryEncoding) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64().filter(|count| *count <= 255),
        Value::String(text) => {
            let bytes = encoding.decode(text).ok()?;
            // The UDS number-of-identifiers field occupies exactly one byte.
            match bytes.as_slice() {
                [count] => Some(u64::from(*count)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn record(value: &Value, encoding: BinaryEncoding) -> Result<(String, DtcSnapshot), &'static str> {
    let obj = value
        .as_object()
        .ok_or("Snapshot record must be an object")?;
    let number = field(obj, RECORD_NAMES).ok_or("Missing snapshot record number")?;
    let key = match number {
        Value::String(text) if !text.is_empty() => text.clone(),
        Value::Number(number) if number.as_u64().is_some_and(|v| v <= 255) => {
            format!(
                "{:02X}",
                number.as_u64().ok_or("Invalid snapshot record number")?
            )
        }
        _ => return Err("Invalid snapshot record number"),
    };
    let count = field(obj, &[COUNT])
        .and_then(|value| identifier_count(value, encoding))
        .ok_or("Missing or invalid snapshot identifier count")?;
    let fields = data_fields(obj);
    let records = match array_data(&fields, Value::is_array)? {
        Some(Value::Array(entries)) => entries.clone(),
        _ if fields.is_empty() && count != 0 => return Err("Missing snapshot data"),
        _ => vec![Value::Object(fields)],
    };
    Ok((
        key,
        DtcSnapshot {
            number_of_identifiers: count,
            record: records,
        },
    ))
}

pub(super) fn map(
    response: DiagServiceJsonResponse,
    encoding: BinaryEncoding,
) -> ExtendedSnapshots {
    let mut data = HashMap::default();
    let mut errors = response.errors;
    if let Some(obj) = response.data.as_object() {
        for (name, value) in obj {
            let Some(records) = value.as_array() else {
                continue;
            };
            for (index, value) in records.iter().enumerate() {
                let result = record(value, encoding).and_then(|(key, snapshot)| {
                    if data.contains_key(&key) {
                        return Err("Duplicate snapshot record number");
                    }
                    data.insert(key, snapshot);
                    Ok(())
                });
                if let Err(details) = result {
                    errors.push(FieldParseError {
                        path: format!("/{name}/{index}"),
                        error: DataParseError {
                            value: value.to_string(),
                            details: details.to_owned(),
                        },
                    });
                }
            }
        }
    }
    ExtendedSnapshots {
        data: Some(data),
        errors: (!errors.is_empty()).then_some(errors),
    }
}

fn record_schema(value: &Value) -> Result<Option<Value>, &'static str> {
    if let Some(properties) =
        value
            .get("properties")
            .and_then(Value::as_object)
            .filter(|properties| {
                field(properties, &[COUNT]).is_some() && field(properties, RECORD_NAMES).is_some()
            })
    {
        let fields = data_fields(properties);
        let data = if let Some(array) = array_data(&fields, |schema| {
            schema.get("type").is_some_and(|kind| kind == "array")
        })? {
            array.clone()
        } else {
            let mut item = Map::from_iter([
                ("type".to_owned(), json!("object")),
                ("properties".to_owned(), Value::Object(fields)),
            ]);
            if let Some(constraints) = value.get("allOf") {
                item.insert("allOf".to_owned(), constraints.clone());
            }
            json!({"type": "array", "items": item})
        };
        return Ok(Some(json!({"type": "object", "additionalProperties": {
            "type": "object", "properties": {
                "DTCSnapshotRecordNumberOfIdentifiers": {"type": "integer", "minimum": 0, "maximum": 255},
                "DTCSnapshotRecord": data
            }
        }})));
    }
    match value {
        Value::Object(obj) => find_record_schema(obj.values()),
        Value::Array(values) => find_record_schema(values.iter()),
        _ => Ok(None),
    }
}

fn find_record_schema<'a>(
    values: impl Iterator<Item = &'a Value>,
) -> Result<Option<Value>, &'static str> {
    for value in values {
        if let Some(schema) = record_schema(value)? {
            return Ok(Some(schema));
        }
    }
    Ok(None)
}

pub(super) fn schema(description: &SchemaDescription) -> Result<Option<Value>, DiagServiceError> {
    match description.schema() {
        Some(schema) => record_schema(schema.as_value())
            .map_err(|details| DiagServiceError::InvalidDatabase(details.to_owned())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(data: Value) -> DiagServiceJsonResponse {
        DiagServiceJsonResponse {
            data,
            errors: vec![],
        }
    }

    #[test]
    fn grouped_records_decode_counts_in_both_encodings() {
        for encoding in BinaryEncoding::ALL {
            let result = map(
                response(json!({"records": [{
                    "Record_Numbers": "01", "DTCSnapshotRecordNumberOfIdentifiers": encoding.encode(&[2]),
                    "First": {"value": 10}, "Second": {"value": 20}
                }, {
                    "Record_Numbers": "02", "DTCSnapshotRecordNumberOfIdentifiers": 2,
                    "DTCSnapshotRecordData": {"First": {"value": 30}, "Second": {"value": 40}}
                }]})),
                encoding,
            );
            assert!(result.errors.is_none());
            let data = result.data.unwrap();
            assert_eq!(data.len(), 2);
            let first = data.get("01").unwrap();
            assert_eq!(first.number_of_identifiers, 2);
            assert_eq!(
                first.record,
                vec![json!({"First": {"value": 10}, "Second": {"value": 20}})]
            );
            assert_eq!(
                data.get("02").unwrap().record,
                vec![
                    json!({"DTCSnapshotRecordData": {"First": {"value": 30}, "Second": {"value": 40}}})
                ]
            );
        }
    }

    #[test]
    fn legacy_arrays_and_numeric_record_numbers_are_preserved() {
        let result = map(
            response(json!({"records": [{
                "DTCSnapshotRecordNumber": 254, "DTCSnapshotRecordNumberOfIdentifiers": 1,
                "DTCSnapshotRecordEntries": [{"DTCSnapshotRecordDid": 0x1234, "value": 42}]
            }]})),
            BinaryEncoding::Hex,
        );
        assert!(result.errors.is_none());
        assert_eq!(
            result.data.unwrap().get("FE").unwrap().record,
            vec![json!({"DTCSnapshotRecordDid": 0x1234, "value": 42})]
        );
    }

    #[test]
    fn malformed_records_report_errors_without_dropping_valid_records() {
        let mut result = response(json!({"records": [
            {"Record_Numbers": "01", "DTCSnapshotRecordNumberOfIdentifiers": 1, "group": {"value": 2}},
            {"Record_Numbers": "02", "DTCSnapshotRecordNumberOfIdentifiers": "0x01 0x02"},
            {"Record_Numbers": "03", "DTCSnapshotRecordNumberOfIdentifiers": -1},
            {"Record_Numbers": "04", "DTCSnapshotRecordNumberOfIdentifiers": 1},
            {"DTCSnapshotRecordNumberOfIdentifiers": 1},
            false
        ]}));
        result.errors.push(FieldParseError {
            path: "/existing".to_owned(),
            error: DataParseError {
                value: "bad".to_owned(),
                details: "Existing decode error".to_owned(),
            },
        });
        let result = map(result, BinaryEncoding::Hex);
        assert_eq!(result.data.unwrap().len(), 1);
        let errors = result.errors.unwrap();
        assert_eq!(errors.len(), 6);
        assert_eq!(errors.get(1).unwrap().path, "/records/1");
    }

    #[test]
    fn schema_preserves_group_names_and_nested_structures() {
        let value = json!({"type": "array", "items": {"type": "object", "properties": {
            "Record_Numbers": {"type": "string"},
            "DTCSnapshotRecordNumberOfIdentifiers": {"type": "string", "format": "byte"}
        }, "allOf": [{"anyOf": [{"type": "object", "properties": {
            "First": {"type": "object", "properties": {"value": {"type": "integer"}}}
        }}]}]}});
        let schema = record_schema(&value).unwrap().unwrap();
        assert_eq!(
            schema.pointer(
                "/additionalProperties/properties/DTCSnapshotRecordNumberOfIdentifiers/type"
            ),
            Some(&json!("integer"))
        );
        assert_eq!(
            schema.pointer(
                "/additionalProperties/properties/DTCSnapshotRecord/items/allOf/0/anyOf/0/\
                 properties/First/properties/value/type"
            ),
            Some(&json!("integer"))
        );
    }
}

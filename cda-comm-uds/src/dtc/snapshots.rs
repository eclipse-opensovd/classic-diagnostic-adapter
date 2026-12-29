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
    BinaryEncoding, DataParseError, HashMap, SchemaDescription,
    datatypes::{DtcSnapshot, DtcSnapshotLayout, ExtendedSnapshots},
    diagservices::{DiagServiceJsonResponse, FieldParseError},
};
use serde_json::{Map, Value, json};

fn legacy_layout(
    records: &str,
    fields: &Map<String, Value>,
    kind: impl Fn(&Value) -> Option<&str>,
) -> Option<DtcSnapshotLayout> {
    if fields.len() != 3 {
        return None;
    }
    let find = |expected| {
        fields
            .iter()
            .find(|(_, value)| kind(value) == Some(expected))
            .map(|(name, _)| name.clone())
    };
    Some(DtcSnapshotLayout {
        records: records.to_owned(),
        record_number: find("string")?,
        number_of_identifiers: find("integer")?,
        entries: Some(find("array")?),
    })
}

fn data_fields(obj: &Map<String, Value>, layout: &DtcSnapshotLayout) -> Map<String, Value> {
    obj.iter()
        .filter(|(name, _)| {
            **name != layout.record_number && **name != layout.number_of_identifiers
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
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

fn record(
    value: &Value,
    encoding: BinaryEncoding,
    layout: Option<&DtcSnapshotLayout>,
    records: &str,
) -> Result<(String, DtcSnapshot), &'static str> {
    let obj = value
        .as_object()
        .ok_or("Snapshot record must be an object")?;
    let fallback;
    let layout = if let Some(layout) = layout {
        layout
    } else {
        fallback = legacy_layout(records, obj, |value| match value {
            Value::String(_) => Some("string"),
            Value::Number(_) => Some("integer"),
            Value::Array(_) => Some("array"),
            _ => None,
        })
        .ok_or("Ambiguous legacy snapshot record")?;
        &fallback
    };
    let number = obj
        .get(&layout.record_number)
        .ok_or("Missing snapshot record number")?;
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
    let count = obj
        .get(&layout.number_of_identifiers)
        .and_then(|value| identifier_count(value, encoding))
        .ok_or("Missing or invalid snapshot identifier count")?;
    let records = if let Some(entries) = &layout.entries {
        let entries = obj
            .get(entries)
            .and_then(Value::as_array)
            .ok_or("Missing snapshot entries")?;
        if entries.len() as u64 != count {
            return Err("Snapshot identifier count does not match the entry count");
        }
        entries.clone()
    } else {
        let fields = data_fields(obj, layout);
        if fields.is_empty() && count != 0 {
            return Err("Missing snapshot data");
        }
        vec![Value::Object(fields)]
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
    layout: Option<&DtcSnapshotLayout>,
) -> ExtendedSnapshots {
    let mut data = HashMap::default();
    let mut errors = response.errors;
    if let Some(obj) = response.data.as_object() {
        let mut arrays = obj
            .iter()
            .filter(|(name, _)| layout.is_none_or(|layout| **name == layout.records))
            .filter_map(|(name, value)| Some((name, value.as_array()?)));
        if let Some((name, records)) = arrays.next() {
            if arrays.next().is_some() {
                errors.push(FieldParseError {
                    path: String::new(),
                    error: DataParseError {
                        value: String::new(),
                        details: "Ambiguous legacy snapshot arrays".to_owned(),
                    },
                });
                return ExtendedSnapshots {
                    data: None,
                    errors: Some(errors),
                };
            }
            for (index, value) in records.iter().enumerate() {
                let result = record(value, encoding, layout, name).and_then(|(key, snapshot)| {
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

fn record_schema(item: &Value, layout: &DtcSnapshotLayout) -> Option<Value> {
    let properties = item.get("properties")?.as_object()?;
    properties.get(&layout.record_number)?;
    properties.get(&layout.number_of_identifiers)?;
    let data = if let Some(entries) = &layout.entries {
        properties.get(entries)?.clone()
    } else {
        let mut item = item.clone();
        let fields = data_fields(properties, layout);
        item.as_object_mut()?
            .insert("properties".to_owned(), Value::Object(fields));
        json!({"type": "array", "items": item})
    };
    Some(json!({"type": "object", "additionalProperties": {
        "type": "object", "properties": {
            "DTCSnapshotRecordNumberOfIdentifiers": {"type": "integer", "minimum": 0, "maximum": 255},
            "DTCSnapshotRecord": data
        }
    }}))
}

fn response_schema(response: &Value, layout: Option<&DtcSnapshotLayout>) -> Option<Value> {
    if let Some(variants) = response.get("anyOf").and_then(Value::as_array) {
        let schemas: Vec<_> = variants
            .iter()
            .filter_map(|v| response_schema(v, layout))
            .collect();
        return match schemas.as_slice() {
            [] => None,
            [schema] => Some(schema.clone()),
            _ => Some(json!({"anyOf": schemas})),
        };
    }
    let properties = response.get("properties")?.as_object()?;
    if let Some(layout) = layout {
        return record_schema(properties.get(&layout.records)?.get("items")?, layout);
    }
    let mut arrays = properties
        .iter()
        .filter(|(_, field)| field.get("type").is_some_and(|t| t == "array"));
    let (name, array) = arrays.next()?;
    if arrays.next().is_some() {
        return None;
    }
    let item = array.get("items")?;
    let layout = legacy_layout(name, item.get("properties")?.as_object()?, |field| {
        field.get("type")?.as_str()
    })?;
    record_schema(item, &layout)
}

pub(super) fn schema(
    description: &SchemaDescription,
    layout: Option<&DtcSnapshotLayout>,
) -> Option<Value> {
    response_schema(description.schema()?.as_value(), layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grouped() -> DtcSnapshotLayout {
        DtcSnapshotLayout {
            records: "records".to_owned(),
            record_number: "Record_Numbers".to_owned(),
            number_of_identifiers: "DTCSnapshotRecordNumberOfIdentifiers".to_owned(),
            entries: None,
        }
    }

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
                Some(&grouped()),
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
            Some(&DtcSnapshotLayout {
                record_number: "DTCSnapshotRecordNumber".to_owned(),
                entries: Some("DTCSnapshotRecordEntries".to_owned()),
                ..grouped()
            }),
        );
        assert!(result.errors.is_none());
        assert_eq!(
            result.data.unwrap().get("FE").unwrap().record,
            vec![json!({"DTCSnapshotRecordDid": 0x1234, "value": 42})]
        );
    }

    #[test]
    fn legacy_fallback_accepts_only_unambiguous_array_records_and_checks_counts() {
        let data = json!({"Stored": [
            {"Record":"01", "Count":1, "Entries":[{"value":7}]},
            {"Record":"02", "Count":1, "Entries":[]},
            {"Record":"03", "Count":1, "Entries":[{"value":8}], "Extra":1}
        ]});
        let mapped = map(response(data), BinaryEncoding::Hex, None);
        let records = mapped.data.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records.get("01").unwrap().record, vec![json!({"value":7})]);
        assert_eq!(mapped.errors.unwrap().len(), 2);

        let entries = json!({"type":"array","items":{"type":"object"}});
        let schema = json!({"properties":{"Stored":{"type":"array","items":{"properties":{
            "Record":{"type":"string"}, "Count":{"type":"integer"}, "Entries":entries
        }}}}});
        assert_eq!(
            response_schema(&schema, None)
                .unwrap()
                .pointer("/additionalProperties/properties/DTCSnapshotRecord"),
            Some(&entries)
        );
    }

    #[test]
    fn selected_layout_identifies_oem_fields_in_data_and_schema() {
        let layout = DtcSnapshotLayout {
            records: "Stored".to_owned(),
            record_number: "Index".to_owned(),
            number_of_identifiers: "N".to_owned(),
            entries: None,
        };
        let mapped = map(
            response(json!({
                "Other": [0,1], "Stored": [{"Index":1, "N":"0x01", "Prefix":0, "Group":{"Index":2}}]
            })),
            BinaryEncoding::Hex,
            Some(&layout),
        );
        assert!(mapped.errors.is_none());
        assert_eq!(
            mapped.data.unwrap().get("01").unwrap().record,
            vec![json!({"Prefix":0,"Group":{"Index":2}})]
        );
        let schema = json!({"anyOf":[
            {"properties":{"Other":{"type":"array","items":{"properties":{}}}}},
            {"properties":{"Stored":{"type":"array","items":{"type":"object","properties":{
                "N":{"type":"string"}, "Index":{"type":"integer"}, "Prefix":{"type":"integer"}
            }}}}}
        ]});
        let mapped = response_schema(&schema, Some(&layout)).unwrap();
        assert_eq!(
            mapped.pointer("/additionalProperties/properties/DTCSnapshotRecord/items/properties"),
            Some(&json!({"Prefix":{"type":"integer"}}))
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
        let result = map(result, BinaryEncoding::Hex, Some(&grouped()));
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
        let schema = record_schema(value.get("items").unwrap(), &grouped()).unwrap();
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

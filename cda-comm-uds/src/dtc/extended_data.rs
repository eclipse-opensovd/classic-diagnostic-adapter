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

use cda_interfaces::SchemaDescription;
use serde_json::{Value, json};

// Follow the same array -> record -> object projection as map_extended_data.
// Do not search inside measurements for an unrelated anyOf or properties node.
fn response_record_schema(response: &Value) -> Option<Value> {
    if let Some(properties) = response.get("properties").and_then(Value::as_object) {
        let array = properties
            .values()
            .find(|value| value.get("type").is_some_and(|t| t == "array"))?;
        let fields = array.pointer("/items/properties")?.as_object()?;
        let record = fields.values().find(|value| {
            value.get("type").is_some_and(|t| t == "object")
                || value.get("anyOf").is_some()
                || value.get("allOf").is_some()
        })?;
        return Some(json!({"type": "object", "additionalProperties": record}));
    }
    let variants = response.get("anyOf")?.as_array()?;
    let records: Vec<Value> = variants.iter().filter_map(response_record_schema).collect();
    (!records.is_empty()).then(|| json!({"anyOf": records}))
}

pub(super) fn schema(description: &SchemaDescription) -> Option<Value> {
    response_record_schema(description.schema()?.as_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(record: &Value) -> Value {
        json!({"type": "object", "properties": {
            "DTC": {"type": "object", "properties": {"code": {"type": "integer"}}},
            "records": {"type": "array", "items": {"type": "object", "properties": {
                "number": {"type": "string"}, "data": record
            }}}
        }})
    }

    #[test]
    fn projects_plain_and_multiplexed_records_without_descending_into_measurements() {
        for record in [
            json!({"type": "object", "properties": {"value": {"anyOf": [
                {"type": "integer"}, {"type": "string"}
            ]}}}),
            json!({"anyOf": [{"type": "object", "properties": {
                "Selector": {"type": "integer"},
                "Case": {"type": "object", "properties": {"value": {"type": "integer"}}}
            }}]}),
        ] {
            let expected = json!({"type": "object", "additionalProperties": record});
            assert_eq!(response_record_schema(&response(&record)), Some(expected));
        }
    }

    #[test]
    fn handles_multiple_responses_and_rejects_missing_record_arrays() {
        let record = json!({"type": "object", "properties": {"value": {"type": "integer"}}});
        let mapped = response_record_schema(&response(&record)).unwrap();
        assert_eq!(
            response_record_schema(&json!({"anyOf": [response(&record)]})),
            Some(json!({"anyOf": [mapped]}))
        );
        assert!(
            response_record_schema(&json!({"type": "object", "properties": {
                "measurement": {"anyOf": [{"type": "integer"}]}
            }}))
            .is_none()
        );
    }
}

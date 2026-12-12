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

//! Reusable utilities for building self-contained `OpenAPI` 3.1 documents
//! that serve as SOVD online capability descriptions (ISO 17978-3 Section 7.5).
//!
//! Each SOVD resource type (operations, data, faults, ...) constructs its own
//! [`PathItem`]s and passes them to [`build_openapi_doc`] to produce a valid,
//! self-contained `OpenAPI` specification returned by `GET .../docs`.

pub mod data;
pub mod operations;

use aide::openapi::{
    Info, MediaType, OpenApi, Operation, PathItem, Paths, ReferenceOr, RequestBody, Response,
    Responses, SchemaObject, Server, StatusCode,
};
use indexmap::IndexMap;
use schemars::Schema;

/// Build a minimal, self-contained `OpenAPI` 3.1 document.
///
/// `title` - used as `info.title` (e.g. `"Operation: CalibrateSensors"`).
/// `server_url` - the external SOVD base URI, the single entry of `servers` (ISO 17978-3
/// Table 21). The keys of `paths` are relative to it.
/// `paths` - the set of path items that describe the resource's API surface.
pub fn build_openapi_doc(
    title: &str,
    server_url: &str,
    paths: IndexMap<String, PathItem>,
) -> OpenApi {
    OpenApi {
        servers: vec![Server {
            url: server_url.to_owned(),
            ..Default::default()
        }],
        info: Info {
            title: title.to_owned(),
            version: "1.0.0".to_owned(),
            ..Default::default()
        },
        paths: Some(Paths {
            paths: paths
                .into_iter()
                .map(|(k, v)| (k, ReferenceOr::Item(v)))
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Wrap a [`schemars::Schema`] into an aide [`SchemaObject`].
pub fn schema_object(schema: Schema) -> SchemaObject {
    SchemaObject {
        json_schema: schema,
        external_docs: None,
        example: None,
    }
}

/// Build a JSON media type entry from a [`schemars::Schema`].
pub fn json_media_type(schema: Schema) -> MediaType {
    MediaType {
        schema: Some(schema_object(schema)),
        ..Default::default()
    }
}

/// Create a JSON request body from a [`schemars::Schema`].
pub fn json_request_body(schema: Schema) -> ReferenceOr<RequestBody> {
    ReferenceOr::Item(RequestBody {
        content: IndexMap::from([("application/json".to_owned(), json_media_type(schema))]),
        ..Default::default()
    })
}

/// Create a response entry with a JSON body.
pub fn json_response(description: &str, schema: Schema) -> ReferenceOr<Response> {
    ReferenceOr::Item(Response {
        description: description.to_owned(),
        content: IndexMap::from([("application/json".to_owned(), json_media_type(schema))]),
        ..Default::default()
    })
}

/// Create a response entry without a body.
pub fn empty_response(description: &str) -> ReferenceOr<Response> {
    ReferenceOr::Item(Response {
        description: description.to_owned(),
        ..Default::default()
    })
}

/// Build a [`Responses`] map from `(status_code, response)` pairs.
pub fn responses(entries: Vec<(u16, ReferenceOr<Response>)>) -> Responses {
    Responses {
        responses: entries
            .into_iter()
            .map(|(code, resp)| (StatusCode::Code(code), resp))
            .collect(),
        ..Default::default()
    }
}

/// Build an [`Operation`] with optional SOVD extension properties.
pub fn operation_with_extensions(
    summary: &str,
    extensions: IndexMap<String, serde_json::Value>,
) -> Operation {
    Operation {
        summary: Some(summary.to_owned()),
        extensions,
        ..Default::default()
    }
}

/// Minimal SOVD error response schema (spec 5.8).
pub fn error_schema() -> Schema {
    schemars::json_schema!({
        "type": "object",
        "properties": {
            "error_code": { "type": "string" },
            "message": { "type": "string" }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_openapi_doc_has_the_server_url_and_keeps_the_path_keys() {
        let paths = IndexMap::from([(
            "/components/ecu1/data/Sensor".to_owned(),
            PathItem::default(),
        )]);
        let doc = build_openapi_doc("Data: Sensor", "https://gw.example/sovd/v1", paths);
        let json = serde_json::to_value(&doc).unwrap();

        assert_eq!(
            json.pointer("/servers"),
            Some(&serde_json::json!([{ "url": "https://gw.example/sovd/v1" }]))
        );
        let keys: Vec<_> = json
            .pointer("/paths")
            .and_then(serde_json::Value::as_object)
            .unwrap()
            .keys()
            .collect();
        assert_eq!(keys, ["/components/ecu1/data/Sensor"]);
    }
}

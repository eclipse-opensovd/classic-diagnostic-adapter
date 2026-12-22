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

use aide::{
    openapi::{
        Contact, Header, HeaderStyle, License, MediaType, ParameterSchemaOrContent, ReferenceOr,
        SchemaObject, Server, StatusCode, Tag,
    },
    transform::{TransformOpenApi, TransformOperation, TransformPathItem, TransformResponse},
};
use axum::Json;
use indexmap::IndexMap;
use schemars::JsonSchema;
use sovd_interfaces::error::ApiErrorResponse;

use crate::sovd::error::VendorErrorCode;

pub(crate) fn lock_details_example() -> sovd_interfaces::locking::id::get::Response {
    sovd_interfaces::locking::id::get::Response {
        lock_expiration: "2025-01-01T00:00:00Z".to_owned(),
        owned: true,
        x_sovd2uds_isexclusive: true,
        x_sovd2uds_broken_by: None,
        x_sovd2uds_broken_at: None,
        x_sovd2uds_current_holder: None,
        schema: None,
    }
}

pub(crate) fn lock_created_example() -> sovd_interfaces::locking::post_put::Response {
    sovd_interfaces::locking::post_put::Response {
        id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
        lock_expiration: None,
        owned: true,
        x_sovd2uds_isexclusive: true,
        x_sovd2uds_broken_by: None,
        x_sovd2uds_broken_at: None,
        x_sovd2uds_current_holder: None,
        schema: None,
    }
}

/// Documents a `Location` header with the URI of a created resource.
pub(crate) fn location_header(description: &str, example: &str) -> ReferenceOr<Header> {
    response_header(
        description,
        true,
        schemars::json_schema!({ "type": "string", "format": "uri-reference" }),
        serde_json::json!(example),
    )
}

/// Documents a `Retry-After` header with the delay in seconds.
pub(crate) fn retry_after_header() -> ReferenceOr<Header> {
    response_header(
        "Seconds after which the request may be retried.",
        false,
        schemars::json_schema!({ "type": "integer", "minimum": 0 }),
        serde_json::json!(5),
    )
}

fn response_header(
    description: &str,
    required: bool,
    schema: schemars::Schema,
    example: serde_json::Value,
) -> ReferenceOr<Header> {
    ReferenceOr::Item(Header {
        description: Some(description.to_owned()),
        style: HeaderStyle::Simple,
        required,
        deprecated: None,
        format: ParameterSchemaOrContent::Schema(SchemaObject {
            json_schema: schema,
            external_docs: None,
            example: Some(example),
        }),
        example: None,
        examples: IndexMap::default(),
        extensions: IndexMap::default(),
    })
}

pub(crate) fn lock_created_response<T>(
    mut response: TransformResponse<'_, T>,
) -> TransformResponse<'_, T> {
    response.inner().headers.insert(
        "Location".to_owned(),
        location_header(
            "URI of the created lock resource.",
            "/sovd/v1/locks/550e8400-e29b-41d4-a716-446655440000",
        ),
    );
    response
}

pub(crate) fn lock_list_example() -> sovd_interfaces::locking::get::Response {
    sovd_interfaces::locking::get::Response {
        items: vec![sovd_interfaces::locking::Lock {
            id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            lock_expiration: Some("2025-01-01T00:00:00Z".to_owned()),
            owned: true,
            x_sovd2uds_isexclusive: true,
            x_sovd2uds_broken_by: None,
            x_sovd2uds_broken_at: None,
            x_sovd2uds_current_holder: None,
            schema: None,
        }],
        schema: None,
    }
}

pub(crate) mod aide_helper {
    /// Helper macro to generate path params that have an openapi
    ///
    /// # Usage
    /// ## With single field
    /// The macro requires at least 3 arguments:
    ///  - Name of the struct that should be generated
    ///  - Name of the path parameter
    ///  - Type of the path parameter
    ///
    /// `gen_path_param!(IdPathParam, id, String)`
    /// ## With multiple fields
    /// Alternatively it can be called with multiple pairs of
    /// (name, type) to generate a struct with multiple fields.
    ///
    /// `gen_path_param!(MultiFieldParam, id, String, name, String)`
    macro_rules! gen_path_param {
        ($struct_name:ident $value_name:ident $type:ty) => {
            #[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
            pub(crate) struct $struct_name {
                pub $value_name: $type,
            }

            impl std::ops::Deref for $struct_name {
                type Target = $type;

                fn deref(&self) -> &Self::Target {
                    &self.$value_name
                }
            }
        };
        ($struct_name:ident $($value_name:ident $type:ty)+) => {
            #[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
            pub(crate) struct $struct_name {
                $(
                $value_name: $type,
                )*
            }

            impl $struct_name {
            $(
                #[allow(dead_code)]
                pub(crate) fn $value_name(&self) -> &$type {
                    &self.$value_name
                }
            )*
            }
        };
    }

    pub(crate) use gen_path_param;
}

// Allowing pass by value here for the config, to prevent life-time issues with the
// borrowed config in the closure.
pub(crate) fn api_docs(api: TransformOpenApi, server_url: String) -> TransformOpenApi {
    api.title("Eclipse OpenSOVD - Classic Diagnostic Adapter")
        .summary(
            "In the SOVD (Service-Oriented Vehicle Diagnostics) context, a Classic Diagnostic \
             Adapter serves as a compatibility bridge between traditional (legacy) diagnostic \
             interfaces and the modern SOVD-based diagnostic architecture used in next-generation \
             vehicles.",
        )
        // .description(include_str!("../../README.md"))
        .contact(Contact {
            name: Some("Classic Diagnostic Adapter".to_owned()),
            url: Some("https://github.com/eclipse-opensovd/classic-diagnostic-adapter/".to_owned()),
            email: Some("opensovd-dev@eclipse.org".to_owned()),
            ..Default::default()
        })
        .license(License {
            name: "Apache 2.0".to_owned(),
            identifier: Some("Apache-2.0".to_owned()),
            ..Default::default()
        })
        .tag(Tag {
            name: "OpenSOVD CDA".to_owned(),
            description: Some("Classic Diagnostic Adapter written in Rust".to_owned()),
            ..Default::default()
        })
        .server(Server {
            url: server_url,
            ..Default::default()
        })
}

pub(crate) fn request_json_and_octet<T: JsonSchema>(
    mut op: TransformOperation,
) -> TransformOperation {
    // remove automatically created request_body
    op.inner_mut().request_body = None;
    op = op.input::<Json<T>>();
    op = add_octet_request(op);
    op
}

pub(crate) fn request_octet(mut op: TransformOperation) -> TransformOperation {
    // remove automatically created request_body
    op.inner_mut().request_body = None;
    add_octet_request(op)
}

fn add_octet_request(mut op: TransformOperation) -> TransformOperation {
    if let Some(body) = op.inner_mut().request_body.as_mut()
        && let Some(i) = body.as_item_mut()
    {
        i.content.insert(
            "application/octet-stream".to_owned(),
            MediaType {
                schema: Some(SchemaObject {
                    json_schema: schemars::json_schema!({
                        "description": "Raw bytes",
                        "type": ["string"]
                    }),
                    example: None,
                    external_docs: None,
                }),
                ..Default::default()
            },
        );
    }
    op
}

pub(crate) fn ecu_service_response(op: TransformOperation) -> TransformOperation {
    op.response_with::<200, Json<sovd_interfaces::ObjectDataItem<VendorErrorCode>>, _>(|res| {
        let mut res =
            res.description("ECU Response as JSON")
                .example(sovd_interfaces::ObjectDataItem {
                    id: "example_service".to_string(),
                    data: [
                        ("ecu_state".to_owned(), serde_json::json!("active")),
                        ("version".to_owned(), serde_json::json!("1.0.0")),
                        ("manufacturer".to_owned(), serde_json::json!("Example Corp")),
                    ]
                    .into_iter()
                    .collect(),
                    errors: vec![],
                    schema: None,
                });
        res.inner().content.insert(
            "application/octet-stream".to_owned(),
            MediaType {
                example: Some(serde_json::json!([0xABu8, 0xCD, 0xEF, 0x00])),
                ..Default::default()
            },
        );
        res
    })
}

pub(crate) fn lock_not_found(op: TransformOperation) -> TransformOperation {
    op.response_with::<404, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Given lock does not exist.")
    })
}

pub(crate) fn lock_not_owned(op: TransformOperation) -> TransformOperation {
    op.response_with::<403, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Lock is not owned.")
    })
}

pub(crate) fn error_forbidden(op: TransformOperation) -> TransformOperation {
    op.response_with::<403, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description(
            "Forbidden: The SOVD client does not have the right to access the resource.",
        )
        .example(ApiErrorResponse {
            message: "Forbidden".to_string(),
            error_code: sovd_interfaces::error::ErrorCode::InsufficientAccessRights,
            vendor_code: None,
            parameters: None,
            error_source: None,
            schema: None,
        })
    })
}

pub(crate) fn error_not_found(op: TransformOperation) -> TransformOperation {
    op.response_with::<404, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Not Found: The requested resource does not exist.")
            .example(ApiErrorResponse {
                message: "Not found".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::VendorSpecific,
                vendor_code: Some(VendorErrorCode::NotFound),
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
}

pub(crate) fn error_bad_gateway(op: TransformOperation) -> TransformOperation {
    op.response_with::<502, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Bad Gateway: ECU responded with an NRC")
            .example(ApiErrorResponse {
                message: "NRC".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::ErrorResponse,
                vendor_code: None,
                parameters: None,
                error_source: Some("ECU".to_string()),
                schema: None,
            })
    })
}

pub(crate) fn error_internal_server(op: TransformOperation) -> TransformOperation {
    op.response_with::<500, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Internal Server Error: An internal error occurred in the SOVD server.")
            .example(ApiErrorResponse {
                message: "Internal Server Error".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::SovdServerFailure,
                vendor_code: None,
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
}

pub(crate) fn error_conflict(op: TransformOperation) -> TransformOperation {
    op.response_with::<409, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Conflict: The preconditions to execute the method are not fulfilled.")
            .example(ApiErrorResponse {
                message: "Conflict".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::PreconditionNotFulfilled,
                vendor_code: None,
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
}

/// Documents lock and update-guard failures shared by diagnostic routes.
/// Documents the configured maximum `lock_expiration` in the request body of a lock
/// operation (ISO 17978-3 Table 240: the capability description defines the maximum
/// expiration time).
///
/// The request schema is shared by all lock routes, so the maximum is added next to a
/// reference to it instead of changing the shared schema.
pub(crate) fn lock_expiration_maximum(
    mut op: TransformOperation,
    max_lock_expiration_secs: u64,
) -> TransformOperation {
    if let Some(schema) = op
        .inner_mut()
        .request_body
        .as_mut()
        .and_then(ReferenceOr::as_item_mut)
        .and_then(|body| body.content.get_mut("application/json"))
        .and_then(|media| media.schema.as_mut())
    {
        let request = std::mem::take(&mut schema.json_schema);
        schema.json_schema = schemars::json_schema!({
            "allOf": [request],
            "properties": {
                "lock_expiration": { "maximum": max_lock_expiration_secs }
            }
        });
    }
    op
}

pub(crate) fn lock_responses(op: TransformOperation) -> TransformOperation {
    op.response_with::<409, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description(
            "Conflict: A required lock is missing or broken, or an operation conflicts with the \
             current state.",
        )
    })
    .response_with::<423, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description(
            "Locked: Another client holds an incompatible lock, or the vendor-specific lock \
             priority policy denied acquisition.",
        )
    })
    .response_with::<503, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Service Unavailable: Lock state cannot currently be evaluated.")
    })
}

const DEFUNCT_LOCK_DESCRIPTION: &str =
    "A lock previously held by this client was broken by preemption.";

/// Documents the response `R` for status `N` with `description`. If the output of the
/// handler already documents the status, only its description is set, as a second
/// response for the same status is an `OpenAPI` generation error.
pub(crate) fn response_with_description<'t, const N: u16, R: aide::OperationOutput>(
    mut op: TransformOperation<'t>,
    description: &str,
) -> TransformOperation<'t> {
    let documented = op
        .inner_mut()
        .responses
        .as_mut()
        .and_then(|responses| responses.responses.get_mut(&StatusCode::Code(N)));
    match documented {
        Some(ReferenceOr::Item(response)) => {
            description.clone_into(&mut response.description);
            op
        }
        _ => op.response_with::<N, R, _>(|res| res.description(description)),
    }
}

/// Documents defunct-lock rejection on every diagnostic operation.
pub(crate) fn defunct_lock_path(mut path: TransformPathItem) -> TransformPathItem {
    {
        let item = path.inner_mut();
        for operation in [
            item.get.as_mut(),
            item.put.as_mut(),
            item.post.as_mut(),
            item.delete.as_mut(),
            item.options.as_mut(),
            item.head.as_mut(),
            item.patch.as_mut(),
            item.trace.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            // Operations documenting other conflicts already have a 409 response, a
            // second one is an `OpenAPI` generation error.
            let documented = operation
                .responses
                .as_mut()
                .and_then(|responses| responses.responses.get_mut(&StatusCode::Code(409)));
            match documented {
                Some(ReferenceOr::Item(response)) => {
                    if !response.description.contains(DEFUNCT_LOCK_DESCRIPTION) {
                        response.description =
                            format!("{} Or: {DEFUNCT_LOCK_DESCRIPTION}", response.description);
                    }
                }
                Some(ReferenceOr::Reference { .. }) => {}
                None => {
                    let _ = TransformOperation::new(operation).response_with::<409, Json<
                        ApiErrorResponse<VendorErrorCode>,
                    >, _>(
                        |response| {
                            response.description(&format!("Conflict: {DEFUNCT_LOCK_DESCRIPTION}"))
                        },
                    );
                }
            }
        }
    }
    path
}

pub(crate) fn error_bad_request(op: TransformOperation) -> TransformOperation {
    op.response_with::<400, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Bad Request: The request was invalid or cannot be otherwise served.")
            .example(ApiErrorResponse {
                message: "Bad Request".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::VendorSpecific,
                vendor_code: Some(VendorErrorCode::BadRequest),
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
}

pub(crate) fn comparam_execution_errors(op: TransformOperation) -> TransformOperation {
    op.response_with::<400, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Id does not exist or execution failed")
            .example(ApiErrorResponse {
                message: "Bad Request".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::VendorSpecific,
                vendor_code: Some(VendorErrorCode::BadRequest),
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
    .response_with::<404, Json<ApiErrorResponse<VendorErrorCode>>, _>(|res| {
        res.description("Id does not exist")
            .example(ApiErrorResponse {
                message: "Not Found".to_string(),
                error_code: sovd_interfaces::error::ErrorCode::VendorSpecific,
                vendor_code: Some(VendorErrorCode::NotFound),
                parameters: None,
                error_source: None,
                schema: None,
            })
    })
}

#[cfg(test)]
mod tests {
    use aide::{
        openapi::{Operation, StatusCode},
        transform::TransformOperation,
    };

    /// [[ test~sovd-api-lock-max-expiration-docs, The capability description states the configured maximum lock expiration, test ]]
    #[tokio::test]
    async fn lock_requests_document_the_configured_maximum_expiration() {
        use aide::axum::{ApiRouter, routing};
        use sovd_interfaces::locking::{Request, UpdateRequest};

        let dr = crate::dynamic_router::DynamicRouter::new();
        dr.add_routes(
            ApiRouter::new()
                .api_route(
                    "/locks",
                    routing::post_with(
                        |axum::Json(_): axum::Json<Request>| async {},
                        |op| super::lock_expiration_maximum(op, 60),
                    ),
                )
                .api_route(
                    "/locks/{lock}",
                    routing::put_with(
                        |axum::Json(_): axum::Json<UpdateRequest>| async {},
                        |op| super::lock_expiration_maximum(op, 60),
                    ),
                ),
        )
        .await;
        let doc: serde_json::Value =
            serde_json::from_slice(&dr.openapi_json(|api| api).await.unwrap()).unwrap();

        for (path, schema_name) in [
            ("/paths/~1locks/post", "CreateLockRequest"),
            ("/paths/~1locks~1{lock}/put", "UpdateLockRequest"),
        ] {
            let schema = doc
                .pointer(&format!(
                    "{path}/requestBody/content/application~1json/schema"
                ))
                .expect("JSON request body schema");
            assert_eq!(
                schema.pointer("/properties/lock_expiration/maximum"),
                Some(&serde_json::json!(60)),
                "{path}"
            );
            // The shared request schema stays referenced and resolvable.
            assert_eq!(
                schema
                    .pointer("/allOf/0/$ref")
                    .and_then(serde_json::Value::as_str),
                Some(format!("#/components/schemas/{schema_name}").as_str()),
                "{path}"
            );
            assert!(
                doc.pointer(&format!("/components/schemas/{schema_name}"))
                    .is_some(),
                "{schema_name}"
            );
        }
    }

    #[test]
    fn lock_responses_document_shared_json_error_schema() {
        let mut operation = Operation::default();
        let _ = super::lock_responses(TransformOperation::new(&mut operation));
        let responses = operation.responses.expect("lock responses");

        for status in [409, 423, 503] {
            let response = responses
                .responses
                .get(&StatusCode::Code(status))
                .and_then(aide::openapi::ReferenceOr::as_item)
                .expect("documented lock response");
            let schema = response
                .content
                .get("application/json")
                .and_then(|content| content.schema.as_ref())
                .expect("JSON error schema");
            let serialized = serde_json::to_value(schema).expect("serializable schema");
            assert_eq!(
                serialized.get("$ref"),
                Some(&serde_json::json!("#/components/schemas/ApiErrorResponse"))
            );
        }
    }
}

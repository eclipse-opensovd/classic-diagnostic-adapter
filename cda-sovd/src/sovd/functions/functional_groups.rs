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

use std::sync::{Arc, RwLock as StdRwLock};

use aide::{
    UseApi,
    axum::{ApiRouter as Router, routing},
    transform::TransformOperation,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
};
use axum_extra::extract::WithRejection;
use cda_interfaces::{
    FunctionalDescriptionConfig, HashMap, SchemaProvider, UdsEcu,
    communication_control::CommunicationAccess,
    diagservices::{DiagServiceResponse, DiagServiceResponseType},
};
use http::StatusCode;
use sovd_interfaces::common::modes as mode_ids;

use crate::{
    Routes, create_schema,
    external_base::ExternalBase,
    sovd::{
        ExecutionLock, FgServiceExecution, WebserverState,
        error::{ApiError, ErrorWrapper, VendorErrorCode, nrc_to_api_error_response},
        field_parse_errors_to_json,
        locks::Locks,
    },
};

pub(crate) mod data;
pub(crate) mod locks;
pub(crate) mod modes;
pub(crate) mod operations;

#[derive(Clone)]
pub(crate) struct WebserverFgState<T: UdsEcu + Clone> {
    uds: T,
    locks: Arc<Locks>,
    functional_group_name: String,
    fg_executions: Arc<ExecutionLock<FgServiceExecution>>,
    communication_access: Arc<dyn CommunicationAccess>,
    // Internal path of the functional group, the root of every link of the group.
    group_path: Arc<str>,
}

pub(crate) async fn create_functional_group_routes<T: UdsEcu + SchemaProvider + Clone>(
    state: WebserverState<T>,
    functional_group_config: FunctionalDescriptionConfig,
) -> Routes {
    let functions_path = state.api_config.path("/functions");
    let groups_path = format!("{functions_path}/functionalgroups");
    let functions_router = Router::new().api_route(
        "/",
        routing::get_with(
            {
                let groups_path = groups_path.clone();
                move |UseApi(base, _): UseApi<ExternalBase, String>,
                      WithRejection(Query(query), _): WithRejection<
                    Query<sovd_interfaces::IncludeSchemaQuery>,
                    ApiError,
                >| async move {
                    functions_description(&base, &groups_path, query.include_schema)
                }
            },
            docs_functions,
        ),
    );

    if !state
        .uds
        .get_ecus()
        .await
        .iter()
        .any(|ecu| ecu.eq_ignore_ascii_case(&functional_group_config.description_database))
    {
        return Routes::new(create_error_fallback_route(
            functions_router,
            format!(
                "Functional Description Database '{}' is missing from loaded databases.",
                functional_group_config.description_database
            ),
        ));
    }

    let groups = match state
        .uds
        .ecu_functional_groups(&functional_group_config.description_database)
        .await
    {
        Ok(groups) => groups,
        Err(e) => {
            return Routes::new(create_error_fallback_route(
                functions_router,
                format!(
                    "Failed to get functional groups from functional description database: {e}"
                ),
            ));
        }
    };

    // Filter groups based on config if enabled_functional_groups is set
    let filtered_groups =
        if let Some(enabled_groups) = &functional_group_config.enabled_functional_groups {
            groups
                .into_iter()
                .filter(|group| enabled_groups.contains(group))
                .collect::<Vec<_>>()
        } else {
            groups
        };

    if filtered_groups.is_empty() {
        if let Some(filter) = functional_group_config.enabled_functional_groups {
            return Routes::new(create_error_fallback_route(
                functions_router,
                format!(
                    "No functional groups found in functional description database with given \
                     filter: [{filter:?}]",
                ),
            ));
        }
        return Routes::new(create_error_fallback_route(
            functions_router,
            "No functional groups found in the functional description database".to_owned(),
        ));
    }

    let groups_resource = filtered_groups.clone();
    let mut functional_groups_router = Routes::new(functions_router.api_route(
        "/functionalgroups",
        routing::get_with(
            {
                let groups_path = groups_path.clone();
                move |UseApi(base, _): UseApi<ExternalBase, String>,
                      WithRejection(Query(query), _): WithRejection<
                    Query<sovd_interfaces::IncludeSchemaQuery>,
                    ApiError,
                >| async move {
                    functional_groups_description(
                        query.include_schema,
                        groups_resource,
                        &base,
                        &groups_path,
                    )
                }
            },
            docs_functionalgroups,
        ),
    ));
    for group in filtered_groups {
        let fg_state = WebserverFgState {
            uds: state.uds.clone(),
            locks: Arc::clone(&state.locks),
            functional_group_name: group.clone(),
            fg_executions: Arc::new(StdRwLock::new(HashMap::default())),
            communication_access: Arc::clone(&state.communication_access),
            group_path: Arc::from(format!("{groups_path}/{group}").as_str()),
        };
        functional_groups_router = functional_groups_router.nest(
            &format!("/functionalgroups/{group}"),
            create_functional_group_route(fg_state),
        );
    }
    functional_groups_router
}

fn create_functional_group_route<T: UdsEcu + SchemaProvider + Clone>(
    fg_state: WebserverFgState<T>,
) -> Routes {
    let router = Router::new()
        .api_route(
            "/",
            routing::get_with(functional_group_description, docs_functional_group),
        )
        .api_route(
            "/locks",
            routing::post_with(locks::post, locks::docs_post).get_with(locks::get, locks::docs_get),
        )
        .api_route(
            "/locks/{lock}",
            routing::get_with(locks::lock::get, locks::lock::docs_get)
                .put_with(locks::lock::put, locks::lock::docs_put)
                .delete_with(locks::lock::delete, locks::lock::docs_delete),
        )
        .api_route("/data", routing::get_with(data::get, data::docs_get))
        .api_route(
            "/data/{service}",
            routing::get_with(data::diag_service::get, data::diag_service::docs_get)
                .put_with(data::diag_service::put, data::diag_service::docs_put),
        )
        .api_route(
            "/operations",
            routing::get_with(operations::get, operations::docs_get),
        )
        .api_route(
            "/operations/{service}/docs",
            routing::get_with(
                operations::docs_endpoint::get,
                operations::docs_endpoint::docs_transform,
            ),
        )
        .api_route(
            "/operations/{service}/executions",
            routing::get_with(
                operations::diag_service::executions::get,
                operations::diag_service::executions::docs_get,
            )
            .post_with(
                operations::diag_service::post,
                operations::diag_service::docs_post,
            ),
        )
        .api_route(
            "/operations/{operation}/executions/{id}",
            routing::get_with(
                operations::diag_service::id::get,
                operations::diag_service::id::docs_get,
            )
            .delete_with(
                operations::diag_service::delete,
                operations::diag_service::docs_delete,
            ),
        )
        .api_route("/modes", routing::get_with(modes::get, modes::docs_get));
    Routes::new(router)
        .mode(
            &format!("/modes/{}", mode_ids::COMM_CONTROL_ID),
            mode_ids::COMM_CONTROL_NAME,
            routing::get_with(modes::commctrl::get, modes::commctrl::docs_get)
                .put_with(modes::commctrl::put, modes::commctrl::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::DTC_SETTING_ID),
            mode_ids::DTC_SETTING_NAME,
            routing::get_with(modes::dtcsetting::get, modes::dtcsetting::docs_get)
                .put_with(modes::dtcsetting::put, modes::dtcsetting::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::SESSION_ID),
            mode_ids::SESSION_NAME,
            routing::get_with(modes::session::get, modes::session::docs_get)
                .put_with(modes::session::put, modes::session::docs_put),
        )
        .with_state(fg_state)
        .with_path_items(crate::openapi::defunct_lock_path)
}

fn create_error_fallback_route(router: Router, reason: String) -> Router {
    router.api_route(
        "/functionalgroups/{*subpath}",
        routing::get(|| async move {
            let error = ApiError::InternalServerError(Some(reason));
            ErrorWrapper {
                error,
                include_schema: false,
            }
            .into_response()
        }),
    )
}

fn functions_description(base: &ExternalBase, groups_path: &str, include_schema: bool) -> Response {
    let schema = if include_schema {
        Some(crate::sovd::create_schema!(
            sovd_interfaces::ResourceResponse
        ))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::ResourceResponse {
            items: vec![sovd_interfaces::Resource {
                href: base.url(groups_path),
                id: "functionalgroups".to_owned(),
                name: "functionalgroups".to_owned(),
                translation_id: None,
            }],
            schema,
        }),
    )
        .into_response()
}

fn docs_functions(op: TransformOperation) -> TransformOperation {
    op.description("Get a list of available subresources in the functions collection")
}

fn functional_groups_description(
    include_schema: bool,
    functional_groups: Vec<String>,
    base: &ExternalBase,
    path: &str,
) -> Response {
    let schema = if include_schema {
        Some(crate::sovd::create_schema!(
            sovd_interfaces::ResourceResponse
        ))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::ResourceResponse {
            items: functional_groups
                .into_iter()
                .map(|group| sovd_interfaces::Resource {
                    href: base.url(&format!("{path}/{group}")),
                    id: group.to_lowercase(),
                    name: group,
                    translation_id: None,
                })
                .collect::<Vec<_>>(),
            schema,
        }),
    )
        .into_response()
}

fn docs_functionalgroups(op: TransformOperation) -> TransformOperation {
    op.description("Get a list of available functional groups with their paths")
        .response_with::<200, Json<sovd_interfaces::ResourceResponse>, _>(|res| {
            res.example(sovd_interfaces::ResourceResponse {
                items: vec![sovd_interfaces::Resource {
                    href: "http://localhost:20002/sovd/v1/functions/functionalgroups/group_a"
                        .into(),
                    id: "group_a".into(),
                    name: "Group_A".into(),
                    translation_id: None,
                }],
                schema: None,
            })
        })
}

async fn functional_group_description<T: UdsEcu + Clone>(
    UseApi(base, _): UseApi<ExternalBase, String>,
    State(WebserverFgState {
        functional_group_name,
        group_path,
        ..
    }): State<WebserverFgState<T>>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let base_path = base.url(&group_path);
    let schema = if query.include_schema {
        Some(create_schema!(
            sovd_interfaces::functions::functional_groups::get::Response
        ))
    } else {
        None
    };

    (
        StatusCode::OK,
        Json(
            sovd_interfaces::functions::functional_groups::get::Response {
                id: functional_group_name.to_lowercase(),
                locks: format!("{base_path}/locks"),
                operations: format!("{base_path}/operations"),
                data: format!("{base_path}/data"),
                modes: format!("{base_path}/modes"),
                schema,
            },
        ),
    )
        .into_response()
}

fn docs_functional_group(op: TransformOperation) -> TransformOperation {
    op.description("Get functional group details")
        .response_with::<
            200,
            Json<sovd_interfaces::functions::functional_groups::FunctionalGroup
            >, _>(|res| {
            res.example(sovd_interfaces::functions::functional_groups::FunctionalGroup {
                id: "group_a".into(),
                locks:
                "http://localhost:20002/sovd/v1/functions/functionalgroups/group_a/locks"
                    .into(),
                operations:
                "http://localhost:20002/sovd/v1/functions/\
                        functionalgroups/group_a/operations".into(),
                data:
                "http://localhost:20002/sovd/v1/functions/functionalgroups/group_a/data"
                    .into(),
                modes:
                "http://localhost:20002/sovd/v1/functions/functionalgroups/group_a/modes"
                    .into(),
                schema: None,
            })
        })
}

fn handle_ecu_response<R: DiagServiceResponse>(
    response_data: &mut HashMap<String, serde_json::Map<String, serde_json::Value>>,
    data_tag: &str,
    errors: &mut Vec<sovd_interfaces::error::DataError<VendorErrorCode>>,
    ecu_name: String,
    result: Result<R, cda_interfaces::DiagServiceError>,
    binary_encoding: cda_interfaces::BinaryEncoding,
) {
    match result {
        Ok(response) => {
            if response.response_type() == DiagServiceResponseType::Positive {
                // Extract data from the response into JSON format
                match response.into_json(binary_encoding) {
                    Ok(json_response) => {
                        let parse_error_ref = format!("{data_tag}/{ecu_name}");
                        if let serde_json::Value::Object(data_map) = json_response.data {
                            response_data.insert(ecu_name, data_map);
                        }
                        if !json_response.errors.is_empty() {
                            let mut parse_errors =
                                field_parse_errors_to_json(json_response.errors, &parse_error_ref);
                            errors.append(&mut parse_errors);
                        }
                    }
                    Err(e) => {
                        // Add error for JSON conversion failure
                        errors.push(sovd_interfaces::error::DataError {
                            path: format!("/{data_tag}/{ecu_name}"),
                            error: sovd_interfaces::error::ApiErrorResponse {
                                message: format!("Failed to convert response to JSON: {e}"),
                                error_code:
                                    sovd_interfaces::error::ErrorCode::InvalidResponseContent,
                                vendor_code: None,
                                parameters: None,
                                // todo: x-ecu-name: Some(ecu_name)
                                error_source: Some("ecu".to_owned()),
                                schema: None,
                            },
                        });
                    }
                }
            } else {
                // Map negative response to API error and add to errors list
                match response.as_nrc() {
                    Ok(nrc) => {
                        errors.push(sovd_interfaces::error::DataError {
                            path: format!("/{data_tag}/{ecu_name}"),
                            error: nrc_to_api_error_response(nrc, false),
                        });
                    }
                    Err(_) => {
                        errors.push(sovd_interfaces::error::DataError {
                            path: format!("/{data_tag}/{ecu_name}"),
                            error: sovd_interfaces::error::ApiErrorResponse {
                                message: "Failed to interpret negative response".to_owned(),
                                error_code: sovd_interfaces::error::ErrorCode::VendorSpecific,
                                vendor_code: Some(VendorErrorCode::ErrorInterpretingMessage),
                                parameters: None,
                                error_source: Some("ecu".to_owned()),
                                schema: None,
                            },
                        });
                    }
                }
            }
        }
        Err(e) => {
            // Add error with JSON pointer to the ECU entry
            let api_error: ApiError = e.into();
            let (error_code, vendor_code) = api_error.error_and_vendor_code();
            errors.push(sovd_interfaces::error::DataError {
                path: format!("/{data_tag}/{ecu_name}"),
                error: sovd_interfaces::error::ApiErrorResponse {
                    message: api_error.to_string(),
                    error_code,
                    vendor_code,
                    parameters: None,
                    error_source: Some("ecu".to_owned()),
                    schema: None,
                },
            });
        }
    }
}

fn map_to_json(include_schema: bool, accept: &mime::Mime) -> Result<bool, ErrorWrapper> {
    Ok(match (accept.type_(), accept.subtype()) {
        (mime::APPLICATION, mime::JSON) => true,
        (mime::APPLICATION, mime::OCTET_STREAM) => {
            return Err(ErrorWrapper {
                error: ApiError::BadRequest(
                    "application/octet-stream not supported for functional communication responses"
                        .to_string(),
                ),
                include_schema,
            });
        }
        unsupported => {
            return Err(ErrorWrapper {
                error: ApiError::BadRequest(format!("Unsupported Accept: {unsupported:?}")),
                include_schema,
            });
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use cda_interfaces::mock::MockUdsEcu;
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;

    use super::WebserverFgState;
    use crate::sovd::{HashMap, locks::Locks};

    pub fn create_test_fg_state(
        mut uds: MockUdsEcu,
        functional_group_name: String,
    ) -> WebserverFgState<MockUdsEcu> {
        uds.expect_ecus_for_functional_group()
            .returning(|_, _| vec!["test-ecu".to_owned()]);
        create_test_fg_state_with_locks(uds, functional_group_name, Arc::new(Locks::new()))
    }

    /// Creates a functional-group state with the given locks and without adding any
    /// mock expectations.
    pub fn create_test_fg_state_with_locks(
        uds: MockUdsEcu,
        functional_group_name: String,
        locks: Arc<Locks>,
    ) -> WebserverFgState<MockUdsEcu> {
        WebserverFgState {
            uds,
            locks,
            group_path: format!("/sovd/v1/functions/functionalgroups/{functional_group_name}")
                .into(),
            functional_group_name,
            fg_executions: Arc::new(std::sync::RwLock::new(HashMap::default())),
            communication_access: enabled_communication_access_for_test(),
        }
    }
}

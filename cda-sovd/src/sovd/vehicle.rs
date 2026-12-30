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

use std::sync::Arc;

use aide::UseApi;
use axum::{
    Extension, Json,
    extract::{OriginalUri, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_extra::extract::WithRejection;
use cda_interfaces::UdsEcu;

use crate::{
    dynamic_router::ResourceCatalog,
    external_base::ExternalBase,
    sovd::{WebserverState, create_schema, data_list_response, error::ApiError},
};

pub(crate) async fn get<T: UdsEcu + Clone>(
    State(state): State<WebserverState<T>>,
    UseApi(base, _): UseApi<ExternalBase, String>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let base_path = base.base_uri(&state.api_config);
    let schema = if query.include_schema {
        Some(create_schema!(sovd_interfaces::vehicle::get::Response))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::vehicle::get::Response {
            id: String::new(),
            name: String::new(),
            components: format!("{base_path}/components"),
            apps: format!("{base_path}/apps"),
            functions: format!("{base_path}/functions"),
            locks: format!("{base_path}/locks"),
            data: format!("{base_path}/data"),
            schema,
        }),
    )
        .into_response()
}

/// Lists the data resources registered for the vehicle.
pub(crate) async fn data_get(
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    OriginalUri(uri): OriginalUri,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    data_list_response(catalog.data(uri.path()), query.include_schema)
}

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
use sovd_interfaces::components::ecu::operations::OperationCollectionItem;

use crate::{
    dynamic_router::ResourceCatalog,
    external_base::ExternalBase,
    sovd::{WebserverState, create_schema, data_list_response, error::ApiError},
};

pub(crate) mod bulk_data;
pub(crate) mod data;
pub(crate) mod operations;

pub(crate) async fn get<T: UdsEcu + Clone>(
    State(state): State<WebserverState<T>>,
    UseApi(base, _): UseApi<ExternalBase, String>,
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let app_path = state.api_config.path("/apps/sovd2uds");
    let base_path = base.url(&app_path);
    let schema = if query.include_schema {
        Some(create_schema!(
            sovd_interfaces::apps::sovd2uds::get::Response
        ))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::apps::sovd2uds::get::Response {
            id: "sovd2uds".to_owned(),
            name: "sovd2uds".to_owned(),
            bulk_data: format!("{base_path}/bulk-data"),
            data: format!("{base_path}/data"),
            operations: (!catalog
                .operations(&format!("{app_path}/operations"))
                .is_empty())
            .then(|| format!("{base_path}/operations")),
            schema,
        }),
    )
        .into_response()
}

/// Lists the data resources registered for the `sovd2uds` app.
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

/// Lists the operations registered for the `sovd2uds` app.
pub(crate) async fn operations_get(
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    OriginalUri(uri): OriginalUri,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let items = catalog
        .operations(uri.path())
        .into_iter()
        .map(|(id, asynchronous)| OperationCollectionItem {
            name: id.clone(),
            id,
            proximity_proof_required: false,
            asynchronous_execution: asynchronous,
        })
        .collect();
    let schema = if query.include_schema {
        Some(create_schema!(
            sovd_interfaces::Items<OperationCollectionItem>
        ))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::Items { items, schema }),
    )
        .into_response()
}

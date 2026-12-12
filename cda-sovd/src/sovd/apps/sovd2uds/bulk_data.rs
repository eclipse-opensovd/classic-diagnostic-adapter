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
    Extension,
    extract::{Query, State},
    response::Response,
};
use axum_extra::extract::WithRejection;
use cda_interfaces::UdsEcu;

use crate::{
    dynamic_router::ResourceCatalog,
    external_base::ExternalBase,
    sovd::{WebserverState, error::ApiError, resource_response},
};

pub(crate) mod flash_files;
pub(crate) mod runtimefiles;

/// Lists the categories registered in the app's bulk-data collection.
///
/// The `runtimefiles-*` categories only exist with a runtime update plugin, so they are
/// listed together with its routes.
pub(crate) async fn get<T: UdsEcu + Clone>(
    State(state): State<WebserverState<T>>,
    UseApi(base, _): UseApi<ExternalBase, String>,
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let path = state.api_config.path("/apps/sovd2uds/bulk-data");
    let categories = catalog.bulk_data(&path);
    resource_response(
        &base,
        &path,
        categories.iter().map(|id| (id.as_str(), None)).collect(),
        query.include_schema,
    )
}

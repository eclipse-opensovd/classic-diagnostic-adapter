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
    sovd::{IntoSovd, WebserverState, error::ApiError, resource_response},
};

pub(crate) mod sovd2uds;

pub(crate) async fn get<T: UdsEcu + Clone>(
    State(state): State<WebserverState<T>>,
    UseApi(base, _): UseApi<ExternalBase, String>,
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
) -> Response {
    let path = state.api_config.path("/apps");
    let entities = catalog.entities(&path);
    resource_response(
        &base,
        &path,
        entities
            .iter()
            .map(|(id, name)| (name.as_str(), Some(id.as_str())))
            .collect(),
        query.include_schema,
    )
}

impl IntoSovd for cda_interfaces::datatypes::NetworkStructure {
    type SovdType = sovd_interfaces::apps::sovd2uds::data::network_structure::NetworkStructure;

    fn into_sovd(self) -> Self::SovdType {
        Self::SovdType {
            functional_groups: self
                .functional_groups
                .into_iter()
                .map(super::IntoSovd::into_sovd)
                .collect(),
            gateways: self
                .gateways
                .into_iter()
                .map(super::IntoSovd::into_sovd)
                .collect(),
        }
    }
}

impl IntoSovd for cda_interfaces::datatypes::Gateway {
    type SovdType = sovd_interfaces::apps::sovd2uds::data::network_structure::Gateway;

    fn into_sovd(self) -> Self::SovdType {
        Self::SovdType {
            name: self.name,
            network_address: self.network_address,
            logical_address: self.logical_address,
            ecus: self
                .ecus
                .into_iter()
                .map(super::IntoSovd::into_sovd)
                .collect(),
        }
    }
}

impl IntoSovd for cda_interfaces::datatypes::FunctionalGroup {
    type SovdType = sovd_interfaces::apps::sovd2uds::data::network_structure::FunctionalGroup;

    fn into_sovd(self) -> Self::SovdType {
        Self::SovdType {
            qualifier: self.qualifier,
            ecus: self
                .ecus
                .into_iter()
                .map(super::IntoSovd::into_sovd)
                .collect(),
        }
    }
}

impl IntoSovd for cda_interfaces::datatypes::Ecu {
    type SovdType = sovd_interfaces::apps::sovd2uds::data::network_structure::Ecu;

    fn into_sovd(self) -> Self::SovdType {
        let state: super::sovd_ecu::State = self.variant.clone().into_sovd();
        let variant_name = if let Some(n) = self.variant.name() {
            n.to_owned()
        } else if self.variant.is_base_variant() {
            "BaseVariant".to_owned()
        } else {
            "Unknown".to_owned()
        };
        Self::SovdType {
            qualifier: self.qualifier,
            variant: variant_name,
            state: format!("{state:?}"),
            logical_address: self.logical_address,
            logical_link: self.logical_link,
            last_seen: self
                .last_seen
                .map(cda_interfaces::util::system_time_to_rfc3339),
        }
    }
}

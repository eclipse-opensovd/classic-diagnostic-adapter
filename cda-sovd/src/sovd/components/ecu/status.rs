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

//! Status resource of an ECU (ISO 17978-3 §7.19) with the restart mapped to
//! `ECUReset` (§8.7).

use aide::{UseApi, transform::TransformOperation};
use axum::{
    Json,
    extract::{Query, State},
    response::{IntoResponse, Response},
};
use axum_extra::extract::WithRejection;
use cda_interfaces::{
    Connectivity, DynamicPlugin, UdsEcu,
    diagservices::{DiagServiceResponse, DiagServiceResponseType},
};
use cda_plugin_security::Secured;
use http::{StatusCode, header};
use sovd_interfaces::components::ecu::status::{EntityStatus, EntityStatusResponse, get, restart};

use crate::{
    external_base::ExternalBase,
    openapi,
    sovd::{
        IntoSovd, WebserverEcuState,
        components::ecu::operations::service::executions::resolve_ecu_reset_service,
        create_schema,
        error::{ApiError, ErrorWrapper, api_error_from_diag_response},
        locks::require_ecu_access,
    },
};

const RESTART_SEGMENT: &str = "/restart";

pub(crate) async fn get<T: UdsEcu + Clone>(
    State(WebserverEcuState {
        ecu_name,
        ecu_path,
        uds,
        ..
    }): State<WebserverEcuState<T>>,
    WithRejection(Query(query), _): WithRejection<Query<get::Query>, ApiError>,
    UseApi(base, _): UseApi<ExternalBase, String>,
) -> Response {
    let include_schema = query.include_schema;
    let ecu_state = match uds.get_ecu_state(&ecu_name).await {
        Ok(v) => v,
        Err(e) => {
            return ErrorWrapper {
                error: e.into(),
                include_schema,
            }
            .into_response();
        }
    };
    let status = match ecu_state.connectivity {
        Connectivity::Online | Connectivity::AssumedOnline => EntityStatus::Ready,
        Connectivity::Offline => EntityStatus::NotReady,
    };
    // Table 280 C2: the restart link is only present if the ECU supports ECUReset.
    let restart = uds
        .get_ecu_reset_services(&ecu_name)
        .await
        .is_ok_and(|services| !services.is_empty())
        .then(|| base.url(&format!("{ecu_path}/status{RESTART_SEGMENT}")));

    (
        StatusCode::OK,
        Json(get::Response {
            status,
            restart,
            state: ecu_state.into_sovd(),
            schema: include_schema.then(|| create_schema!(get::Response)),
        }),
    )
        .into_response()
}

pub(crate) fn docs_get(op: TransformOperation) -> TransformOperation {
    op.description("Read the status of the ECU and the resources controlling it")
        .response_with::<200, Json<get::Response>, _>(|res| {
            res.example(EntityStatusResponse {
                status: EntityStatus::Ready,
                restart: Some("/sovd/v1/components/my_ecu/status/restart".to_owned()),
                state: sovd_interfaces::components::ecu::State::Online,
                schema: None,
            })
        })
        .with(openapi::error_not_found)
        .id("ecu_status_get")
}

pub(crate) mod restart_entity {
    use axum::body::Bytes;

    use super::{
        ApiError, DiagServiceResponse, DiagServiceResponseType, DynamicPlugin, ErrorWrapper,
        ExternalBase, IntoResponse, Json, Response, Secured, State, StatusCode, TransformOperation,
        UdsEcu, UseApi, WebserverEcuState, api_error_from_diag_response, header, openapi,
        require_ecu_access, resolve_ecu_reset_service, restart,
    };

    // [[ dimpl~sovd-api-ecu-restart, PUT status/restart mapped to ECUReset ]]
    pub(crate) async fn put<T: UdsEcu + Clone>(
        UseApi(Secured(security_plugin), _): UseApi<Secured, ()>,
        State(WebserverEcuState {
            ecu_name,
            ecu_path,
            uds,
            locks,
            ..
        }): State<WebserverEcuState<T>>,
        UseApi(base, _): UseApi<ExternalBase, String>,
        body: Bytes,
    ) -> Response {
        require_ecu_access!(write, security_plugin, &ecu_name, &locks, false);
        let err_response = |error: ApiError| {
            ErrorWrapper {
                error,
                include_schema: false,
            }
            .into_response()
        };

        let reset_type = match reset_type_from_body(&body) {
            Ok(v) => v,
            Err(e) => return err_response(e),
        };
        let diag_service = match resolve_ecu_reset_service(&ecu_name, &uds, &reset_type).await {
            Ok(v) => v,
            Err(e) => return err_response(e),
        };
        let response = match uds
            .send(
                &ecu_name,
                diag_service,
                &(security_plugin as DynamicPlugin),
                None,
                true,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return err_response(e.into()),
        };

        match response.response_type() {
            DiagServiceResponseType::Negative => api_error_from_diag_response(&response, false),
            DiagServiceResponseType::Positive => (
                StatusCode::ACCEPTED,
                [(header::LOCATION, base.url(&format!("{ecu_path}/status")))],
            )
                .into_response(),
        }
    }

    /// Reads the `ResetType` parameter (§8.7) from a Table 284 request body.
    fn reset_type_from_body(body: &[u8]) -> Result<String, ApiError> {
        let request: restart::put::Request = serde_json::from_slice(body)
            .map_err(|e| ApiError::BadRequest(format!("Invalid request body: {e}")))?;
        let reset_type = request
            .parameters
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .and_then(|parameters| {
                parameters.iter().find_map(|(key, value)| {
                    key.eq_ignore_ascii_case(restart::put::RESET_TYPE_PARAMETER)
                        .then_some(value)
                })
            })
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "Missing '{}' in request parameters",
                    restart::put::RESET_TYPE_PARAMETER
                ))
            })?;
        reset_type.as_str().map(ToOwned::to_owned).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "The '{}' parameter must be a string",
                restart::put::RESET_TYPE_PARAMETER
            ))
        })
    }

    pub(crate) fn docs_put(op: TransformOperation) -> TransformOperation {
        op.description(
            "Restart the ECU via ECUReset. The `ResetType` parameter selects one of the reset \
             services of the ECU.",
        )
        .input::<Json<restart::put::Request>>()
        .response_with::<202, (), _>(|res| {
            res.description(
                "Restart initiated; the `Location` header points to the status resource.",
            )
        })
        .with(openapi::error_bad_request)
        .with(openapi::error_bad_gateway)
        .with(openapi::error_conflict)
        .with(openapi::error_forbidden)
        .with(openapi::error_not_found)
        .id("ecu_status_restart_put")
    }

    #[cfg(test)]
    mod tests {
        use super::reset_type_from_body;

        #[test]
        fn reads_reset_type_case_insensitively() {
            assert_eq!(
                reset_type_from_body(br#"{"parameters":{"resettype":"HardReset"}}"#).unwrap(),
                "HardReset"
            );
            assert_eq!(
                reset_type_from_body(br#"{"parameters":{"ResetType":"SoftReset"}}"#).unwrap(),
                "SoftReset"
            );
        }

        #[test]
        fn rejects_missing_or_non_string_reset_type() {
            for body in [
                &br"{}"[..],
                br#"{"parameters":"HardReset"}"#,
                br#"{"parameters":{"value":"HardReset"}}"#,
                br#"{"parameters":{"ResetType":1}}"#,
                b"not json",
            ] {
                assert!(reset_type_from_body(body).is_err());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;

    use aide::UseApi;
    use axum::{
        body::Bytes,
        extract::{Query, State},
        response::Response,
    };
    use axum_extra::extract::WithRejection;
    use cda_interfaces::{
        Connectivity, EcuState,
        diagservices::{MappedNRC, mock::MockDiagServiceResponse},
        mock::{MockUdsEcu, mock_ecu_state_online_variant_detected},
    };
    use cda_plugin_security::{Secured, mock::TestSecurityPlugin};
    use http::{StatusCode, header};
    use serde_json::{Value, json};
    use sovd_interfaces::components::ecu::status::{EntityStatus, get};

    use super::restart_entity;
    use crate::{
        external_base::ExternalBase,
        sovd::{locks::insert_test_ecu_lock, tests::create_test_webserver_state},
    };

    const ECU: &str = "TestECU";
    const HOST: &str = "localhost:20002";
    const STATUS_PATH: &str = "/sovd/v1/components/TestECU/status";

    fn uds_with(connectivity: Connectivity, reset_services: Vec<String>) -> MockUdsEcu {
        let mut uds = MockUdsEcu::new();
        uds.expect_get_ecu_state().returning(move |_| {
            Ok(EcuState {
                connectivity,
                ..mock_ecu_state_online_variant_detected()
            })
        });
        uds.expect_get_ecu_reset_services()
            .returning(move |_| Ok(reset_services.clone()));
        uds
    }

    async fn body_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn get_status(uds: MockUdsEcu) -> Response {
        let state = create_test_webserver_state(ECU.to_owned(), uds);
        super::get::<MockUdsEcu>(
            State(state),
            WithRejection(
                Query(get::Query {
                    include_schema: false,
                }),
                PhantomData,
            ),
            UseApi(ExternalBase::new("http", HOST), PhantomData),
        )
        .await
    }

    async fn put_restart(uds: MockUdsEcu, body: &'static [u8]) -> Response {
        let state = create_test_webserver_state(ECU.to_owned(), uds);
        insert_test_ecu_lock(&state.locks, ECU).await;
        restart_entity::put::<MockUdsEcu>(
            UseApi(Secured(Box::new(TestSecurityPlugin)), PhantomData),
            State(state),
            UseApi(ExternalBase::new("http", HOST), PhantomData),
            Bytes::from_static(body),
        )
        .await
    }

    fn positive_response() -> MockDiagServiceResponse {
        let mut response = MockDiagServiceResponse::new();
        response
            .expect_response_type()
            .returning(|| cda_interfaces::diagservices::DiagServiceResponseType::Positive);
        response
    }

    fn negative_response() -> MockDiagServiceResponse {
        let mut response = MockDiagServiceResponse::new();
        response
            .expect_response_type()
            .returning(|| cda_interfaces::diagservices::DiagServiceResponseType::Negative);
        response.expect_as_nrc().returning(|| {
            Ok(MappedNRC {
                code: Some(0x22),
                description: Some("conditionsNotCorrect".to_owned()),
                sid: Some(0x11),
            })
        });
        response
    }

    #[tokio::test]
    async fn get_is_ready_and_links_restart_when_ecu_has_reset_services() {
        let response =
            get_status(uds_with(Connectivity::Online, vec!["HardReset".to_owned()])).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body.get("status"), Some(&json!(EntityStatus::Ready)));
        assert_eq!(
            body.get("restart"),
            Some(&json!(format!("http://{HOST}{STATUS_PATH}/restart")))
        );
    }

    #[tokio::test]
    async fn get_is_not_ready_and_omits_restart_without_reset_services() {
        let response = get_status(uds_with(Connectivity::Offline, vec![])).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body.get("status"), Some(&json!(EntityStatus::NotReady)));
        assert!(body.get("restart").is_none_or(Value::is_null));
    }

    #[tokio::test]
    async fn put_restart_is_accepted_with_status_location() {
        let mut uds = uds_with(Connectivity::Online, vec!["HardReset".to_owned()]);
        uds.expect_send()
            .times(1)
            .returning(|_, _, _, _, _| Ok(positive_response()));

        let response = put_restart(uds, br#"{"parameters":{"ResetType":"HardReset"}}"#).await;

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            &format!("http://{HOST}{STATUS_PATH}")
        );
    }

    async fn base_behind_proxy() -> ExternalBase {
        use axum::RequestPartsExt as _;
        let mut parts = http::Request::new(()).into_parts().0;
        parts
            .headers
            .insert(header::HOST, "internal:20002".parse().unwrap());
        parts.headers.insert(
            header::FORWARDED,
            "host=gw.example;proto=https".parse().unwrap(),
        );
        parts.extract::<ExternalBase>().await.unwrap()
    }

    #[tokio::test]
    async fn href_starts_with_https_behind_a_proxy() {
        let state = create_test_webserver_state(
            ECU.to_owned(),
            uds_with(Connectivity::Online, vec!["HardReset".to_owned()]),
        );
        let response = super::get::<MockUdsEcu>(
            State(state),
            WithRejection(
                Query(get::Query {
                    include_schema: false,
                }),
                PhantomData,
            ),
            UseApi(base_behind_proxy().await, PhantomData),
        )
        .await;

        let body = body_json(response).await;
        assert_eq!(
            body.get("restart"),
            Some(&json!(format!("https://gw.example{STATUS_PATH}/restart")))
        );
    }

    /// [[ test~sovd-api-reverse-proxy-handler, Hrefs and Location headers use the forwarded scheme, test ]]
    #[tokio::test]
    async fn location_starts_with_https_behind_a_proxy() {
        let mut uds = uds_with(Connectivity::Online, vec!["HardReset".to_owned()]);
        uds.expect_send()
            .times(1)
            .returning(|_, _, _, _, _| Ok(positive_response()));
        let state = create_test_webserver_state(ECU.to_owned(), uds);
        insert_test_ecu_lock(&state.locks, ECU).await;

        let response = restart_entity::put::<MockUdsEcu>(
            UseApi(Secured(Box::new(TestSecurityPlugin)), PhantomData),
            State(state),
            UseApi(base_behind_proxy().await, PhantomData),
            Bytes::from_static(br#"{"parameters":{"ResetType":"HardReset"}}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            &format!("https://gw.example{STATUS_PATH}")
        );
    }

    #[tokio::test]
    async fn put_restart_negative_ecu_response_is_bad_gateway_with_nrc() {
        let mut uds = uds_with(Connectivity::Online, vec!["HardReset".to_owned()]);
        uds.expect_send()
            .times(1)
            .returning(|_, _, _, _, _| Ok(negative_response()));

        let response = put_restart(uds, br#"{"parameters":{"ResetType":"HardReset"}}"#).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = body_json(response).await;
        assert_eq!(body.get("error_code"), Some(&json!("error-response")));
        assert_eq!(
            body.get("parameters").and_then(|p| p.get("NRC")),
            Some(&json!(0x22))
        );
        assert_eq!(
            body.get("parameters").and_then(|p| p.get("SID")),
            Some(&json!(0x11))
        );
    }

    #[tokio::test]
    async fn put_restart_rejects_reset_type_the_ecu_does_not_support() {
        let mut uds = uds_with(Connectivity::Online, vec!["HardReset".to_owned()]);
        uds.expect_send().times(0);

        let response = put_restart(uds, br#"{"parameters":{"ResetType":"SoftReset"}}"#).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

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

use aide::{UseApi, transform::TransformOperation};
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use axum_extra::extract::WithRejection;
use cda_interfaces::{
    DynamicPlugin, UdsEcu,
    datatypes::DtcRecordAndStatus,
    diagservices::{DiagServiceResponse, DiagServiceResponseType},
};
use cda_plugin_security::Secured;
use serde_qs::axum::QsQuery;
use sovd_interfaces::components::ecu::{
    faults,
    faults::{Fault, delete::FaultQuery as DeleteFaultQuery, get::FaultQuery as GetFaultQuery},
};

use crate::{
    openapi,
    sovd::{
        IntoSovd, WebserverEcuState, create_schema,
        error::{ApiError, ErrorWrapper, api_error_from_diag_response},
        faults::faults::FaultStatus,
        locks::require_ecu_access,
        remove_descriptions_recursive,
    },
};

/// Rewrites the `scope` query parameter name to lower case, so it is
/// matched case-insensitively (e.g. `Scope=...` is treated as `scope=...`).
pub(crate) async fn normalize_scope_query_key(mut req: Request) -> Request {
    let Some(query) = req.uri().query() else {
        return req;
    };
    let Some(normalized) = normalize_scope_key(query) else {
        return req;
    };
    let path_and_query = format!("{}?{normalized}", req.uri().path());
    match path_and_query.parse() {
        Ok(uri) => *req.uri_mut() = uri,
        Err(e) => tracing::warn!(error = %e, "Failed to normalize scope query key"),
    }
    req
}

/// Returns the query with all `scope` keys in lower case, or `None` if
/// nothing needed to be changed.
fn normalize_scope_key(query: &str) -> Option<String> {
    let mut changed = false;
    let normalized = query
        .split('&')
        .map(|pair| {
            let (key, rest) = pair.split_at(pair.find('=').unwrap_or(pair.len()));
            if key != "scope" && key.eq_ignore_ascii_case("scope") {
                changed = true;
                format!("scope{rest}")
            } else {
                pair.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    changed.then_some(normalized)
}

impl IntoSovd for DtcRecordAndStatus {
    type SovdType = Fault;

    fn into_sovd(self) -> Self::SovdType {
        Self::SovdType {
            code: format!("{:06X}", self.record.code),
            scope: Some(self.scope.default_scope().to_string()),
            display_code: self.record.display_code,
            fault_name: self.record.fault_name,
            severity: Some(self.record.severity),
            status: Some(FaultStatus {
                test_failed: Some(self.status.test_failed),
                test_failed_this_operation_cycle: Some(
                    self.status.test_failed_this_operation_cycle,
                ),
                pending_dtc: Some(self.status.pending_dtc),
                confirmed_dtc: Some(self.status.confirmed_dtc),
                test_not_completed_since_last_clear: Some(
                    self.status.test_not_completed_since_last_clear,
                ),
                test_failed_since_last_clear: Some(self.status.test_failed_since_last_clear),
                test_not_completed_this_operation_cycle: Some(
                    self.status.test_not_completed_this_operation_cycle,
                ),
                warning_indicator_requested: Some(self.status.warning_indicator_requested),
                mask: Some(format!("{:02X}", self.status.mask)),
            }),
        }
    }
}

pub(crate) async fn get<T: UdsEcu + Send + Sync + Clone>(
    UseApi(Secured(security_plugin), _): UseApi<Secured, ()>,
    State(WebserverEcuState {
        ecu_name,
        uds,
        locks,
        ..
    }): State<WebserverEcuState<T>>,
    WithRejection(QsQuery(query), _): WithRejection<QsQuery<GetFaultQuery>, ApiError>,
) -> Response {
    require_ecu_access!(
        read,
        security_plugin,
        &ecu_name,
        &locks,
        query.include_schema
    );
    let dtcs = match uds
        .ecu_dtc_by_mask(
            &ecu_name,
            &(security_plugin as DynamicPlugin),
            query.status,
            query.severity,
            query.scope,
            query.memory_selection,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return ApiError::from(e).into_response(),
    };

    let schema = if query.include_schema {
        let mut schema = create_schema!(Fault).to_value();
        remove_descriptions_recursive(&mut schema);
        match crate::sovd::value_to_schema(schema) {
            Ok(s) => Some(s),
            Err(e) => return e.into_response(),
        }
    } else {
        None
    };

    let faults = faults::get::Response {
        items: dtcs
            .into_values()
            .map(crate::sovd::IntoSovd::into_sovd)
            .collect(),
        schema,
    };

    (StatusCode::OK, Json(faults)).into_response()
}

pub(crate) fn docs_get(op: TransformOperation) -> TransformOperation {
    openapi::request_octet(op)
        .description(
            "This function retrieves fault entries identified for a specific entity. Results can \
             filtered based on the fault's status, severity, or scope using query parameters.",
        )
        .response_with::<200, Json<Vec<Fault>>, _>(|res| {
            res.description("List with fault entries filtered by the query params")
        })
        .with(openapi::error_bad_request)
        .with(openapi::error_forbidden)
        .with(openapi::error_not_found)
        .id("ecu_faults_get")
}

pub(crate) async fn delete<T: UdsEcu + Send + Sync + Clone>(
    UseApi(Secured(security_plugin), _): UseApi<Secured, ()>,
    State(WebserverEcuState {
        ecu_name,
        uds,
        locks,
        ..
    }): State<WebserverEcuState<T>>,
    WithRejection(QsQuery(query), _): WithRejection<QsQuery<DeleteFaultQuery>, ApiError>,
) -> Response {
    require_ecu_access!(write, security_plugin, &ecu_name, &locks, false);

    match if let Some(ref scope) = query.scope {
        uds.delete_dtcs_scoped(&ecu_name, &(security_plugin as DynamicPlugin), scope)
            .await
    } else {
        uds.delete_dtcs(&ecu_name, &(security_plugin as DynamicPlugin), None)
            .await
    } {
        Ok(res) => match res.response_type() {
            DiagServiceResponseType::Positive => StatusCode::NO_CONTENT.into_response(),
            DiagServiceResponseType::Negative => api_error_from_diag_response(&res, false),
        },
        Err(e) => ErrorWrapper {
            error: e.into(),
            include_schema: false,
        }
        .into_response(),
    }
}

pub(crate) fn docs_delete(op: TransformOperation) -> TransformOperation {
    op.description(
        "This endpoint removes all DTCs for the specified component. If a scope is set via query \
         parameter, only that group of DTCs will be cleared.",
    )
    .response_with::<204, (), _>(|res| {
        res.description("On successfull call a 204 without content will be returned.")
    })
    .with(openapi::error_bad_request)
    .with(openapi::error_forbidden)
    .with(openapi::error_not_found)
    .id("ecu_faults_delete")
}

pub(crate) mod id {
    use aide::UseApi;
    use axum::extract::{Path, Query};
    use cda_interfaces::{
        DynamicPlugin,
        datatypes::{self},
    };
    use cda_plugin_security::Secured;
    use sovd_interfaces::{
        components::ecu::faults::id::get::{
            DtcIdQuery, EnvironmentData, ExtendedDataRecords, ExtendedFault, ExtendedSnapshots,
            Snapshot,
        },
        error::DataError,
    };

    use super::*;
    use crate::sovd::{
        IntoSovdWithSchema, binary_encoding::BinaryEncodingParam, components::IdPathParam,
        error::VendorErrorCode, remove_descriptions_recursive,
    };

    impl IntoSovd for datatypes::DtcSnapshot {
        type SovdType = Snapshot;
        fn into_sovd(self) -> Self::SovdType {
            Self::SovdType {
                number_of_identifiers: self.number_of_identifiers,
                record: self.record,
            }
        }
    }

    const EXTENDED_DATA_SECTION_PATH: &str = "/environment_data/extended_data_records";
    const EXTENDED_DATA_ERROR_PATH: &str = "/environment_data/extended_data_records/data";
    const SNAPSHOT_SECTION_PATH: &str = "/environment_data/snapshots";
    const SNAPSHOT_ERROR_PATH: &str = "/environment_data/snapshots/data";

    fn field_parse_errors_at(
        errors: impl IntoIterator<Item = cda_interfaces::diagservices::FieldParseError>,
        response_path: &str,
    ) -> Vec<DataError<VendorErrorCode>> {
        errors
            .into_iter()
            .map(|error| {
                let mut data_error: DataError<VendorErrorCode> = error.into_sovd();
                response_path.clone_into(&mut data_error.path);
                data_error
            })
            .collect()
    }

    /// Splits the environment data from its parse errors, so the errors can be
    /// reported in the top-level `errors` list of the fault response.
    /// An error points at the `data` member only if it is present in the response,
    /// otherwise at its section, so the JSON pointer always resolves.
    fn environment_data_into_sovd(
        extended_data_records: Option<datatypes::ExtendedDataRecords>,
        snapshots: Option<datatypes::ExtendedSnapshots>,
    ) -> (Option<EnvironmentData>, Vec<DataError<VendorErrorCode>>) {
        let mut errors = Vec::new();
        let extended_data_records = extended_data_records.map(|records| {
            let path = if records.data.is_some() {
                EXTENDED_DATA_ERROR_PATH
            } else {
                EXTENDED_DATA_SECTION_PATH
            };
            errors.extend(field_parse_errors_at(
                records.errors.unwrap_or_default(),
                path,
            ));
            ExtendedDataRecords { data: records.data }
        });
        let snapshots = snapshots.map(|snapshots| {
            let path = if snapshots.data.is_some() {
                SNAPSHOT_ERROR_PATH
            } else {
                SNAPSHOT_SECTION_PATH
            };
            errors.extend(field_parse_errors_at(
                snapshots.errors.unwrap_or_default(),
                path,
            ));
            ExtendedSnapshots {
                data: snapshots
                    .data
                    .map(|d| d.into_iter().map(|(k, v)| (k, v.into_sovd())).collect()),
            }
        });
        let environment_data =
            (extended_data_records.is_some() || snapshots.is_some()).then_some(EnvironmentData {
                extended_data_records,
                snapshots,
            });
        (environment_data, errors)
    }

    impl IntoSovdWithSchema for datatypes::DtcExtendedInfo {
        type SovdType = ExtendedFault<VendorErrorCode>;

        fn into_sovd_with_schema(self, include_schema: bool) -> Result<Self::SovdType, ApiError> {
            let has_snapshots = self.snapshots.is_some();
            let has_extended_data = self.extended_data_records.is_some();
            let datatypes::DtcExtendedInfo {
                record_and_status,
                extended_data_records,
                extended_data_records_schema,
                snapshots,
                snapshots_schema,
            } = self;
            let item = record_and_status.into_sovd();
            let (environment_data, errors) =
                environment_data_into_sovd(extended_data_records, snapshots);
            let t = Self::SovdType {
                item,
                environment_data,
                errors,
                // Build the schema manually because the DTC content is dynamic and
                // purely defined by the database.
                // Deriving the types from schemars would not work here.
                schema: if include_schema {
                    let fault_schema = create_schema!(Fault).to_value();

                    let mut environment_schema = serde_json::Map::new();
                    for (name, present, schema) in [
                        ("snapshots", has_snapshots, snapshots_schema),
                        (
                            "extended_data_records",
                            has_extended_data,
                            extended_data_records_schema,
                        ),
                    ] {
                        match (schema, present) {
                            (Some(schema), _) => {
                                environment_schema.insert(
                                    name.to_owned(),
                                    serde_json::json!({
                                        "data": schema
                                    }),
                                );
                            }
                            (None, true) => {
                                return Err(ApiError::InternalServerError(Some(format!(
                                    "Failed to extract {name} schema"
                                ))));
                            }
                            (None, false) => {}
                        }
                    }

                    let schema_entries = [
                        ("item", fault_schema),
                        (
                            "environment_data",
                            serde_json::Value::Object(environment_schema),
                        ),
                        (
                            "errors",
                            create_schema!(Vec<DataError<VendorErrorCode>>).to_value(),
                        ),
                    ];

                    let mut schema = serde_json::Value::from(
                        schema_entries
                            .into_iter()
                            .map(|(k, v)| (k.to_owned(), v))
                            .collect::<serde_json::Map<_, _>>(),
                    );
                    remove_descriptions_recursive(&mut schema);
                    Some(crate::sovd::value_to_schema(schema)?)
                } else {
                    None
                },
            };
            Ok(t)
        }
    }

    pub(crate) async fn get<T: UdsEcu + Send + Sync + Clone>(
        UseApi(Secured(security_plugin), _): UseApi<Secured, ()>,
        Path(id): Path<IdPathParam>,
        Query(query): Query<DtcIdQuery>,
        BinaryEncodingParam(binary_encoding): BinaryEncodingParam,
        State(WebserverEcuState {
            ecu_name,
            uds,
            locks,
            ..
        }): State<WebserverEcuState<T>>,
    ) -> Response {
        require_ecu_access!(
            read,
            security_plugin,
            &ecu_name,
            &locks,
            query.include_schema
        );
        match uds
            .ecu_dtc_extended(
                &ecu_name,
                &(security_plugin as DynamicPlugin),
                &id,
                query.include_extended_data,
                query.include_snapshot_data,
                query.include_schema,
                query.memory_selection,
                binary_encoding,
            )
            .await
        {
            Ok(r) => match r.into_sovd_with_schema(query.include_schema) {
                Ok(r) => (StatusCode::OK, Json(r)).into_response(),
                Err(e) => e.into_response(),
            },
            Err(e) => ApiError::from(e).into_response(),
        }
    }

    pub(crate) fn docs_get(op: TransformOperation) -> TransformOperation {
        openapi::request_octet(op)
            .description(
                "Retrieve details about a given DTC. The full schema is only available through \
                 the `includeSchema` query parameter.",
            )
            .response_with::<200, Json<ExtendedFault<VendorErrorCode>>, _>(|res| {
                res.description(
                    "Fault details with optional extended data, snapshot data and schema",
                )
            })
            .with(openapi::error_bad_request)
            .with(openapi::error_forbidden)
            .with(openapi::error_not_found)
            .id("ecu_faults_get")
    }

    pub(crate) async fn delete<T: UdsEcu + Send + Sync + Clone>(
        UseApi(Secured(security_plugin), _): UseApi<Secured, ()>,
        Path(IdPathParam { id }): Path<IdPathParam>,
        State(WebserverEcuState {
            ecu_name,
            uds,
            locks,
            ..
        }): State<WebserverEcuState<T>>,
        WithRejection(QsQuery(query), _): WithRejection<QsQuery<DeleteFaultQuery>, ApiError>,
    ) -> Response {
        require_ecu_access!(write, security_plugin, &ecu_name, &locks, false);

        if query.scope.is_some() {
            return ApiError::BadRequest(
                "This endpoint does not support clearing user defined scopes. Only the general \
                 delete endpoint can be used for this."
                    .to_string(),
            )
            .into_response();
        }

        match uds
            .delete_dtcs(&ecu_name, &(security_plugin as DynamicPlugin), Some(id))
            .await
        {
            Ok(res) => match res.response_type() {
                DiagServiceResponseType::Positive => StatusCode::NO_CONTENT.into_response(),
                DiagServiceResponseType::Negative => api_error_from_diag_response(&res, false),
            },
            Err(e) => ErrorWrapper {
                error: e.into(),
                include_schema: false,
            }
            .into_response(),
        }
    }

    pub(crate) fn docs_delete(op: TransformOperation) -> TransformOperation {
        op.description("Clear the given DTC from the specified component.")
            .response_with::<204, (), _>(|res| {
                res.description("Returns 204 without content if DTC could successfully be deleted.")
            })
            .with(openapi::error_bad_request)
            .with(openapi::error_forbidden)
            .with(openapi::error_not_found)
            .id("ecu_faults_delete_by_id")
    }

    #[cfg(test)]
    mod tests {
        use cda_interfaces::{DataParseError, HashMap, datatypes, diagservices::FieldParseError};

        use super::environment_data_into_sovd;

        fn field_parse_error(path: &str) -> FieldParseError {
            FieldParseError {
                path: path.to_owned(),
                error: DataParseError {
                    value: "invalid value".to_owned(),
                    details: "Failed to map value".to_owned(),
                },
            }
        }

        #[test]
        fn environment_data_errors_point_at_stable_response_wrappers() {
            let (environment_data, errors) = environment_data_into_sovd(
                Some(datatypes::ExtendedDataRecords {
                    data: None,
                    errors: Some(vec![field_parse_error("/discarded/extended/path")]),
                }),
                Some(datatypes::ExtendedSnapshots {
                    data: None,
                    errors: Some(vec![field_parse_error("/discarded/snapshot/path")]),
                }),
            );

            let response = serde_json::json!({
                "environment_data": environment_data,
            });
            let paths = errors
                .iter()
                .map(|error| error.path.as_str())
                .collect::<Vec<_>>();

            assert!(
                response
                    .pointer("/environment_data/extended_data_records/errors")
                    .is_none()
            );
            assert!(
                response
                    .pointer("/environment_data/snapshots/errors")
                    .is_none()
            );
            assert_eq!(
                paths,
                vec![
                    "/environment_data/extended_data_records",
                    "/environment_data/snapshots",
                ]
            );
            for error in errors {
                assert!(
                    response.pointer(&error.path).is_some(),
                    "DataError pointer must resolve: {}",
                    error.path
                );
            }
        }

        #[test]
        fn environment_data_errors_point_at_data_leaf_when_present() {
            let (_, errors) = environment_data_into_sovd(
                Some(datatypes::ExtendedDataRecords {
                    data: Some(HashMap::from_iter([(
                        "record".to_owned(),
                        serde_json::json!(1),
                    )])),
                    errors: Some(vec![field_parse_error("/discarded/extended/path")]),
                }),
                None,
            );

            let paths = errors
                .iter()
                .map(|error| error.path.as_str())
                .collect::<Vec<_>>();
            assert_eq!(paths, vec!["/environment_data/extended_data_records/data"]);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn normalize_scope_key_is_case_insensitive() {
        use super::normalize_scope_key;
        assert_eq!(
            normalize_scope_key("Scope=FaultMem&status[confirmedDTC]=1").as_deref(),
            Some("scope=FaultMem&status[confirmedDTC]=1")
        );
        assert_eq!(normalize_scope_key("SCOPE=x").as_deref(), Some("scope=x"));
        assert_eq!(normalize_scope_key("scope=x&severity=1"), None);
        assert_eq!(normalize_scope_key("scopes=x"), None);
    }

    use cda_interfaces::{
        HashMap,
        datatypes::{DtcReadInformationFunction, DtcRecord, DtcStatus},
        mock::MockUdsEcu,
    };
    use cda_plugin_security::mock::TestSecurityPlugin;

    use super::*;
    use crate::sovd::tests::create_test_webserver_state;

    #[test]
    fn fault_schema_includes_only_available_environment_sections() {
        use cda_interfaces::datatypes::{DtcExtendedInfo, ExtendedDataRecords, ExtendedSnapshots};

        use crate::sovd::IntoSovdWithSchema;

        for (snapshots, extended) in [(true, false), (false, true), (false, false), (true, true)] {
            let info = DtcExtendedInfo {
                record_and_status: DtcRecordAndStatus {
                    record: DtcRecord {
                        code: 1,
                        display_code: None,
                        fault_name: "Synthetic".to_owned(),
                        severity: 0,
                    },
                    scope: DtcReadInformationFunction::FaultMemoryByStatusMask,
                    status: DtcStatus::default(),
                },
                snapshots: snapshots.then_some(ExtendedSnapshots {
                    data: None,
                    errors: None,
                }),
                snapshots_schema: snapshots.then(|| serde_json::json!({"type": "object"})),
                extended_data_records: extended.then_some(ExtendedDataRecords {
                    data: None,
                    errors: None,
                }),
                extended_data_records_schema: extended
                    .then(|| serde_json::json!({"type": "object"})),
            };
            let result = info.into_sovd_with_schema(true).unwrap();
            let schema = serde_json::to_value(result.schema.unwrap()).unwrap();
            assert_eq!(
                schema.pointer("/environment_data/snapshots").is_some(),
                snapshots
            );
            assert_eq!(
                schema
                    .pointer("/environment_data/extended_data_records")
                    .is_some(),
                extended
            );
        }
    }

    #[tokio::test]
    async fn test_get_faults() {
        // Arrange
        let ecu_name = "TestECU".to_string();
        let mut mock_uds = MockUdsEcu::new();

        // Create test DTC data
        let test_dtc = DtcRecordAndStatus {
            record: DtcRecord {
                code: 0x42,
                display_code: Some("P1234".to_string()),
                fault_name: "Test Fault".to_string(),
                severity: 2,
            },
            scope: DtcReadInformationFunction::FaultMemoryByStatusMask,
            status: DtcStatus {
                test_failed: true,
                test_failed_this_operation_cycle: false,
                pending_dtc: false,
                confirmed_dtc: true,
                test_not_completed_since_last_clear: false,
                test_failed_since_last_clear: true,
                test_not_completed_this_operation_cycle: false,
                warning_indicator_requested: false,
                mask: 0x29,
            },
        };

        let expected_dtcs = HashMap::from_iter([(test_dtc.record.code, test_dtc.clone())]);

        // Setup mock expectations
        mock_uds
            .expect_ecu_dtc_by_mask()
            .withf(|name, _, status, severity, scope, memory_selection| {
                name == "TestECU"
                    && status.is_none()
                    && severity.is_none()
                    && scope.is_none()
                    && memory_selection.is_none()
            })
            .times(1)
            .returning(move |_, _, _, _, _, _| {
                let dtcs = expected_dtcs.clone();
                Ok(dtcs)
            });

        // Create state using test utility
        let state = create_test_webserver_state::<MockUdsEcu>(ecu_name, mock_uds);

        let query = GetFaultQuery {
            status: None,
            severity: None,
            scope: None,
            include_schema: false,
            memory_selection: None,
        };

        // Create security plugin using test utility
        let security_plugin = Box::new(TestSecurityPlugin);
        let response = get::<MockUdsEcu>(
            UseApi(Secured(security_plugin), std::marker::PhantomData),
            State(state),
            WithRejection(QsQuery(query), std::marker::PhantomData),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("Failed to read response body");

        let response_data: faults::get::Response =
            serde_json::from_slice(&body).expect("Failed to deserialize response");

        // Verify response structure
        assert!(response_data.schema.is_none());
        assert_eq!(response_data.items.len(), 1);

        // Verify fault data using values from test_dtc
        let fault = response_data
            .items
            .first()
            .expect("Fault item should be present");
        assert_eq!(fault.code, format!("{:06X}", test_dtc.record.code));
        assert_eq!(fault.display_code, test_dtc.record.display_code);
        assert_eq!(fault.fault_name, test_dtc.record.fault_name);
        assert_eq!(fault.severity, Some(test_dtc.record.severity));
        assert_eq!(
            fault.scope,
            Some(test_dtc.scope.default_scope().to_string())
        );

        // Verify fault status using values from test_dtc
        let status = fault.status.as_ref().expect("Status should be present");
        assert_eq!(status.test_failed, Some(test_dtc.status.test_failed));
        assert_eq!(
            status.test_failed_this_operation_cycle,
            Some(test_dtc.status.test_failed_this_operation_cycle)
        );
        assert_eq!(status.pending_dtc, Some(test_dtc.status.pending_dtc));
        assert_eq!(status.confirmed_dtc, Some(test_dtc.status.confirmed_dtc));
        assert_eq!(
            status.test_not_completed_since_last_clear,
            Some(test_dtc.status.test_not_completed_since_last_clear)
        );
        assert_eq!(
            status.test_failed_since_last_clear,
            Some(test_dtc.status.test_failed_since_last_clear)
        );
        assert_eq!(
            status.test_not_completed_this_operation_cycle,
            Some(test_dtc.status.test_not_completed_this_operation_cycle)
        );
        assert_eq!(
            status.warning_indicator_requested,
            Some(test_dtc.status.warning_indicator_requested)
        );
        assert_eq!(status.mask, Some(format!("{:02X}", test_dtc.status.mask)));
    }
}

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

use std::sync::Arc;

use aide::UseApi;
use axum::{
    Extension,
    extract::{OriginalUri, Query, State},
    response::Response,
};
use axum_extra::extract::WithRejection;
use cda_interfaces::UdsEcu;

use crate::{
    dynamic_router::ResourceCatalog,
    external_base::ExternalBase,
    sovd::{WebserverEcuState, error::ApiError, resource_response},
};

/// Bulk-data collection of a component (ISO 17978-3 Table 7, Table 293).
pub(crate) const BULK_DATA_PATH: &str = "/bulk-data";
/// Former vendor-specific path of the bulk-data collection, kept as a deprecated
/// alias for existing clients.
pub(crate) const DEPRECATED_BULK_DATA_PATH: &str = "/x-sovd2uds-bulk-data";

/// Route-level extension: the bulk-data collection path the handler is mounted at, relative
/// to the ECU (`BULK_DATA_PATH` or its deprecated alias).
#[derive(Clone, Copy)]
pub(crate) struct BulkDataMount(pub(crate) &'static str);

pub(crate) async fn get<T: UdsEcu + Clone>(
    State(WebserverEcuState { ecu_path, .. }): State<WebserverEcuState<T>>,
    Extension(BulkDataMount(mount)): Extension<BulkDataMount>,
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    WithRejection(Query(query), _): WithRejection<
        Query<sovd_interfaces::IncludeSchemaQuery>,
        ApiError,
    >,
    UseApi(base, _): UseApi<ExternalBase, String>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let categories = catalog.bulk_data(uri.path());
    resource_response(
        &base,
        &format!("{ecu_path}{mount}"),
        categories.iter().map(|id| (id.as_str(), None)).collect(),
        query.include_schema,
    )
}

pub(crate) mod mdd_embedded_files {
    use aide::transform::TransformOperation;
    use axum::{
        Json,
        extract::{Path, Query, State},
        response::{IntoResponse, Response},
    };
    use axum_extra::extract::WithRejection;
    use cda_interfaces::{
        UdsEcu,
        mdd_chunks::{ChunkMetaData, EmbeddedFiles, EmbeddedFilesProvider},
    };
    use http::{StatusCode, header};
    use sovd_interfaces::components::ecu::x::sovd2uds;

    use crate::sovd::{
        WebserverEcuState, create_schema,
        error::{ApiError, ErrorWrapper},
    };

    pub(crate) async fn get<T: UdsEcu + EmbeddedFilesProvider + Clone>(
        WithRejection(Query(query), _): WithRejection<
            Query<sovd2uds::bulk_data::embedded_files::get::Query>,
            ApiError,
        >,
        State(WebserverEcuState { ecu_name, uds, .. }): State<WebserverEcuState<T>>,
    ) -> Response {
        let mdd_embedded_files = match uds.embedded_files(&ecu_name).await {
            Ok(files) => files,
            Err(e) => {
                return ErrorWrapper {
                    error: ApiError::from(e),
                    include_schema: false,
                }
                .into_response();
            }
        };
        let schema = if query.include_schema {
            Some(create_schema!(
                sovd2uds::bulk_data::embedded_files::get::Response
            ))
        } else {
            None
        };
        let items = sovd2uds::bulk_data::embedded_files::get::Response {
            items: mdd_embedded_files
                .list()
                .await
                .iter()
                .map(|(id, meta)| sovd_interfaces::sovd2uds::BulkDataDescriptor {
                    hash: None,
                    hash_algorithm: None,
                    id: id.clone(),
                    mimetype: content_type_from_meta(meta),
                    name: Some(meta.name.clone()),
                    size: Some(meta.uncompressed_size),
                    origin_path: Some(meta.name.clone()),
                    revision: None,
                })
                .collect(),
            schema,
        };

        (StatusCode::OK, Json(items)).into_response()
    }

    pub(crate) fn docs_get(op: TransformOperation) -> TransformOperation {
        op.description("Get a list of files embedded in the MDD of the component")
            .response_with::<200, Json<sovd2uds::bulk_data::embedded_files::get::Response>, _>(
                |res| {
                    res.example(sovd2uds::bulk_data::embedded_files::get::Response {
                        items: vec![sovd_interfaces::sovd2uds::BulkDataDescriptor {
                            id: "example_file".to_owned(),
                            mimetype: "application/octet-stream".to_owned(),
                            name: Some("example_file".to_owned()),
                            size: Some(1234),
                            hash: None,
                            hash_algorithm: None,
                            origin_path: Some("example/path/to/file".to_owned()),
                            revision: None,
                        }],
                        schema: None,
                    })
                },
            )
    }

    pub(crate) mod id {
        use super::{
            ApiError, EmbeddedFiles, EmbeddedFilesProvider, IntoResponse, Path, Response, State,
            StatusCode, TransformOperation, UdsEcu, WebserverEcuState, content_type_from_meta,
            header,
        };
        use crate::{
            openapi,
            sovd::{components::IdPathParam, error::ErrorWrapper},
        };
        pub(crate) async fn get<T: UdsEcu + EmbeddedFilesProvider + Clone>(
            Path(id): Path<IdPathParam>,
            State(WebserverEcuState { ecu_name, uds, .. }): State<WebserverEcuState<T>>,
        ) -> Response {
            let mdd_embedded_files = match uds.embedded_files(&ecu_name).await {
                Ok(files) => files,
                Err(e) => {
                    return ErrorWrapper {
                        error: ApiError::from(e),
                        include_schema: false,
                    }
                    .into_response();
                }
            };
            match mdd_embedded_files.get(&id).await {
                Ok((meta, payload)) => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, content_type_from_meta(&meta))],
                    payload,
                )
                    .into_response(),
                Err(e) => ErrorWrapper {
                    error: ApiError::from(e),
                    include_schema: false,
                }
                .into_response(),
            }
        }
        pub(crate) fn docs_get(op: TransformOperation) -> TransformOperation {
            op.description("Get a specific file embedded in the MDD of the component")
                .response_with::<200, (Vec<(String, String)>, Vec<u8>), _>(|res| {
                    res.description(
                        "Returns the file data for the specified ID. The content type is \
                         determined by the file's metadata.",
                    )
                })
                .with(openapi::error_not_found)
        }
    }

    fn content_type_from_meta(meta: &ChunkMetaData) -> String {
        meta.content_type
            .clone()
            .unwrap_or(mime::APPLICATION_OCTET_STREAM.essence_str().to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::{marker::PhantomData, sync::Arc};

    use axum::{
        body::to_bytes,
        extract::{Path, Query, State},
    };
    use axum_extra::extract::WithRejection;
    use bytes::Bytes;
    use cda_interfaces::{
        DiagServiceError, HashMap,
        mdd_chunks::{ChunkMetaData, ChunkType, EmbeddedFilesProvider},
        mock::{MockEmbeddedFiles, MockUdsEcu},
    };
    use http::{StatusCode, header};
    use sovd_interfaces::components::ecu::x::sovd2uds::bulk_data::embedded_files;

    use super::mdd_embedded_files;
    use crate::sovd::{components::IdPathParam, tests::create_test_webserver_state};

    fn uds_with_files() -> MockUdsEcu {
        let files = Arc::new(MockEmbeddedFiles::new(
            [
                (
                    "file-1".to_owned(),
                    (
                        ChunkMetaData {
                            type_: ChunkType::EmbeddedFile,
                            name: "hello.txt".to_owned(),
                            uncompressed_size: 5,
                            content_type: Some("text/plain".to_owned()),
                        },
                        Bytes::from_static(b"hello"),
                    ),
                ),
                (
                    "file-2".to_owned(),
                    (
                        ChunkMetaData {
                            type_: ChunkType::EmbeddedFile,
                            name: "data.bin".to_owned(),
                            uncompressed_size: 2,
                            content_type: None,
                        },
                        Bytes::from_static(b"\x00\x01"),
                    ),
                ),
            ]
            .into_iter()
            .collect::<HashMap<_, _>>(),
        ));
        let mut uds = MockUdsEcu::new();
        uds.expect_embedded_file_store().returning(move |ecu| {
            if ecu == "ECU1" {
                Ok(Arc::clone(&files))
            } else {
                Err(DiagServiceError::NotFound(format!("Unknown ECU {ecu}")))
            }
        });
        uds
    }

    async fn list(ecu: &str) -> axum::response::Response {
        let state = create_test_webserver_state(ecu.to_owned(), uds_with_files());
        mdd_embedded_files::get(
            WithRejection(
                Query(embedded_files::get::Query {
                    include_schema: false,
                }),
                PhantomData,
            ),
            State(state),
        )
        .await
    }

    async fn get(ecu: &str, id: &str) -> axum::response::Response {
        let state = create_test_webserver_state(ecu.to_owned(), uds_with_files());
        mdd_embedded_files::id::get(Path(IdPathParam { id: id.to_owned() }), State(state)).await
    }

    #[tokio::test]
    async fn lists_embedded_files() {
        let response = list("ECU1").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON response");
        let items = json
            .get("items")
            .and_then(|items| items.as_array())
            .expect("items");
        assert_eq!(items.len(), 2);
        let first = items
            .iter()
            .find(|item| item.get("id").is_some_and(|id| id == "file-1"))
            .expect("first file");
        assert_eq!(first.get("name").expect("name"), "hello.txt");
        assert_eq!(first.get("mimetype").expect("mimetype"), "text/plain");
        assert_eq!(first.get("size").expect("size"), 5);
        let second = items
            .iter()
            .find(|item| item.get("id").is_some_and(|id| id == "file-2"))
            .expect("second file");
        assert_eq!(second.get("name").expect("name"), "data.bin");
        assert_eq!(
            second.get("mimetype").expect("mimetype"),
            "application/octet-stream"
        );
        assert_eq!(second.get("size").expect("size"), 2);
    }

    #[tokio::test]
    async fn gets_embedded_file_payload() {
        let response = get("ECU1", "file-1").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .expect("content type"),
            "text/plain"
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        assert_eq!(body, Bytes::from_static(b"hello"));
    }

    #[tokio::test]
    async fn unknown_file_returns_not_found() {
        let response = get("ECU1", "missing").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unknown_ecu_returns_not_found() {
        assert!(matches!(
            uds_with_files().embedded_files("missing-ecu").await,
            Err(DiagServiceError::NotFound(message)) if message == "Unknown ECU missing-ecu"
        ));
        let response = list("missing-ecu").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let body = std::str::from_utf8(&body).expect("UTF-8 response");
        assert!(body.contains("Unknown ECU missing-ecu"));
        assert_eq!(
            get("missing-ecu", "file-1").await.status(),
            StatusCode::NOT_FOUND
        );
    }
}

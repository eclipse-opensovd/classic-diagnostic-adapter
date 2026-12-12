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

use std::{sync::Arc, time::Duration};

use aide::{axum::routing, swagger::Swagger};
use axum::{
    http::{self, Request},
    response::IntoResponse as _,
};
use cda_comm_doip::DoipGatewaySetupError;
use cda_interfaces::{
    FunctionalDescriptionConfig, SchemaProvider, UdsEcu,
    communication_control::{CommunicationAccess, DoipConnect},
    datatypes::ComponentsConfig,
    http_protection::registry::HttpRouteMatcher,
    mdd_chunks::EmbeddedFilesProvider,
};
use cda_plugin_security::SecurityPluginLoader;
use dynamic_router::DynamicRouter;
pub use dynamic_router::{ApiRoutes, OpenApiPathsFilter, RouteGroupNotFound, RouteHandle, Routes};
use external_base::ExternalBase;
pub use http::Method;
use sovd::apps::sovd2uds::bulk_data::runtimefiles::RuntimeUpdateRouteState;
pub use sovd_interfaces::version_info;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tower::{Layer, ServiceExt as TowerServiceExt};
use tower_http::normalize_path::NormalizePathLayer;
use tracing::Instrument as _;

/// Public API surface re-exported from the crate-internal `sovd` module.
pub use crate::sovd::{
    SovdLockStateProvider, error::VendorErrorCode, locks::Locks,
    request_guard::install_http_restriction_guard,
};
pub mod api_config;
pub mod dynamic_router;
mod external_base;
mod openapi;
mod request_log;
pub(crate) mod sovd;
pub mod trusted_proxies;

// Consts for HTTP
pub const SWAGGER_UI_ROUTE: &str = "/swagger-ui";
pub const OPENAPI_JSON_ROUTE: &str = "/openapi.json";
#[derive(Clone)]
pub enum WebServerConfig {
    /// Bind to this host/port over TCP.
    Tcp { host: String, port: u16 },
    /// Bind to this Unix domain socket path instead of TCP.
    UnixSocket { path: String },
}

/// Static configuration for vehicle SOVD routes.
pub struct VehicleConfig {
    /// SOVD API base path used by the vehicle routes.
    pub api_config: api_config::SovdApiConfig,
    pub flash_files_path: String,
    /// Default functional class used to resolve the flash services 0x34, 0x36 and 0x37.
    pub flash_functional_class_default: String,
    pub functional_group_config: FunctionalDescriptionConfig,
    pub components_config: ComponentsConfig,
}

/// Runtime resources (handles, shared state) for vehicle SOVD routes.
pub struct VehicleResources<T> {
    pub ecu_uds: T,
    pub locks: Arc<Locks>,
    /// Access-only view used to admit diagnostic communication activities.
    pub communication_access: Arc<dyn CommunicationAccess>,
    /// Connect-only view of the transport, for connecting an ECU directly to an IP.
    /// `None` disables the `doip-connect-ecu` operation.
    pub doip_connect: Option<Arc<dyn DoipConnect>>,
}

/// [[ dimpl~sovd-api-http-server, Starts HTTP Server (TCP or Unix domain socket) ]]
///
/// Launches the http(s) webserver with deferred initialization
///
/// The server starts immediately with static endpoints. SOVD routes and other functionality
/// can be added later by calling methods on the returned `DynamicRouter`.
///
/// # Errors
/// Will return `Err` in case that the webserver couldn't be launched.
/// This can be caused due to invalid config, ports or addresses already being in use.
///
#[tracing::instrument(skip(config, shutdown_signal))]
pub async fn launch_webserver<F>(
    config: WebServerConfig,
    binary_encoding: cda_interfaces::BinaryEncoding,
    shutdown_signal: F,
) -> Result<(DynamicRouter, tokio::task::JoinHandle<()>), DoipGatewaySetupError>
where
    F: Future<Output = ()> + Clone + Send + 'static,
{
    launch_webserver_with_api_config(
        config,
        binary_encoding,
        &api_config::SovdApiConfig::default(),
        None,
        shutdown_signal,
    )
    .await
}

/// Like [`launch_webserver`], using the supplied SOVD API configuration.
///
/// With `trusted_proxies` set, the forwarding headers only count for requests whose TCP peer is
/// listed, see [`trusted_proxies::TrustedProxies`]. Requests on a unix socket have no peer
/// address and never count as coming from a trusted proxy then. Without it, forwarding headers
/// are believed from every peer.
///
/// # Errors
/// Will return `Err` in case that the webserver couldn't be launched.
#[tracing::instrument(skip(config, shutdown_signal))]
pub async fn launch_webserver_with_api_config<F>(
    config: WebServerConfig,
    binary_encoding: cda_interfaces::BinaryEncoding,
    api_config: &api_config::SovdApiConfig,
    trusted_proxies: Option<trusted_proxies::TrustedProxies>,
    shutdown_signal: F,
) -> Result<(DynamicRouter, tokio::task::JoinHandle<()>), DoipGatewaySetupError>
where
    F: Future<Output = ()> + Clone + Send + 'static,
{
    let dynamic_router = DynamicRouter::with_api_config(api_config.clone());
    let dynamic_router_for_service = dynamic_router.clone();
    let service = tower::service_fn(move |request: Request<axum::body::Body>| {
        let dr = dynamic_router_for_service.clone();
        async move {
            let router = dr.get_router().await;
            TowerServiceExt::oneshot(router, request).await
        }
    });

    let middleware = tower::util::MapRequestLayer::new(rewrite_request_uri);
    let trim_trailing_slash_middleware = NormalizePathLayer::trim_trailing_slash();
    // Applied to the top-level service so every route, including routes added
    // later via the dynamic router, sees the configured binary encoding.
    let binary_encoding_layer = axum::Extension(sovd::binary_encoding::DefaultBinaryEncoding(
        binary_encoding,
    ));
    let trusted_proxies_layer = tower::util::option_layer(trusted_proxies.map(axum::Extension));
    let service_with_middleware = middleware.layer(
        trim_trailing_slash_middleware.layer(
            trusted_proxies_layer
                .layer(binary_encoding_layer.layer(query_config_layer().layer(service))),
        ),
    );

    let serve_future: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = match config {
        WebServerConfig::UnixSocket { path: socket_path } => {
            #[cfg(unix)]
            {
                remove_stale_unix_socket(&socket_path)?;
                let listener = UnixListener::bind(&socket_path).map_err(|e| {
                    DoipGatewaySetupError::ServerError(format!(
                        "Failed to bind to unix socket {socket_path}: {e}"
                    ))
                })?;
                tracing::info!("SOVD HTTP server listening on unix socket {socket_path}");
                Box::pin(async move {
                    let _ =
                        axum::serve(listener, tower::make::Shared::new(service_with_middleware))
                            .with_graceful_shutdown(shutdown_signal)
                            .await;
                })
            }
            #[cfg(not(unix))]
            {
                return Err(DoipGatewaySetupError::ServerError(format!(
                    "Unix domain sockets are not supported on this platform (requested path: \
                     {socket_path})"
                )));
            }
        }
        WebServerConfig::Tcp { host, port } => {
            let listen_address = format!("{host}:{port}");
            let listener = TcpListener::bind(&listen_address).await.map_err(|e| {
                DoipGatewaySetupError::ServerError(format!(
                    "Failed to bind to {listen_address}: {e}"
                ))
            })?;
            tracing::info!("SOVD HTTP server listening on {listen_address}");
            Box::pin(async move {
                // The peer address is what tells trusted proxies from other clients, a unix
                // socket listener has none.
                let make_service = axum::ServiceExt::<Request<axum::body::Body>>::into_make_service_with_connect_info::<
                    std::net::SocketAddr,
                >(service_with_middleware);
                let _ = axum::serve(listener, make_service)
                    .with_graceful_shutdown(shutdown_signal)
                    .await;
            })
        }
    };

    let webserver_task = cda_interfaces::spawn_named!("webserver", serve_future);

    Ok((dynamic_router, webserver_task))
}

/// Removes a pre-existing file at `socket_path`, if any, so that binding a
/// fresh `UnixListener` there doesn't fail with `AddrInUse` because of a
/// socket file left behind by a previous unclean shutdown.
#[cfg(unix)]
fn remove_stale_unix_socket(socket_path: &str) -> Result<(), DoipGatewaySetupError> {
    match std::fs::remove_file(socket_path) {
        Ok(()) => {
            tracing::debug!("Removed stale unix socket file at {socket_path}");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DoipGatewaySetupError::ServerError(format!(
            "Failed to remove stale unix socket file at {socket_path}: {e}"
        ))),
    }
}

/// Add vehicle routes to the dynamic router
///
/// This function should be called after the database is loaded to add all vehicle routes
///
/// # Errors
/// Returns `Err` if routes cannot be added to the dynamic router.
#[allow(
    clippy::implicit_hasher,
    reason = "Type alias doesn't allow specifying hasher"
)]
#[tracing::instrument(
    skip(dynamic_router, config, resources),
    fields(
        flash_files_path = %config.flash_files_path
    )
)]
pub async fn add_vehicle_routes<T, S>(
    dynamic_router: &DynamicRouter,
    config: VehicleConfig,
    resources: VehicleResources<T>,
) -> Result<RouteHandle, DoipGatewaySetupError>
where
    T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone + Send + Sync + 'static,
    S: SecurityPluginLoader,
{
    let vehicle_router = build_vehicle_routes::<T, S>(config, resources)
        .await
        .map_err(|e| DoipGatewaySetupError::ServerError(e.to_string()))?;
    let handle = dynamic_router.add_routes(vehicle_router).await;

    tracing::info!("Vehicle routes added to webserver");
    Ok(handle)
}

/// Building the vehicle routes was cancelled, because the runtime is shutting down.
#[derive(Debug, thiserror::Error)]
#[error("Building the vehicle routes was cancelled")]
pub struct VehicleRoutesCancelled;

/// Builds the SOVD routes of the vehicle and its ECUs together with their listings.
///
/// # Errors
/// Returns [`VehicleRoutesCancelled`] if the runtime shuts down while the routes are built.
#[allow(
    clippy::implicit_hasher,
    reason = "Type alias doesn't allow specifying hasher"
)]
pub async fn build_vehicle_routes<T, S>(
    config: VehicleConfig,
    resources: VehicleResources<T>,
) -> Result<ApiRoutes, VehicleRoutesCancelled>
where
    T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone + Send + Sync + 'static,
    S: SecurityPluginLoader,
{
    let paths_filter =
        sovd::vehicle_openapi_paths_filter(resources.ecu_uds.clone(), config.api_config.clone());
    // aide collects the schema definitions of the documentation in a thread-local context.
    // Build and finish the routes on one thread, so the definitions are not split across
    // threads when the task moves to another thread at an `.await` (e.g. during a runtime
    // update, which runs in a request task).
    let runtime = tokio::runtime::Handle::current();
    // The blocking thread does not inherit the current span, keep it for the logs.
    let span = tracing::Span::current();
    let build = move || {
        dynamic_router::reset_openapi_generation();
        runtime.block_on(
            sovd::route::<T, S>(
                config,
                &resources.ecu_uds,
                resources.locks,
                resources.communication_access,
                resources.doip_connect,
            )
            .instrument(span),
        )
    };
    match tokio::task::spawn_blocking(build).await {
        Ok(routes) => Ok(routes.with_openapi_paths_filter(paths_filter)),
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => Err(VehicleRoutesCancelled),
    }
}

/// Mounts the runtime-update HTTP routes onto the dynamic router and returns a handle to them.
///
/// Adds the runtime-file update endpoints to the router.
pub async fn add_runtime_update_routes<S, P, L>(
    dynamic_router: &DynamicRouter,
    plugin: Arc<P>,
    lock_state: Arc<L>,
    upload_limit: usize,
    retry_after: Duration,
) -> RouteHandle
where
    S: SecurityPluginLoader,
    P: cda_interfaces::runtime_update_api::RuntimeFilesUpdatePlugin,
    L: cda_interfaces::runtime_update_api::LockStateProvider,
{
    let route_state = RuntimeUpdateRouteState {
        api_config: dynamic_router.api_config().clone(),
        plugin,
        vehicle_lock_states: lock_state,
        retry_after,
    };
    let bulk_data_router = sovd::apps::sovd2uds::bulk_data::runtimefiles::routes::<S, P, L>(
        route_state.clone(),
        upload_limit,
    );
    let operations_router =
        sovd::apps::sovd2uds::operations::runtimefilesupdate::routes::<S, P, L>(route_state);
    let handle = dynamic_router
        .add_routes(bulk_data_router.merge(operations_router))
        .await;
    tracing::info!("Runtime update routes added to webserver");
    handle
}

/// Mounts the vehicle topology (`networkreset`) routes onto the dynamic router and lists
/// the operation in the `/apps/sovd2uds/operations` collection.
///
/// `retry_after` is sent as `Retry-After` when a running execution or operations in
/// progress prevent a reset.
pub async fn add_vehicle_topology_routes<S: SecurityPluginLoader>(
    dynamic_router: &DynamicRouter,
    plugin: Arc<dyn cda_interfaces::topology::VehicleTopologyPlugin>,
    locks: Arc<SovdLockStateProvider>,
    retry_after: Duration,
) -> RouteHandle {
    let state = sovd::apps::sovd2uds::operations::networkreset::VehicleTopologyRouteState {
        api_config: dynamic_router.api_config().clone(),
        plugin,
        locks,
        retry_after,
    };
    let router = sovd::apps::sovd2uds::operations::networkreset::routes::<S>(state);
    let handle = dynamic_router.add_routes(router).await;
    tracing::info!("Vehicle topology routes added to webserver");
    handle
}

/// Routes that remain available while an update execution blocks other HTTP requests.
#[must_use]
pub fn routes_accessible_during_update(
    api_config: &api_config::SovdApiConfig,
) -> Vec<HttpRouteMatcher> {
    sovd::apps::sovd2uds::operations::runtimefilesupdate::routes_accessible_during_update(
        api_config,
    )
}

/// SOVD API version served by the adapter.
pub const SOVD_API_VERSION: &str = "1.1.0";

/// Registers version endpoints using consistent implementation and API version information.
pub struct VersionRegistrar {
    vendor_name: String,
    implementation_version: String,
    commit: String,
    build_date: String,
}

impl VersionRegistrar {
    /// Creates a registrar with the server implementation's version and build information.
    #[must_use]
    pub fn new(
        vendor_name: &str,
        implementation_version: &str,
        commit: &str,
        build_date: &str,
    ) -> Self {
        Self {
            vendor_name: vendor_name.to_owned(),
            implementation_version: implementation_version.to_owned(),
            commit: commit.to_owned(),
            build_date: build_date.to_owned(),
        }
    }

    /// Registers the standard `version-info` resource at the API's parent path.
    pub async fn register_version_info(
        &self,
        dynamic_router: &DynamicRouter,
        api_config: &api_config::SovdApiConfig,
    ) {
        let sovd_info = vec![version_info::SovdInfo {
            version: SOVD_API_VERSION.to_owned(),
            base_uri: api_config.base_path.clone(),
            vendor_info: version_info::VendorInfo {
                name: self.vendor_name.clone(),
                version: self.implementation_version.clone(),
                commit: self.commit.clone(),
                build_date: self.build_date.clone(),
            },
        }];
        let version_info = version_info::VersionInfo {
            sovd_info,
            schema: Some(sovd::create_schema!(version_info::VersionInfo)),
        };
        let mut paths = vec!["/version-info".to_owned()];
        if let Some(parent) = api_config.parent_path() {
            paths.push(format!("{parent}/version-info"));
        }
        for path in &paths {
            sovd::static_data::add_static_data_endpoint(
                dynamic_router,
                version_info.clone(),
                path,
                "identData",
            )
            .await;
        }
    }

    /// Registers a vendor-specific version data endpoint at `path`.
    ///
    /// Custom paths must be configured separately if they should remain accessible during
    /// global HTTP protections such as runtime updates.
    pub async fn register_data(&self, dynamic_router: &DynamicRouter, path: &str) {
        let version = version_info::DataVersion {
            id: "version".to_owned(),
            data: version_info::VersionData {
                name: self.vendor_name.clone(),
                api: version_info::ApiVersion {
                    version: SOVD_API_VERSION.to_owned(),
                },
                implementation: version_info::ImplementationVersion {
                    version: self.implementation_version.clone(),
                    commit: self.commit.clone(),
                    build_date: self.build_date.clone(),
                },
            },
            schema: Some(sovd::create_schema!(version_info::DataVersion)),
        };
        sovd::static_data::add_static_data_endpoint(dynamic_router, version, path, "identData")
            .await;
    }
}

/// `OpenAPI` spec regenerates on every recomposition, reflecting current routes.
///
/// The server URL embedded in `openapi.json` is derived dynamically from each
/// request's `Host` header (with `X-Forwarded-Host` / `Forwarded` taking
/// precedence for reverse-proxy deployments, see `[server] trusted_proxies`), so the Swagger-UI always reflects
/// the address the client actually used to reach CDA.
pub async fn add_openapi_routes(dynamic_router: &DynamicRouter) {
    let dr = dynamic_router.clone();
    // Created once: aide leaks the Swagger UI HTML (~1.6 MB) for every route it creates,
    // while the finalizer runs on every recomposition (e.g. each runtime database reload).
    let swagger_route: axum::routing::MethodRouter =
        Swagger::new(OPENAPI_JSON_ROUTE).axum_route().into();
    dynamic_router
        .add_finalizer(Arc::new(move |router: axum::Router| -> axum::Router {
            let dr = dr.clone();
            let swagger_route = swagger_route.clone();
            let openapi_route: axum::routing::MethodRouter =
                routing::get(move |base: ExternalBase| {
                    let dr = dr.clone();
                    async move {
                        match dr
                            .openapi_json(|api| openapi::api_docs(api, base.origin()))
                            .await
                        {
                            Ok(json) => (
                                [(
                                    http::header::CONTENT_TYPE,
                                    http::HeaderValue::from_static("application/json"),
                                )],
                                json,
                            )
                                .into_response(),
                            Err(e) => {
                                tracing::error!(error = %e, "Failed to build openapi.json");
                                http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                            }
                        }
                    }
                })
                .into();
            router
                .route(SWAGGER_UI_ROUTE, swagger_route)
                .route(OPENAPI_JSON_ROUTE, openapi_route)
        }))
        .await;
}

/// Configures the `QsQuery` extractor for all routes.
/// Form encoding percent-decodes keys before parsing nested keys, so
/// `status%5BconfirmedDtc%5D=1` (as sent by most HTTP clients) is handled like
/// `status[confirmedDtc]=1`. Without it, encoded brackets stay part of the key.
fn query_config_layer() -> axum::Extension<serde_qs::axum::QsQueryConfig> {
    axum::Extension(
        serde_qs::axum::QsQueryConfig::new()
            .config(serde_qs::Config::new().use_form_encoding(true)),
    )
}

fn rewrite_request_uri<B>(mut req: Request<B>) -> Request<B> {
    let uri = req.uri();
    let decoded_path = percent_encoding::percent_decode_str(uri.path())
        .decode_utf8()
        .unwrap_or_else(|_| uri.path().into());
    let normalized_path = decoded_path.to_lowercase();
    let normalized_path_and_query = uri.query().map_or_else(
        || normalized_path.clone(),
        |query| format!("{normalized_path}?{query}"),
    );

    let new_uri = match normalized_path_and_query.parse() {
        Ok(uri) => uri,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to parse URI, using original");
            uri.clone()
        }
    };
    *req.uri_mut() = new_uri;
    req
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::{OPENAPI_JSON_ROUTE, add_openapi_routes, dynamic_router::DynamicRouter};

    #[tokio::test]
    async fn openapi_route_is_available_without_vehicle_routes() {
        let dynamic_router = DynamicRouter::new();
        add_openapi_routes(&dynamic_router).await;

        let response = dynamic_router
            .get_router()
            .await
            .oneshot(
                Request::builder()
                    .uri(OPENAPI_JSON_ROUTE)
                    .header("host", "127.0.0.1:20002")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use serde::de::DeserializeOwned;

    pub(crate) async fn axum_response_into<T: DeserializeOwned>(
        response: axum::response::Response,
    ) -> Result<T, serde_json::Error> {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice::<T>(body.as_ref())
    }
}

#[cfg(test)]
mod uri_rewrite_tests {
    use axum::{body::Body, extract::Query};
    use sovd_interfaces::components::ecu::operations::{OperationDeleteQuery, OperationQuery};
    use tower::ServiceExt;

    use super::*;

    async fn rewrite_uri(uri: &str) -> http::Uri {
        let service = tower::service_fn(|request: Request<Body>| async move {
            Ok::<_, std::convert::Infallible>(request.uri().clone())
        });
        let service = tower::util::MapRequestLayer::new(rewrite_request_uri).layer(service);
        let request = Request::builder()
            .uri(uri)
            .body(Body::empty())
            .expect("failed to build request");

        service
            .oneshot(request)
            .await
            .expect("URI rewrite service failed")
    }

    #[tokio::test]
    async fn rewrite_request_uri_normalizes_only_path() {
        let uri =
            rewrite_uri("/Vehicle/%45CU?x-sovd2uds-suppressService=true&caseSensitive=AbC%26X%3DY")
                .await;

        assert_eq!(uri.path(), "/vehicle/ecu");
        assert_eq!(
            uri.query(),
            Some("x-sovd2uds-suppressService=true&caseSensitive=AbC%26X%3DY")
        );
    }

    #[tokio::test]
    async fn rewrite_request_uri_preserves_operation_queries() {
        let uri = rewrite_uri(concat!(
            "/Sovd/v1/components/ECU/operations/Routine/executions/id",
            "?x-sovd2uds-suppressService=true"
        ))
        .await;
        let Query(query) = Query::<OperationQuery>::try_from_uri(&uri)
            .expect("failed to deserialize operation query");
        let Query(delete_query) = Query::<OperationDeleteQuery>::try_from_uri(&uri)
            .expect("failed to deserialize operation delete query");

        assert!(query.suppress_service);
        assert!(delete_query.suppress_service);
    }

    #[tokio::test]
    async fn rewrite_request_uri_preserves_version_segment() {
        let uri = rewrite_uri("/Sovd/V1/components/ECU?include-schema=true").await;

        assert_eq!(uri.path(), "/sovd/v1/components/ecu");
        assert_eq!(uri.query(), Some("include-schema=true"));
    }
}

#[cfg(all(test, unix))]
mod webserver_bind_tests {
    use std::time::Duration;

    use futures::FutureExt;

    use super::*;

    /// Sends a GET request over a Unix domain socket using `reqwest` (the
    /// same HTTP client used elsewhere in this crate and in the integration
    /// tests) and returns the response status code. Used instead of parsing
    /// raw bytes off a `UnixStream`, so the tests exercise a spec-compliant
    /// HTTP client the same way a real consumer of the Unix socket transport
    /// would.
    async fn get_over_unix_socket(socket_path: &str, path: &str) -> http::StatusCode {
        let client = reqwest::Client::builder()
            .unix_socket(socket_path)
            .build()
            .expect("failed to build unix socket client");

        let response = client
            .get(format!("http://localhost{path}"))
            .send()
            .await
            .expect("failed to send request over unix socket");
        http::StatusCode::from_u16(response.status().as_u16())
            .expect("response returned an invalid status code")
    }

    fn shutdown_channel() -> (
        tokio::sync::broadcast::Sender<()>,
        impl Future<Output = ()> + Clone + Send + 'static,
    ) {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<()>(1);
        let signal = async move {
            rx.recv().await.ok();
        }
        .shared();
        (tx, signal)
    }

    /// Creates a temp directory and a `WebServerConfig::UnixSocket` pointing
    /// at a socket file inside it. The returned `TempDir` must be kept alive
    /// for as long as the socket path is used.
    fn temp_socket_config() -> (tempfile::TempDir, String, WebServerConfig) {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let socket_path = dir.path().join("cda.sock").to_string_lossy().to_string();
        let config = WebServerConfig::UnixSocket {
            path: socket_path.clone(),
        };
        (dir, socket_path, config)
    }

    /// Asserts that `socket_path` is reachable (a request gets routed through
    /// the dynamic router, even if it 404s because no routes are registered),
    /// then signals shutdown and waits for `webserver_task` to finish.
    async fn assert_reachable_then_shutdown(
        socket_path: &str,
        shutdown_tx: tokio::sync::broadcast::Sender<()>,
        webserver_task: tokio::task::JoinHandle<()>,
    ) {
        // No routes are registered, so the dynamic router responds with 404 -
        // that's fine, we only need to confirm the connection was accepted
        // and routed.
        let status = get_over_unix_socket(socket_path, "/").await;
        assert_eq!(status, http::StatusCode::NOT_FOUND);

        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), webserver_task)
            .await
            .expect("webserver task didn't shut down in time")
            .expect("webserver task panicked");
    }

    /// [[ test~sovd-api-http-server-unix-socket-bind, Binds the server to a unix domain socket and reaches it, test ]]
    #[tokio::test]
    async fn launch_webserver_binds_unix_socket() {
        let (_dir, socket_path, config) = temp_socket_config();
        let (shutdown_tx, shutdown_signal) = shutdown_channel();

        let (_dynamic_router, webserver_task) = launch_webserver(
            config,
            cda_interfaces::BinaryEncoding::default(),
            shutdown_signal,
        )
        .await
        .expect("failed to launch webserver on unix socket");

        assert_reachable_then_shutdown(&socket_path, shutdown_tx, webserver_task).await;
    }

    #[tokio::test]
    async fn launch_webserver_does_not_alias_version_segments() {
        let (_dir, socket_path, config) = temp_socket_config();
        let (shutdown_tx, shutdown_signal) = shutdown_channel();
        let (dynamic_router, webserver_task) = launch_webserver(
            config,
            cda_interfaces::BinaryEncoding::default(),
            shutdown_signal,
        )
        .await
        .expect("failed to launch webserver on unix socket");
        dynamic_router
            .add_routes(aide::axum::ApiRouter::new().route(
                "/sovd/v1/example",
                aide::axum::routing::get(|| async { http::StatusCode::OK }),
            ))
            .await;

        assert_eq!(
            get_over_unix_socket(&socket_path, "/sovd/v1/example").await,
            http::StatusCode::OK
        );
        assert_eq!(
            get_over_unix_socket(&socket_path, "/sovd/v15/example").await,
            http::StatusCode::NOT_FOUND
        );
        assert_reachable_then_shutdown(&socket_path, shutdown_tx, webserver_task).await;
    }

    /// [[ test~sovd-api-http-server-tcp-bind, Binds the server to a TCP host/port and reaches it, test ]]
    #[tokio::test]
    async fn launch_webserver_binds_tcp() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to reserve a tcp port");
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        drop(tcp_listener);

        let config = WebServerConfig::Tcp {
            host: "127.0.0.1".to_owned(),
            port: tcp_port,
        };
        let (shutdown_tx, shutdown_signal) = shutdown_channel();

        let (_dynamic_router, webserver_task) = launch_webserver(
            config,
            cda_interfaces::BinaryEncoding::default(),
            shutdown_signal,
        )
        .await
        .expect("failed to launch webserver on tcp");

        let client = reqwest::Client::new();
        let response = client
            .get(format!("http://127.0.0.1:{tcp_port}/"))
            .send()
            .await
            .expect("failed to send request over tcp");
        assert_eq!(response.status().as_u16(), http::StatusCode::NOT_FOUND);

        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), webserver_task)
            .await
            .expect("webserver task didn't shut down in time")
            .expect("webserver task panicked");
    }

    /// [[ test~sovd-api-http-server-unix-socket-stale-cleanup, Removes a stale unix socket file left by an unclean shutdown before binding, test ]]
    #[tokio::test]
    async fn launch_webserver_removes_stale_unix_socket_file() {
        let (_dir, socket_path, config) = temp_socket_config();

        // Simulate a leftover socket file from a previous unclean shutdown.
        std::fs::write(&socket_path, b"stale").expect("failed to create stale socket file");

        let (shutdown_tx, shutdown_signal) = shutdown_channel();

        let (_dynamic_router, webserver_task) = launch_webserver(
            config,
            cda_interfaces::BinaryEncoding::default(),
            shutdown_signal,
        )
        .await
        .expect("failed to launch webserver despite stale socket file");

        assert_reachable_then_shutdown(&socket_path, shutdown_tx, webserver_task).await;
    }

    /// [[ test~sovd-api-http-server-unix-socket-stale-cleanup-failure, Fails cleanly when a stale unix socket path can't be removed, test ]]
    #[tokio::test]
    async fn launch_webserver_fails_if_stale_socket_cannot_be_removed() {
        let (_dir, socket_path, config) = temp_socket_config();
        // A directory can't be removed with `remove_file`, so binding must fail
        // with a clear error instead of silently misbehaving.
        std::fs::create_dir(&socket_path).expect("failed to create directory");

        let (_shutdown_tx, shutdown_signal) = shutdown_channel();

        let result = launch_webserver(
            config,
            cda_interfaces::BinaryEncoding::default(),
            shutdown_signal,
        )
        .await;
        assert!(
            result.is_err(),
            "expected launch_webserver to fail when the stale socket path is a directory"
        );
    }
}

#[cfg(test)]
mod forwarding_tests {
    use std::time::Duration;

    use futures::FutureExt;

    use super::*;
    use crate::{external_base::ExternalBase, trusted_proxies::TrustedProxies};

    /// Starts a server that answers every request with the origin it would put into links,
    /// and returns the origin the request got for the given forwarding headers.
    async fn origin_behind_proxy(
        trusted: Option<&[&str]>,
        listen: WebServerConfig,
        client: reqwest::Client,
        authority: String,
    ) -> String {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<()>(1);
        let shutdown_signal = async move {
            rx.recv().await.ok();
        }
        .shared();
        let (dynamic_router, task) = launch_webserver_with_api_config(
            listen,
            cda_interfaces::BinaryEncoding::default(),
            &api_config::SovdApiConfig::default(),
            trusted.map(|entries| TrustedProxies::parse(entries).unwrap()),
            shutdown_signal,
        )
        .await
        .expect("failed to launch webserver");
        dynamic_router
            .add_routes(aide::axum::ApiRouter::new().route(
                "/sovd/v1/origin",
                aide::axum::routing::get(|base: ExternalBase| async move { base.origin() }),
            ))
            .await;

        let body = client
            .get(format!("http://{authority}/sovd/v1/origin"))
            .header("forwarded", "host=gw.example;proto=https")
            .send()
            .await
            .expect("request failed")
            .text()
            .await
            .expect("no body");

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("webserver task didn't shut down in time")
            .expect("webserver task panicked");
        body
    }

    async fn over_tcp(trusted: Option<&[&str]>) -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        origin_behind_proxy(
            trusted,
            WebServerConfig::Tcp {
                host: "127.0.0.1".to_owned(),
                port,
            },
            reqwest::Client::new(),
            format!("127.0.0.1:{port}"),
        )
        .await
    }

    #[tokio::test]
    async fn tcp_peer_in_the_trusted_list_is_believed() {
        assert_eq!(over_tcp(Some(&["127.0.0.0/8"])).await, "https://gw.example");
    }

    /// [[ test~sovd-api-reverse-proxy-tcp-peer, The TCP peer address decides whether forwarding headers count, test ]]
    #[tokio::test]
    async fn tcp_peer_outside_the_trusted_list_is_not_believed() {
        let origin = over_tcp(Some(&["10.0.0.0/8"])).await;
        assert!(origin.starts_with("http://127.0.0.1:"), "{origin}");
    }

    #[tokio::test]
    async fn without_a_trusted_list_every_peer_is_believed() {
        assert_eq!(over_tcp(None).await, "https://gw.example");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_peer_is_untrusted_when_a_list_is_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cda.sock").to_string_lossy().to_string();
        let origin = origin_behind_proxy(
            Some(&["0.0.0.0/0", "::/0"]),
            WebServerConfig::UnixSocket { path: path.clone() },
            reqwest::Client::builder()
                .unix_socket(path)
                .build()
                .unwrap(),
            "cda.local".to_owned(),
        )
        .await;
        assert_eq!(origin, "http://cda.local");
    }
}

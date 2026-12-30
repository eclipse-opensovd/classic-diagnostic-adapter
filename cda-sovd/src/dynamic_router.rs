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

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use aide::{
    axum::{ApiRouter, routing::ApiMethodRouter},
    openapi::{OpenApi, Paths},
    transform::{TransformOpenApi, TransformPathItem},
};
use axum::{body::Body, http::Request, middleware, response::IntoResponse, routing::Route};
use futures::future::BoxFuture;
use indexmap::IndexMap;
use tokio::sync::RwLock;
use tower::{Layer, Service};

use crate::{request_log, sovd};

mod openapi_document;

type RouteFinalizer = Arc<dyn Fn(axum::Router) -> axum::Router + Send + Sync>;

/// What a collection lists about one of its resources.
#[derive(Clone, Debug)]
enum ListingKind {
    /// A resource of a `/data` collection, with its data category.
    Data(String),
    /// An operation of an `operations` collection, with whether its execution is
    /// asynchronous.
    Operation(bool),
    /// A category of a `bulk-data` collection.
    BulkData,
    /// An entity listed by its entity collection, with its display name.
    Entity(String),
    /// A mode, with its display name.
    Mode(String),
}

/// A resource listed by its collection, declared together with the routes serving it.
#[derive(Clone, Debug)]
struct Listing {
    collection: String,
    id: String,
    kind: ListingKind,
}

/// A route group to register with a [`DynamicRouter`]. Its resource methods install
/// handlers and declare their collection entries together.
///
/// The listings share the lifecycle of the route group: they are listed while the group
/// is registered, and replaced or removed together with it. Any [`ApiRouter`] converts
/// into [`Routes`] without listings. Resources determined dynamically, such as ECU
/// services, are still discovered by their collection handlers.
pub struct Routes<S = ()> {
    router: ApiRouter<S>,
    listings: Vec<Listing>,
}

impl<S: Clone + Send + Sync + 'static> Routes<S> {
    /// Creates a route group from `router`, without listings.
    #[must_use]
    pub fn new(router: ApiRouter<S>) -> Self {
        Self {
            router,
            listings: Vec::new(),
        }
    }

    /// Transforms the router while retaining this group's listings.
    ///
    /// Use the passthrough builders for common router operations, and this method for
    /// other transformations. The caller must keep the listings consistent with any
    /// routes changed by the transformation. Routes added here are not automatically
    /// listed; use the resource methods instead for discoverable resources.
    #[must_use]
    pub fn map_router(self, transform: impl FnOnce(ApiRouter<S>) -> ApiRouter<S>) -> Self {
        Self {
            router: transform(self.router),
            listings: self.listings,
        }
    }

    /// Adds a documented route without adding a collection entry.
    #[must_use]
    pub fn api_route(self, path: &str, handler: impl Into<ApiMethodRouter<S>>) -> Self {
        self.map_router(|router| router.api_route(path, handler.into()))
    }

    /// Adds an undocumented route without adding a collection entry.
    #[must_use]
    pub fn route(self, path: &str, handler: impl Into<ApiMethodRouter<S>>) -> Self {
        self.map_router(|router| router.route(path, handler))
    }

    /// Applies a layer to the routes registered so far, retaining their listings.
    /// Routes added afterwards are not wrapped by this layer.
    #[must_use]
    pub fn layer<L>(self, layer: L) -> Self
    where
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request<Body>> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request<Body>>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request<Body>>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request<Body>>>::Future: Send + 'static,
    {
        self.map_router(|router| router.layer(layer))
    }

    /// Transforms the `OpenAPI` path items registered so far, retaining their listings.
    #[must_use]
    pub fn with_path_items(
        self,
        transform: impl FnMut(TransformPathItem<'_>) -> TransformPathItem<'_>,
    ) -> Self {
        self.map_router(|router| router.with_path_items(transform))
    }

    #[cfg(test)]
    pub(crate) fn into_router(self) -> ApiRouter<S> {
        self.router
    }

    #[cfg(test)]
    pub(crate) fn test_catalog(&self) -> ResourceCatalog {
        ResourceCatalog::from_listings(self.listings.iter())
    }

    /// Adds a resource and lists it in its `/data` collection with the given data category
    /// (ISO 17978-3 Table 70, e.g. `identData`).
    ///
    /// `path` is the full path of the resource, e.g. `/sovd/v1/data/version`; its
    /// parent is the collection, its last segment the id.
    #[must_use]
    pub fn data(
        mut self,
        path: &str,
        category: &str,
        handler: impl Into<ApiMethodRouter<S>>,
    ) -> Self {
        self.router = self.router.api_route(path, handler.into());
        self.listed(path, ListingKind::Data(category.to_owned()))
    }

    /// Adds an operation's complete route group and lists the operation in its collection.
    ///
    /// `path` is the full path of the operation, e.g.
    /// `/sovd/v1/apps/sovd2uds/operations/runtimefilesupdate`; its parent is the
    /// collection, its last segment the id. `asynchronous` tells whether its execution is
    /// asynchronous.
    ///
    /// The group declares full paths for the resource and its executions, docs and
    /// any other routes it serves. No paths are rewritten or added implicitly. Both
    /// groups must have the same missing state type, as for [`Self::merge`].
    #[must_use]
    pub fn operation(self, path: &str, asynchronous: bool, routes: Self) -> Self {
        self.merge(routes)
            .listed(path, ListingKind::Operation(asynchronous))
    }

    /// Adds a category and lists it in its `bulk-data` collection. `path` is the full path of the
    /// category, e.g. `/sovd/v1/apps/sovd2uds/bulk-data/flashfiles`.
    #[must_use]
    pub fn bulk_data(mut self, path: &str, handler: impl Into<ApiMethodRouter<S>>) -> Self {
        self.router = self.router.api_route(path, handler.into());
        self.listed(path, ListingKind::BulkData)
    }

    /// Adds an entity and lists it in its parent entity collection.
    #[must_use]
    pub fn entity(mut self, path: &str, handler: impl Into<ApiMethodRouter<S>>) -> Self {
        self.router = self.router.api_route(path, handler.into());
        let name = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        self.listed(path, ListingKind::Entity(name.to_owned()))
    }

    /// Adds a mode and lists it in its parent `modes` collection.
    #[must_use]
    pub fn mode(mut self, path: &str, name: &str, handler: impl Into<ApiMethodRouter<S>>) -> Self {
        self.router = self.router.api_route(path, handler.into());
        self.listed(path, ListingKind::Mode(name.to_owned()))
    }

    /// Supplies router state while retaining the group's resource listings.
    #[must_use]
    pub fn with_state<S2: Clone + Send + Sync + 'static>(self, state: S) -> Routes<S2> {
        Routes {
            router: self.router.with_state(state),
            listings: self.listings,
        }
    }

    /// Merges two route groups and their resource listings.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router);
        self.listings.extend(other.listings);
        self
    }

    /// Nests a state-bound route group, retaining and prefixing its listings.
    ///
    /// Uses [`ApiRouter::nest_api_service`], so supply any child state with
    /// [`Self::with_state`] first (`Routes<()>`). This permits a different child state
    /// type, whereas [`Self::merge`] requires the same missing state type.
    #[must_use]
    pub fn nest(mut self, prefix: &str, nested: Routes) -> Self {
        self.router = self.router.nest_api_service(prefix, nested.router);
        self.extend_prefixed_listings(prefix, nested.listings);
        self
    }

    /// Nests an entity's routes and lists the entity in its parent collection.
    #[must_use]
    pub fn nest_entity(self, prefix: &str, name: &str, nested: Routes) -> Self {
        self.nest(prefix, nested)
            .listed(prefix, ListingKind::Entity(name.to_owned()))
    }

    pub(crate) fn nest_entity_finished(
        mut self,
        docs: &mut FinishedDocs,
        prefix: &str,
        name: &str,
        nested: Routes,
    ) -> Self {
        self.router = docs.nest(self.router, prefix, nested.router);
        self.extend_prefixed_listings(prefix, nested.listings);
        self.listed(prefix, ListingKind::Entity(name.to_owned()))
    }

    fn extend_prefixed_listings(&mut self, prefix: &str, listings: Vec<Listing>) {
        self.listings
            .extend(listings.into_iter().map(|mut listing| {
                listing.collection =
                    format!("{}{}", prefix.trim_end_matches('/'), listing.collection);
                listing
            }));
    }

    fn listed(mut self, path: &str, kind: ListingKind) -> Self {
        match path.trim_end_matches('/').rsplit_once('/') {
            Some((collection, id)) if !id.is_empty() => self.listings.push(Listing {
                collection: collection.to_owned(),
                id: id.to_owned(),
                kind,
            }),
            _ => tracing::warn!(path, "Resource path has no collection, not listed"),
        }
        self
    }
}

impl Default for Routes {
    fn default() -> Self {
        Self::new(ApiRouter::new())
    }
}

impl From<ApiRouter> for Routes {
    fn from(router: ApiRouter) -> Self {
        Self::new(router)
    }
}

/// Maps the collection path (e.g. `/sovd/v1/data`) to the id of each resource in it
/// and one value per resource, in registration order.
type Collections<V> = IndexMap<String, IndexMap<String, V>>;

/// The resources listed by the collections of all registered route groups.
///
/// Rebuilt from the resource declarations of the route groups on every recomposition.
/// Handlers read it as a request extension.
#[derive(Default)]
pub(crate) struct ResourceCatalog {
    data: Collections<String>,
    operations: Collections<bool>,
    bulk_data: Collections<()>,
    entities: Collections<String>,
    modes: Collections<String>,
}

impl ResourceCatalog {
    /// Builds the catalog from listings in route group order. A later group's listing of
    /// the same resource overrides an earlier one, like its routes do.
    fn from_listings<'a>(listings: impl Iterator<Item = &'a Listing>) -> Self {
        fn insert<V>(collections: &mut Collections<V>, listing: &Listing, value: V) {
            collections
                .entry(listing.collection.clone())
                .or_default()
                .insert(listing.id.clone(), value);
        }

        let mut catalog = Self::default();
        for listing in listings {
            match &listing.kind {
                ListingKind::Data(category) => {
                    insert(&mut catalog.data, listing, category.clone());
                }
                ListingKind::Operation(asynchronous) => {
                    insert(&mut catalog.operations, listing, *asynchronous);
                }
                ListingKind::BulkData => insert(&mut catalog.bulk_data, listing, ()),
                ListingKind::Entity(name) => insert(&mut catalog.entities, listing, name.clone()),
                ListingKind::Mode(name) => insert(&mut catalog.modes, listing, name.clone()),
            }
        }
        catalog
    }

    fn entries<V: Clone>(collections: &Collections<V>, collection: &str) -> Vec<(String, V)> {
        collections
            .get(collection)
            .map(|resources| {
                resources
                    .iter()
                    .map(|(id, value)| (id.clone(), value.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns `(id, category)` of each resource listed in the `/data` collection
    /// `collection`.
    pub(crate) fn data(&self, collection: &str) -> Vec<(String, String)> {
        Self::entries(&self.data, collection)
    }

    /// Returns `(id, asynchronous)` of each operation listed in the `operations`
    /// collection `collection`.
    pub(crate) fn operations(&self, collection: &str) -> Vec<(String, bool)> {
        Self::entries(&self.operations, collection)
    }

    /// Returns the id of each category listed in the `bulk-data` collection `collection`.
    pub(crate) fn bulk_data(&self, collection: &str) -> Vec<String> {
        self.bulk_data
            .get(collection)
            .map(|categories| categories.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns entity IDs and names listed in `collection`.
    pub(crate) fn entities(&self, collection: &str) -> Vec<(String, String)> {
        Self::entries(&self.entities, collection)
    }

    /// Returns mode IDs and names listed in `collection`.
    pub(crate) fn modes(&self, collection: &str) -> Vec<(String, String)> {
        Self::entries(&self.modes, collection)
    }
}

/// Insertion order determines override precedence in the fallback chain.
type RouteGroups = Arc<RwLock<IndexMap<u64, ApiRoutes>>>;

/// Selects the `OpenAPI` paths of a route group to leave out whenever `openapi.json` is
/// built: called with the paths of the group, returns those to hide.
///
/// Used to hide paths whose availability is only known at runtime, e.g. after variant
/// detection of an ECU. The routes themselves stay registered.
pub type OpenApiPathsFilter =
    Arc<dyn Fn(Vec<String>) -> BoxFuture<'static, HashSet<String>> + Send + Sync>;

/// A route group to register with a [`DynamicRouter`]: its request-handling router and its
/// finished `OpenAPI` documentation, optionally with an [`OpenApiPathsFilter`].
///
/// The documentation is split off and finished on creation, so recompositions only clone
/// the cheap axum router instead of the whole [`ApiRouter`] including its documentation.
/// It is kept as serialized JSON, which is several times smaller than in memory and only
/// needed when `openapi.json` is requested.
pub struct ApiRoutes {
    router: axum::Router,
    /// Serialized [`Paths`]: those of the router itself, then those of nested routers
    /// finished with [`FinishedDocs::nest`].
    paths_json: Vec<Box<[u8]>>,
    /// Serialized schemas (`#/components/schemas`) referenced by the paths.
    schemas_json: Option<Box<[u8]>>,
    paths_filter: Option<OpenApiPathsFilter>,
    listings: Vec<Listing>,
}

impl ApiRoutes {
    pub(crate) fn finish_routes(Routes { router, listings }: Routes, nested: FinishedDocs) -> Self {
        let mut routes = Self::finish(router, nested);
        routes.listings = listings;
        routes
    }

    /// Finishes the documentation of `router` and of the routers nested into it through
    /// `nested`.
    ///
    /// aide collects the schema definitions in a thread-local context, so this has to run
    /// on the thread that built the routes, without an `.await` in between that could move
    /// the task to another thread.
    pub(crate) fn finish(router: ApiRouter, nested: FinishedDocs) -> Self {
        let mut api = OpenApi::default();
        let router = router.finish_api(&mut api);
        // `finish_api` resets the generation context, including its configuration.
        configure_openapi_generation();
        let schemas_json = api
            .components
            .filter(|components| !components.schemas.is_empty())
            .and_then(|components| serialize_json(&components.schemas, "schemas"));
        let paths_json = api
            .paths
            .and_then(|paths| serialize_json(&paths, "paths"))
            .into_iter()
            .chain(nested.0)
            .collect();
        Self {
            router,
            paths_json,
            schemas_json,
            paths_filter: None,
            listings: Vec::new(),
        }
    }

    /// Sets a filter that selects paths of this group to leave out of `openapi.json`, applied
    /// on every `openapi.json` request.
    #[must_use]
    pub fn with_openapi_paths_filter(mut self, filter: OpenApiPathsFilter) -> Self {
        self.paths_filter = Some(filter);
        self
    }

    /// Returns the finished documentation of these routes as an in-memory document: their
    /// paths and the schemas they reference.
    ///
    /// Meant for tools working on the documentation of a single route group (e.g. offline
    /// `OpenAPI` generation). The server assembles `openapi.json` from the serialized form.
    ///
    /// # Errors
    /// Returns an error if the serialized documentation cannot be read back.
    pub fn openapi(&self) -> Result<OpenApi, serde_json::Error> {
        let json = openapi_document::build(&OpenApi::default(), std::iter::once((self, None)))?;
        serde_json::from_slice(&json)
    }
}

impl From<ApiRouter> for ApiRoutes {
    fn from(router: ApiRouter) -> Self {
        Self::finish(router, FinishedDocs::default())
    }
}

impl From<Routes> for ApiRoutes {
    fn from(routes: Routes) -> Self {
        Self::finish_routes(routes, FinishedDocs::default())
    }
}

/// Documentation of nested routers, finished and serialized one router at a time.
///
/// [`ApiRouter::nest_api_service`] keeps the in-memory documentation of every nested router
/// until the whole router is finished. With many nested routers (e.g. the routes of each
/// ECU) that is a large, short-lived peak. Nesting through [`FinishedDocs::nest`] keeps only
/// one nested router's documentation in memory at a time.
#[derive(Default)]
pub(crate) struct FinishedDocs(Vec<Box<[u8]>>);

impl FinishedDocs {
    /// Nests `routes` under `path` like [`ApiRouter::nest_api_service`], but finishes and
    /// serializes their documentation right away.
    pub(crate) fn nest<S: Clone + Send + Sync + 'static>(
        &mut self,
        router: ApiRouter<S>,
        path: &str,
        routes: ApiRouter,
    ) -> ApiRouter<S> {
        let (nested, paths_json) = finish_nested(path, routes);
        self.0.extend(paths_json);
        router.nest_service(path, nested)
    }
}

/// Finishes the documentation of `routes` nested under `path` and serializes its paths.
fn finish_nested(path: &str, routes: ApiRouter) -> (axum::Router, Option<Box<[u8]>>) {
    // `finish_api` takes the schema definitions collected so far and resets aide's
    // thread-local generation context. Move the schema generator out of the way while
    // finishing, so schema names stay unique across all routes and the definitions remain
    // for the final `finish_api` of the whole group, as with `nest_api_service`.
    let schema_generator = aide::generate::in_context(|ctx| std::mem::take(&mut ctx.schema));
    let mut api = OpenApi::default();
    let router = routes.finish_api(&mut api);
    configure_openapi_generation();
    aide::generate::in_context(|ctx| ctx.schema = schema_generator);

    let paths_json = api.paths.and_then(|paths| {
        // Same path joining as `ApiRouter::nest_api_service`.
        let nested = Paths {
            paths: paths
                .paths
                .into_iter()
                .map(|(route, item)| (nested_route_path(path, &route), item))
                .collect(),
            extensions: paths.extensions,
        };
        serialize_json(&nested, "paths")
    });
    (router, paths_json)
}

/// Starts a fresh `OpenAPI` generation context on the current thread, dropping schema
/// definitions left over from routes built earlier on it.
pub(crate) fn reset_openapi_generation() {
    aide::generate::reset_context();
    configure_openapi_generation();
}

/// Configures aide's thread-local `OpenAPI` generation context.
fn configure_openapi_generation() {
    aide::generate::extract_schemas(true);
    aide::generate::on_error(|e| {
        if let aide::Error::DuplicateRequestBody = e {
            // skip DuplicateRequestBody
            // those are triggered when overwriting the input type
            return;
        }
        tracing::error!(error = %e, "OpenAPI generation error");
    });
}

fn nested_route_path(path: &str, route: &str) -> String {
    match (path.ends_with('/'), route) {
        (true, _) => format!("{path}{}", route.trim_start_matches('/')),
        (false, "/") => path.to_owned(),
        (false, _) => format!("{path}{route}"),
    }
}

fn serialize_json<T: serde::Serialize>(value: &T, what: &str) -> Option<Box<[u8]>> {
    serde_json::to_vec(value)
        .inspect_err(
            |e| tracing::error!(error = %e, what, "Failed to serialize OpenAPI documentation"),
        )
        .ok()
        .map(Vec::into_boxed_slice)
}

/// An opaque handle to a route group registered with a [`DynamicRouter`].
///
/// Returned by [`DynamicRouter::add_routes`] and must be retained if you need to
/// [`replace`](DynamicRouter::replace_routes) or [`remove`](DynamicRouter::remove_routes)
/// those routes later. This is essential for hot-reload scenarios (e.g., swapping vehicle
/// routes after an MDD database reload) where the old route group must be atomically
/// replaced with a new one.
///
/// Without a handle, registered routes cannot be referenced after insertion.
#[derive(Clone, Debug)]
pub struct RouteHandle {
    id: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("route group {id} not found")]
pub struct RouteGroupNotFound {
    id: u64,
}

/// A thread-safe router that supports adding, removing, and replacing route groups at runtime.
///
/// Routes are organized into groups identified by opaque [`RouteHandle`]s. When any group
/// changes, the router recomposes all groups with base layers and registered finalizers.
///
/// Later-added groups take precedence over earlier groups at the **path level**: if a later
/// group registers any method on a path that an earlier group also serves, the latter groups
/// handler wins for that entire path. This enables override/plugin scenarios where custom
/// logic replaces built-in endpoints without rebuilding the original route group.
///
/// **Limitation**: override granularity is per-path, not per-method. If a later group claims
/// `/foo` (even for a single HTTP method), all of `/foo` becomes unreachable in earlier
/// groups. To partially override, re-register all desired methods on that path in the
/// overriding group.
///
/// Handles are returned on registration and must be stored by the caller if the routes need
/// to be replaced or removed later (e.g., during a runtime database reload).
///
/// Resource and entity listings created by [`Routes`] are added, replaced and removed
/// together with the group.
#[derive(Clone)]
pub struct DynamicRouter {
    api_config: crate::api_config::SovdApiConfig,
    route_groups: RouteGroups,
    finalizers: Arc<RwLock<Vec<RouteFinalizer>>>,
    router: Arc<RwLock<axum::Router>>,
    next_id: Arc<AtomicU64>,
}

impl DynamicRouter {
    /// Creates a new [`DynamicRouter`] with default base layers and no route groups.
    #[must_use]
    pub fn new() -> Self {
        Self::with_api_config(crate::api_config::SovdApiConfig::default())
    }

    /// Creates a router for the configured SOVD API base path.
    #[must_use]
    pub fn with_api_config(api_config: crate::api_config::SovdApiConfig) -> Self {
        configure_openapi_generation();

        let route_groups = Arc::new(RwLock::new(IndexMap::new()));
        let finalizers: Arc<RwLock<Vec<RouteFinalizer>>> = Arc::new(RwLock::new(Vec::new()));

        let initial_router = Self::apply_base_layers(axum::Router::new(), Arc::default());

        Self {
            api_config,
            route_groups,
            finalizers,
            router: Arc::new(RwLock::new(initial_router)),
            next_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the API configuration shared by the registered routes.
    #[must_use]
    pub fn api_config(&self) -> &crate::api_config::SovdApiConfig {
        &self.api_config
    }

    /// Returns a clone of the current composed router.
    pub async fn get_router(&self) -> axum::Router {
        let router = self.router.read().await;
        router.clone()
    }

    /// Builds the serialized `OpenAPI` document (`openapi.json`) from the current route
    /// groups.
    ///
    /// `transform` sets the document-level information (info, servers, ...). Paths and
    /// schemas are copied from the stored documentation of the route groups as raw JSON, so
    /// the document never exists in memory as a whole. Later-added groups win per path.
    /// Paths selected by the [`OpenApiPathsFilter`] of their group are left out.
    ///
    /// # Errors
    /// Returns an error if the document-level information cannot be serialized.
    pub async fn openapi_json(
        &self,
        transform: impl FnOnce(TransformOpenApi<'_>) -> TransformOpenApi<'_>,
    ) -> Result<Vec<u8>, serde_json::Error> {
        let mut header = OpenApi::default();
        let _ = transform(TransformOpenApi::new(&mut header));
        let hidden = self.hidden_paths().await;
        let groups = self.route_groups.read().await;
        openapi_document::build(
            &header,
            groups
                .iter()
                .rev()
                .map(|(id, group)| (group, hidden.get(id))),
        )
    }

    /// Runs the [`OpenApiPathsFilter`] of each route group that has one and returns the
    /// paths to hide per group.
    async fn hidden_paths(&self) -> HashMap<u64, HashSet<String>> {
        // Collected first, so the lock is not held while the filters run.
        let filtered: Vec<_> = {
            let groups = self.route_groups.read().await;
            groups
                .iter()
                .filter_map(|(id, group)| {
                    let filter = group.paths_filter.clone()?;
                    Some((*id, openapi_document::path_keys(group), filter))
                })
                .collect()
        };
        let mut hidden = HashMap::with_capacity(filtered.len());
        for (id, paths, filter) in filtered {
            hidden.insert(id, filter(paths).await);
        }
        hidden
    }

    /// Registers a route group and recomposes the router.
    ///
    /// Returns a [`RouteHandle`] that can be used to later
    /// [`replace`](Self::replace_routes) or [`remove`](Self::remove_routes) this group.
    ///
    /// Later-added groups take precedence: if this group registers a path that an earlier
    /// group already serves, this group's handler wins (path-level override).
    ///
    /// Retain the returned handle if you will need to hot-swap these routes at runtime
    /// (e.g., replacing vehicle routes after an MDD database reload).
    ///
    /// An [`ApiRouter`] or [`Routes`] is finished into [`ApiRoutes`] before anything is awaited. aide
    /// collects the schema definitions in a thread-local context, so build the router on the
    /// calling thread with no `.await` between building it and calling this, or its schemas
    /// can be missing from `openapi.json`.
    pub async fn add_routes(&self, routes: impl Into<ApiRoutes>) -> RouteHandle {
        let routes = routes.into();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut groups = self.route_groups.write().await;
            groups.insert(id, routes);
        }
        self.recompose().await;
        RouteHandle { id }
    }

    /// Replaces the route group identified by `handle` with new routes and recomposes the router.
    ///
    /// This is the primary mechanism for hot-reloading routes at runtime: the caller retains
    /// the [`RouteHandle`] from the initial [`add_routes`](Self::add_routes) call and passes it
    /// here to atomically swap the old routes with new ones (e.g., after rebuilding vehicle
    /// routes from freshly loaded MDD databases). The listings of the old group are replaced
    /// by those of `routes`.
    ///
    /// # Errors
    ///
    /// Returns [`RouteGroupNotFound`] if the handle refers to a group that was already removed.
    ///
    /// See [`add_routes`](Self::add_routes) on where to build an [`ApiRouter`].
    pub async fn replace_routes(
        &self,
        handle: &RouteHandle,
        routes: impl Into<ApiRoutes>,
    ) -> Result<(), RouteGroupNotFound> {
        let routes = routes.into();
        {
            let mut groups = self.route_groups.write().await;
            match groups.entry(handle.id) {
                indexmap::map::Entry::Occupied(mut entry) => {
                    let _ = entry.insert(routes);
                }
                indexmap::map::Entry::Vacant(_) => {
                    return Err(RouteGroupNotFound { id: handle.id });
                }
            }
        }
        self.recompose().await;
        Ok(())
    }

    /// Removes the route group identified by `handle`, together with its listings, and
    /// recomposes the router.
    ///
    /// No-op if the handle refers to a group that does not exist
    pub async fn remove_routes(&self, handle: &RouteHandle) {
        {
            let mut groups = self.route_groups.write().await;
            groups.shift_remove(&handle.id);
        }
        self.recompose().await;
    }

    /// Finalizers persist across recompositions and are applied after the fallback chain is built.
    pub async fn add_finalizer(&self, f: RouteFinalizer) {
        {
            let mut finalizers = self.finalizers.write().await;
            finalizers.push(f);
        }
        self.recompose().await;
    }

    async fn recompose(&self) {
        let groups = self.route_groups.read().await;
        let finalizers = self.finalizers.read().await;

        // Build request-handling router via fallback chain.
        // Later-added groups (later in insertion order) take precedence: each group's
        // router becomes the primary handler, falling back to the previously composed
        // chain for paths it doesn't cover.
        // The not-found handler sits at the base so it only fires when no group matches.
        let composed = groups.iter().fold(
            axum::Router::new().fallback(sovd::error::sovd_not_found_handler),
            |acc, (_id, group)| group.router.clone().fallback_service(acc),
        );

        let catalog =
            ResourceCatalog::from_listings(groups.values().flat_map(|group| group.listings.iter()));
        let composed = Self::apply_base_layers(composed, Arc::new(catalog));

        let composed = finalizers.iter().fold(composed, |acc, f| f(acc));

        let mut router = self.router.write().await;
        *router = composed;
    }

    fn apply_base_layers(router: axum::Router, catalog: Arc<ResourceCatalog>) -> axum::Router {
        // The request log is the outermost layer, so that it also logs the responses of
        // the timeout and the method not allowed handler.
        request_log::layer(
            router
                .layer(axum::Extension(catalog))
                .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                    http::StatusCode::REQUEST_TIMEOUT,
                    std::time::Duration::from_secs(30),
                ))
                .layer(middleware::from_fn(
                    sovd::error::sovd_method_not_allowed_handler,
                )),
        )
    }
}

impl Default for DynamicRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use aide::{axum::routing, openapi::ReferenceOr};
    use axum::{http::StatusCode, response::IntoResponse};
    use tower::ServiceExt;

    use super::*;

    /// The operations collection of the `sovd2uds` app.
    const OPERATIONS_PATH: &str = "/sovd/v1/apps/sovd2uds/operations";
    /// The data collection of the vehicle.
    const DATA_PATH: &str = "/sovd/v1/data";

    async fn body_to_string(body: axum::body::Body) -> String {
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn request(method: &str, path: &str) -> http::Request<axum::body::Body> {
        http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// Builds the document like `openapi.json` and parses it, for assertions.
    async fn openapi(dr: &DynamicRouter) -> OpenApi {
        serde_json::from_slice(&dr.openapi_json(|api| api).await.unwrap()).unwrap()
    }

    fn get_path_description(api: &OpenApi, path: &str) -> Option<String> {
        let paths = api.paths.as_ref()?;
        match paths.paths.get(path)? {
            ReferenceOr::Item(item) => item.get.as_ref()?.description.clone(),
            ReferenceOr::Reference { .. } => None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn responses_of_timeout_and_method_not_allowed_get_a_request_id() {
        let dr = DynamicRouter::new();
        dr.add_routes(ApiRouter::new().route(
            "/slow",
            axum::routing::get(|| async {
                cda_interfaces::util::tokio_ext::sleep_for(std::time::Duration::from_secs(60))
                    .await;
            }),
        ))
        .await;

        for (method, status) in [
            ("GET", StatusCode::REQUEST_TIMEOUT),
            ("POST", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let resp = dr
                .get_router()
                .await
                .oneshot(request(method, "/slow"))
                .await
                .unwrap();
            assert_eq!(resp.status(), status);
            assert!(
                resp.headers()
                    .contains_key(crate::request_log::REQUEST_ID_HEADER),
                "Missing request id for {method}"
            );
        }
    }

    async fn get_json(dr: &DynamicRouter, path: &str) -> serde_json::Value {
        let request = http::Request::builder()
            .uri(path)
            .header("host", "localhost:20002")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = dr.get_router().await.oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        serde_json::from_str(&body_to_string(resp.into_body()).await).unwrap()
    }

    /// Adds the route of the vehicle `/data` collection.
    async fn add_vehicle_data_collection(dr: &DynamicRouter) {
        dr.add_routes(
            ApiRouter::new().route(DATA_PATH, axum::routing::get(sovd::vehicle::data_get)),
        )
        .await;
    }

    /// Returns `(id, category)` of each item of the vehicle `/data` collection.
    async fn vehicle_data_items(dr: &DynamicRouter) -> Vec<(String, String)> {
        let body = get_json(dr, DATA_PATH).await;
        body.get("items")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .iter()
            .map(|item| {
                let field = |name: &str| item.get(name).and_then(|v| v.as_str()).unwrap();
                (field("id").to_owned(), field("category").to_owned())
            })
            .collect()
    }

    fn item(id: &str, category: &str) -> (String, String) {
        (id.to_owned(), category.to_owned())
    }

    #[tokio::test]
    async fn transforming_router_preserves_listings_and_adds_routes() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        let routes = Routes::default()
            .data(
                "/sovd/v1/data/version",
                "identData",
                routing::get(|| async { "version" }),
            )
            .map_router(|router| {
                router
                        .route(
                            "/custom",
                            routing::get(
                                |axum::Extension(value): axum::Extension<&'static str>| async move {
                                    value
                                },
                            ),
                        )
                        .layer(axum::Extension("custom"))
            });
        let handle = dr.add_routes(routes).await;

        assert_eq!(
            vehicle_data_items(&dr).await,
            [item("version", "identData")]
        );
        for (path, expected) in [("/sovd/v1/data/version", "version"), ("/custom", "custom")] {
            let response = dr
                .get_router()
                .await
                .oneshot(request("GET", path))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body_to_string(response.into_body()).await, expected);
        }

        dr.remove_routes(&handle).await;
        assert_eq!(vehicle_data_items(&dr).await, Vec::new());
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", "/custom"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn passthrough_builders_keep_listings_docs_and_layer_order() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        let routes = Routes::default()
            .data(
                "/sovd/v1/data/version",
                "identData",
                routing::get(
                    |axum::Extension(value): axum::Extension<&'static str>| async move { value },
                ),
            )
            .api_route(
                "/sovd/v1/data/hidden",
                routing::get_with(|| async { "documented" }, |op| op.description("Hidden")),
            )
            .with_path_items(|item| item.tag("passthrough"))
            .layer(axum::Extension("layered"))
            .route(
                "/sovd/v1/data/plain",
                routing::get(|value: Option<axum::Extension<&'static str>>| async move {
                    value.map_or("unlayered", |axum::Extension(value)| value)
                }),
            );
        dr.add_routes(routes).await;

        assert_eq!(
            vehicle_data_items(&dr).await,
            [item("version", "identData")]
        );
        for (path, expected) in [
            ("/sovd/v1/data/version", "layered"),
            ("/sovd/v1/data/hidden", "documented"),
            ("/sovd/v1/data/plain", "unlayered"),
        ] {
            let response = dr
                .get_router()
                .await
                .oneshot(request("GET", path))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body_to_string(response.into_body()).await, expected);
        }
        let doc = serde_json::to_value(openapi(&dr).await).unwrap();
        assert_eq!(
            doc.pointer("/paths/~1sovd~1v1~1data~1hidden/get/description"),
            Some(&serde_json::json!("Hidden"))
        );
        assert_eq!(
            doc.pointer("/paths/~1sovd~1v1~1data~1hidden/get/tags"),
            Some(&serde_json::json!(["passthrough"]))
        );
        assert!(doc.pointer("/paths/~1sovd~1v1~1data~1plain").is_none());
    }

    #[tokio::test]
    async fn operations_collection_lists_registered_operations() {
        let dr = DynamicRouter::new();
        let operations = OPERATIONS_PATH;
        dr.add_routes(ApiRouter::new().route(
            operations,
            axum::routing::get(crate::sovd::apps::sovd2uds::operations_get),
        ))
        .await;
        dr.add_routes(
            Routes::default()
                .operation(
                    &format!("{operations}/update"),
                    true,
                    Routes::new(ApiRouter::new().route(
                        &format!("{operations}/update/executions"),
                        routing::get(|| async {}),
                    )),
                )
                .operation(
                    &format!("{operations}/connect"),
                    false,
                    Routes::new(ApiRouter::new().route(
                        &format!("{operations}/connect/executions"),
                        routing::get(|| async {}),
                    )),
                )
                // Resources of other collections are not listed.
                .bulk_data(
                    "/sovd/v1/apps/sovd2uds/bulk-data/flashfiles",
                    routing::get(|| async {}),
                ),
        )
        .await;

        assert_eq!(
            get_json(&dr, operations).await,
            serde_json::json!({ "items": [
                {
                    "id": "update",
                    "name": "update",
                    "proximity_proof_required": false,
                    "asynchronous_execution": true,
                },
                {
                    "id": "connect",
                    "name": "connect",
                    "proximity_proof_required": false,
                    "asynchronous_execution": false,
                },
            ]})
        );
    }

    #[tokio::test]
    async fn operation_group_preserves_state_paths_and_documentation() {
        use axum::extract::{Path, State};

        let path = "/sovd/v1/apps/sovd2uds/operations/example";
        let operation = Routes::new(
            ApiRouter::new()
                .api_route(
                    path,
                    routing::get_with(
                        |State(state): State<&'static str>| async move { state },
                        |op| op.description("Operation resource"),
                    ),
                )
                .api_route(
                    &format!("{path}/executions"),
                    routing::post_with(|| async { "execution" }, |op| op.description("Start")),
                )
                .api_route(
                    &format!("{path}/executions/{{id}}"),
                    routing::get_with(
                        |State(state): State<&'static str>, Path(id): Path<String>| async move {
                            format!("{state}/{id}")
                        },
                        |op| op.description("Execution status"),
                    ),
                )
                .api_route(
                    &format!("{path}/docs"),
                    routing::get_with(|| async { "docs" }, |op| op.description("Capabilities")),
                ),
        )
        .data(
            &format!("{path}/data/version"),
            "identData",
            routing::get(|| async { "version" }),
        );
        let routes = Routes::new(ApiRouter::new()).operation(path, true, operation);
        assert_eq!(
            routes.test_catalog().data(&format!("{path}/data")),
            vec![("version".to_owned(), "identData".to_owned())]
        );
        let dr = DynamicRouter::new();
        dr.add_routes(routes.with_state("shared")).await;

        for (method, suffix, expected) in [
            ("GET", "", "shared"),
            ("POST", "/executions", "execution"),
            ("GET", "/executions/42", "shared/42"),
            ("GET", "/docs", "docs"),
            ("GET", "/data/version", "version"),
        ] {
            let response = dr
                .get_router()
                .await
                .oneshot(request(method, &format!("{path}{suffix}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body_to_string(response.into_body()).await, expected);
        }
        let api = openapi(&dr).await;
        for (suffix, description) in [
            ("", "Operation resource"),
            ("/executions/{id}", "Execution status"),
            ("/docs", "Capabilities"),
        ] {
            assert_eq!(
                get_path_description(&api, &format!("{path}{suffix}")).as_deref(),
                Some(description)
            );
        }
        assert_eq!(
            api.paths
                .as_ref()
                .unwrap()
                .paths
                .get(&format!("{path}/executions"))
                .and_then(|item| item.as_item())
                .and_then(|item| item.post.as_ref())
                .and_then(|op| op.description.as_deref()),
            Some("Start")
        );
    }

    #[tokio::test]
    async fn operation_group_listings_follow_replacement_and_removal() {
        use axum::{Extension, extract::OriginalUri};

        let collection = OPERATIONS_PATH;
        let path = format!("{collection}/example");
        let data_collection = format!("{path}/data");
        let dr = DynamicRouter::new();
        dr.add_routes(
            ApiRouter::new()
                .route(
                    collection,
                    routing::get(sovd::apps::sovd2uds::operations_get),
                )
                .route(
                    &data_collection,
                    routing::get(
                        |Extension(catalog): Extension<Arc<ResourceCatalog>>,
                         OriginalUri(uri): OriginalUri| async move {
                            axum::Json(catalog.data(uri.path()))
                        },
                    ),
                ),
        )
        .await;
        let operation = Routes::new(
            ApiRouter::new().route(&format!("{path}/executions"), routing::get(|| async {})),
        )
        .data(
            &format!("{path}/data/version"),
            "identData",
            routing::get(|| async {}),
        );
        let handle = dr
            .add_routes(Routes::default().operation(&path, true, operation))
            .await;
        assert_eq!(
            get_json(&dr, &data_collection).await,
            serde_json::json!([["version", "identData"]])
        );
        assert_eq!(
            get_json(&dr, collection)
                .await
                .pointer("/items/0/asynchronous_execution"),
            Some(&serde_json::json!(true))
        );

        let replacement = Routes::new(ApiRouter::new().route(&path, routing::get(|| async {})));
        dr.replace_routes(
            &handle,
            Routes::default().operation(&path, false, replacement),
        )
        .await
        .unwrap();
        assert_eq!(get_json(&dr, &data_collection).await, serde_json::json!([]));
        assert_eq!(
            get_json(&dr, collection)
                .await
                .pointer("/items/0/asynchronous_execution"),
            Some(&serde_json::json!(false))
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", &format!("{path}/executions")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        dr.remove_routes(&handle).await;
        assert_eq!(
            get_json(&dr, collection).await.get("items"),
            Some(&serde_json::json!([]))
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", &path))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn entity_collection_tracks_registered_routes() {
        let dr = DynamicRouter::new();
        let collection = "/sovd/v1/apps";
        dr.add_routes(ApiRouter::new().route(collection, axum::routing::get(sovd::apps::get)))
            .await;
        let handle = dr
            .add_routes(Routes::default().entity(
                "/sovd/v1/apps/example",
                routing::get(|| async { "example" }),
            ))
            .await;
        let body = get_json(&dr, collection).await;
        assert_eq!(
            body.get("items")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("id"))
                .and_then(serde_json::Value::as_str),
            Some("example")
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", "/sovd/v1/apps/example"))
            .await
            .unwrap();
        assert_eq!(body_to_string(response.into_body()).await, "example");
        dr.remove_routes(&handle).await;
        assert_eq!(
            get_json(&dr, collection).await.get("items"),
            Some(&serde_json::json!([]))
        );
    }

    #[tokio::test]
    async fn nested_entity_is_listed_with_display_name() {
        let dr = DynamicRouter::new();
        dr.add_routes(ApiRouter::new().route(
            "/sovd/v1/components",
            axum::routing::get(
                |axum::Extension(catalog): axum::Extension<Arc<ResourceCatalog>>| async move {
                    axum::Json(catalog.entities("/sovd/v1/components"))
                },
            ),
        ))
        .await;
        let entity =
            Routes::new(ApiRouter::new().route("/", routing::get(|| async { "component" })));
        let handle = dr
            .add_routes(Routes::default().nest_entity("/sovd/v1/components/ecu", "ECU", entity))
            .await;
        assert_eq!(
            get_json(&dr, "/sovd/v1/components").await,
            serde_json::json!([["ecu", "ECU"]])
        );
        dr.remove_routes(&handle).await;
        assert_eq!(
            get_json(&dr, "/sovd/v1/components").await,
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn finished_nested_entity_preserves_docs_and_listings() {
        let dr = DynamicRouter::new();
        let mut docs = FinishedDocs::default();
        let nested = Routes::default().mode(
            "/modes/drive",
            "Drive mode",
            routing::get_with(|| async { "drive" }, |op| op.description("Drive mode")),
        );
        let routes = Routes::default()
            .map_router(|router| {
                router.route(
                    "/components",
                    axum::routing::get(
                        |axum::Extension(catalog): axum::Extension<Arc<ResourceCatalog>>| async move {
                            axum::Json(catalog.entities("/components"))
                        },
                    ),
                )
            })
            .nest_entity_finished(&mut docs, "/components/ecu", "ECU", nested);
        let handle = dr.add_routes(ApiRoutes::finish_routes(routes, docs)).await;

        assert_eq!(
            get_json(&dr, "/components").await,
            serde_json::json!([["ecu", "ECU"]])
        );
        let catalog = {
            let groups = dr.route_groups.read().await;
            ResourceCatalog::from_listings(groups.values().flat_map(|group| group.listings.iter()))
        };
        assert_eq!(
            catalog.modes("/components/ecu/modes"),
            [("drive".to_owned(), "Drive mode".to_owned())]
        );
        let doc = serde_json::to_value(openapi(&dr).await).unwrap();
        assert!(
            doc.pointer("/paths/~1components~1ecu~1modes~1drive/get")
                .is_some()
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", "/components/ecu/modes/drive"))
            .await
            .unwrap();
        assert_eq!(body_to_string(response.into_body()).await, "drive");
        dr.remove_routes(&handle).await;
        assert_eq!(
            dr.get_router()
                .await
                .oneshot(request("GET", "/components/ecu/modes/drive"))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn nested_bulk_data_is_listed_with_its_full_path() {
        let dr = DynamicRouter::new();
        let collection = "/sovd/v1/components/example/bulk-data";
        let nested = Routes::default()
            .map_router(|router| {
                router.route(
                    "/bulk-data",
                    axum::routing::get(sovd::components::ecu::x_sovd2uds_bulk_data::get),
                )
            })
            .bulk_data("/bulk-data/files", routing::get(|| async { "files" }));
        let handle = dr
            .add_routes(Routes::default().nest("/sovd/v1/components/example", nested))
            .await;
        assert_eq!(
            get_json(&dr, collection)
                .await
                .get("items")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("id"))
                .and_then(serde_json::Value::as_str),
            Some("files")
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request(
                "GET",
                "/sovd/v1/components/example/bulk-data/files",
            ))
            .await
            .unwrap();
        assert_eq!(body_to_string(response.into_body()).await, "files");
        dr.remove_routes(&handle).await;
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", collection))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn nested_mode_routes_and_metadata_share_lifecycle() {
        let dr = DynamicRouter::new();
        let collection = "/entity/modes";
        let nested = Routes::default()
            .map_router(|router| {
                router.route("/modes", axum::routing::get(
                |axum::Extension(catalog): axum::Extension<Arc<ResourceCatalog>>| async move {
                    axum::Json(catalog.modes("/entity/modes"))
                },
            ))
            })
            .mode(
                "/modes/drive",
                "Drive mode",
                routing::get(|| async { "drive" }),
            );
        let handle = dr
            .add_routes(Routes::default().nest("/entity", nested))
            .await;
        assert_eq!(
            get_json(&dr, collection).await,
            serde_json::json!([["drive", "Drive mode"]])
        );
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", "/entity/modes/drive"))
            .await
            .unwrap();
        assert_eq!(body_to_string(response.into_body()).await, "drive");
        dr.remove_routes(&handle).await;
        let response = dr
            .get_router()
            .await
            .oneshot(request("GET", collection))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn functional_group_modes_handler_reads_registered_modes() {
        use aide::UseApi;
        use axum::{
            Extension,
            extract::{OriginalUri, Query, State},
        };
        use axum_extra::extract::WithRejection;
        use cda_interfaces::mock::MockUdsEcu;
        use cda_plugin_security::{Secured, mock::TestSecurityPlugin};

        let routes = Routes::default().mode(
            "/sovd/v1/functions/functionalgroups/group/modes/custom",
            "Custom mode",
            routing::get(|| async {}),
        );
        let catalog = Arc::new(ResourceCatalog::from_listings(routes.listings.iter()));
        let state = sovd::functions::functional_groups::tests::create_test_fg_state(
            MockUdsEcu::new(),
            "group".to_owned(),
        );
        let response = sovd::functions::functional_groups::modes::get(
            Extension(catalog),
            OriginalUri(
                "/sovd/v1/functions/functionalgroups/group/modes"
                    .parse()
                    .unwrap(),
            ),
            UseApi(
                Secured(Box::new(TestSecurityPlugin)),
                std::marker::PhantomData,
            ),
            WithRejection(
                Query(sovd_interfaces::IncludeSchemaQuery {
                    include_schema: false,
                }),
                std::marker::PhantomData,
            ),
            State(state),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_str(&body_to_string(response.into_body()).await).unwrap();
        assert_eq!(
            body.get("items"),
            Some(&serde_json::json!([{ "id": "custom", "name": "Custom mode" }]))
        );
    }

    #[tokio::test]
    async fn ecu_modes_handler_filters_authentication_using_live_capability() {
        use aide::UseApi;
        use axum::{
            Extension,
            extract::{OriginalUri, Query, State},
        };
        use axum_extra::extract::WithRejection;
        use cda_interfaces::mock::{MockUdsEcu, mock_ecu_state_online_variant_detected};
        use cda_plugin_security::{Secured, mock::TestSecurityPlugin};

        let routes = Routes::default()
            .mode(
                "/sovd/v1/components/test/modes/session",
                "Session",
                routing::get(|| async {}),
            )
            .mode(
                "/sovd/v1/components/test/modes/authentication",
                "Authentication",
                routing::get(|| async {}),
            );
        let catalog = Arc::new(ResourceCatalog::from_listings(routes.listings.iter()));
        let mut uds = MockUdsEcu::new();
        uds.expect_get_ecu_state()
            .returning(|_| Ok(mock_ecu_state_online_variant_detected()));
        uds.expect_has_authentication_services()
            .returning(|_, _| false);
        let state = sovd::tests::create_test_webserver_state("test".to_owned(), uds);
        let response = sovd::components::ecu::modes::get(
            Extension(catalog),
            OriginalUri("/sovd/v1/components/test/modes".parse().unwrap()),
            UseApi(
                Secured(Box::new(TestSecurityPlugin)),
                std::marker::PhantomData,
            ),
            WithRejection(
                Query(sovd_interfaces::IncludeSchemaQuery {
                    include_schema: false,
                }),
                std::marker::PhantomData,
            ),
            State(state),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_str(&body_to_string(response.into_body()).await).unwrap();
        assert_eq!(
            body.get("items"),
            Some(&serde_json::json!([{ "id": "session", "name": "Session" }]))
        );
    }

    #[tokio::test]
    async fn app_links_operations_only_if_one_is_registered() {
        let dr = DynamicRouter::new();
        let app = "/sovd/v1/apps/sovd2uds";
        dr.add_routes(
            ApiRouter::new().route(app, axum::routing::get(crate::sovd::apps::sovd2uds::get)),
        )
        .await;

        assert!(get_json(&dr, app).await.get("operations").is_none());

        let handle = dr
            .add_routes(Routes::default().operation(
                &format!("{app}/operations/update"),
                true,
                Routes::new(ApiRouter::new().route(
                    &format!("{app}/operations/update/executions"),
                    routing::get(|| async {}),
                )),
            ))
            .await;
        assert_eq!(
            get_json(&dr, app)
                .await
                .get("operations")
                .and_then(|v| v.as_str()),
            Some("http://localhost:20002/sovd/v1/apps/sovd2uds/operations")
        );

        dr.remove_routes(&handle).await;
        assert!(get_json(&dr, app).await.get("operations").is_none());
    }

    #[tokio::test]
    async fn data_collection_lists_registered_resources_with_category() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        crate::VersionRegistrar::new("CDA", "0.1.0", "abc123", "2026-11-19")
            .register_data(&dr, "/sovd/v1/data/version")
            .await;
        dr.add_routes(
            Routes::default()
                .data(
                    "/sovd/v1/data/x-vendor-info",
                    "sysInfo",
                    routing::get(|| async {}),
                )
                // Resources of other collections are not listed.
                .data(
                    "/sovd/v1/apps/sovd2uds/data/networkstructure",
                    "sysInfo",
                    routing::get(|| async {}),
                ),
        )
        .await;

        assert_eq!(
            get_json(&dr, DATA_PATH).await,
            serde_json::json!({ "items": [
                { "id": "version", "name": "version", "category": "identData" },
                { "id": "x-vendor-info", "name": "x-vendor-info", "category": "sysInfo" },
            ]})
        );

        let resp = dr
            .get_router()
            .await
            .oneshot(request("GET", "/sovd/v1/data/version"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn removing_a_group_removes_its_listings() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        dr.add_routes(Routes::default().data(
            "/sovd/v1/data/kept",
            "sysInfo",
            routing::get(|| async {}),
        ))
        .await;
        let handle = dr
            .add_routes(Routes::default().data(
                "/sovd/v1/data/removed",
                "sysInfo",
                routing::get(|| async {}),
            ))
            .await;
        assert_eq!(
            vehicle_data_items(&dr).await,
            [item("kept", "sysInfo"), item("removed", "sysInfo")]
        );

        dr.remove_routes(&handle).await;
        assert_eq!(vehicle_data_items(&dr).await, [item("kept", "sysInfo")]);
    }

    #[tokio::test]
    async fn replacing_a_group_replaces_its_listings() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        let handle = dr
            .add_routes(
                Routes::default()
                    .data("/sovd/v1/data/old", "sysInfo", routing::get(|| async {}))
                    .data(
                        "/sovd/v1/data/changed",
                        "sysInfo",
                        routing::get(|| async {}),
                    ),
            )
            .await;
        dr.add_routes(Routes::default().data(
            "/sovd/v1/data/other",
            "sysInfo",
            routing::get(|| async {}),
        ))
        .await;

        dr.replace_routes(
            &handle,
            Routes::default()
                .data(
                    "/sovd/v1/data/changed",
                    "identData",
                    routing::get(|| async {}),
                )
                .data("/sovd/v1/data/new", "sysInfo", routing::get(|| async {})),
        )
        .await
        .unwrap();
        // The replaced group keeps its position, so its listings stay before those of
        // later groups.
        assert_eq!(
            vehicle_data_items(&dr).await,
            [
                item("changed", "identData"),
                item("new", "sysInfo"),
                item("other", "sysInfo"),
            ]
        );
    }

    #[tokio::test]
    async fn removing_an_overriding_group_restores_the_overridden_listing() {
        let dr = DynamicRouter::new();
        add_vehicle_data_collection(&dr).await;
        dr.add_routes(Routes::default().data(
            "/sovd/v1/data/version",
            "identData",
            routing::get(|| async {}),
        ))
        .await;
        let handle = dr
            .add_routes(Routes::default().data(
                "/sovd/v1/data/version",
                "sysInfo",
                routing::get(|| async {}),
            ))
            .await;
        assert_eq!(vehicle_data_items(&dr).await, [item("version", "sysInfo")]);

        dr.remove_routes(&handle).await;
        assert_eq!(
            vehicle_data_items(&dr).await,
            [item("version", "identData")]
        );
    }

    #[test]
    fn listing_without_collection_is_ignored() {
        let routes = Routes::default()
            .listed("version", ListingKind::Data("identData".to_owned()))
            .listed("/", ListingKind::BulkData);
        assert!(routes.listings.is_empty());
    }

    #[test]
    fn prefixed_listings_trim_trailing_slashes_and_preserve_ids() {
        let nested =
            Routes::default().mode("/modes/drive", "Drive mode", routing::get(|| async {}));
        let mut routes = Routes::default();
        routes.extend_prefixed_listings("/components/ecu/", nested.listings);
        assert_eq!(
            routes.test_catalog().modes("/components/ecu/modes"),
            [("drive".to_owned(), "Drive mode".to_owned())]
        );
    }

    #[tokio::test]
    async fn later_group_overrides_earlier_on_same_path() {
        let dr = DynamicRouter::new();

        let group_a =
            ApiRouter::new().route("/foo", routing::get(|| async { "group_a".into_response() }));
        let group_b =
            ApiRouter::new().route("/foo", routing::get(|| async { "group_b".into_response() }));

        dr.add_routes(group_a).await;
        dr.add_routes(group_b).await;

        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/foo")).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_to_string(resp.into_body()).await, "group_b");
    }

    #[tokio::test]
    async fn non_overridden_path_remains_reachable() {
        let dr = DynamicRouter::new();

        let group_a = ApiRouter::new()
            .route("/foo", routing::get(|| async { "a_foo".into_response() }))
            .route("/bar", routing::get(|| async { "a_bar".into_response() }));
        let group_b =
            ApiRouter::new().route("/foo", routing::get(|| async { "b_foo".into_response() }));

        dr.add_routes(group_a).await;
        dr.add_routes(group_b).await;

        let router = dr.get_router().await;

        let resp = router
            .clone()
            .oneshot(request("GET", "/foo"))
            .await
            .unwrap();
        assert_eq!(body_to_string(resp.into_body()).await, "b_foo");

        let resp = router.oneshot(request("GET", "/bar")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_to_string(resp.into_body()).await, "a_bar");
    }

    #[tokio::test]
    async fn remove_overriding_group_restores_original() {
        let dr = DynamicRouter::new();

        let group_a =
            ApiRouter::new().route("/foo", routing::get(|| async { "group_a".into_response() }));
        let group_b =
            ApiRouter::new().route("/foo", routing::get(|| async { "group_b".into_response() }));

        dr.add_routes(group_a).await;
        let handle_b = dr.add_routes(group_b).await;

        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/foo")).await.unwrap();
        assert_eq!(body_to_string(resp.into_body()).await, "group_b");

        dr.remove_routes(&handle_b).await;
        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/foo")).await.unwrap();
        assert_eq!(body_to_string(resp.into_body()).await, "group_a");
    }

    #[tokio::test]
    async fn replace_preserves_insertion_order() {
        let dr = DynamicRouter::new();

        let group_a =
            ApiRouter::new().route("/foo", routing::get(|| async { "a_v1".into_response() }));
        let group_b =
            ApiRouter::new().route("/foo", routing::get(|| async { "b_v1".into_response() }));

        let handle_a = dr.add_routes(group_a).await;
        dr.add_routes(group_b).await;

        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/foo")).await.unwrap();
        assert_eq!(body_to_string(resp.into_body()).await, "b_v1");

        let group_a_v2 =
            ApiRouter::new().route("/foo", routing::get(|| async { "a_v2".into_response() }));
        dr.replace_routes(&handle_a, group_a_v2).await.unwrap();

        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/foo")).await.unwrap();
        assert_eq!(body_to_string(resp.into_body()).await, "b_v1");
    }

    #[tokio::test]
    async fn openapi_reflects_override_latest_wins() {
        let dr = DynamicRouter::new();

        let group_a = ApiRouter::new().api_route(
            "/foo",
            routing::get_with(
                || async { "a".into_response() },
                |op| op.description("from group a"),
            ),
        );
        let group_b = ApiRouter::new().api_route(
            "/foo",
            routing::get_with(
                || async { "b".into_response() },
                |op| op.description("from group b"),
            ),
        );

        dr.add_routes(group_a).await;
        dr.add_routes(group_b).await;

        let api = openapi(&dr).await;
        assert_eq!(
            get_path_description(&api, "/foo").as_deref(),
            Some("from group b")
        );
    }

    #[tokio::test]
    async fn openapi_preserves_non_overridden_paths() {
        let dr = DynamicRouter::new();

        let group_a = ApiRouter::new()
            .api_route(
                "/foo",
                routing::get_with(
                    || async { "a_foo".into_response() },
                    |op| op.description("a foo"),
                ),
            )
            .api_route(
                "/bar",
                routing::get_with(
                    || async { "a_bar".into_response() },
                    |op| op.description("a bar"),
                ),
            );
        let group_b = ApiRouter::new().api_route(
            "/foo",
            routing::get_with(
                || async { "b_foo".into_response() },
                |op| op.description("b foo"),
            ),
        );

        dr.add_routes(group_a).await;
        dr.add_routes(group_b).await;

        let api = openapi(&dr).await;
        assert_eq!(get_path_description(&api, "/foo").as_deref(), Some("b foo"));
        assert_eq!(get_path_description(&api, "/bar").as_deref(), Some("a bar"));
    }

    // Two different types with the same name: the schema generator numbers them (`Item`,
    // `Item2`) if they are documented with the same generator.
    mod first {
        #[derive(serde::Serialize, schemars::JsonSchema)]
        pub(super) struct Item {
            pub(super) a: u8,
        }
    }
    mod second {
        #[derive(serde::Serialize, schemars::JsonSchema)]
        pub(super) struct Item {
            pub(super) b: String,
        }
    }

    fn first_item_route(path: &str) -> ApiRouter {
        ApiRouter::new().api_route(
            path,
            routing::get_with(
                || async { axum::Json(first::Item { a: 1 }) },
                |op| op.description("first"),
            ),
        )
    }

    fn second_item_route(path: &str) -> ApiRouter {
        ApiRouter::new().api_route(
            path,
            routing::get_with(
                || async {
                    axum::Json(second::Item {
                        b: "second".to_owned(),
                    })
                },
                |op| op.description("second"),
            ),
        )
    }

    /// Returns the schema a `$ref` of the response of `GET path` resolves to.
    fn response_schema<'d>(doc: &'d serde_json::Value, path: &str) -> &'d serde_json::Value {
        let reference = doc
            .get("paths")
            .and_then(|paths| paths.get(path))
            .and_then(|item| {
                item.pointer("/get/responses/200/content/application~1json/schema/$ref")
            })
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("no schema reference for {path}"));
        let name = reference.trim_start_matches("#/components/schemas/");
        doc.get("components")
            .and_then(|components| components.get("schemas"))
            .and_then(|schemas| schemas.get(name))
            .unwrap_or_else(|| panic!("{reference} of {path} does not resolve"))
    }

    /// Returns every schema reference of `doc` that has no schema.
    fn unresolved_schema_refs(doc: &serde_json::Value) -> Vec<String> {
        fn collect<'v>(value: &'v serde_json::Value, refs: &mut Vec<&'v str>) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, value) in map {
                        match (key.as_str(), value.as_str()) {
                            ("$ref", Some(reference)) => refs.push(reference),
                            _ => collect(value, refs),
                        }
                    }
                }
                serde_json::Value::Array(values) => {
                    for value in values {
                        collect(value, refs);
                    }
                }
                _ => {}
            }
        }
        let mut refs = Vec::new();
        collect(doc, &mut refs);
        let schemas = doc.pointer("/components/schemas");
        refs.into_iter()
            .filter(|reference| {
                reference
                    .strip_prefix("#/components/schemas/")
                    .is_none_or(|name| schemas.and_then(|s| s.get(name)).is_none())
            })
            .map(str::to_owned)
            .collect()
    }

    #[tokio::test]
    async fn finished_nested_docs_match_nest_api_service() {
        fn ecu_routes() -> ApiRouter {
            second_item_route("/data/{id}").api_route(
                "/",
                routing::get_with(|| async { "root" }, |op| op.description("root")),
            )
        }

        let expected = {
            let dr = DynamicRouter::new();
            dr.add_routes(
                first_item_route("/components")
                    .nest_api_service("/components/a", ecu_routes())
                    .nest_api_service("/components/b", ecu_routes()),
            )
            .await;
            serde_json::to_value(openapi(&dr).await).unwrap()
        };

        let dr = DynamicRouter::new();
        let mut docs = FinishedDocs::default();
        let router = docs.nest(
            first_item_route("/components"),
            "/components/a",
            ecu_routes(),
        );
        let router = docs.nest(router, "/components/b", ecu_routes());
        dr.add_routes(ApiRoutes::finish(router, docs)).await;

        let actual = serde_json::to_value(openapi(&dr).await).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(unresolved_schema_refs(&actual), Vec::<String>::new());
        assert!(
            response_schema(&actual, "/components")
                .pointer("/properties/a")
                .is_some()
        );
        for path in ["/components/a/data/{id}", "/components/b/data/{id}"] {
            assert!(
                response_schema(&actual, path)
                    .pointer("/properties/b")
                    .is_some(),
                "{path}"
            );
        }
        for (path, body) in [
            ("/components/a", "root"),
            ("/components/b/data/x", r#"{"b":"second"}"#),
        ] {
            let resp = dr
                .get_router()
                .await
                .oneshot(request("GET", path))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert_eq!(body_to_string(resp.into_body()).await, body, "{path}");
        }
    }

    #[tokio::test]
    async fn openapi_json_renames_conflicting_schemas_of_separate_groups() {
        let dr = DynamicRouter::new();
        // Each group is documented on its own, so both name their type `Item`.
        dr.add_routes(first_item_route("/first")).await;
        dr.add_routes(second_item_route("/second")).await;

        let doc: serde_json::Value =
            serde_json::from_slice(&dr.openapi_json(|api| api).await.unwrap()).unwrap();

        assert_eq!(unresolved_schema_refs(&doc), Vec::<String>::new());
        assert!(
            response_schema(&doc, "/first")
                .pointer("/properties/a")
                .is_some()
        );
        assert!(
            response_schema(&doc, "/second")
                .pointer("/properties/b")
                .is_some()
        );
        assert_eq!(
            doc.pointer("/components/schemas")
                .and_then(serde_json::Value::as_object)
                .map(serde_json::Map::len),
            Some(2)
        );
    }

    #[tokio::test]
    async fn openapi_json_applies_document_transform() {
        let dr = DynamicRouter::new();
        dr.add_routes(first_item_route("/first")).await;

        let doc: serde_json::Value = serde_json::from_slice(
            &dr.openapi_json(|api| api.title("CDA").version("1.0"))
                .await
                .unwrap(),
        )
        .unwrap();

        assert_eq!(
            doc.pointer("/info/title")
                .and_then(serde_json::Value::as_str),
            Some("CDA")
        );
        assert!(doc.pointer("/paths/~1first/get").is_some());
    }

    #[tokio::test]
    async fn openapi_applies_paths_filter() {
        let dr = DynamicRouter::new();

        let group = ApiRouter::new()
            .api_route(
                "/keep",
                routing::get_with(|| async { "keep".into_response() }, |op| op),
            )
            .api_route(
                "/hide",
                routing::get_with(|| async { "hide".into_response() }, |op| op),
            );
        let filter: OpenApiPathsFilter = Arc::new(|paths: Vec<String>| {
            Box::pin(async move {
                assert_eq!(paths, ["/keep", "/hide"]);
                HashSet::from(["/hide".to_owned()])
            })
        });
        dr.add_routes(ApiRoutes::from(group).with_openapi_paths_filter(filter))
            .await;

        let api = openapi(&dr).await;
        let paths = &api.paths.as_ref().unwrap().paths;
        assert!(paths.contains_key("/keep"));
        assert!(!paths.contains_key("/hide"));

        // The route itself stays registered, the filter only affects the documentation.
        let router = dr.get_router().await;
        let resp = router.oneshot(request("GET", "/hide")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// A path hidden by a later group is still served by that group, so the documentation
    /// of an earlier group for the same path must not show up instead.
    #[tokio::test]
    async fn openapi_paths_filter_hides_overridden_paths_of_earlier_groups() {
        let dr = DynamicRouter::new();
        let route = |description: &'static str| {
            ApiRouter::new().api_route(
                "/foo",
                routing::get_with(
                    || async { "foo".into_response() },
                    move |op| op.description(description),
                ),
            )
        };
        let filter: OpenApiPathsFilter =
            Arc::new(|paths: Vec<String>| Box::pin(async move { paths.into_iter().collect() }));

        dr.add_routes(route("earlier")).await;
        dr.add_routes(ApiRoutes::from(route("later")).with_openapi_paths_filter(filter))
            .await;

        let api = openapi(&dr).await;
        assert_eq!(get_path_description(&api, "/foo"), None);
    }

    #[tokio::test]
    async fn openapi_updates_after_remove() {
        let dr = DynamicRouter::new();

        let group_a = ApiRouter::new().api_route(
            "/foo",
            routing::get_with(
                || async { "a".into_response() },
                |op| op.description("from a"),
            ),
        );
        let group_b = ApiRouter::new().api_route(
            "/foo",
            routing::get_with(
                || async { "b".into_response() },
                |op| op.description("from b"),
            ),
        );

        dr.add_routes(group_a).await;
        let handle_b = dr.add_routes(group_b).await;

        let api = openapi(&dr).await;
        assert_eq!(
            get_path_description(&api, "/foo").as_deref(),
            Some("from b")
        );

        dr.remove_routes(&handle_b).await;
        let api = openapi(&dr).await;
        assert_eq!(
            get_path_description(&api, "/foo").as_deref(),
            Some("from a")
        );
    }
}

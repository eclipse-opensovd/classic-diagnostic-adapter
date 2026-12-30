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

//! CDA startup builder.
//!
//! [`Setup`] is the public entry-point for applications that need to customize how the CDA
//! boots. The default startup path uses [`Setup::new`] with the standard update plugin; a
//! custom path calls [`Setup::with_update_plugin`] to inject any [`RuntimeFilesUpdatePlugin`]
//! implementation, [`Setup::with_topology_plugin`] to replace the default topology plugin and
//! [`Setup::with_communication_plugin`] to replace the default
//! `init_mode`-aware communication plugin, before handing the `Setup` to one of the
//! `run_*` functions.
//! Lock-priority policies are selected with [`Setup::with_lock_priority_plugin`].
//! Routes that must stay reachable while a global HTTP protection is active are added with
//! [`Setup::with_always_accessible_routes`].
//!
//! [`RuntimeFilesUpdatePlugin`]: cda_interfaces::runtime_update_api::RuntimeFilesUpdatePlugin

use std::{sync::Arc, time::Duration};

use cda_comm_can::CanDiagGateway;
use cda_comm_doip::DoipDiagGateway;
use cda_core::EcuManager;
use cda_interfaces::{
    HashMap, ShutdownSignal,
    communication_control::{
        ActivationCause, CommunicationAccess, CommunicationInitMode, CommunicationLifecycle,
        CommunicationVariantDetection, DetectionPhase, DoipConnect, PostUpdateCommunicationMode,
        VariantDetectionMode, error::CommControlError,
    },
    component_slot::{ComponentSlot, ReplaceComponent},
    health::HealthProvider,
    http_protection::registry::{HttpProtectionRegistry, HttpRouteMatcher},
    lock_priority_api::LockPriorityPolicy,
};
use cda_plugin_communication_management::{
    lifecycle::{
        CommunicationRuntime,
        access::CommunicationAccessView,
        build_communication_runtime,
        disable::{CommunicationDisableView, DisableCommunication},
    },
    plugin::{
        CommunicationPlugin, CommunicationPluginBuilder, default::DefaultCommunicationPluginBuilder,
    },
};
use cda_plugin_security::{SecurityPlugin, SecurityPluginLoader};
use cda_plugin_topology::{
    DefaultTopologyPluginBuilder, TopologyPlugin, TopologyPluginBuilder, TopologySource,
};
use cda_plugin_vehicle_topology::{
    DefaultVehicleTopologyPluginBuilder, VehicleTopologyDeps, VehicleTopologyPluginBuilder,
};
use cda_storage::LocalStorage;
use cda_transport_router::DiagnosticTransportRouter;
use futures::future::BoxFuture;
use tokio::sync::RwLock;

use crate::{
    ApplicationState,
    config::configfile::Configuration,
    error::AppError,
    topology::UdsTopologySource,
    update::{UpdatePluginBuilder, add_runtime_update_routes},
    vehicle::{UdsManagerType, VehicleData},
};

// Type alias

/// Boxed async callback executed after the webserver starts but **before** vehicle data is
/// loaded. Receives the dynamic router so it can register early routes.
pub(crate) type PreLoadHook = Box<
    dyn FnOnce(cda_sovd::dynamic_router::DynamicRouter) -> BoxFuture<'static, Result<(), AppError>>
        + Send,
>;

/// Runtime context produced during CDA initialization and provided to update-plugin builders.
///
/// `gateway_replacer` and `uds_manager_replacer` are replace-only. An update plugin can
/// install a freshly built component, but has no read access, and therefore no operational
/// authority, over the live gateway or UDS manager.
pub struct CdaRuntime<SP: SecurityPlugin> {
    pub config: Arc<RwLock<Configuration>>,
    pub uds_manager_replacer: Arc<dyn ReplaceComponent<UdsManagerType<SP>>>,
    pub gateway_replacer: Arc<
        dyn ReplaceComponent<
            DiagnosticTransportRouter<DoipDiagGateway<EcuManager<SP>>, CanDiagGateway>,
        >,
    >,
    pub dynamic_router: cda_sovd::dynamic_router::DynamicRouter,
    pub vehicle_route_handle: cda_sovd::RouteHandle,
    pub lock_provider: Arc<cda_sovd::SovdLockStateProvider>,
    pub flash_files_path: String,
    pub flash_functional_class_default: String,
    pub components_config: cda_interfaces::datatypes::ComponentsConfig,
    pub health: Option<HashMap<String, Arc<dyn HealthProvider>>>,
    pub storage: Arc<LocalStorage>,
    pub mdd_decompress: bool,
    pub shutdown_signal: ShutdownSignal,
    /// Transport behavior to restore after a runtime database update completes.
    pub post_update_mode: PostUpdateCommunicationMode,
    /// Narrow handle used by update plugins to request activation without
    /// gaining the full [`CommunicationPlugin`](CommunicationPlugin) lifecycle authority.
    pub communication_access: Arc<dyn CommunicationAccess>,
    /// Connect-only handle the SOVD routes use to connect an ECU directly to an IP.
    /// `None` when `doip.direct_connect_enabled` is false or the build lacks
    /// the `doip-direct-connect` feature.
    pub doip_connect: Option<Arc<dyn DoipConnect>>,
    /// Narrow handle used by update plugins to take exclusive ownership of
    /// communication for the duration of a runtime file update.
    pub communication_disable: Arc<dyn DisableCommunication>,
    /// Shared registry of HTTP request restrictions installed by update plugins.
    pub http_protections: HttpProtectionRegistry,
    /// Retry hint surfaced on the HTTP `Retry-After` header while a runtime
    /// update holds communication exclusively.
    pub update_retry_after: Duration,
    /// ECU topology plugin: persistence, restore and discovery plan.
    pub topology: Arc<dyn TopologyPlugin>,
}

/// Bridges the `RwLock`-wrapped `UdsManager` to both communication-framework
/// hook traits. The `UdsManager` implements each half itself, so this only
/// forwards through the lock.
struct UdsCommunicationHooks<SP: SecurityPlugin> {
    uds_manager: ComponentSlot<UdsManagerType<SP>>,
}

#[async_trait::async_trait]
impl<SP: SecurityPlugin> CommunicationLifecycle for UdsCommunicationHooks<SP> {
    fn name(&self) -> &'static str {
        "variant-detection-listener"
    }

    async fn initialize(&self) -> Result<(), CommControlError> {
        self.uds_manager.read().await.initialize().await
    }

    async fn on_enabled(&self) {
        self.uds_manager.read().await.on_enabled().await;
    }

    async fn deinitialize(&self) {
        self.uds_manager.read().await.deinitialize().await;
    }
}

#[async_trait::async_trait]
impl<SP: SecurityPlugin> CommunicationVariantDetection for UdsCommunicationHooks<SP> {
    fn name(&self) -> &'static str {
        "variant-detection"
    }

    async fn detect(&self, phase: DetectionPhase) -> Result<(), CommControlError> {
        self.uds_manager.read().await.detect(phase).await
    }
}

/// Builder for customizing the CDA startup sequence.
///
/// Use [`Setup::new`] to start with the defaults and then chain optional
/// configuration methods:
///
/// ```rust,ignore
/// use opensovd_cda_lib::{
///     setup::Setup,
///     update::update_plugin_fn,
/// };
///
/// let setup = Setup::<MySecurityPlugin, MySecurityLoader>::new()
///     .with_preload(|router| async move {
///         // register additional routes before databases load
///         Ok(())
///     })
///     .with_update_plugin(update_plugin_fn(|infra| async move {
///         Ok(MyCustomUpdatePlugin::new(infra))
///     }))
///     .with_communication_plugin(MyCommunicationPluginBuilder)
///     .with_topology_plugin(MyTopologyPluginBuilder);
///
/// opensovd_cda_lib::run_with_ext_from_config(config, setup).await?;
/// ```
///
/// When no update plugin is configured (`UpdatePluginBuilder = ()`) the runtime-update routes
/// are **not** mounted. Pass a builder, typically via [`update_plugin_fn`] or by implementing
/// [`UpdatePluginBuilder`], to enable them.
///
/// [`update_plugin_fn`]: crate::update::update_plugin_fn
/// [`UpdatePluginBuilder`]: UpdatePluginBuilder
///
/// Type parameters:
/// - `SP`: security plugin
/// - `SL`: security plugin loader
/// - `UPB`: update plugin builder, defaults to `()`
/// - `CPB`: communication plugin builder, defaults to [`DefaultCommunicationPluginBuilder`]
/// - `TPB`: topology plugin builder, defaults to [`DefaultTopologyPluginBuilder`]
/// - `VTPB`: vehicle topology plugin builder, defaults to [`DefaultVehicleTopologyPluginBuilder`]
pub struct Setup<
    SP: SecurityPlugin,
    SL: SecurityPluginLoader,
    UPB = (),
    CPB = DefaultCommunicationPluginBuilder,
    TPB = DefaultTopologyPluginBuilder,
    VTPB = DefaultVehicleTopologyPluginBuilder,
> {
    pub(crate) _phantom: std::marker::PhantomData<(SP, SL)>,
    /// Optional callback run after the webserver starts but before vehicle data is loaded.
    pub(crate) pre_load: Option<PreLoadHook>,
    /// Optional update-plugin builder. When `None` (or `UPB = ()`) the runtime-update
    /// routes are not registered.
    pub(crate) build_update_plugin: Option<UPB>,
    pub(crate) build_communication_plugin: CPB,
    pub(crate) build_topology_plugin: TPB,
    /// Builds the vehicle topology (`networkreset`) plugin.
    pub(crate) build_vehicle_topology_plugin: VTPB,
    pub(crate) initialize_tracing: bool,
    pub(crate) shutdown_signal: Option<ShutdownSignal>,
    /// Lock-priority policy fixed for the lifetime of the lock store.
    pub(crate) lock_priority_policy: Arc<dyn LockPriorityPolicy>,
    /// Routes exempt from every global HTTP protection, see
    /// [`Setup::with_always_accessible_routes`].
    pub(crate) always_accessible_routes: Vec<HttpRouteMatcher>,
}

impl<SP: SecurityPlugin, SL: SecurityPluginLoader> Default for Setup<SP, SL> {
    fn default() -> Self {
        Self::new()
    }
}

impl<SP: SecurityPlugin, SL: SecurityPluginLoader> Setup<SP, SL> {
    /// Creates a new `Setup` with no preload hook or update plugin and no lock preemption.
    #[must_use]
    pub fn new() -> Self {
        Self {
            _phantom: std::marker::PhantomData,
            pre_load: None,
            build_update_plugin: None,
            build_communication_plugin: DefaultCommunicationPluginBuilder,
            build_topology_plugin: DefaultTopologyPluginBuilder,
            initialize_tracing: true,
            shutdown_signal: None,
            lock_priority_policy: Arc::new(cda_plugin_lock_priority::NoPreemptionPolicy),
            always_accessible_routes: Vec::new(),
            build_vehicle_topology_plugin: DefaultVehicleTopologyPluginBuilder,
        }
    }
}

impl<SP: SecurityPlugin, SL: SecurityPluginLoader, UPB, CPB, TPB, VTPB>
    Setup<SP, SL, UPB, CPB, TPB, VTPB>
{
    /// Uses the tracing subscriber already installed by the embedding process.
    #[must_use]
    pub fn with_existing_tracing(mut self) -> Self {
        self.initialize_tracing = false;
        self
    }

    /// Uses an externally managed shutdown signal instead of process signals.
    #[must_use]
    pub fn with_shutdown_signal(mut self, shutdown_signal: ShutdownSignal) -> Self {
        self.shutdown_signal = Some(shutdown_signal);
        self
    }

    /// Registers a preload hook.
    ///
    /// The hook is called after the webserver starts, health state and sd-notify are
    /// configured, but **before** vehicle data (MDD databases) are loaded.  Use it to
    /// mount additional routes that should be reachable during the (potentially slow)
    /// database load.
    ///
    /// The hook must return `Ok(())` to allow startup to continue; returning `Err` aborts
    /// the entire startup.
    #[must_use]
    pub fn with_preload<F, Fut>(mut self, f: F) -> Self
    where
        F: FnOnce(cda_sovd::dynamic_router::DynamicRouter) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), AppError>> + Send + 'static,
    {
        self.pre_load = Some(Box::new(|router| Box::pin(f(router))));
        self
    }

    /// Configures a custom runtime update plugin.
    ///
    /// `builder` will be called after vehicle data is loaded and routes are registered. It
    /// receives the complete [`CdaRuntime`] context so it can access the UDS manager, `DoIP`
    /// gateway, storage directory, lock provider, and every other piece of infrastructure it
    /// needs.
    ///
    /// The returned plugin is wrapped in [`ExclusiveRuntimePlugin`] (read/write mutual
    /// exclusion) and mounted on the standard runtime-update HTTP endpoints automatically.
    ///
    /// Use [`update_plugin_fn`] to wrap a plain async closure without implementing the trait
    /// manually:
    ///
    /// ```rust,ignore
    /// setup.with_update_plugin(update_plugin_fn(|infra| async move {
    ///     Ok(MyPlugin::new(infra))
    /// }))
    /// ```
    ///
    /// [`ExclusiveRuntimePlugin`]: cda_interfaces::runtime_update_api::ExclusiveRuntimePlugin
    /// [`update_plugin_fn`]: crate::update::update_plugin_fn
    pub fn with_update_plugin<UPB2: UpdatePluginBuilder<SP>>(
        self,
        builder: UPB2,
    ) -> Setup<SP, SL, UPB2, CPB, TPB, VTPB> {
        Setup {
            _phantom: self._phantom,
            pre_load: self.pre_load,
            build_update_plugin: Some(builder),
            build_communication_plugin: self.build_communication_plugin,
            build_topology_plugin: self.build_topology_plugin,
            initialize_tracing: self.initialize_tracing,
            shutdown_signal: self.shutdown_signal,
            lock_priority_policy: self.lock_priority_policy,
            always_accessible_routes: self.always_accessible_routes,
            build_vehicle_topology_plugin: self.build_vehicle_topology_plugin,
        }
    }

    /// Replaces the default vehicle topology (`networkreset`) plugin.
    ///
    /// The factory is invoked after the communication runtime, topology reset handle,
    /// and lock provider are ready. Use
    /// [`vehicle_topology_plugin_fn`](cda_plugin_vehicle_topology::vehicle_topology_plugin_fn)
    /// to wrap an async closure, or implement [`VehicleTopologyPluginBuilder`].
    pub fn with_vehicle_topology_plugin<VTPB2: VehicleTopologyPluginBuilder>(
        self,
        builder: VTPB2,
    ) -> Setup<SP, SL, UPB, CPB, TPB, VTPB2> {
        Setup {
            _phantom: self._phantom,
            pre_load: self.pre_load,
            build_update_plugin: self.build_update_plugin,
            build_communication_plugin: self.build_communication_plugin,
            build_topology_plugin: self.build_topology_plugin,
            initialize_tracing: self.initialize_tracing,
            shutdown_signal: self.shutdown_signal,
            lock_priority_policy: self.lock_priority_policy,
            always_accessible_routes: self.always_accessible_routes,
            build_vehicle_topology_plugin: builder,
        }
    }

    /// Replaces the default communication plugin factory.
    ///
    /// The factory is invoked after the passive transport and authoritative manager exist.
    pub fn with_communication_plugin<CPB2: CommunicationPluginBuilder>(
        self,
        plugin: CPB2,
    ) -> Setup<SP, SL, UPB, CPB2, TPB, VTPB> {
        Setup {
            _phantom: self._phantom,
            pre_load: self.pre_load,
            build_update_plugin: self.build_update_plugin,
            build_communication_plugin: plugin,
            build_topology_plugin: self.build_topology_plugin,
            initialize_tracing: self.initialize_tracing,
            shutdown_signal: self.shutdown_signal,
            lock_priority_policy: self.lock_priority_policy,
            always_accessible_routes: self.always_accessible_routes,
            build_vehicle_topology_plugin: self.build_vehicle_topology_plugin,
        }
    }

    /// Replaces the default topology plugin factory.
    ///
    /// The factory is invoked after the storage is ready and before the databases
    /// are loaded. It receives the topology configuration and the store ECU list
    /// persistence writes to.
    pub fn with_topology_plugin<TPB2: TopologyPluginBuilder>(
        self,
        plugin: TPB2,
    ) -> Setup<SP, SL, UPB, CPB, TPB2, VTPB> {
        Setup {
            _phantom: self._phantom,
            pre_load: self.pre_load,
            build_update_plugin: self.build_update_plugin,
            build_communication_plugin: self.build_communication_plugin,
            build_topology_plugin: plugin,
            initialize_tracing: self.initialize_tracing,
            shutdown_signal: self.shutdown_signal,
            lock_priority_policy: self.lock_priority_policy,
            always_accessible_routes: self.always_accessible_routes,
            build_vehicle_topology_plugin: self.build_vehicle_topology_plugin,
        }
    }

    /// Registers a lock-priority policy.
    ///
    /// Policy implementations receive revisioned
    /// [`LockPriorityEvaluation`](cda_interfaces::lock_priority_api::LockPriorityEvaluation)
    /// snapshots and return a
    /// [`LockPriorityDecision`](cda_interfaces::lock_priority_api::LockPriorityDecision). Policy
    /// calls are bounded by configured timeout and stale-state retries; returning `Preempt` also
    /// requires the request's `break_lock` flag.
    #[must_use]
    pub fn with_lock_priority_plugin(mut self, plugin: Arc<dyn LockPriorityPolicy>) -> Self {
        self.lock_priority_policy = plugin;
        self
    }

    /// Adds routes that stay reachable while any global HTTP protection is active.
    ///
    /// Global protections, such as the one a runtime update holds while it owns
    /// communication, deny every route except their built-in exemptions. Routes added here
    /// are exempt from all of them, so an embedding application can keep endpoints it
    /// registers itself (e.g. via [`Setup::with_preload`]) reachable, such as version or
    /// health routes. Protections limited to selected routes still deny their routes.
    ///
    /// Each route is a path prefix matched at segment boundaries, not an exact path (see
    /// [`HttpRouteMatcher`]): `/x-vendor/version` also exempts `/x-vendor/version/history`,
    /// but not `/x-vendor/version-info`.
    /// For routes under the SOVD API, the prefix must include the configured
    /// `sovd_api.base_path`.
    ///
    /// Repeated calls extend the list. The routes are validated when the CDA starts; an
    /// empty or relative prefix, or a route without methods, aborts the startup.
    ///
    /// ```rust,ignore
    /// use cda_interfaces::http_protection::registry::{HttpMethod, HttpRouteMatcher};
    ///
    /// let setup = Setup::<MySecurityPlugin, MySecurityLoader>::new()
    ///     .with_always_accessible_routes([HttpRouteMatcher::new(
    ///         "/sovd/v1/apps/sovd2uds/x-vendor/version",
    ///         vec![HttpMethod::GET],
    ///     )]);
    /// ```
    #[must_use]
    pub fn with_always_accessible_routes(
        mut self,
        routes: impl IntoIterator<Item = HttpRouteMatcher>,
    ) -> Self {
        self.always_accessible_routes.extend(routes);
        self
    }
}

/// Settings the communication runtime is built with.
struct CommunicationPolicy {
    init_mode: CommunicationInitMode,
    variant_detection: VariantDetectionMode,
    /// The retry hint of requests deferred while communication starts.
    retry_after: Duration,
    /// How long an exclusive disable waits for in-flight requests.
    disable_drain_timeout: Duration,
}

impl From<&Configuration> for CommunicationPolicy {
    fn from(config: &Configuration) -> Self {
        Self {
            init_mode: config.communication.init_mode,
            variant_detection: config.communication.variant_detection,
            retry_after: config.deferred_retry_after(),
            disable_drain_timeout: Duration::from_millis(
                config.communication.disable_drain_timeout_ms,
            ),
        }
    }
}

/// Installs the global HTTP protection guard, builds the authoritative communication plugin
/// runtime, and derives a narrow access view for UDS manager construction.
///
/// Diagnostic operations request activation directly (see
/// `CommunicationAccess::request_activate`), so `http_protections` is left to the
/// runtime-update plugin's own protection.
async fn build_communication_runtime_and_access<SP, CPB>(
    ws: &ApplicationState,
    gateway: ComponentSlot<
        DiagnosticTransportRouter<DoipDiagGateway<EcuManager<SP>>, CanDiagGateway>,
    >,
    communication_plugin: CPB,
    policy: CommunicationPolicy,
    http_protections: &HttpProtectionRegistry,
) -> Result<(CommunicationRuntime, Arc<dyn CommunicationAccess>), AppError>
where
    SP: SecurityPlugin,
    CPB: CommunicationPluginBuilder,
{
    cda_sovd::install_http_restriction_guard(
        &ws.dynamic_router,
        Arc::new(http_protections.clone()),
    )
    .await;

    let transport_control = gateway.transport_control();
    let communication_runtime = build_communication_runtime(
        communication_plugin,
        transport_control,
        policy.init_mode,
        policy.variant_detection,
        policy.disable_drain_timeout,
    )
    .await
    .map_err(|error| AppError::InitializationFailed(error.to_string()))?;

    let communication_access: Arc<dyn CommunicationAccess> =
        Arc::new(CommunicationAccessView::new(
            Arc::clone(&communication_runtime.plugin),
            policy.retry_after,
        ));

    Ok((communication_runtime, communication_access))
}

/// Registers the topology persistence hook after the UDS manager hooks, if ECU
/// list persistence is enabled (which requires `DoIP`).
async fn register_topology_persistence(
    communication_plugin: &Arc<dyn CommunicationPlugin>,
    source: Arc<dyn TopologySource>,
    topology: &dyn TopologyPlugin,
) -> Result<(), AppError> {
    let Some(persistence) = topology.create_lifecycle_hook(source) else {
        return Ok(());
    };
    communication_plugin
        .register_lifecycle_hook(persistence)
        .await
        .map_err(|error| AppError::InitializationFailed(error.to_string()))
}

/// Registers the UDS manager's two communication hooks through the authoritative
/// plugin.
///
/// Both halves come from one adapter but register separately. The listener runs
/// on every transport enable, while detection is the optional last stage that
/// `trigger_detection()` can run on its own.
async fn register_communication_hooks<SP>(
    plugin: &Arc<dyn CommunicationPlugin>,
    uds_manager: &ComponentSlot<UdsManagerType<SP>>,
) -> Result<(), AppError>
where
    SP: SecurityPlugin,
{
    let hooks = Arc::new(UdsCommunicationHooks {
        uds_manager: uds_manager.clone(),
    });
    plugin
        .register_lifecycle_hook(Arc::clone(&hooks) as Arc<dyn CommunicationLifecycle>)
        .await
        .map_err(|error| AppError::InitializationFailed(error.to_string()))?;
    plugin
        .register_variant_detection(hooks as Arc<dyn CommunicationVariantDetection>)
        .await
        .map_err(|error| AppError::InitializationFailed(error.to_string()))
}

/// `Always` and `WhenNotPersisted` initialize whole-vehicle communication eagerly at
/// startup (they differ only in how gateways are discovered) and propagate
/// failure according to existing application-start semantics. `OnDemand` and `Disabled`
/// leave it uninitialized, with HTTP/SOVD already served by the routes registered
/// beforehand. Under `OnDemand` an explicit `activate()` or a qualifying ECU request
/// initializes it. The default plugin offers no activation path under `Disabled`.
/// [[ dimpl~deferred-communication-startup, Deferred communication startup wiring, dimpl ]]
async fn activate_communication_per_init_mode(
    plugin: &Arc<dyn CommunicationPlugin>,
    init_mode: CommunicationInitMode,
) -> Result<(), AppError> {
    match init_mode {
        CommunicationInitMode::Always | CommunicationInitMode::WhenNotPersisted => plugin
            .activate(ActivationCause::Startup)
            .await
            .map(|_| ())
            .map_err(AppError::from),
        CommunicationInitMode::OnDemand | CommunicationInitMode::Disabled => Ok(()),
    }
}

/// Builds the caller-supplied update plugin, if any, and mounts its HTTP routes.
async fn setup_update_plugin<SP, SL, UPB>(
    ws: &ApplicationState,
    build_update_plugin: Option<UPB>,
    infra: CdaRuntime<SP>,
    lock_provider: Arc<cda_sovd::SovdLockStateProvider>,
    upload_body_limit_bytes: usize,
    update_retry_after: Duration,
) -> Result<(), AppError>
where
    SP: SecurityPlugin,
    SL: SecurityPluginLoader,
    UPB: UpdatePluginBuilder<SP>,
{
    let Some(builder) = build_update_plugin else {
        return Ok(());
    };

    let plugin = builder.build(infra).await?;
    add_runtime_update_routes::<SL, _>(
        &ws.dynamic_router,
        plugin,
        lock_provider,
        upload_body_limit_bytes,
        update_retry_after,
    )
    .await;

    Ok(())
}

/// The direct-connect view of `gateway`, if `doip.direct_connect_enabled` is set.
#[cfg(feature = "doip-direct-connect")]
fn doip_connect_view<
    G: cda_interfaces::communication_control::TransportControl + cda_interfaces::Shutdown,
>(
    enabled: bool,
    gateway: &ComponentSlot<G>,
) -> Option<Arc<dyn DoipConnect>> {
    enabled.then(|| gateway.doip_connect())
}

/// Without the `doip-direct-connect` feature there is no direct-connect view.
#[cfg(not(feature = "doip-direct-connect"))]
fn doip_connect_view<
    G: cda_interfaces::communication_control::TransportControl + cda_interfaces::Shutdown,
>(
    enabled: bool,
    _gateway: &ComponentSlot<G>,
) -> Option<Arc<dyn DoipConnect>> {
    if enabled {
        tracing::error!(
            "doip.direct_connect_enabled is set, but this build lacks the `doip-direct-connect` \
             feature; direct connect is unavailable"
        );
    }
    None
}

/// Builds the vehicle topology plugin (a vendor builder takes precedence) and
/// mounts its routes.
async fn add_topology_routes<SL: SecurityPluginLoader, B: VehicleTopologyPluginBuilder>(
    ws: &ApplicationState,
    deps: VehicleTopologyDeps,
    build: B,
    lock_provider: &Arc<cda_sovd::SovdLockStateProvider>,
    update_retry_after: Duration,
) -> Result<(), AppError> {
    let plugin = build
        .build(deps)
        .await
        .map_err(|error| AppError::InitializationFailed(error.to_string()))?;
    cda_sovd::add_vehicle_topology_routes::<SL>(
        &ws.dynamic_router,
        Arc::new(plugin),
        Arc::clone(lock_provider),
        update_retry_after,
    )
    .await;
    Ok(())
}

/// Registers all SOVD routes, the runtime-update plugin, `OpenAPI` routes, and the update guard.
///
/// This is called after vehicle data has been loaded. The `build_update_plugin` optional
/// builder is consumed here; when `None` the runtime-update endpoints are simply not mounted.
#[expect(
    clippy::too_many_arguments,
    reason = "Each argument is an independent startup dependency, a struct would only wrap them"
)]
pub(crate) async fn setup_runtime_routes<SP, SL, UPB, CPB, VTPB>(
    config: Configuration,
    vehicle_data: VehicleData<SP>,
    ws: &ApplicationState,
    build_update_plugin: Option<UPB>,
    communication_plugin: CPB,
    storage: Arc<LocalStorage>,
    http_protections: HttpProtectionRegistry,
    topology: Arc<dyn TopologyPlugin>,
    build_vehicle_topology_plugin: VTPB,
) -> Result<CommunicationRuntime, AppError>
where
    SP: SecurityPlugin,
    SL: SecurityPluginLoader,
    UPB: UpdatePluginBuilder<SP>,
    CPB: CommunicationPluginBuilder,
    VTPB: VehicleTopologyPluginBuilder,
{
    let flash_files_path = config.flash_files_path.clone();
    let flash_functional_class_default = config.flash_functional_class_default.clone();
    let components_config = config.components.clone();
    let mdd_decompress = config.flat_buf.mdd_decompress;

    let runtime_update_config = config.runtime_update_config.clone();
    let update_retry_after = Duration::from_secs(runtime_update_config.retry_after_seconds);
    let post_update_mode = config.communication.post_update_mode.clone();

    let lock_provider: Arc<cda_sovd::SovdLockStateProvider> = Arc::new(
        cda_sovd::SovdLockStateProvider::new(Arc::clone(&vehicle_data.locks)),
    );

    let shutdown_signal = cda_interfaces::shutdown_signal(ws.shutdown_signal.clone());
    let gateway = vehicle_data.diagnostic_gateway.clone();
    let doip_connect = doip_connect_view(config.doip.direct_connect_enabled, &gateway);

    let (communication_runtime, communication_access) = build_communication_runtime_and_access(
        ws,
        vehicle_data.diagnostic_gateway.clone(),
        communication_plugin,
        CommunicationPolicy::from(&config),
        &http_protections,
    )
    .await?;
    let plugin = Arc::clone(&communication_runtime.plugin);

    let components = crate::vehicle::finish_vehicle_components(
        vehicle_data.prepared,
        &config,
        Arc::clone(&lock_provider)
            as Arc<dyn cda_interfaces::request_authorization::RequestLockProvider>,
        Arc::clone(&communication_access),
    );
    let uds_manager = ComponentSlot::new(components.uds_manager);

    register_communication_hooks(&plugin, &uds_manager).await?;
    let topology_source: Arc<dyn TopologySource> = Arc::new(UdsTopologySource {
        uds_manager: uds_manager.clone(),
    });
    register_topology_persistence(&plugin, Arc::clone(&topology_source), topology.as_ref()).await?;

    let communication_disable: Arc<dyn DisableCommunication> =
        Arc::new(CommunicationDisableView::new(Arc::clone(&plugin)));

    // Routes are published only after the plugin, initializers, and narrow views are ready.
    let vehicle_route_handle = cda_sovd::add_vehicle_routes::<_, SL>(
        &ws.dynamic_router,
        cda_sovd::VehicleConfig {
            api_config: config.sovd_api.clone(),
            flash_files_path: config.flash_files_path.clone(),
            flash_functional_class_default: config.flash_functional_class_default.clone(),
            functional_group_config: config.functional_description.clone(),
            components_config: config.components.clone(),
        },
        cda_sovd::VehicleResources {
            ecu_uds: uds_manager.read().await.clone(),
            locks: Arc::clone(&vehicle_data.locks),
            communication_access: Arc::clone(&communication_access),
            doip_connect: doip_connect.clone(),
        },
    )
    .await?;

    activate_communication_per_init_mode(&plugin, config.communication.init_mode).await?;

    // Mounted after activation: a network reset holding the disable lease would otherwise
    // make the startup activation fail with DisableLeaseHeld and abort the CDA.
    let topology_plugin_deps = VehicleTopologyDeps {
        network_structure_path: config
            .sovd_api
            .path(cda_interfaces::topology::NETWORK_STRUCTURE_PATH),
        network_reset: topology.reset_handle(topology_source),
        communication_disable: Arc::clone(&communication_disable),
        clear_resumes_transport: matches!(
            config.communication.init_mode,
            CommunicationInitMode::Always | CommunicationInitMode::WhenNotPersisted
        ),
        http_protections: http_protections.clone(),
        rediscovery_timeout: config.network_reset_rediscovery_timeout(),
    };
    add_topology_routes::<SL, _>(
        ws,
        topology_plugin_deps,
        build_vehicle_topology_plugin,
        &lock_provider,
        update_retry_after,
    )
    .await?;

    let infra = CdaRuntime {
        config: Arc::new(RwLock::new(config)),
        dynamic_router: ws.dynamic_router.clone(),
        vehicle_route_handle,
        flash_files_path,
        flash_functional_class_default,
        components_config,
        lock_provider: Arc::clone(&lock_provider),
        shutdown_signal,
        post_update_mode,
        communication_access,
        doip_connect,
        communication_disable,
        http_protections,
        update_retry_after,
        uds_manager_replacer: uds_manager.replacer(),
        gateway_replacer: gateway.replacer(),
        health: vehicle_data.health_providers,
        storage,
        mdd_decompress,
        topology,
    };

    setup_update_plugin::<SP, SL, _>(
        ws,
        build_update_plugin,
        infra,
        lock_provider,
        runtime_update_config.upload_body_limit_bytes,
        update_retry_after,
    )
    .await?;

    Ok(communication_runtime)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use cda_interfaces::{
        communication_control::{
            CommControlError, CommunicationState, TransportControl, TransportState,
        },
        http_protection::registry::HttpMethod,
        runtime_update_api::{
            BulkDataCreatedList, BulkDataList, ExecutionMode, RuntimeFilesQuery,
            RuntimeFilesUpdatePlugin, RuntimeUpdateError, UpdateExecution,
        },
    };
    use cda_plugin_communication_management::{
        lifecycle::build_communication_runtime, plugin::default::DefaultCommunicationPluginBuilder,
    };
    use cda_plugin_security::{DefaultSecurityPlugin, DefaultSecurityPluginData};

    use super::*;
    use crate::update::{UpdatePluginFn, update_plugin_fn};

    // Minimal no-op plugin for type-checking.
    struct NoOpPlugin;

    #[async_trait::async_trait]
    impl RuntimeFilesUpdatePlugin for NoOpPlugin {
        async fn list_current(
            &self,
            _q: &RuntimeFilesQuery,
        ) -> Result<BulkDataList, RuntimeUpdateError> {
            Ok(BulkDataList::default())
        }

        async fn list_nextupdate(
            &self,
            _q: &RuntimeFilesQuery,
        ) -> Result<BulkDataList, RuntimeUpdateError> {
            Ok(BulkDataList::default())
        }

        async fn list_backup(
            &self,
            _q: &RuntimeFilesQuery,
        ) -> Result<BulkDataList, RuntimeUpdateError> {
            Ok(BulkDataList::default())
        }

        async fn upload(
            &self,
            _files: Vec<cda_interfaces::runtime_update_api::UploadFile>,
        ) -> Result<BulkDataCreatedList, RuntimeUpdateError> {
            Ok(BulkDataCreatedList::default())
        }

        async fn delete_nextupdate(&self) -> Result<Vec<String>, RuntimeUpdateError> {
            Ok(vec![])
        }

        async fn delete_nextupdate_by_id(&self, _id: &str) -> Result<(), RuntimeUpdateError> {
            Ok(())
        }

        async fn delete_backup(&self) -> Result<Vec<String>, RuntimeUpdateError> {
            Ok(vec![])
        }

        async fn start_execution(
            &self,
            _mode: ExecutionMode,
        ) -> Result<String, RuntimeUpdateError> {
            Ok(String::new())
        }

        async fn list_executions(&self) -> Vec<UpdateExecution> {
            vec![]
        }

        async fn get_execution_status(&self, _id: &str) -> Option<UpdateExecution> {
            None
        }
    }

    type TestSetup = Setup<DefaultSecurityPluginData, DefaultSecurityPlugin>;

    struct NoopTransport;

    #[async_trait]
    impl TransportControl for NoopTransport {
        async fn enable(&self) -> Result<(), CommControlError> {
            Ok(())
        }

        async fn disable(&self) -> Result<(), CommControlError> {
            Ok(())
        }

        async fn state(&self) -> TransportState {
            TransportState::Disabled
        }
    }

    /// [[ test~deferred-startup-policy, Startup activates communication only in Always mode, test ]]
    #[tokio::test]
    async fn startup_activation_follows_init_mode() {
        for (mode, expected) in [
            (CommunicationInitMode::Always, CommunicationState::Enabled),
            (
                CommunicationInitMode::WhenNotPersisted,
                CommunicationState::Enabled,
            ),
            (
                CommunicationInitMode::OnDemand,
                CommunicationState::Disabled,
            ),
            (
                CommunicationInitMode::Disabled,
                CommunicationState::Disabled,
            ),
        ] {
            let runtime = build_communication_runtime(
                DefaultCommunicationPluginBuilder,
                Arc::new(NoopTransport),
                mode,
                VariantDetectionMode::Always,
                Duration::ZERO,
            )
            .await
            .unwrap();

            activate_communication_per_init_mode(&runtime.plugin, mode)
                .await
                .unwrap();
            assert_eq!(runtime.plugin.state(), expected, "{mode:?}");
            runtime.plugin.shutdown().await;
        }
    }

    #[test]
    fn documented_public_api_type_checks() {
        let _: Option<CdaRuntime<DefaultSecurityPluginData>> = None;
    }

    #[test]
    fn new_has_no_preload_or_update_plugin() {
        let s = TestSetup::new();
        assert!(
            s.pre_load.is_none(),
            "fresh Setup must have no preload hook"
        );
        assert!(
            s.build_update_plugin.is_none(),
            "fresh Setup must have no update plugin"
        );
    }

    #[test]
    fn with_preload_stores_hook() {
        let s = TestSetup::new().with_preload(|_router| async { Ok(()) });
        assert!(
            s.pre_load.is_some(),
            "with_preload must store the provided hook"
        );
    }

    #[test]
    fn with_update_plugin_stores_builder() {
        // Use `update_plugin_fn` as a convenient closure adapter.
        let builder: UpdatePluginFn<_> =
            update_plugin_fn(|_infra: CdaRuntime<DefaultSecurityPluginData>| async {
                Ok(NoOpPlugin)
            });

        let s: Setup<DefaultSecurityPluginData, DefaultSecurityPlugin, _> =
            TestSetup::new().with_update_plugin(builder);

        assert!(
            s.build_update_plugin.is_some(),
            "with_update_plugin must store the provided builder"
        );
    }

    #[test]
    fn vehicle_topology_builder_survives_plugin_chaining() {
        use cda_plugin_vehicle_topology::{
            DefaultVehicleTopologyPlugin, vehicle_topology_plugin_fn,
        };

        fn assert_builder<B: VehicleTopologyPluginBuilder>(_: B) {}

        let builder = vehicle_topology_plugin_fn(|deps| async move {
            Ok::<_, std::convert::Infallible>(DefaultVehicleTopologyPlugin::new(deps))
        });
        let update = update_plugin_fn(|_infra: CdaRuntime<DefaultSecurityPluginData>| async {
            Ok(NoOpPlugin)
        });
        let setup = TestSetup::new()
            .with_vehicle_topology_plugin(builder)
            .with_update_plugin(update)
            .with_communication_plugin(DefaultCommunicationPluginBuilder)
            .with_topology_plugin(DefaultTopologyPluginBuilder)
            .with_preload(|_| async { Ok(()) });

        assert_builder(setup.build_vehicle_topology_plugin);
        assert!(setup.build_update_plugin.is_some());
        assert!(setup.pre_load.is_some());
    }

    #[test]
    fn chaining_preload_then_plugin_retains_both() {
        let builder: UpdatePluginFn<_> =
            update_plugin_fn(|_infra: CdaRuntime<DefaultSecurityPluginData>| async {
                Ok(NoOpPlugin)
            });

        let s = TestSetup::new()
            .with_preload(|_| async { Ok(()) })
            .with_update_plugin(builder);

        assert!(s.pre_load.is_some(), "preload hook must survive chaining");
        assert!(
            s.build_update_plugin.is_some(),
            "plugin builder must be stored after chaining"
        );
    }

    #[test]
    fn chaining_plugin_then_preload_retains_both() {
        let builder: UpdatePluginFn<_> =
            update_plugin_fn(|_infra: CdaRuntime<DefaultSecurityPluginData>| async {
                Ok(NoOpPlugin)
            });

        let s = TestSetup::new()
            .with_update_plugin(builder)
            .with_preload(|_| async { Ok(()) });

        assert!(s.pre_load.is_some(), "preload hook must survive chaining");
        assert!(
            s.build_update_plugin.is_some(),
            "plugin builder must survive chaining"
        );
    }

    #[test]
    fn always_accessible_routes_accumulate_and_survive_chaining() {
        let builder: UpdatePluginFn<_> =
            update_plugin_fn(|_infra: CdaRuntime<DefaultSecurityPluginData>| async {
                Ok(NoOpPlugin)
            });
        let version =
            HttpRouteMatcher::new("/sovd/v1/apps/sovd2uds/data/version", vec![HttpMethod::GET]);
        let health = HttpRouteMatcher::new("/health/vendor", vec![HttpMethod::GET]);

        let s = TestSetup::new()
            .with_always_accessible_routes([version.clone()])
            .with_update_plugin(builder)
            .with_communication_plugin(DefaultCommunicationPluginBuilder)
            .with_always_accessible_routes([health.clone()]);

        assert_eq!(s.always_accessible_routes, vec![version, health]);
    }
}

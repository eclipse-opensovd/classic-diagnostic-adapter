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

// The `run_with_ext` async state machine grows with every enabled transport;
// with `--all-features` its layout computation overflows rustc's default
// query depth (128) on stable 1.97. Default limit otherwise.
#![recursion_limit = "256"]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use backon::Retryable;
use cda_interfaces::{
    config::ConfigSanity, dlt_ctx, http_protection::registry::HttpProtectionRegistry,
    storage_api::StorageError,
};
use cda_plugin_communication_management::plugin::CommunicationPluginBuilder;
use cda_plugin_security::{
    DefaultSecurityPlugin, DefaultSecurityPluginData, SecurityPlugin, SecurityPluginLoader,
};
use cda_plugin_topology::TopologyPluginBuilder;
use cda_plugin_vehicle_topology::VehicleTopologyPluginBuilder;
use cda_storage::LocalStorage;
use cda_tracing::{OtelGuard, TracingSetupError, TracingWorkerGuard};
use clap::{Parser, Subcommand};
use tracing_subscriber::layer::SubscriberExt;

use crate::{
    config::{configfile::Configuration, generate::generate_config_cmd},
    setup::PreLoadHook,
    update::{UpdatePluginBuilder, create_default_update_plugin, update_plugin_fn},
};

pub mod cda_factory;
pub mod config;
pub mod error;
pub mod mdd;
pub mod setup;
pub mod topology;
pub mod update;
pub mod vehicle;

pub use error::AppError;
pub use setup::Setup;

// Valgrind and other profiling tools intercept the system allocator, whereas mimalloc
// manages allocations internally. Keep mimalloc in normal non-QNX builds but omit it
// from profiling builds so allocation call stacks remain visible.
#[cfg(not(any(heap_profiling, target_os = "nto", target_os = "qnx")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// QNX deliberately uses the system allocator instead of mimalloc.
#[cfg(all(not(heap_profiling), any(target_os = "nto", target_os = "qnx")))]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

/// Environment variable to override the purge delay of mimalloc in milliseconds.
#[cfg(not(any(heap_profiling, target_os = "nto", target_os = "qnx")))]
const MIMALLOC_PURGE_DELAY_ENV: &str = "MIMALLOC_PURGE_DELAY";

/// Configures mimalloc to return unused memory to the OS immediately.
///
/// mimalloc only executes delayed purges when the owning thread calls into the
/// allocator again. Idle tokio worker threads therefore keep freed memory (e.g. from
/// startup or from serving `openapi.json`) resident indefinitely. Purging immediately
/// cuts the resident memory after startup roughly in half.
/// Can be overridden with the `MIMALLOC_PURGE_DELAY` environment variable.
fn configure_allocator() {
    #[cfg(not(any(heap_profiling, target_os = "nto", target_os = "qnx")))]
    if std::env::var_os(MIMALLOC_PURGE_DELAY_ENV).is_none() {
        mimalloc::options::option_set(mimalloc::options::MiOption::PurgeDelay, 0);
    }
}

const DOIP_HEALTH_COMPONENT_KEY: &str = "doip";

#[cfg(feature = "health")]
const MAIN_HEALTH_COMPONENT_KEY: &str = "main";

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Generate a reference TOML configuration file with all fields commented out
    GenerateConfig {
        /// Output file path (defaults to opensovd-cda.toml). Use "-" for stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// Command line representation of [`cda_comm_doip::config::DiscoveryMode`].
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoipDiscoveryArg {
    /// No VIR, no VAMs and no reconnect of persisted gateways, ECUs are
    /// connected directly.
    Disabled,
    /// No VIR, VAMs as `vam_handling_mode` allows, persisted gateways are
    /// reconnected by unicast without a VIR fallback.
    VamOnly,
    /// Broadcast a VIR, VAMs as `vam_handling_mode` allows, VIR fallback
    /// for persisted gateways.
    Full,
}

impl From<DoipDiscoveryArg> for cda_comm_doip::config::DiscoveryMode {
    fn from(value: DoipDiscoveryArg) -> Self {
        match value {
            DoipDiscoveryArg::Disabled => Self::Disabled,
            DoipDiscoveryArg::VamOnly => Self::VamOnly,
            DoipDiscoveryArg::Full => Self::Full,
        }
    }
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct AppArgs {
    #[arg(short, long, env = "CDA_CONFIG_FILE")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,

    /// Directory with diagnostic databases to load, if none have
    /// been loaded into storage before via the Update plugin.
    #[arg(short = 'd', long)]
    pub databases_dir: Option<String>,

    #[arg(short, long)]
    pub tester_address: Option<String>,

    #[arg(long)]
    pub tester_subnet: Option<String>,

    #[arg(long)]
    pub gateway_port: Option<u16>,

    /// How `DoIP` gateways are discovered: `disabled` (no VIR, no VAMs, no
    /// reconnect of persisted gateways; connect ECUs directly), `vam-only` (no
    /// VIR; VAMs as `vam_handling_mode` allows; persisted gateways reconnected by
    /// unicast without a VIR fallback) or `full`.
    #[arg(long, value_enum)]
    pub doip_discovery: Option<DoipDiscoveryArg>,

    /// Protocol name used for com-param lookups
    /// in the diagnostic database (matched case-insensitively).
    /// Examples: `UDS_Ethernet_DoIP`, `UDS_Ethernet_DoIP_DOBT`
    #[arg(long)]
    pub protocol_name: Option<String>,

    #[arg(long)]
    pub listen_address: Option<String>,

    #[arg(long)]
    pub listen_port: Option<u16>,

    /// Path to a Unix domain socket to bind the server to. Takes priority over
    /// `listen_address`/`listen_port` when set.
    #[arg(long)]
    pub unix_socket: Option<String>,

    #[arg(short, long)]
    pub flash_files_path: Option<String>,

    #[arg(long)]
    pub file_logging: Option<bool>,

    #[arg(long)]
    pub log_file_dir: Option<String>,

    #[arg(long)]
    pub log_file_name: Option<String>,

    #[arg(long)]
    pub exit_no_database_loaded: Option<bool>,

    #[arg(long)]
    pub fallback_to_base_variant: Option<bool>,

    /// Set to true, to rewrite mdd files without compression, which
    /// reduces memory usage due to mmap significantly.
    // Could use Action::SetFalse here, as the default is false but then we would have
    // two different ways to set booleans (with and without `true`)
    #[arg(long)]
    pub mdd_decompress: Option<bool>,
}

impl AppArgs {
    #[tracing::instrument(skip(self, config),
        fields(
            dlt_context = dlt_ctx!("MAIN"),
        )
    )]
    pub fn update_config(self, config: &mut Configuration) {
        if let Some(databases_dir) = self.databases_dir {
            config.database.dir = databases_dir;
        }
        if let Some(exit_no_database_loaded) = self.exit_no_database_loaded {
            config.database.exit_no_database_loaded = exit_no_database_loaded;
        }
        if let Some(fallback_to_base_variant) = self.fallback_to_base_variant {
            config.database.fallback_to_base_variant = fallback_to_base_variant;
        }
        if let Some(flash_files_path) = self.flash_files_path {
            config.flash_files_path = flash_files_path;
        }
        if let Some(tester_address) = self.tester_address {
            config.doip.tester_address = tester_address;
        }
        if let Some(tester_subnet) = self.tester_subnet {
            config.doip.tester_subnet = tester_subnet;
        }
        if let Some(gateway_port) = self.gateway_port {
            config.doip.gateway_port = gateway_port;
        }
        if let Some(doip_discovery) = self.doip_discovery {
            config.doip.discovery = doip_discovery.into();
        }
        if let Some(protocol_name) = self.protocol_name {
            config.doip.protocol_name = protocol_name;
        }
        if self.listen_address.is_some() || self.listen_port.is_some() || self.unix_socket.is_some()
        {
            use crate::config::configfile::ServerTransport;

            config.server.transport = if let Some(unix_socket) = self.unix_socket {
                // `--unix-socket` takes priority over `--listen-address`/`--listen-port`,
                // matching the config file's documented priority.
                ServerTransport::UnixSocket {
                    unix_socket,
                    address: crate::config::configfile::default_server_address(),
                    port: crate::config::configfile::default_server_port(),
                }
            } else {
                let mut address = config.server.transport.address().to_owned();
                let mut port = config.server.transport.port();
                if let Some(listen_address) = self.listen_address {
                    address = listen_address;
                }
                if let Some(listen_port) = self.listen_port {
                    port = listen_port;
                }
                ServerTransport::Tcp {
                    address,
                    port,
                    unix_socket: None,
                }
            };
        }

        if let Some(file_logging) = self.file_logging {
            config.logging.log_file_config.enabled = file_logging;
        }
        if let Some(log_file_dir) = self.log_file_dir {
            config.logging.log_file_config.path = log_file_dir;
        }
        if let Some(log_file_name) = self.log_file_name {
            config.logging.log_file_config.name = log_file_name;
        }
        if let Some(mdd_decompress) = self.mdd_decompress {
            config.flat_buf.mdd_decompress = mdd_decompress;
        }
    }
}

/// Parse CLI arguments and start the CDA with the default startup flow.
///
/// # Errors
/// Returns [`AppError`] if configuration loading, validation, or startup fails.
pub async fn run_from_cli() -> Result<(), AppError> {
    // Box is needed because it's a large future with a size of 16392 bytes
    Box::pin(run(AppArgs::parse())).await
}

#[tracing::instrument(
    skip(args, setup),
    fields(
        dlt_context = dlt_ctx!("MAIN"),
    )
)]
/// Run the CDA from parsed CLI arguments with a custom [`Setup`].
///
/// This is the primary setup-aware entry point. Pass a [`Setup`] created with
/// [`Setup::new`] and optionally configured with
/// [`Setup::with_preload`] / [`Setup::with_update_plugin`].
///
/// # Errors
/// Returns [`AppError`] if configuration loading, validation, or startup fails.
pub async fn run_with_ext<SP, SL, UPB, CPB, TPB, VTPB>(
    args: AppArgs,
    setup: Setup<SP, SL, UPB, CPB, TPB, VTPB>,
) -> Result<(), AppError>
where
    SP: SecurityPlugin,
    SL: SecurityPluginLoader,
    UPB: UpdatePluginBuilder<SP>,
    CPB: CommunicationPluginBuilder,
    TPB: TopologyPluginBuilder,
    VTPB: VehicleTopologyPluginBuilder,
{
    if let Some(Command::GenerateConfig { output }) = args.command.as_ref() {
        // Exiting after generating config is on purpose.
        return generate_config_cmd(output.as_ref());
    }

    configure_allocator();

    let config_file = match &args.config {
        Some(config_file) => {
            if config_file.exists() {
                config_file
            } else {
                // ignore `config-optional` feature here, because it's specifically for when no config was specified
                return Err(AppError::ConfigurationError {
                    message: format!(
                        "Specified configuration file {} does not exist",
                        config_file.display()
                    ),
                    source: None,
                });
            }
        }
        None => Path::new("opensovd-cda.toml"),
    };

    let (mut config, disk_loaded) = config::load_config_with_fallback(config_file);
    if !disk_loaded {
        config::require_config_source()?;
    }

    // Command line arguments always take precedence over file configuration.
    args.update_config(&mut config);

    config.validate_sanity().map_err(AppError::from)?;

    run_with_ext_from_config(config, setup).await
}

/// Waits until a stage during startup is done or shutdown is requested.
/// This makes sure we can cancel the startup.
async fn await_startup_stage<T>(
    stage: impl Future<Output = Result<T, AppError>>,
    shutdown_signal: cda_interfaces::ShutdownSignal,
) -> Result<Option<T>, AppError> {
    tokio::select! {
        result = stage => result.map(Some),
        () = shutdown_signal => Ok(None),
    }
}

/// Start the CDA runtime from a prepared configuration with a custom [`Setup`].
///
/// This is the setup-aware version of [`run_with_config`]. Supply a [`Setup`] to
/// configure a custom update plugin and/or a preload hook:
///
/// ```rust,ignore
/// use opensovd_cda_lib::{Setup, run_with_ext_from_config, update::update_plugin_fn};
/// use opensovd_cda_lib::config::configfile::Configuration;
///
/// let config: Configuration = // ... load or construct ...
/// # todo!();
///
/// run_with_ext_from_config::<MySecurityPlugin, MySecurityLoader, _, _, _, _>(
///     config,
///     Setup::new().with_update_plugin(update_plugin_fn(|infra| async move {
///         Ok(MyPlugin::new(infra))
///     })),
/// ).await?;
/// ```
///
/// # Errors
/// Returns [`AppError`] if tracing setup, webserver startup, data loading, or route setup fails.
pub async fn run_with_ext_from_config<SP, SL, UPB, CPB, TPB, VTPB>(
    config: Configuration,
    setup: Setup<SP, SL, UPB, CPB, TPB, VTPB>,
) -> Result<(), AppError>
where
    SP: SecurityPlugin,
    SL: SecurityPluginLoader,
    UPB: UpdatePluginBuilder<SP>,
    CPB: CommunicationPluginBuilder,
    TPB: TopologyPluginBuilder,
    VTPB: VehicleTopologyPluginBuilder,
{
    let tracing_guards = if setup.initialize_tracing {
        setup_tracing(&config)?
    } else {
        TracingGuards {
            _file: None,
            _otel: None,
        }
    };
    tracing::info!(
        version = cda_version(),
        opensovd_cda_version = env!("CARGO_PKG_VERSION"),
        "Starting CDA"
    );
    // Emitted here rather than in `validate_sanity`, which runs before tracing is set up.
    config
        .database
        .naming_convention
        .warn_on_non_standard_categories();

    // Validated before anything starts, so invalid routes do not fail after the database load.
    let http_protections =
        HttpProtectionRegistry::with_always_accessible_routes(setup.always_accessible_routes)?;

    let webserver_state = init_webserver(
        &config,
        setup.pre_load,
        tracing_guards,
        setup.shutdown_signal,
    )
    .await?;

    tracing::debug!("Webserver is running. Loading SOVD routes...");

    // After the webserver, so health is served while waiting for the storage.
    // Before loading, so nothing reads from storage that is not recovered yet.
    let Some(storage) = await_startup_stage(
        initialize_storage(&config),
        webserver_state.shutdown_signal.clone(),
    )
    .await?
    else {
        tracing::info!("Shutdown requested while waiting for storage, exiting cleanly");
        return Ok(());
    };

    let topology =
        topology::build_topology_plugin(setup.build_topology_plugin, &config, Arc::clone(&storage))
            .await?;

    let Some(vehicle_data) = await_startup_stage(
        vehicle::load_vehicle_data::<SP>(
            &config,
            webserver_state.health_state.as_ref(),
            &storage,
            setup.lock_priority_policy,
            topology.as_ref(),
        ),
        webserver_state.shutdown_signal.clone(),
    )
    .await?
    else {
        tracing::info!("Shutdown requested during database load, exiting cleanly");
        return Ok(());
    };

    if vehicle_data.databases.is_empty() && config.database.exit_no_database_loaded {
        return Err(AppError::ResourceError(
            "No database loaded, exiting as configured".to_string(),
        ));
    }

    // Retained for the full server lifetime, so its event dispatcher keeps
    // running until explicit shutdown.
    let Some(communication_runtime) = await_startup_stage(
        setup::setup_runtime_routes::<SP, SL, UPB, CPB, VTPB>(
            config,
            vehicle_data,
            &webserver_state,
            setup.build_update_plugin,
            setup.build_communication_plugin,
            storage,
            http_protections,
            Arc::clone(&topology),
            setup.build_vehicle_topology_plugin,
        ),
        webserver_state.shutdown_signal.clone(),
    )
    .await?
    else {
        tracing::info!("Shutdown requested during runtime setup, exiting cleanly");
        return Ok(());
    };

    tracing::info!("CDA fully initialized and ready to serve requests");
    if let Some(provider) = &webserver_state.main_health_provider {
        provider.update_status(cda_health::Status::Up).await;
    }

    // signal readiness only once loading has finished, so a `Type=notify` unit
    // doesn't consider the CDA started while it is still loading databases.
    #[cfg(feature = "systemd-notify")]
    cda_extra::notify_ready();

    // Wait for shutdown signal
    webserver_state.shutdown_signal.clone().await;
    tracing::info!("Shutting down...");
    // Before communication shuts down, which cancels pending topology writes.
    cda_interfaces::Shutdown::shutdown(topology.as_ref()).await;
    cda_interfaces::Shutdown::shutdown(&*communication_runtime.plugin).await;
    webserver_state.join().await
}

/// Run the CDA from parsed CLI arguments.
///
/// Uses the default security, lock-priority, and runtime update plugins.
/// To customize startup behavior, use [`run_with_ext`] instead.
///
/// # Errors
/// Returns [`AppError`] if configuration loading, validation, or startup fails.
pub async fn run(args: AppArgs) -> Result<(), AppError> {
    Box::pin(run_with_ext::<
        DefaultSecurityPluginData,
        DefaultSecurityPlugin,
        _,
        _,
        _,
        _,
    >(
        args,
        Setup::new().with_update_plugin(update_plugin_fn(|infra| async move {
            create_default_update_plugin::<DefaultSecurityPluginData, DefaultSecurityPlugin>(infra)
                .await
        })),
    ))
    .await
}

/// Start the CDA runtime from a prepared configuration.
///
/// Uses the default security, lock-priority, and runtime update plugins.
/// To customize startup behavior, use [`run_with_ext_from_config`] instead.
///
/// # Errors
/// Returns [`AppError`] if tracing setup, webserver startup, data loading, or route setup fails.
pub async fn run_with_config(config: Configuration) -> Result<(), AppError> {
    Box::pin(run_with_ext_from_config::<
        DefaultSecurityPluginData,
        DefaultSecurityPlugin,
        _,
        _,
        _,
        _,
    >(
        config,
        Setup::new().with_update_plugin(update_plugin_fn(
            |infra: setup::CdaRuntime<DefaultSecurityPluginData>| async move {
                create_default_update_plugin::<DefaultSecurityPluginData, DefaultSecurityPlugin>(
                    infra,
                )
                .await
            },
        )),
    ))
    .await
}

async fn init_webserver(
    config: &Configuration,
    pre_load: Option<PreLoadHook>,
    tracing_guards: TracingGuards,
    shutdown_signal: Option<cda_interfaces::ShutdownSignal>,
) -> Result<ApplicationState, AppError> {
    // Vendor overrides are registered via `linkme` distributed slices, whose
    // final contents are only known after linking; this checks that at most
    // one override is linked in per overridable function before any of them
    // are used. Every crate that defines vendor-overridable functions must
    // be listed here.
    if let Err(errors) = cda_core::validate_vendor_overrides() {
        return Err(AppError::InitializationFailed(format!(
            "Vendor override configuration error(s): {}",
            errors.join("; ")
        )));
    }

    let webserver_config = match config.server.transport.clone() {
        crate::config::configfile::ServerTransport::Tcp { address, port, .. } => {
            cda_sovd::WebServerConfig::Tcp {
                host: address,
                port,
            }
        }
        crate::config::configfile::ServerTransport::UnixSocket { unix_socket, .. } => {
            cda_sovd::WebServerConfig::UnixSocket { path: unix_socket }
        }
    };

    let clonable_shutdown_signal = shutdown_signal
        .unwrap_or_else(|| cda_interfaces::shutdown_signal(crate::shutdown_signal()));

    let trusted_proxies = config
        .server
        .trusted_proxies
        .as_deref()
        .map(cda_sovd::trusted_proxies::TrustedProxies::parse)
        .transpose()
        .map_err(|e| AppError::InitializationFailed(format!("server.trusted_proxies: {e}")))?;

    let (dynamic_router, webserver_task) = cda_sovd::launch_webserver_with_api_config(
        webserver_config.clone(),
        config.server.binary_encoding,
        &config.sovd_api,
        trusted_proxies,
        clonable_shutdown_signal.clone(),
    )
    .await?;

    let mut webserver_state = ApplicationState {
        _tracing_guards: tracing_guards,
        dynamic_router,
        webserver_task: Some(webserver_task),
        shutdown_signal: clonable_shutdown_signal,
        health_state: None,
        main_health_provider: None,
    };

    #[cfg(feature = "health")]
    let (health_state, main_health_provider) = if config.health.enabled {
        let health_state = cda_health::add_health_routes(
            &webserver_state.dynamic_router,
            cda_version().to_owned(),
        )
        .await;
        let main_health_provider = Arc::new(cda_health::StatusHealthProvider::new(
            cda_health::Status::Starting,
        ));
        let registration = health_state
            .register_provider(
                MAIN_HEALTH_COMPONENT_KEY,
                Arc::clone(&main_health_provider) as Arc<dyn cda_health::HealthProvider>,
            )
            .await
            .map_err(|e| AppError::InitializationFailed(e.to_string()));
        registration?;
        (Some(health_state), Some(main_health_provider))
    } else {
        (None, None)
    };

    #[cfg(not(feature = "health"))]
    let (health_state, main_health_provider): (
        Option<cda_health::HealthState>,
        Option<Arc<cda_health::StatusHealthProvider>>,
    ) = (None, None);

    webserver_state.health_state = health_state;
    webserver_state.main_health_provider = main_health_provider;

    #[cfg(feature = "systemd-notify")]
    let _sd_notify_task = cda_extra::create_sd_notify_task(
        webserver_state.health_state.clone(),
        webserver_state.shutdown_signal.clone(),
    );

    register_version_endpoints(&webserver_state.dynamic_router, &config.sovd_api).await;
    cda_sovd::add_openapi_routes(&webserver_state.dynamic_router).await;

    if let Some(hook) = pre_load {
        hook(webserver_state.dynamic_router.clone()).await?;
    }

    Ok(webserver_state)
}

async fn register_version_endpoints(
    dynamic_router: &cda_sovd::dynamic_router::DynamicRouter,
    api_config: &cda_sovd::api_config::SovdApiConfig,
) {
    // [[ dimpl~sovd-api-version-endpoint, Register Version Endpoint ]]
    let versions = cda_sovd::VersionRegistrar::new(
        "Eclipse OpenSOVD Classic Diagnostic Adapter",
        cda_version(),
        env!("GIT_COMMIT_HASH"),
        env!("BUILD_DATE"),
    );
    versions
        .register_version_info(dynamic_router, api_config)
        .await;
    versions
        .register_data(
            dynamic_router,
            &api_config.path("/apps/sovd2uds/data/version"),
        )
        .await;
    versions
        .register_data(dynamic_router, &api_config.path("/data/version"))
        .await;
}

/// Collected webserver state produced by [`init_webserver`].
///
/// Passed to [`setup::setup_runtime_routes`] and [`run_with_ext_from_config`] so that
/// the shutdown signal and health provider are accessible after the webserver is started.
///
/// Dropping this value aborts the webserver task, so all error paths are covered
/// automatically without any explicit cleanup calls.
pub(crate) struct ApplicationState {
    _tracing_guards: TracingGuards,
    pub dynamic_router: cda_sovd::dynamic_router::DynamicRouter,
    webserver_task: Option<tokio::task::JoinHandle<()>>,
    pub shutdown_signal: cda_interfaces::ShutdownSignal,
    health_state: Option<cda_health::HealthState>,
    main_health_provider: Option<Arc<cda_health::StatusHealthProvider>>,
}

impl Drop for ApplicationState {
    fn drop(&mut self) {
        if let Some(task) = self.webserver_task.take() {
            task.abort();
        }
    }
}

impl ApplicationState {
    /// Waits for the normally signaled webserver task to finish.
    async fn join(mut self) -> Result<(), AppError> {
        if let Some(task) = self.webserver_task.take() {
            task.await
                .map_err(|e| AppError::RuntimeError(format!("Webserver task join error: {e}")))?;
        }
        Ok(())
    }
}

/// # Panics
/// Panics if the OS signal handlers cannot be installed.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

pub struct TracingGuards {
    _file: Option<TracingWorkerGuard>,
    _otel: Option<OtelGuard>,
}

/// # Errors
/// Returns [`TracingSetupError`] if subscriber or exporter initialization fails.
pub fn setup_tracing(config: &Configuration) -> Result<TracingGuards, TracingSetupError> {
    cda_interfaces::util::tracing::set_log_sensitive_data(config.logging.log_sensitive_data);
    let tracing = cda_tracing::new();
    let mut layers = vec![];
    layers.push(cda_tracing::new_term_subscriber(&config.logging)?);
    #[cfg(feature = "tokio-tracing")]
    layers.push(cda_tracing::new_tokio_tracing(
        &config.logging.tokio_tracing,
    )?);
    let otel_guard = if config.logging.otel.enabled {
        println!(
            "Starting OpenTelemetry tracing with {}",
            config.logging.otel.endpoint
        );
        let (guard, metrics_layer, otel_layer) =
            cda_tracing::new_otel_subscriber(&config.logging.otel, "opensovd-cda", cda_version())?;
        layers.push(metrics_layer);
        layers.push(otel_layer);
        Some(guard)
    } else {
        None
    };

    let file_guard = if config.logging.log_file_config.enabled {
        let (guard, file_layer) =
            cda_tracing::new_file_subscriber(&config.logging.log_file_config)?;
        layers.push(file_layer);
        Some(guard)
    } else {
        None
    };

    #[cfg(feature = "dlt-tracing")]
    if config.logging.dlt_tracing.enabled {
        layers.push(cda_tracing::new_dlt_tracing(&config.logging.dlt_tracing)?);
    }

    cda_tracing::init_tracing(tracing.with(layers))?;
    Ok(TracingGuards {
        _file: file_guard,
        _otel: otel_guard,
    })
}

/// Opens the storage, retrying while its directory does not exist yet, e.g.
/// because the storage is not mounted yet.
///
/// Opening recovers an interrupted transaction, so that must not happen before
/// the storage is there: there would be nothing to recover, and the storage
/// would later be used in an indeterminate state.
///
/// # Errors
/// Returns [`AppError::InitializationFailed`] if the storage directory does not
/// appear within the retry budget, or opening fails otherwise, e.g. because
/// recovery fails.
async fn initialize_storage(config: &Configuration) -> Result<Arc<LocalStorage>, AppError> {
    let storage_dir = &config.runtime_update_config.storage_dir;
    let delay = Duration::from_millis(config.runtime_update_config.storage_dir_load_retry_delay_ms);
    let attempts = config.runtime_update_config.storage_dir_load_retry_attempts;

    let storage = (async || LocalStorage::new(storage_dir))
        .retry(
            backon::ConstantBuilder::new()
                .with_delay(delay)
                .with_max_times(attempts),
        )
        .when(|error| {
            matches!(error, StorageError::Io(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .notify(|error, delay: Duration| {
            tracing::warn!(
                storage_dir = %storage_dir,
                error = %error,
                "Storage not available, retrying in {delay:?}"
            );
        })
        .await
        .map_err(|e| {
            AppError::InitializationFailed(format!(
                "Failed to open storage {storage_dir}: {e}"
            ))
        })?;

    Ok(Arc::new(storage))
}

/// Returns the CDA version string, which is either
/// the value of the `CDA_VERSION` environment variable (if set)
/// or the Cargo package version.
#[must_use]
pub fn cda_version() -> &'static str {
    option_env!("CDA_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod cli_args_tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn doip_discovery_flag_updates_config() {
        use cda_comm_doip::config::DiscoveryMode;

        for (arg, expected) in [
            ("disabled", DiscoveryMode::Disabled),
            ("vam-only", DiscoveryMode::VamOnly),
            ("full", DiscoveryMode::Full),
        ] {
            let args = AppArgs::parse_from(["cda", "--doip-discovery", arg]);
            let mut config = crate::config::configfile::Configuration::default();
            args.update_config(&mut config);
            assert_eq!(config.doip.discovery, expected);
        }
    }

    #[test]
    fn without_doip_discovery_flag_config_is_untouched() {
        let args = AppArgs::parse_from(["cda"]);
        let mut config = crate::config::configfile::Configuration::default();
        config.doip.discovery = cda_comm_doip::config::DiscoveryMode::VamOnly;
        args.update_config(&mut config);
        assert_eq!(
            config.doip.discovery,
            cda_comm_doip::config::DiscoveryMode::VamOnly
        );
    }

    #[test]
    fn unix_socket_flag_updates_server_config() {
        let args = AppArgs::parse_from(["cda", "--unix-socket", "/run/cda.sock"]);
        let mut config = crate::config::configfile::Configuration::default();
        args.update_config(&mut config);

        assert!(matches!(
            config.server.transport,
            crate::config::configfile::ServerTransport::UnixSocket { ref unix_socket, .. }
                if unix_socket == "/run/cda.sock"
        ));
    }

    #[test]
    fn without_unix_socket_flag_server_config_unix_socket_stays_none() {
        let args = AppArgs::parse_from(["cda"]);
        let mut config = crate::config::configfile::Configuration::default();
        args.update_config(&mut config);

        assert!(matches!(
            config.server.transport,
            crate::config::configfile::ServerTransport::Tcp {
                unix_socket: None,
                ..
            }
        ));
    }
}

#[cfg(test)]
mod webserver_lifecycle_tests {
    use super::*;

    #[tokio::test]
    async fn startup_stage_is_cancelled_when_shutdown_arrives() {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let shutdown_signal = cda_interfaces::shutdown_signal(async move {
            let _ = shutdown_rx.await;
        });
        shutdown_tx.send(()).unwrap();

        let result = await_startup_stage(
            std::future::pending::<Result<(), AppError>>(),
            shutdown_signal,
        )
        .await
        .unwrap();

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn startup_stage_completes_before_shutdown() {
        let result = await_startup_stage(
            std::future::ready(Ok(42)),
            cda_interfaces::shutdown_signal(std::future::pending()),
        )
        .await
        .unwrap();

        assert_eq!(result, Some(42));
    }

    #[tokio::test]
    async fn drop_aborts_webserver_task() {
        let task = tokio::spawn(std::future::pending::<()>());
        let abort_handle = task.abort_handle();

        let state = ApplicationState {
            _tracing_guards: TracingGuards {
                _file: None,
                _otel: None,
            },
            dynamic_router: cda_sovd::dynamic_router::DynamicRouter::new(),
            webserver_task: Some(task),
            shutdown_signal: cda_interfaces::shutdown_signal(std::future::pending()),
            health_state: None,
            main_health_provider: None,
        };

        drop(state);

        // abort() is asynchronous; yield to let the cancellation propagate.
        tokio::task::yield_now().await;
        assert!(abort_handle.is_finished());
    }

    #[tokio::test]
    async fn vehicle_topology_builder_failure_aborts_startup() {
        use cda_plugin_vehicle_topology::{
            DefaultVehicleTopologyPlugin, vehicle_topology_plugin_fn,
        };

        let database_dir = tempfile::tempdir().expect("Create empty database directory");
        let storage_dir = tempfile::tempdir().expect("Create empty storage directory");
        let mut config = Configuration::default();
        config.server.transport = crate::config::configfile::ServerTransport::Tcp {
            address: "127.0.0.1".to_owned(),
            port: 0,
            unix_socket: None,
        };
        config.doip.tester_address = "127.0.0.1".to_owned();
        config.database.dir = database_dir.path().to_string_lossy().into_owned();
        config.database.exit_no_database_loaded = false;
        config.runtime_update_config.storage_dir =
            storage_dir.path().to_string_lossy().into_owned();

        let setup = Setup::<DefaultSecurityPluginData, DefaultSecurityPlugin>::new()
            .with_existing_tracing()
            .with_shutdown_signal(cda_interfaces::shutdown_signal(std::future::pending()))
            .with_update_plugin(update_plugin_fn(
                |infra: setup::CdaRuntime<DefaultSecurityPluginData>| async move {
                    create_default_update_plugin::<
                            DefaultSecurityPluginData,
                            DefaultSecurityPlugin,
                        >(infra)
                        .await
                },
            ))
            .with_vehicle_topology_plugin(vehicle_topology_plugin_fn(|_deps| async {
                Err::<DefaultVehicleTopologyPlugin, _>("vehicle topology construction failed")
            }));

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(run_with_ext_from_config(config, setup)),
        )
        .await
        .expect("Startup should finish");
        assert!(matches!(
            result,
            Err(AppError::InitializationFailed(message))
                if message == "vehicle topology construction failed"
        ));
    }

    #[tokio::test]
    async fn cda_stays_running_when_no_database_loaded_and_exit_flag_is_false() {
        fn available_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .expect("Bind temporary port")
                .local_addr()
                .expect("Read temporary port")
                .port()
        }

        let database_dir = tempfile::tempdir().expect("Create empty database directory");
        let storage_dir = tempfile::tempdir().expect("Create empty storage directory");
        let mut config = Configuration::default();
        config.server.transport = crate::config::configfile::ServerTransport::Tcp {
            address: "0.0.0.0".to_owned(),
            port: available_port(),
            unix_socket: None,
        };
        config.doip.tester_address = "127.0.0.1".to_owned();
        config.doip.gateway_port = available_port();
        config.database.dir = database_dir.path().to_string_lossy().into_owned();
        config.database.exit_no_database_loaded = false;
        config.runtime_update_config.storage_dir =
            storage_dir.path().to_string_lossy().into_owned();

        let task = tokio::spawn(run_with_ext_from_config(
            config,
            Setup::<DefaultSecurityPluginData, DefaultSecurityPlugin>::new()
                .with_existing_tracing()
                .with_update_plugin(update_plugin_fn(
                    |infra: setup::CdaRuntime<DefaultSecurityPluginData>| async move {
                        create_default_update_plugin::<
                            DefaultSecurityPluginData,
                            DefaultSecurityPlugin,
                        >(infra)
                        .await
                    },
                )),
        ));

        cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(250)).await;
        assert!(
            !task.is_finished(),
            "CDA exited without any loaded database"
        );

        task.abort();
        task.await.expect_err("CDA task must be cancelled");
    }
}

#[cfg(test)]
mod storage_init_tests {
    use super::*;

    fn config_for(storage_dir: &Path, attempts: usize) -> Configuration {
        let mut config = Configuration::default();
        config.runtime_update_config.storage_dir = storage_dir.to_string_lossy().into_owned();
        config.runtime_update_config.storage_dir_load_retry_attempts = attempts;
        config.runtime_update_config.storage_dir_load_retry_delay_ms = 10;
        config
    }

    #[tokio::test]
    async fn recovers_storage_that_appears_after_startup() {
        let mount_point = tempfile::tempdir().unwrap();
        let storage_dir = mount_point.path().join("cda");
        let config = config_for(&storage_dir, 100);

        // Mounted late, carrying leftovers of an interrupted transaction.
        let mount = {
            let storage_dir = storage_dir.clone();
            tokio::spawn(async move {
                cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(50)).await;
                let staging = storage_dir.join("journal").join("staging");
                std::fs::create_dir_all(&staging).unwrap();
                std::fs::write(staging.join("orphan.tmp"), b"partial").unwrap();
            })
        };

        let storage = initialize_storage(&config).await;
        mount.await.unwrap();

        assert!(storage.is_ok());
        assert!(
            !storage_dir.join("journal/staging/orphan.tmp").exists(),
            "recovery must run on the storage once it is present"
        );
    }

    #[tokio::test]
    async fn storage_that_never_appears_fails_startup() {
        let mount_point = tempfile::tempdir().unwrap();
        let config = config_for(&mount_point.path().join("cda"), 2);

        let storage = initialize_storage(&config).await;

        assert!(matches!(storage, Err(AppError::InitializationFailed(_))));
    }
}

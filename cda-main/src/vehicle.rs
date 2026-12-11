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

//! Construction of the live vehicle: databases, transports, gateway, UDS manager.
//!
//! The construction surface names concrete transport and manager types, so its
//! signatures reflect the configured transport stack.

use std::{path::PathBuf, sync::Arc, time::Duration};

use cda_comm_can::{CanDiagGateway, config::CanConfig};
use cda_comm_doip::{DoipDiagGateway, config::DoipConfig};
use cda_comm_uds::{UdsManager, VehicleEcuData, state_coordinator::EcuStateCoordinator};
use cda_core::EcuManager;
use cda_interfaces::{
    EcuRuntimeState, HashMap, HashMapExtensions, Reloadable, TransportType,
    VariantDetectionReceiver, VariantDetectionSender, communication_control::CommunicationAccess,
    component_slot::ComponentSlot, dlt_ctx, ecu_data::EcuData, health::HealthProvider,
    lock_priority_api::LockPriorityPolicy, request_authorization::RequestLockProvider,
    topology::TopologyState,
};
use cda_plugin_security::SecurityPlugin;
use cda_plugin_topology::TopologyPlugin;
use cda_sovd::Locks;
use cda_storage::LocalStorage;
use cda_transport_router::DiagnosticTransportRouter;
use tokio::sync::{RwLock, mpsc};

use crate::{
    AppError, DOIP_HEALTH_COMPONENT_KEY,
    config::configfile::Configuration,
    mdd::{self, load_databases, resolve_mdd_paths},
    topology::EcuDatabases,
};

pub type DatabaseMap<S> = HashMap<String, RwLock<EcuManager<S>>>;

/// `DoIP` gateway over the database-derived state the UDS layer shares.
pub type DoipGateway<S> = DoipDiagGateway<EcuManager<S>, EcuStateCoordinator>;

/// Read access to the database-derived state shared by the UDS manager and the transports.
pub type EcuDataReader<S> = Reloadable<VehicleEcuData<EcuManager<S>>>;

pub type UdsManagerType<S> =
    UdsManager<DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>, EcuManager<S>>;

pub struct VehicleData<S: SecurityPlugin> {
    pub diagnostic_gateway:
        ComponentSlot<DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>>,
    pub locks: Arc<Locks>,
    pub(crate) prepared: PreparedVehicleComponents<S>,
    /// Number of ECU databases loaded, including the functional-description one.
    pub database_count: usize,
    pub health_providers: Option<HashMap<String, Arc<dyn HealthProvider>>>,
}

pub struct VehicleComponents<S: SecurityPlugin> {
    pub uds_manager: UdsManagerType<S>,
    pub diagnostic_gateway: DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>,
}

pub(crate) struct PreparedVehicleComponents<S: SecurityPlugin> {
    database_count: usize,
    ecu_data: EcuDataReader<S>,
    diagnostic_gateway: DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>,
    variant_detection_rx: VariantDetectionReceiver,
}

/// The transport sections of the configuration, bundled for
/// [`create_diagnostic_gateway`] so its signature stays within clippy's
/// argument budget as transports are added.
pub struct TransportConfigs<'a> {
    pub doip: &'a DoipConfig,
    /// `None` disables the CAN transport (no `[can]` section).
    pub can: Option<&'a CanConfig>,
}

/// Loads vehicle data including MDD databases and vehicle components.
///
/// # Errors
/// Returns [`AppError`] if MDD path resolution, database loading, or component creation fails.
pub async fn load_vehicle_data<S: SecurityPlugin>(
    config: &Configuration,
    health: Option<&cda_health::HealthState>,
    storage: &LocalStorage,
    lock_priority_policy: Arc<dyn LockPriorityPolicy>,
    topology: &dyn TopologyPlugin,
) -> Result<VehicleData<S>, AppError> {
    let mdd_paths: Vec<PathBuf> = {
        let paths = resolve_mdd_paths(storage, &config.database.dir).await;
        if paths.is_empty() && config.database.exit_no_database_loaded {
            return Err(AppError::InitializationFailed(
                "No MDD files found".to_string(),
            ));
        }
        paths
    };

    let health_providers = if let Some(health_state) = health {
        let doip = Arc::new(cda_health::StatusHealthProvider::new(
            cda_health::Status::Starting,
        ));
        let database = Arc::new(cda_health::StatusHealthProvider::new(
            cda_health::Status::Starting,
        ));
        health_state
            .register_provider(
                DOIP_HEALTH_COMPONENT_KEY,
                Arc::clone(&doip) as Arc<dyn cda_health::HealthProvider>,
            )
            .await
            .map_err(|e| AppError::InitializationFailed(e.to_string()))?;
        health_state
            .register_provider(
                mdd::DB_HEALTH_COMPONENT_KEY,
                Arc::clone(&database) as Arc<dyn cda_health::HealthProvider>,
            )
            .await
            .map_err(|e| AppError::InitializationFailed(e.to_string()))?;
        let mut providers: HashMap<String, Arc<dyn HealthProvider>> = HashMap::default();
        providers.insert(
            DOIP_HEALTH_COMPONENT_KEY.to_owned(),
            doip as Arc<dyn HealthProvider>,
        );
        providers.insert(
            mdd::DB_HEALTH_COMPONENT_KEY.to_owned(),
            database as Arc<dyn HealthProvider>,
        );
        Some(providers)
    } else {
        None
    };

    let prepared = prepare_vehicle_components::<S>(
        config,
        &mdd_paths,
        health_providers.as_ref(),
        &topology.state(),
    )
    .await?;
    topology
        .restore_persisted_topology(&EcuDatabases(prepared.ecu_data.read().await.ecus()))
        .await;

    // Gateway constructors are passive. The selected plugin is built before
    // consumers receive narrow views over the communication framework.
    let gateway = ComponentSlot::new(prepared.diagnostic_gateway.clone());
    Ok(VehicleData {
        diagnostic_gateway: gateway,
        // Empty on purpose: the real topology arrives via `Locks::update_entries`
        // when vehicle routes are published.
        locks: Arc::new(Locks::new_with_config_and_policy(
            config.locks.clone(),
            lock_priority_policy,
        )),
        database_count: prepared.database_count,
        health_providers,
        prepared,
    })
}

#[tracing::instrument(skip_all, fields(dlt_context = dlt_ctx!("MAIN")))]
pub fn create_uds_manager<S: SecurityPlugin>(
    gateway: DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>,
    ecu_data: EcuDataReader<S>,
    variant_detection_receiver: VariantDetectionReceiver,
    request_lock_provider: Arc<dyn RequestLockProvider>,
    communication_access: Arc<dyn CommunicationAccess>,
    communication_retry_after: Duration,
) -> UdsManagerType<S> {
    UdsManager::new(
        Arc::new(gateway),
        ecu_data,
        variant_detection_receiver,
        request_lock_provider,
        communication_access,
        communication_retry_after,
    )
}

/// Recreates vehicle components (databases, `DoIP` gateway, UDS manager) for a
/// runtime database reload.
///
/// Unlike [`load_vehicle_data`], this refreshes the topology reconnect search
/// for gateways added by the new databases. It must only be used for a reload
/// after startup, not after [`TopologyPlugin::restore_persisted_topology`].
///
/// # Errors
/// Returns [`AppError`] if database loading or diagnostic gateway creation fails.
#[allow(
    clippy::implicit_hasher,
    reason = "Type alias doesn't allow specifying hasher"
)]
pub(crate) async fn reload_vehicle_components<S: SecurityPlugin>(
    config: &Configuration,
    mdd_paths: &[PathBuf],
    health_providers: Option<&HashMap<String, Arc<dyn HealthProvider>>>,
    request_lock_provider: Arc<dyn RequestLockProvider>,
    communication_access: Arc<dyn CommunicationAccess>,
    topology: &dyn TopologyPlugin,
) -> Result<VehicleComponents<S>, AppError> {
    let prepared =
        prepare_vehicle_components(config, mdd_paths, health_providers, &topology.state()).await?;
    // Gateways added by the new databases are not persisted yet: search them.
    topology
        .refresh_reconnect_search(&EcuDatabases(prepared.ecu_data.read().await.ecus()))
        .await;
    Ok(finish_vehicle_components(
        prepared,
        config,
        request_lock_provider,
        communication_access,
    ))
}

async fn prepare_vehicle_components<S: SecurityPlugin>(
    config: &Configuration,
    mdd_paths: &[PathBuf],
    health_providers: Option<&HashMap<String, Arc<dyn HealthProvider>>>,
    topology_runtime: &Arc<TopologyState>,
) -> Result<PreparedVehicleComponents<S>, AppError> {
    let db_provider: Option<&Arc<dyn HealthProvider>> =
        health_providers.and_then(|h| h.get(mdd::DB_HEALTH_COMPONENT_KEY));
    let doip_provider: Option<&Arc<dyn HealthProvider>> =
        health_providers.and_then(|h| h.get(DOIP_HEALTH_COMPONENT_KEY));

    let databases = load_databases::<S>(config, mdd_paths, db_provider).await?;
    let database_count = databases.len();

    let (variant_detection_tx, variant_detection_rx) = mpsc::channel(50);
    let variant_detection_tx = VariantDetectionSender::new(variant_detection_tx);
    let variant_detection_rx = VariantDetectionReceiver::new(variant_detection_rx);

    let runtime_states = build_runtime_states(&databases).await;
    let state_coordinator = EcuStateCoordinator::new(runtime_states);
    // Readers keep the data alive, so the owner is not retained: nothing replaces
    // it yet.
    let (ecu_data, _reloader) = cda_comm_uds::prepare_ecu_data(EcuData::new(
        databases,
        &config.functional_description,
        config.faults.clone(),
        Arc::new(state_coordinator),
    ));

    let diagnostic_gateway = create_diagnostic_gateway(
        ecu_data.clone(),
        TransportConfigs {
            doip: &config.doip,
            can: config.can.as_ref(),
        },
        variant_detection_tx,
        doip_provider,
        Arc::clone(topology_runtime),
    )
    .await?;

    Ok(PreparedVehicleComponents {
        database_count,
        ecu_data,
        diagnostic_gateway,
        variant_detection_rx,
    })
}

async fn build_runtime_states<S: SecurityPlugin>(
    databases: &DatabaseMap<S>,
) -> HashMap<String, EcuRuntimeState> {
    let mut states = HashMap::new();
    for (ecu_name, ecu_lock) in databases {
        states.insert(ecu_name.clone(), ecu_lock.read().await.runtime_state());
    }
    states
}

// The UDS manager, and the SOVD routes `setup::setup_runtime_routes` builds
// from it, are constructed eagerly regardless of `init_mode`, pointed at a
// gateway that stays network-inert until an authorized
// `activate()`/`trigger_detection()` binds its DoIP socket (see
// `init_doip_gateway`).
pub(crate) fn finish_vehicle_components<S: SecurityPlugin>(
    prepared: PreparedVehicleComponents<S>,
    config: &Configuration,
    request_lock_provider: Arc<dyn RequestLockProvider>,
    communication_access: Arc<dyn CommunicationAccess>,
) -> VehicleComponents<S> {
    let uds_manager = create_uds_manager(
        prepared.diagnostic_gateway.clone(),
        prepared.ecu_data,
        prepared.variant_detection_rx,
        request_lock_provider,
        communication_access,
        config.deferred_retry_after(),
    );
    VehicleComponents {
        uds_manager,
        diagnostic_gateway: prepared.diagnostic_gateway,
    }
}

#[tracing::instrument(
    skip(ecu_data, transports, variant_detection, doip_health_provider, topology_state),
    fields(dlt_context = dlt_ctx!("MAIN"))
)]
/// # Errors
/// Returns [`AppError`] if the initialization of any configured transport
/// fails. Transport init failure is always fatal: a CDA that starts without
/// one of its configured transports cannot be told apart from a healthy one,
/// and a supervisor restart is what actually recovers transient causes.
pub async fn create_diagnostic_gateway<S: SecurityPlugin>(
    ecu_data: EcuDataReader<S>,
    transports: TransportConfigs<'_>,
    variant_detection: VariantDetectionSender,
    doip_health_provider: Option<&Arc<dyn HealthProvider>>,
    topology_state: Arc<TopologyState>,
) -> Result<DiagnosticTransportRouter<DoipGateway<S>, CanDiagGateway>, AppError> {
    let TransportConfigs {
        doip: doip_config,
        can: can_config,
    } = transports;
    // Transport owners remain stable while routing bindings are updated in place.
    let transport_overrides: HashMap<String, TransportType> = can_config
        .map(|c| {
            c.transport_overrides
                .iter()
                .map(|o| (o.ecu_name.to_lowercase(), o.transport))
                .collect()
        })
        .unwrap_or_default();

    let mut gateway =
        DiagnosticTransportRouter::<DoipGateway<S>, CanDiagGateway>::new(transport_overrides);

    // Fail clearly when CAN is configured on a build without CAN support.
    // (validate_sanity rejects this too; kept as defense in depth for direct
    // callers of this function.)
    #[cfg(not(feature = "can"))]
    if can_config.is_some() {
        return Err(AppError::ConfigurationError {
            message: "[can] is configured, but this binary was built without CAN support. Rebuild \
                      with `--features can` or remove the [can] section."
                .to_owned(),
            source: None,
        });
    }

    if let Some(doip) = init_doip_gateway(
        ecu_data.clone(),
        doip_config,
        variant_detection.clone(),
        doip_health_provider,
    )
    .await?
    {
        gateway = gateway.with_doip(doip.with_topology_runtime(topology_state));
    }

    #[cfg(feature = "can")]
    if let Some(can_cfg) = can_config {
        gateway = gateway.with_can(init_can_gateway(&ecu_data, can_cfg, variant_detection).await?);
    }

    Ok(gateway)
}

/// Constructs the (passive) `DoIP` gateway, reporting the attempt on the health
/// provider. Returns `Ok(None)` when `DoIP` is disabled by config, marking the
/// health provider `Up` immediately so that readiness does not wait forever on
/// an intentionally disabled transport.
///
/// [`DoipDiagGateway::new`] is purely in-memory. Binding the UDP socket,
/// broadcasting VIR and starting listeners all happen lazily in the gateway's
/// own `enable()`, reached only through an authorized `activate()` or
/// `trigger_detection()`. Safe to call at startup in any `init_mode`.
async fn init_doip_gateway<S: SecurityPlugin>(
    ecu_data: EcuDataReader<S>,
    doip_config: &DoipConfig,
    variant_detection: VariantDetectionSender,
    doip_health_provider: Option<&Arc<dyn HealthProvider>>,
) -> Result<Option<DoipGateway<S>>, AppError> {
    if !doip_config.enabled {
        tracing::info!("DoIP transport disabled by config (doip.enabled = false)");
        if let Some(provider) = doip_health_provider {
            provider.set_status(cda_health::Status::Up).await;
        }
        return Ok(None);
    }

    if let Some(provider) = doip_health_provider {
        provider.set_status(cda_health::Status::Starting).await;
    }
    let result = DoipDiagGateway::new(doip_config, ecu_data, variant_detection).await;
    let status = if result.is_ok() {
        cda_health::Status::Up
    } else {
        cda_health::Status::Failed
    };
    if let Some(provider) = doip_health_provider {
        provider.set_status(status).await;
    }
    match result {
        Ok(d) => {
            tracing::info!("DoIP gateway initialized");
            Ok(Some(d))
        }
        // Fatal; main reports the error on exit.
        Err(e) => Err(e.into()),
    }
}

/// Initializes the CAN transport. Like for `DoIP`, an init failure is fatal.
#[cfg(feature = "can")]
async fn init_can_gateway<S: SecurityPlugin>(
    ecu_data: &EcuDataReader<S>,
    can_cfg: &CanConfig,
    variant_detection: VariantDetectionSender,
) -> Result<CanDiagGateway, AppError> {
    let topology = {
        let data = ecu_data.read().await;
        cda_comm_can::derive_can_topology(can_cfg, data.ecus()).await?
    };
    // The reload handle is dropped: databases are not yet reloaded in place,
    // so the topology stays as derived at startup.
    match CanDiagGateway::build(
        can_cfg,
        topology,
        variant_detection,
        ecu_data.connectivity_handler(),
    ) {
        Ok((gateway, _reloader)) => {
            tracing::info!(interface = %can_cfg.interface, "CAN gateway initialized");
            Ok(gateway)
        }
        // Fatal; main reports the error on exit.
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cda_comm_can::config::CanConfig;
    use cda_comm_doip::config::DoipConfig;
    use cda_comm_uds::state_coordinator::EcuStateCoordinator;
    use cda_interfaces::{
        FunctionalDescriptionConfig, HashMap, VariantDetectionSender,
        datatypes::FaultConfig,
        ecu_data::EcuData,
        topology::{DiscoveryStrategy, TopologyState},
    };
    use cda_plugin_security::DefaultSecurityPluginData;
    use tokio::sync::mpsc;

    use super::{EcuDataReader, TransportConfigs, create_diagnostic_gateway};
    use crate::AppError;

    fn empty_ecu_data() -> EcuDataReader<DefaultSecurityPluginData> {
        cda_comm_uds::prepare_ecu_data(EcuData::new(
            HashMap::default(),
            &FunctionalDescriptionConfig::default(),
            FaultConfig::default(),
            Arc::new(EcuStateCoordinator::new(HashMap::default())),
        ))
        .0
    }

    async fn gateway_with_can(can: &CanConfig) -> Result<(), AppError> {
        let doip = DoipConfig {
            enabled: false,
            ..DoipConfig::default()
        };
        let (sender, _receiver) = mpsc::channel(8);
        create_diagnostic_gateway(
            empty_ecu_data(),
            TransportConfigs {
                doip: &doip,
                can: Some(can),
            },
            VariantDetectionSender::new(sender),
            None,
            TopologyState::new(DiscoveryStrategy::default()),
        )
        .await
        .map(|_| ())
    }

    #[cfg(feature = "can")]
    #[tokio::test]
    async fn configured_can_derives_and_validates_topology() {
        let can = CanConfig {
            ecu_mappings: vec![cda_comm_can::config::CanEcuMapping {
                ecu_name: "ecu".to_owned(),
                request_id: u32::MAX,
                response_id: 0x7E8,
                addressing_mode: cda_comm_can::config::CanAddressingMode::Standard,
            }],
            ..CanConfig::default()
        };

        assert!(matches!(
            gateway_with_can(&can).await,
            Err(AppError::ConfigurationError { .. })
        ));
    }

    #[cfg(not(feature = "can"))]
    #[tokio::test]
    async fn configured_can_is_rejected_without_can_support() {
        assert!(matches!(
            gateway_with_can(&CanConfig::default()).await,
            Err(AppError::ConfigurationError { message, .. }) if message.contains("--features can")
        ));
    }
}

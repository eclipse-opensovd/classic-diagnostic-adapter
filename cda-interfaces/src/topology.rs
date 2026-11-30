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

//! Persisted ECU/gateway topology.
//!
//! The detected topology is persisted so that a restart does not necessarily need a
//! full VIR/VAM discovery and variant detection again. The serialized form of the
//! persisted types is the on-disk format of the storage-backed [`EcuTopologyStore`].

use std::{
    sync::RwLock,
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use futures::future::BoxFuture;

use crate::{
    HashMap, communication_control::VamHandlingMode, storage_api::StorageError, util::std_ext,
};

/// Path of the network structure endpoint. The vehicle topology plugin blocks it
/// while a reset runs.
pub const NETWORK_STRUCTURE_ROUTE: &str = "/vehicle/v15/apps/sovd2uds/data/networkstructure";

/// Which physical ECUs to reset before rediscovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcuStateResetScope {
    /// Only ECUs restored from persisted topology and not yet confirmed online.
    AssumedOnlineOnly,
    /// All physical ECUs, regardless of connectivity.
    AllPhysical,
}

/// Returns the storage key of a persisted gateway entry, e.g. `0x1000`.
#[must_use]
pub fn logical_address_hex(logical_address: u16) -> String {
    format!("{logical_address:#06x}")
}

/// Whether an ECU with this `logical_address` behind `gateway_address` is a physical
/// gateway, i.e. its own gateway.
#[must_use]
pub fn is_physical_gateway(logical_address: u16, gateway_address: u16) -> bool {
    logical_address == gateway_address
}

/// Logical addresses of the physical gateways, sorted and deduplicated. `ecus` yields
/// `(logical_address, gateway_address)` of each physical ECU; an ECU is a gateway if
/// both are equal, see [`is_physical_gateway`].
#[must_use]
pub fn physical_gateways(ecus: impl IntoIterator<Item = (u16, u16)>) -> Vec<u16> {
    let mut gateways: Vec<u16> = ecus
        .into_iter()
        .filter(|(logical_address, gateway_address)| {
            is_physical_gateway(*logical_address, *gateway_address)
        })
        .map(|(logical_address, _)| logical_address)
        .collect();
    gateways.sort_unstable();
    gateways.dedup();
    gateways
}

/// The persisted topology: one entry per gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistedTopology {
    /// All persisted gateways that could be read.
    pub gateways: Vec<PersistedGateway>,
}

impl PersistedTopology {
    /// Returns `true` if no gateway is persisted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gateways.is_empty()
    }
}

/// A persisted gateway and the ECUs reachable through it. Its serialized names
/// are part of the on-disk format of the topology store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedGateway {
    /// Name of the gateway ECU in the diagnostic database.
    pub name: String,
    /// Logical address of the gateway.
    pub logical_address: u16,
    /// Network (IP) address the gateway was last reached at. `None` if the
    /// gateway was not found by the last full VIR discovery, so a missing
    /// gateway does not force a new VIR on every startup.
    #[serde(default)]
    pub network_address: Option<String>,
    /// `DoIP` protocol version announced by the gateway.
    #[serde(default)]
    pub doip_protocol_version: Option<u8>,
    /// ECUs reachable through this gateway, including the gateway ECU itself.
    #[serde(default)]
    pub ecus: Vec<PersistedEcu>,
}

/// A persisted ECU. Its serialized names are part of the on-disk format of the
/// topology store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedEcu {
    /// Name of the ECU in the diagnostic database.
    pub name: String,
    /// Logical address of the ECU.
    pub logical_address: u16,
    /// Last known variant, if one was detected.
    #[serde(default)]
    pub variant: Option<PersistedVariant>,
    /// Last known state.
    pub state: PersistedEcuState,
    /// Time of the last reply of the ECU, serialized as RFC 3339 UTC with
    /// second precision.
    #[serde(default, with = "rfc3339_opt")]
    pub last_seen: Option<SystemTime>,
}

/// Serde format of an optional [`SystemTime`] as RFC 3339 string. A timestamp that
/// cannot be represented fails deserialization instead of being dropped.
mod rfc3339_opt {
    use std::time::SystemTime;

    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer, de::Error as _};

    use crate::util::{rfc3339_to_system_time, system_time_to_rfc3339};

    #[expect(
        clippy::ref_option,
        reason = "Signature required by serde's `with` attribute"
    )]
    pub(super) fn serialize<S: Serializer>(
        time: &Option<SystemTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        time.map(system_time_to_rfc3339).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SystemTime>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| {
                rfc3339_to_system_time(&value)
                    .ok_or_else(|| D::Error::custom(format!("Invalid timestamp {value:?}")))
            })
            .transpose()
    }
}

/// A persisted variant detection result. Its serialized names are part of the
/// on-disk format of the topology store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedVariant {
    /// Variant name.
    pub name: String,
    /// Whether the variant is the base variant.
    pub is_base_variant: bool,
    /// Whether the variant was selected as fallback.
    pub is_fallback: bool,
}

/// Last known ECU state, as reported over SOVD.
///
/// The internal `AssumedOnline` state is persisted as [`Online`](Self::Online),
/// since such an ECU has not been contacted since it was last persisted.
/// Its serialized names are part of the on-disk format of the topology store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PersistedEcuState {
    /// Reachable with a detected variant.
    Online,
    /// Tested, but never reached since registration.
    Offline,
    /// Variant detection not performed.
    NotTested,
    /// Reachable, but no variant matched.
    NoVariantDetected,
    /// Superseded by another ECU with the same logical address.
    Duplicate,
    /// Previously reachable, communication lost.
    Disconnected,
}

/// A gateway with a known network address, used to reconnect without a VIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownGateway {
    /// Name of the gateway ECU in the diagnostic database.
    pub name: String,
    /// Logical address of the gateway.
    pub logical_address: u16,
    /// Network (IP) address. `None` if the gateway was not found by the last full
    /// VIR discovery.
    pub network_address: Option<String>,
    /// `DoIP` protocol version announced by the gateway.
    pub doip_protocol_version: Option<u8>,
}

impl From<&PersistedGateway> for KnownGateway {
    fn from(gateway: &PersistedGateway) -> Self {
        Self {
            name: gateway.name.clone(),
            logical_address: gateway.logical_address,
            network_address: gateway.network_address.clone(),
            doip_protocol_version: gateway.doip_protocol_version,
        }
    }
}

/// How the transport discovers gateways on its next start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DiscoveryStrategy {
    /// Full VIR/VAM discovery.
    #[default]
    Vir,
    /// Connect directly to persisted gateways, with a VIR fallback for
    /// gateways that cannot be reached.
    Persisted {
        /// The persisted gateways.
        known: Vec<KnownGateway>,
        /// Logical addresses of physical database gateways that are not
        /// persisted (e.g. added by a database update) and must be searched by a
        /// VIR.
        search: Vec<u16>,
    },
}

impl DiscoveryStrategy {
    /// Builds the strategy for a persisted topology: [`Vir`](Self::Vir)
    /// if nothing is persisted, otherwise a reconnect to the persisted gateways.
    /// `db_gateways` are the logical addresses of all physical database gateways.
    #[must_use]
    pub fn for_persisted(topology: &PersistedTopology, db_gateways: &[u16]) -> Self {
        if topology.is_empty() {
            return Self::Vir;
        }
        Self::Persisted {
            known: topology.gateways.iter().map(KnownGateway::from).collect(),
            search: Vec::new(),
        }
        .with_search_for(db_gateways)
    }

    /// Overlays the gateways connected in the last discovery onto the persisted
    /// ones: a connected gateway replaces the persisted entry of the same
    /// logical address (it is the newer address), or is added if it was not
    /// persisted. A [`Vir`](Self::Vir) strategy is returned unchanged.
    #[must_use]
    pub fn with_connected(self, connected: &[KnownGateway]) -> Self {
        match self {
            Self::Vir => Self::Vir,
            Self::Persisted { mut known, search } => {
                for gateway in connected {
                    match known
                        .iter_mut()
                        .find(|known| known.logical_address == gateway.logical_address)
                    {
                        Some(entry) => *entry = gateway.clone(),
                        None => known.push(gateway.clone()),
                    }
                }
                Self::Persisted { known, search }
            }
        }
    }

    /// Recomputes which database gateways a reconnect searches by VIR: all
    /// of `db_gateways` that are not persisted. A [`Vir`](Self::Vir)
    /// strategy is returned unchanged.
    #[must_use]
    pub fn with_search_for(self, db_gateways: &[u16]) -> Self {
        match self {
            Self::Vir => Self::Vir,
            Self::Persisted { known, .. } => {
                let search = db_gateways
                    .iter()
                    .copied()
                    .filter(|address| !known.iter().any(|g| g.logical_address == *address))
                    .collect();
                Self::Persisted { known, search }
            }
        }
    }
}

/// Handling of spontaneous vehicle announcements, see [`VamHandlingMode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VamPolicy {
    /// Configured mode.
    pub mode: VamHandlingMode,
    /// Whether ECU list persistence is enabled.
    pub persistence_enabled: bool,
}

/// Result of a completed gateway discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryOutcome {
    /// Generation of the discovery, see [`TopologyState::begin_discovery`].
    pub generation: u64,
    /// Whether every gateway of the databases was searched by a VIR, so a
    /// gateway that was not found is known to be absent.
    pub full_vir_discovery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GatewayStatus {
    Connected(KnownGateway),
    Unreachable,
}

/// Progress of the gateway discovery tracked by [`TopologyState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryProgress {
    /// No discovery has been started yet.
    Idle,
    /// A discovery with the given generation is in progress.
    Running(u64),
    /// The discovery finished and produced the given outcome.
    Settled(DiscoveryOutcome),
}

/// Topology state shared between the transport and topology persistence.
///
/// The transport reads the [`DiscoveryStrategy`] on start and reports connected
/// gateways and the end of the initial discovery; persistence waits for that end
/// and snapshots the connected gateways.
#[derive(Debug)]
pub struct TopologyState {
    /// Strategy the transport uses on its next start, see [`DiscoveryStrategy`].
    discovery_strategy: RwLock<DiscoveryStrategy>,
    /// Configured handling of spontaneous vehicle announcements (VAM).
    vam_policy: RwLock<VamPolicy>,
    /// Whether a persisted topology is available, which the VAM policy checks in
    /// [`VamHandlingMode::PersistedOnly`].
    persisted_topology_available: std::sync::atomic::AtomicBool,
    /// Gateways connected or found unreachable in the current discovery, keyed by
    /// logical address. Cleared by [`begin_discovery`](Self::begin_discovery).
    gateways: RwLock<HashMap<u16, GatewayStatus>>,
    /// Counter incremented on every unreachable gateway, used to wake
    /// [`subscribe_unreachable`](Self::subscribe_unreachable) subscribers.
    unreachable_changes: tokio::sync::watch::Sender<u64>,
    /// Progress of the current discovery: idle, running (with its generation) or
    /// settled (with its outcome). Observed by [`settled`](Self::settled).
    progress: tokio::sync::watch::Sender<DiscoveryProgress>,
    /// Generation of the last started discovery. Incremented by
    /// [`begin_discovery`](Self::begin_discovery) and used to ignore stale completions.
    generation: std::sync::atomic::AtomicU64,
    /// One-shot request of a `networkreset` rediscovery, see
    /// [`request_rediscovery`](Self::request_rediscovery).
    rediscovery_requested: std::sync::atomic::AtomicBool,
}

impl TopologyState {
    /// Creates a runtime starting with `discovery_strategy`.
    #[must_use]
    pub fn new(discovery_strategy: DiscoveryStrategy) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            discovery_strategy: RwLock::new(discovery_strategy),
            vam_policy: RwLock::new(VamPolicy::default()),
            persisted_topology_available: std::sync::atomic::AtomicBool::new(false),
            gateways: RwLock::new(HashMap::default()),
            unreachable_changes: tokio::sync::watch::Sender::new(0),
            progress: tokio::sync::watch::Sender::new(DiscoveryProgress::Idle),
            generation: std::sync::atomic::AtomicU64::new(0),
            rediscovery_requested: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Requests that the next transport start broadcasts one VIR regardless of
    /// the configured discovery mode. Unlike the [`DiscoveryStrategy`], the
    /// request is consumed by that start and does not apply to later starts.
    pub fn request_rediscovery(&self) {
        self.rediscovery_requested
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Consumes the request set by [`request_rediscovery`](Self::request_rediscovery).
    /// Returns `true` at most once per request.
    pub fn take_rediscovery_request(&self) -> bool {
        self.rediscovery_requested
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    /// Whether a rediscovery is requested, without consuming the request.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn is_rediscovery_requested(&self) -> bool {
        self.rediscovery_requested
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The discovery strategy for the next transport start.
    #[must_use]
    pub fn discovery_strategy(&self) -> DiscoveryStrategy {
        std_ext::lock_read(&self.discovery_strategy).clone()
    }

    /// Replaces the discovery strategy for the next transport start.
    pub fn set_discovery_strategy(&self, discovery_strategy: DiscoveryStrategy) {
        *std_ext::lock_write(&self.discovery_strategy) = discovery_strategy;
    }

    /// Marks the start of a discovery and forgets previously connected and
    /// unreachable gateways.
    /// Returns the generation to pass to [`finish_discovery`](Self::finish_discovery).
    pub fn begin_discovery(&self) -> u64 {
        let mut gateways = std_ext::lock_write(&self.gateways);
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            .wrapping_add(1);
        gateways.clear();
        self.progress
            .send_replace(DiscoveryProgress::Running(generation));
        generation
    }

    /// Current discovery generation, including an in-progress discovery.
    #[must_use]
    pub fn discovery_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Records a gateway connected during or after the discovery.
    /// A later connect wins over an earlier failure of the same gateway.
    pub fn record_connected(&self, gateway: KnownGateway) {
        std_ext::lock_write(&self.gateways)
            .insert(gateway.logical_address, GatewayStatus::Connected(gateway));
    }

    /// Records a gateway whose connect was attempted and failed in the current
    /// discovery generation, and wakes the subscribers of
    /// [`subscribe_unreachable`](Self::subscribe_unreachable). Gateways that
    /// were not attempted must not be recorded.
    pub fn record_unreachable(&self, logical_address: u16) {
        std_ext::lock_write(&self.gateways).insert(logical_address, GatewayStatus::Unreachable);
        self.unreachable_changes
            .send_modify(|counter| *counter = counter.wrapping_add(1));
    }

    /// Gateways whose connect failed since the last
    /// [`begin_discovery`](Self::begin_discovery).
    #[must_use]
    pub fn unreachable(&self) -> Vec<u16> {
        std_ext::lock_read(&self.gateways)
            .iter()
            .filter(|(_, status)| matches!(status, GatewayStatus::Unreachable))
            .map(|(address, _)| *address)
            .collect()
    }

    /// Receiver of a counter that changes on every
    /// [`record_unreachable`](Self::record_unreachable).
    #[must_use]
    pub fn subscribe_unreachable(&self) -> tokio::sync::watch::Receiver<u64> {
        self.unreachable_changes.subscribe()
    }

    /// Marks the discovery `generation` as complete. Ignored if a newer
    /// discovery has started meanwhile.
    pub fn finish_discovery(&self, generation: u64, full_vir_discovery: bool) {
        self.progress.send_if_modified(|progress| {
            if *progress == DiscoveryProgress::Running(generation) {
                *progress = DiscoveryProgress::Settled(DiscoveryOutcome {
                    generation,
                    full_vir_discovery,
                });
                true
            } else {
                false
            }
        });
    }

    /// Waits until the current discovery has completed. Returns `None` if no
    /// discovery was started. A discovery always completes: its guard
    /// finishes it also when its task is aborted.
    pub async fn settled(&self) -> Option<DiscoveryOutcome> {
        let mut rx = self.progress.subscribe();
        match rx
            .wait_for(|progress| !matches!(progress, DiscoveryProgress::Running(_)))
            .await
            .as_deref()
        {
            Ok(DiscoveryProgress::Settled(outcome)) => Some(*outcome),
            _ => None,
        }
    }

    /// Waits for a discovery started after `generation` to settle.
    /// Returns `None` if the progress channel closes.
    pub async fn settled_after(&self, generation: u64) -> Option<DiscoveryOutcome> {
        let mut rx = self.progress.subscribe();
        match rx
            .wait_for(|progress| {
                matches!(progress, DiscoveryProgress::Settled(outcome) if outcome.generation > generation)
            })
            .await
            .as_deref()
        {
            Ok(DiscoveryProgress::Settled(outcome)) => Some(*outcome),
            _ => None,
        }
    }

    /// Configures the handling of spontaneous vehicle announcements.
    pub fn set_vam_policy(&self, policy: VamPolicy) {
        *std_ext::lock_write(&self.vam_policy) = policy;
    }

    /// Records that the persisted topology was cleared.
    pub fn clear_persisted_topology_available(&self) {
        self.persisted_topology_available
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Records that a persisted topology is available, until it is cleared
    /// with [`clear_persisted_topology_available`](Self::clear_persisted_topology_available).
    pub fn set_persisted_topology_available(&self) {
        self.persisted_topology_available
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether a persisted topology is available.
    #[must_use]
    pub fn persisted_topology_available(&self) -> bool {
        self.persisted_topology_available
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether the spontaneous VAM listener is started at all.
    #[must_use]
    pub fn listens_for_vams(&self) -> bool {
        let policy = *std_ext::lock_read(&self.vam_policy);
        match policy.mode {
            VamHandlingMode::Always => true,
            VamHandlingMode::PersistedOnly => policy.persistence_enabled,
            VamHandlingMode::Never => false,
        }
    }

    /// Whether a spontaneous announcement is handled right now.
    /// [[ dimpl~doip-vam-handling-mode, Spontaneous VAMs are handled per `vam_handling_mode`, dimpl ]]
    #[must_use]
    pub fn accepts_vams(&self) -> bool {
        self.listens_for_vams()
            && (std_ext::lock_read(&self.vam_policy).mode != VamHandlingMode::PersistedOnly
                || self.persisted_topology_available())
    }

    /// Whether the gateway was recorded as connected since the last
    /// [`begin_discovery`](Self::begin_discovery).
    #[must_use]
    pub fn is_connected(&self, logical_address: u16) -> bool {
        matches!(
            std_ext::lock_read(&self.gateways).get(&logical_address),
            Some(GatewayStatus::Connected(_))
        )
    }

    /// Gateways connected since the last [`begin_discovery`](Self::begin_discovery).
    #[must_use]
    pub fn connected(&self) -> Vec<KnownGateway> {
        std_ext::lock_read(&self.gateways)
            .values()
            .filter_map(|status| match status {
                GatewayStatus::Connected(gateway) => Some(gateway.clone()),
                GatewayStatus::Unreachable => None,
            })
            .collect()
    }
}

/// Live state of a physical ECU, as needed to persist the topology.
#[derive(Debug, Clone)]
pub struct EcuTopologyEntry {
    /// Name of the ECU in the diagnostic database.
    pub name: String,
    /// Logical address of the ECU.
    pub logical_address: u16,
    /// Logical address of the gateway the ECU is reached through.
    pub gateway_address: u16,
    /// Current state snapshot.
    pub state: crate::EcuState,
    /// Shared runtime state, e.g. for `last_seen`.
    pub runtime_state: crate::EcuRuntimeState,
}

/// Errors of an [`EcuTopologyStore`].
#[derive(Debug, thiserror::Error)]
pub enum TopologyStoreError {
    /// The underlying storage failed.
    #[error("Topology storage failed: {0}")]
    Storage(#[from] StorageError),
    /// An entry could not be serialized.
    #[error("Topology serialization failed: {0}")]
    Serialization(String),
}

/// Persistence of the detected ECU/gateway topology.
///
/// Every write is durable when it returns (it is committed in its own
/// transaction). Implementations must never fail the caller for a single
/// unreadable entry: [`load`](Self::load) skips it and logs a warning.
#[async_trait]
pub trait EcuTopologyStore: Send + Sync + 'static {
    /// Loads all readable gateway entries. A missing collection is an empty
    /// topology.
    ///
    /// # Errors
    /// Returns an error if the collection exists but cannot be listed.
    async fn load(&self) -> Result<PersistedTopology, TopologyStoreError>;

    /// Writes the given gateways, replacing their existing entries. Entries of
    /// other gateways are left unchanged.
    ///
    /// # Errors
    /// Returns an error if the entries cannot be written.
    async fn persist_gateways(
        &self,
        gateways: &[PersistedGateway],
    ) -> Result<(), TopologyStoreError>;

    /// Updates the `last_seen` timestamp of the given ECUs (keyed by lowercase
    /// ECU name) in the existing entries. Never creates entries, so ECUs of a
    /// gateway that is not persisted are ignored.
    ///
    /// # Errors
    /// Returns an error if the entries cannot be read or written.
    async fn merge_last_seen(
        &self,
        last_seen: &HashMap<String, SystemTime>,
    ) -> Result<(), TopologyStoreError>;

    /// Removes all persisted entries.
    ///
    /// # Errors
    /// Returns an error if the entries cannot be removed.
    async fn clear(&self) -> Result<(), TopologyStoreError>;

    /// Removes what is no longer in the databases and then writes `gateways` like
    /// [`persist_gateways`](Self::persist_gateways), both in one transaction.
    ///
    /// Removed are entries of gateways not in `keep`, ECUs not listed for their
    /// gateway (lowercase names), and entries that cannot be read. Entries that
    /// are only missing from the last detection run are kept. Returns the number
    /// of entries the pruning removed or rewrote; nothing is written if nothing
    /// changes.
    ///
    /// # Errors
    /// Returns an error if the entries cannot be read or written.
    async fn prune_and_persist_gateways(
        &self,
        keep: &HashMap<u16, crate::HashSet<String>>,
        gateways: &[PersistedGateway],
    ) -> Result<usize, TopologyStoreError>;
}

/// Input flags of a `networkreset` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkResetFlags {
    /// Clear the persisted topology.
    pub clear_persisted: bool,
    /// Run a full live detection (VIR/VAM discovery and variant detection).
    pub trigger_detection: bool,
}

impl Default for NetworkResetFlags {
    fn default() -> Self {
        Self {
            clear_persisted: true,
            trigger_detection: true,
        }
    }
}

/// State of a `networkreset` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkResetStatus {
    /// The execution is running.
    Running,
    /// The execution completed successfully.
    Completed,
    /// The execution failed.
    Failed(NetworkResetFailure),
    /// The execution was terminated before it completed.
    Stopped,
}

/// Why a `networkreset` execution failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkResetFailure {
    /// The store failed to clear the persisted topology. Communication returned
    /// to what it was before the reset.
    #[error("Clearing the persisted topology failed: {0}")]
    Clear(String),
    /// Clearing the persisted topology panicked or was cancelled before it
    /// completed. Communication returned to what it was before the reset.
    #[error("Clearing the persisted topology was aborted")]
    ClearAborted,
    /// Ending the exclusive disable lease after a clear-only reset failed.
    #[error("Ending the exclusive disable after the clear failed: {0}")]
    EndLease(crate::communication_control::CommunicationOperationFailure),
    /// The rediscovery did not come up within the rediscovery timeout; it keeps
    /// running in the background.
    #[error("Rediscovery did not complete within {0:?}")]
    DeadlineElapsed(std::time::Duration),
    /// The rediscovery failed: bringing communication up, its variant detection,
    /// or handing the lease over (e.g. while shutting down). The transport may
    /// have come up and only the detection failed, so the state of communication
    /// is not known.
    #[error(
        "Rediscovery failed: {0}. Communication may not be fully available; execute networkreset \
         with trigger_detection=true to bring it up again"
    )]
    Rediscovery(crate::communication_control::CommunicationOperationFailure),
    /// The communication plugin refused the hand-over to the rediscovery. The ECU
    /// states were already reset, so communication may not be fully available;
    /// retrying would be refused again.
    #[error(
        "Rediscovery refused by the communication plugin. Communication may not be fully available"
    )]
    RediscoveryRefused(crate::communication_control::CommunicationOperationFailure),
    /// The task running the rediscovery failed after the lease was handed over, so
    /// the state of communication is not known.
    #[error(
        "Rediscovery task failed. Communication may not be fully available; execute networkreset \
         with trigger_detection=true to bring it up again"
    )]
    RediscoveryTaskFailed,
    /// The rediscovery came up but did not settle within its wait bound.
    #[error("Rediscovery did not settle in time")]
    SettleTimedOut,
    /// The rediscovery settled without a full VIR discovery, e.g. because the VIR
    /// socket could not be bound or the discovery was interrupted.
    #[error(
        "Rediscovery did not search the network: no VIR could be sent or the discovery was \
         interrupted. Communication may not be fully available"
    )]
    NotDiscovered,
    /// The rediscovery settled, but persisting its topology failed.
    #[error("Persisting the rediscovered topology failed: {0}")]
    Persist(String),
    /// The execution task panicked.
    #[error("Internal error")]
    Internal,
}

/// A `networkreset` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkResetExecution {
    /// Execution identifier.
    pub id: String,
    /// The requested flags.
    pub flags: NetworkResetFlags,
    /// Current state.
    pub status: NetworkResetStatus,
}

/// Errors of starting a `networkreset` execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkResetError {
    /// The request is invalid, e.g. both flags are `false`.
    #[error("Invalid network reset request: {0}")]
    InvalidRequest(String),
    /// Another execution is running.
    #[error("A network reset is already running")]
    ExecutionConflict,
    /// Diagnostic operations or locks prevent the reset.
    #[error("Operations in progress: {0}")]
    OperationsInProgress(String),
    /// The reset could not be started.
    #[error("Network reset failed: {0}")]
    Failed(String),
}

/// The vehicle topology plugin: resets the network structure (`networkreset`).
#[async_trait]
pub trait VehicleTopologyPlugin: Send + Sync + 'static {
    /// Starts an execution and returns its identifier. The caller must hold the
    /// exclusive vehicle lock (checked by the HTTP layer).
    ///
    /// With a `timeout` (SOVD execution `timeout`), an execution still running
    /// when it elapses is stopped like by [`delete_reset`](Self::delete_reset),
    /// but kept with status [`NetworkResetStatus::Stopped`]. `None` requests no
    /// timeout.
    ///
    /// # Errors
    /// Returns an error if the flags are invalid, another execution is running,
    /// or diagnostic operations are in progress.
    async fn start_reset(
        &self,
        flags: NetworkResetFlags,
        timeout: Option<Duration>,
    ) -> Result<String, NetworkResetError>;

    /// The current execution, including a finished execution retained until replaced or deleted.
    async fn current_reset(&self) -> Option<NetworkResetExecution>;

    /// Terminates the execution with `id` if it is still running and removes it.
    /// Returns `false` if there is no such execution.
    async fn delete_reset(&self, id: &str) -> bool;
}

/// Result of [`RediscoveryTicket::wait`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RediscoveryWait {
    /// The rediscovery settled and its result is persisted (if persistence is enabled).
    Settled,
    /// The rediscovery did not settle within the network reset's wait bound.
    TimedOut,
    /// The rediscovery settled, but writing it to the persisted topology failed.
    PersistFailed(String),
    /// The rediscovery settled without a full VIR discovery, so the network was
    /// not searched.
    NotDiscovered,
}

/// Clears the rediscovery request of a [`TopologyState`] when dropped, so that a
/// request whose hand-over failed cannot make a later normal start broadcast.
struct RediscoveryRequestGuard(std::sync::Arc<TopologyState>);

impl Drop for RediscoveryRequestGuard {
    fn drop(&mut self) {
        self.0.take_rediscovery_request();
    }
}

/// Single-use wait handle returned before triggering a topology rediscovery.
///
/// Captures the completion observation so callers do not need to track discovery
/// generations. Dropping the ticket or its wait stops waiting, not the rediscovery.
#[must_use = "Wait on the ticket after triggering the rediscovery"]
pub struct RediscoveryTicket {
    completion: BoxFuture<'static, RediscoveryWait>,
    timeout: Duration,
    request: Option<RediscoveryRequestGuard>,
}

impl RediscoveryTicket {
    /// Creates a ticket for an already captured completion observation.
    /// `timeout` bounds the wait, starting when [`wait`](Self::wait) is polled,
    /// not when the ticket is created.
    pub fn new(
        timeout: Duration,
        completion: impl Future<Output = RediscoveryWait> + Send + 'static,
    ) -> Self {
        Self {
            completion: Box::pin(completion),
            timeout,
            request: None,
        }
    }

    /// Ties the rediscovery request of `state` to this ticket: it is cleared when
    /// the ticket or its [`wait`](Self::wait) is dropped or the wait finishes.
    pub fn clearing_request_of(mut self, state: std::sync::Arc<TopologyState>) -> Self {
        self.request = Some(RediscoveryRequestGuard(state));
        self
    }

    /// Waits until rediscovery has settled and, if enabled, been persisted.
    /// Returns [`RediscoveryWait::TimedOut`] if the configured wait bound expires.
    pub async fn wait(self) -> RediscoveryWait {
        let Self {
            completion,
            timeout,
            request,
        } = self;
        let verdict = tokio::time::timeout(timeout, completion)
            .await
            .unwrap_or(RediscoveryWait::TimedOut);
        drop(request);
        verdict
    }
}

/// Errors of [`NetworkReset::clear_persisted`].
#[derive(Debug, thiserror::Error)]
pub enum TopologyClearError {
    /// The store failed to clear the persisted topology.
    #[error(transparent)]
    Store(#[from] TopologyStoreError),
    /// The clear panicked or was cancelled before it completed.
    #[error("Clearing the persisted topology was aborted")]
    Aborted,
}

/// Topology operations a `networkreset` needs from the core.
#[async_trait]
pub trait NetworkReset: Send + Sync + 'static {
    /// Clears the persisted topology (a no-op if persistence is disabled). The
    /// next transport start runs a full broadcast discovery, and ECUs still
    /// assumed online from the cleared topology are no longer reported Online.
    ///
    /// # Errors
    /// Returns an error if the persisted topology cannot be cleared, or if the
    /// clear was aborted.
    async fn clear_persisted(&self) -> Result<(), TopologyClearError>;

    /// Prepares a full rediscovery while communication is disabled: the next
    /// transport start broadcasts, and all ECU states are reset (keeping
    /// `last_seen`). Returns a ticket to wait for the new rediscovery to settle
    /// and, if persistence is enabled, be persisted. Trigger the rediscovery
    /// after preparation, then call [`RediscoveryTicket::wait`].
    ///
    /// The network reset bounds the wait through
    /// `communication.network_reset_rediscovery_timeout_seconds` and always
    /// returns a verdict; a rediscovery that does not settle within that bound
    /// is [`RediscoveryWait::TimedOut`].
    async fn prepare_rediscovery(&self) -> RediscoveryTicket;
}

/// No-op store used when ECU list persistence is disabled: nothing is ever
/// read or written.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledTopologyStore;

#[async_trait]
impl EcuTopologyStore for DisabledTopologyStore {
    async fn load(&self) -> Result<PersistedTopology, TopologyStoreError> {
        Ok(PersistedTopology::default())
    }

    async fn persist_gateways(
        &self,
        _gateways: &[PersistedGateway],
    ) -> Result<(), TopologyStoreError> {
        Ok(())
    }

    async fn merge_last_seen(
        &self,
        _last_seen: &HashMap<String, SystemTime>,
    ) -> Result<(), TopologyStoreError> {
        Ok(())
    }

    async fn clear(&self) -> Result<(), TopologyStoreError> {
        Ok(())
    }

    async fn prune_and_persist_gateways(
        &self,
        _keep: &HashMap<u16, crate::HashSet<String>>,
        _gateways: &[PersistedGateway],
    ) -> Result<usize, TopologyStoreError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rediscovery_ticket_returns_its_completion_verdict() {
        for verdict in [
            RediscoveryWait::Settled,
            RediscoveryWait::TimedOut,
            RediscoveryWait::PersistFailed("Disk full".to_owned()),
            RediscoveryWait::NotDiscovered,
        ] {
            let completion = std::future::ready(verdict.clone());
            let ticket = RediscoveryTicket::new(Duration::from_secs(5), completion);
            assert_eq!(ticket.wait().await, verdict);
        }
    }

    #[tokio::test]
    async fn rediscovery_ticket_bounds_a_pending_completion() {
        let ticket = RediscoveryTicket::new(Duration::from_millis(10), std::future::pending());
        assert_eq!(ticket.wait().await, RediscoveryWait::TimedOut);
    }

    #[test]
    fn rediscovery_request_is_one_shot() {
        let state = TopologyState::new(DiscoveryStrategy::Vir);
        assert!(!state.take_rediscovery_request());
        state.request_rediscovery();
        assert!(state.take_rediscovery_request());
        assert!(!state.take_rediscovery_request());
    }

    #[tokio::test]
    async fn rediscovery_ticket_clears_the_request_when_dropped_or_waited() {
        let state = TopologyState::new(DiscoveryStrategy::Vir);
        state.request_rediscovery();
        let ticket = RediscoveryTicket::new(Duration::from_secs(5), std::future::pending())
            .clearing_request_of(std::sync::Arc::clone(&state));
        drop(ticket);
        assert!(!state.take_rediscovery_request());

        state.request_rediscovery();
        let ticket = RediscoveryTicket::new(
            Duration::from_secs(5),
            std::future::ready(RediscoveryWait::Settled),
        )
        .clearing_request_of(std::sync::Arc::clone(&state));
        assert_eq!(ticket.wait().await, RediscoveryWait::Settled);
        assert!(!state.take_rediscovery_request());
    }

    fn known(logical_address: u16) -> KnownGateway {
        KnownGateway {
            name: format!("gw_{logical_address:x}"),
            logical_address,
            network_address: Some("10.2.1.10".to_owned()),
            doip_protocol_version: Some(3),
        }
    }

    #[test]
    fn unreachable_gateways_are_tracked_per_discovery() {
        let runtime = TopologyState::new(DiscoveryStrategy::Vir);
        let rx = runtime.subscribe_unreachable();
        assert_eq!(*rx.borrow(), 0);

        runtime.record_unreachable(0x1000);
        runtime.record_unreachable(0x2000);
        assert_eq!(*rx.borrow(), 2);
        let mut unreachable = runtime.unreachable();
        unreachable.sort_unstable();
        assert_eq!(unreachable, vec![0x1000, 0x2000]);

        runtime.record_connected(known(0x1000));
        assert_eq!(runtime.unreachable(), vec![0x2000]);

        runtime.begin_discovery();
        assert_eq!(runtime.unreachable(), [] as [u16; 0]);
    }

    /// [[ test~doip-vam-handling-mode, Spontaneous VAMs are handled per `vam_handling_mode`, test ]]
    #[test]
    fn vam_policy_matrix() {
        for (mode, persistence_enabled, persisted_available, listens, accepts) in [
            (VamHandlingMode::Always, false, false, true, true),
            (VamHandlingMode::Never, true, true, false, false),
            (VamHandlingMode::PersistedOnly, false, true, false, false),
            (VamHandlingMode::PersistedOnly, true, false, true, false),
            (VamHandlingMode::PersistedOnly, true, true, true, true),
        ] {
            let runtime = TopologyState::new(DiscoveryStrategy::Vir);
            runtime.set_vam_policy(VamPolicy {
                mode,
                persistence_enabled,
            });
            if persisted_available {
                runtime.set_persisted_topology_available();
            }
            assert_eq!(runtime.listens_for_vams(), listens, "{mode:?}");
            assert_eq!(runtime.accepts_vams(), accepts, "{mode:?}");
        }
    }

    /// After a database update, gateways that are not persisted are searched.
    /// [[ test~ecu-topology-reconnect-search, Gateways not persisted are searched after a database update, test ]]
    #[test]
    fn reconnect_search_follows_the_current_databases() {
        let strategy = DiscoveryStrategy::Persisted {
            known: vec![known(0x1000)],
            search: vec![0x2000],
        };
        // 0x2000 was removed, 0x3000 was added by the update.
        assert_eq!(
            strategy.with_search_for(&[0x1000, 0x3000]),
            DiscoveryStrategy::Persisted {
                known: vec![known(0x1000)],
                search: vec![0x3000],
            }
        );
        assert_eq!(
            DiscoveryStrategy::Vir.with_search_for(&[0x3000]),
            DiscoveryStrategy::Vir
        );
    }

    /// Gateways connected since the last persist reconnect at their newest address.
    #[test]
    fn connected_gateways_override_persisted_addresses() {
        let mut moved = known(0x1000);
        moved.network_address = Some("10.2.1.99".to_owned());
        let strategy = DiscoveryStrategy::Persisted {
            known: vec![known(0x1000)],
            search: vec![0x2000],
        };
        assert_eq!(
            strategy.with_connected(&[moved.clone(), known(0x2000)]),
            DiscoveryStrategy::Persisted {
                known: vec![moved, known(0x2000)],
                search: vec![0x2000],
            }
        );
        assert_eq!(
            DiscoveryStrategy::Vir.with_connected(&[known(0x1000)]),
            DiscoveryStrategy::Vir
        );
    }

    /// A persisted topology is reconnected to directly, without a VIR;
    /// only without one a full VIR discovery is planned.
    /// [[ test~ecu-list-persistence-reuse-plan, A persisted topology is reconnected without a VIR, test ]]
    #[test]
    fn persisted_topology_plans_a_direct_reconnect() {
        assert_eq!(
            DiscoveryStrategy::for_persisted(&PersistedTopology::default(), &[0x1000]),
            DiscoveryStrategy::Vir
        );
        let topology = PersistedTopology {
            gateways: vec![PersistedGateway {
                name: "gw_1000".to_owned(),
                logical_address: 0x1000,
                network_address: Some("10.2.1.10".to_owned()),
                doip_protocol_version: Some(3),
                ecus: Vec::new(),
            }],
        };
        assert_eq!(
            DiscoveryStrategy::for_persisted(&topology, &[0x1000]),
            DiscoveryStrategy::Persisted {
                known: vec![known(0x1000)],
                search: Vec::new(),
            }
        );
    }

    #[tokio::test]
    async fn stale_finish_is_ignored_and_restart_forgets_gateways() {
        let runtime = TopologyState::new(DiscoveryStrategy::Vir);
        let first = runtime.begin_discovery();
        runtime.record_connected(known(0x1000));
        let second = runtime.begin_discovery();
        assert_eq!(runtime.connected(), [] as [KnownGateway; 0]);

        runtime.finish_discovery(first, true);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), runtime.settled())
                .await
                .is_err(),
            "the newer discovery is still running"
        );
        runtime.finish_discovery(second, false);
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(10), runtime.settled())
                .await
                .ok()
                .flatten()
                .map(|o| o.generation),
            Some(second)
        );
    }
}

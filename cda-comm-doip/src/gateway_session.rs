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

//! Gateway connect state of one transport start; see [`connect`] for how
//! connects are coordinated.

mod connect;

use std::sync::{Arc, Mutex};

use cda_interfaces::{
    EcuAddresses, EcuConnectivityHandler, HashMap, HashMapExtensions, HashSet,
    VariantDetectionSender, util::std_ext::lock_mutex,
};
pub(crate) use connect::{ConnectFailure, DirectRejection, GatewayConnectGuard, PendingConnect};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::{ConnectionTasks, DiscoveredGateway, DoipTransportConfig, config::DiscoveryMode};

/// Gateway logical address -> logical addresses of the ECUs reached through it.
pub(crate) async fn ecu_addresses_by_gateway<T: EcuAddresses>(
    ecus: &HashMap<String, RwLock<T>>,
) -> HashMap<u16, Vec<u16>> {
    let mut gateway_ecu_map: HashMap<u16, Vec<u16>> = HashMap::new();
    for ecu_lock in ecus.values() {
        let ecu = ecu_lock.read().await;
        gateway_ecu_map
            .entry(ecu.logical_gateway_address())
            .or_default()
            .push(ecu.logical_address());
    }
    gateway_ecu_map
}

/// The addresses of one database ECU.
///
/// Copied out under the ECU data read guard, so a VIR round, which waits for
/// announcements, does not hold the guard while it waits.
pub(crate) struct EcuAddressing {
    pub(crate) name: String,
    pub(crate) logical_address: u16,
    pub(crate) gateway_address: u16,
}

/// The addresses of every ECU in `ecus`, in the map's iteration order.
pub(crate) async fn ecu_addressing<T: EcuAddresses>(
    ecus: &HashMap<String, RwLock<T>>,
) -> Vec<EcuAddressing> {
    let mut addressing = Vec::with_capacity(ecus.len());
    for (name, ecu_lock) in ecus {
        let ecu = ecu_lock.read().await;
        addressing.push(EcuAddressing {
            name: name.clone(),
            logical_address: ecu.logical_address(),
            gateway_address: ecu.logical_gateway_address(),
        });
    }
    addressing
}

/// Gateway logical address -> lowercase names of the ECUs reached through it.
pub(crate) async fn ecu_names_by_gateway<T: EcuAddresses>(
    ecus: &HashMap<String, RwLock<T>>,
) -> HashMap<u16, Vec<String>> {
    let mut gateway_ecu_name_map: HashMap<u16, Vec<String>> = HashMap::new();
    for ecu_lock in ecus.values() {
        let ecu = ecu_lock.read().await;
        gateway_ecu_name_map
            .entry(ecu.logical_gateway_address())
            .or_default()
            .push(ecu.ecu_name().to_lowercase());
    }
    gateway_ecu_name_map
}

/// The gateways a persisted reconnect still decides on. A failed announcement
/// connect of a covered gateway is not reported at once: that would discard the
/// restored ECU state before the reconnect (e.g. its VIR search) has finished.
/// The reconnect reports the deferred gateways together with its own failures.
/// This holds without VIR (`VamOnly`) too.
/// A covered gateway stays covered once connected, so its failed announcement
/// connect after a later drop is reported only when the reconnect ends.
struct ReconnectScope {
    covered: HashSet<u16>,
    deferred: HashSet<u16>,
}

/// Time after a variant detection trigger in which VAMs of the already connected
/// gateway do not trigger it again. Covers the repeated vehicle announcements
/// (ISO 13400-2: up to `A_DoIP_Announce_Wait` 500 ms, then `A_DoIP_Announce_Num` 3
/// times every `A_DoIP_Announce_Interval` 500 ms) and VIR responses that are
/// received on the VIR socket and the VAM listener.
pub(crate) const VARIANT_DETECTION_VAM_DEBOUNCE: std::time::Duration =
    std::time::Duration::from_secs(3);

/// Gateway connect state of one transport start. Replaced on every start, so
/// work left over from an earlier start cannot change the current one.
pub(crate) struct GatewaySession {
    /// The connect lock of each gateway, see [`connect`].
    connect_mutexes: Mutex<HashMap<u16, Arc<tokio::sync::Mutex<()>>>>,
    /// Gateways with an announcement waiting for their connect lock, with the
    /// newest announcement: one task per gateway waits, see
    /// [`vir_vam::handle_announcement`](crate::vir_vam::handle_announcement).
    pending_announcements: Mutex<HashMap<u16, DiscoveredGateway>>,
    /// The gateways of a persisted reconnect in progress, see [`ReconnectScope`].
    reconnect_scope: Mutex<Option<ReconnectScope>>,
    /// When variant detection was last triggered per gateway logical address,
    /// see [`VARIANT_DETECTION_VAM_DEBOUNCE`]. Per start, so a restart forgets it.
    variant_detection_triggered: Mutex<HashMap<u16, tokio::time::Instant>>,
    /// Awaited, not aborted, by the transport stop: the commits of connects,
    /// which report ECUs connected and revert that themselves if the stop
    /// came first.
    pub(crate) commit_tasks: Arc<ConnectionTasks>,
    /// Transport-level settings shared by all gateway connections of this start.
    pub(crate) transport_config: DoipTransportConfig,
    /// Owns the connection tasks of this start, so they stop together.
    pub(crate) connection_tasks: Arc<ConnectionTasks>,
    /// Cancelled when this start is stopped; ends all work bound to it.
    pub(crate) cancel_token: CancellationToken,
    /// Discovery mode of this start: without VIR, the persisted reconnect
    /// sends no fallback search.
    pub(crate) discovery: DiscoveryMode,
    /// Sends requests to the variant-detection listener.
    variant_detection: VariantDetectionSender,
    /// Callback for ECU connectivity changes and for ECU replies the transport
    /// does not pass on.
    connectivity_handler: Arc<dyn EcuConnectivityHandler>,
}

impl GatewaySession {
    pub(crate) fn new(
        transport_config: DoipTransportConfig,
        connection_tasks: Arc<ConnectionTasks>,
        cancel_token: CancellationToken,
        variant_detection: VariantDetectionSender,
        connectivity_handler: Arc<dyn EcuConnectivityHandler>,
        discovery: DiscoveryMode,
    ) -> Self {
        Self {
            connect_mutexes: Mutex::new(HashMap::new()),
            pending_announcements: Mutex::new(HashMap::new()),
            reconnect_scope: Mutex::new(None),
            variant_detection_triggered: Mutex::new(HashMap::new()),
            commit_tasks: Arc::new(ConnectionTasks::new()),
            transport_config,
            connection_tasks,
            cancel_token,
            discovery,
            variant_detection,
            connectivity_handler,
        }
    }

    /// A checkpoint of a connect attempt: `false` once the transport was
    /// stopped or restarted.
    pub(super) fn is_active(&self) -> bool {
        !self.cancel_token.is_cancelled()
    }

    /// The connect lock of the gateway `logical_address`, see [`connect`].
    fn mutex_for_gateway(&self, logical_address: u16) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            lock_mutex(&self.connect_mutexes)
                .entry(logical_address)
                .or_default(),
        )
    }

    /// Waits for the connect lock of the gateway `logical_address`.
    pub(crate) async fn acquire_connect_guard(
        self: &Arc<Self>,
        logical_address: u16,
    ) -> GatewayConnectGuard {
        GatewayConnectGuard {
            session: Arc::clone(self),
            logical_address,
            _held: self.mutex_for_gateway(logical_address).lock_owned().await,
        }
    }

    /// Takes the connect lock of the gateway `logical_address` if no connect
    /// of it holds it.
    pub(crate) fn try_acquire_connect_guard(
        self: &Arc<Self>,
        logical_address: u16,
    ) -> Option<GatewayConnectGuard> {
        let held = self
            .mutex_for_gateway(logical_address)
            .try_lock_owned()
            .ok()?;
        Some(GatewayConnectGuard {
            session: Arc::clone(self),
            logical_address,
            _held: held,
        })
    }

    /// Starts a persisted reconnect that decides on the `covered` gateways.
    pub(crate) fn begin_reconnect(&self, covered: HashSet<u16>) {
        *lock_mutex(&self.reconnect_scope) = Some(ReconnectScope {
            covered,
            deferred: HashSet::default(),
        });
    }

    /// Holds back the report of a failed announcement connect of
    /// `logical_address` if a reconnect covers it; returns whether it did.
    pub(crate) fn defer_report(&self, logical_address: u16) -> bool {
        match lock_mutex(&self.reconnect_scope).as_mut() {
            Some(scope) if scope.covered.contains(&logical_address) => {
                scope.deferred.insert(logical_address);
                true
            }
            _ => false,
        }
    }

    /// Ends the reconnect scope and returns the gateways whose report was held back.
    pub(crate) fn end_reconnect(&self) -> HashSet<u16> {
        lock_mutex(&self.reconnect_scope)
            .take()
            .map(|scope| scope.deferred)
            .unwrap_or_default()
    }

    /// Newest announcement per gateway (by logical address) that is waiting
    /// for the gateway's connect lock. Entries are removed by the connect task.
    pub(crate) fn lock_pending_announcements(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<u16, DiscoveredGateway>> {
        lock_mutex(&self.pending_announcements)
    }

    /// Records that variant detection was triggered for the given gateway.
    pub(crate) fn mark_variant_detection(&self, logical_address: u16) {
        lock_mutex(&self.variant_detection_triggered)
            .insert(logical_address, tokio::time::Instant::now());
    }

    /// Records a variant detection trigger for the given gateway unless one was
    /// already recorded within [`VARIANT_DETECTION_VAM_DEBOUNCE`].
    /// Returns whether variant detection shall be triggered.
    pub(crate) fn try_mark_variant_detection(&self, logical_address: u16) -> bool {
        let now = tokio::time::Instant::now();
        let mut triggered = lock_mutex(&self.variant_detection_triggered);
        match triggered.get(&logical_address) {
            Some(last) if now.saturating_duration_since(*last) < VARIANT_DETECTION_VAM_DEBOUNCE => {
                false
            }
            _ => {
                triggered.insert(logical_address, now);
                true
            }
        }
    }
}

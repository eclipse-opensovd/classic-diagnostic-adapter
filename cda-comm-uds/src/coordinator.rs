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

//! Per-ECU state coordinator implemented as a kameo actor.
//!
//! The [`EcuCoordinator`] actor serializes connectivity state mutations for a single ECU.
//! Variant detection writes happen directly via `std::sync::RwLock` (from `EcuManager`),
//! while disconnect events go through the actor to avoid races.
//!
#![cfg_attr(
    nightly,
    allow(
        unknown_lints,
        clippy::unused_async_trait_impl,
        reason = "The `Actor` derive macro generates async trait impls that may have no `.await`"
    )
)]
//! Reads go directly through [`EcuCoordinatorHandle::state`] (a `std::sync::RwLock`)
//! without touching the actor mailbox.

use cda_interfaces::{
    Connectivity, EcuRuntimeState, EcuState, VariantState, dlt_ctx, util::std_ext,
};
use kameo::{
    Actor,
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};

/// The kameo actor that serializes connectivity state mutations for one ECU.
#[derive(Actor)]
pub struct EcuCoordinator {
    /// Shared runtime state, also held by [`EcuCoordinatorHandle`] for direct synchronous reads.
    state: EcuRuntimeState,
    ecu_name: String,
    /// When `true`, `EcuDisconnected` messages are suppressed.
    /// Set during variant detection to prevent timeout-triggered disconnects
    /// from racing with the detection result. `EcuConnectionLost` is not
    /// affected: nothing would report a lost connection a second time.
    suppress_disconnect: bool,
}

impl EcuCoordinator {
    fn mark_disconnected(&self) {
        let mut ecu_state = std_ext::lock_write(&self.state.ecu_state);

        if ecu_state.connectivity.is_online() {
            tracing::info!(
                ecu = %self.ecu_name,
                dlt_context = dlt_ctx!("UDS"),
                previous = ?ecu_state.connectivity,
                "ECU offline"
            );
            let variant_reset = ecu_state.mark_unreachable();
            let variant_state = variant_reset.then(|| ecu_state.variant_state.clone());
            drop(ecu_state);
            if let Some(variant_state) = variant_state {
                self.state.publish_variant_state(variant_state);
            }
            // The ECU may lose its authenticated state while unreachable. A pending
            // expiration finds the ECU deauthenticated and sends nothing.
            *std_ext::lock_write(&self.state.authentication) =
                cda_interfaces::authentication::AuthenticationState::default();
        } else {
            tracing::debug!(
                ecu = %self.ecu_name,
                current = ?ecu_state.connectivity,
                "ECU disconnect received but already Offline..skipping"
            );
        }
    }
}

/// Cloneable handle providing read access and actor messaging for one ECU.
///
/// Distributed to all components that need to read or mutate ECU runtime state.
/// Direct reads via [`Self::state`] bypass the mailbox; mutations go through
/// [`Self::actor_ref`].
#[derive(Clone)]
pub struct EcuCoordinatorHandle {
    /// Actor reference for sending mutation messages.
    pub actor_ref: ActorRef<EcuCoordinator>,
    /// Shared state for direct synchronous reads. The actor is the sole writer
    /// for connectivity; variant detection writes directly.
    pub state: EcuRuntimeState,
    /// Serializes variant detections for this ECU (held for the duration of
    /// one `detect_variant` run); see [`Self::begin_detection`].
    detection_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Trigger generation for detections on this handle; see
    /// [`Self::begin_detection`].
    detection_generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Set by a (re)connect, cleared when a detection starts; see
    /// [`Self::connected_since_detection`].
    connected_since_detection: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl EcuCoordinatorHandle {
    /// Spawn a new coordinator actor for the given ECU.
    ///
    /// Returns a handle that can be cloned and distributed to all consumers.
    #[must_use]
    pub fn spawn(ecu_name: String) -> Self {
        let state = EcuRuntimeState::new();
        Self::spawn_with_state(ecu_name, state)
    }

    /// Spawn a coordinator actor sharing an existing [`EcuRuntimeState`].
    ///
    /// Use this when the `EcuManager` already owns the `EcuRuntimeState`
    /// and the coordinator should operate on the same instance.
    #[must_use]
    pub fn spawn_with_state(ecu_name: String, state: EcuRuntimeState) -> Self {
        let actor_ref = EcuCoordinator::spawn(EcuCoordinator {
            state: state.clone(),
            ecu_name,
            suppress_disconnect: false,
        });
        Self {
            actor_ref,
            state,
            detection_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            detection_generation: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            connected_since_detection: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                false,
            )),
        }
    }

    /// Records that the ECU's transport (re)connected.
    pub fn record_connected(&self) {
        self.connected_since_detection
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Records that a detection starts now, so it counts for every connect recorded before.
    pub fn record_detection_started(&self) {
        self.connected_since_detection
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Whether the transport connected after the last detection started. The
    /// verdict of that detection may come from the replaced connection, so it
    /// must not be taken for the state of the ECU, whatever it says.
    #[must_use]
    pub fn connected_since_detection(&self) -> bool {
        self.connected_since_detection
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Read the current ECU status (synchronous, no mailbox round-trip).
    #[must_use]
    pub fn ecu_status(&self) -> EcuState {
        self.state.status()
    }

    /// Read the current connectivity (synchronous).
    #[must_use]
    pub fn connectivity(&self) -> Connectivity {
        std_ext::lock_read(&self.state.ecu_state).connectivity
    }

    /// Read a service state by SID (synchronous).
    #[must_use]
    pub fn get_service_state(&self, sid: u8) -> Option<String> {
        std_ext::lock_read(&self.state.service_states)
            .get(&sid)
            .cloned()
    }

    /// Claims the variant-detection lock of this handle (the group
    /// representative's, for duplicate groups): detection writes the state of
    /// every group member, so two members must never detect concurrently - a
    /// reconnect burst would otherwise race concurrent detections
    /// last-writer-wins, and a stale run against an already replaced
    /// connection could overwrite the state a successful run just wrote.
    ///
    /// Entrants coalesce: every caller bumps the trigger generation before
    /// waiting for the lock, and a waiter that acquires it only proceeds if
    /// it is still the newest trigger. This bounds a burst to the in-flight
    /// run plus one fresh run, instead of draining stale (potentially
    /// 10s-timeout) detections one at a time.
    ///
    /// Returns the guard to hold for the duration of the detection run, or
    /// `None` when this trigger was superseded by a newer one and the caller
    /// should skip its run entirely.
    pub async fn begin_detection(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let my_generation = self
            .detection_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .wrapping_add(1);
        let guard = std::sync::Arc::clone(&self.detection_lock)
            .lock_owned()
            .await;
        if self
            .detection_generation
            .load(std::sync::atomic::Ordering::SeqCst)
            == my_generation
        {
            Some(guard)
        } else {
            None
        }
    }

    /// Acquires the variant-detection slot without coalescing the caller.
    ///
    /// Explicit client requests use this path: each request must wait for any
    /// in-flight detection and then perform its own fresh probe. Automatic
    /// discovery and reconnect triggers use [`Self::begin_detection`] instead,
    /// so bursts of those triggers can still be coalesced.
    pub async fn begin_forced_detection(&self) -> tokio::sync::OwnedMutexGuard<()> {
        std::sync::Arc::clone(&self.detection_lock)
            .lock_owned()
            .await
    }
}

/// Set a single service state entry (e.g. session or security level after UDS response).
pub struct SetServiceState {
    /// UDS service identifier (SID).
    pub sid: u8,
    /// New state value (e.g. "extended", "`level_42`").
    pub value: String,
}

impl Message<SetServiceState> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: SetServiceState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::debug!(
            ecu = %self.ecu_name,
            sid = msg.sid,
            value = %msg.value,
            "Setting service state"
        );
        std_ext::lock_write(&self.state.service_states).insert(msg.sid, msg.value);
    }
}

/// Set default service states (session, security, DTC, comm control) if not already present.
pub struct SetDefaultStates {
    /// Default values to insert if missing: `(SID, default_value)`.
    pub defaults: Vec<(u8, String)>,
}

impl Message<SetDefaultStates> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: SetDefaultStates,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let mut service_states = std_ext::lock_write(&self.state.service_states);
        for (sid, default_value) in msg.defaults {
            service_states.entry(sid).or_insert(default_value);
        }
    }
}

/// Clear all service states message
pub struct ClearServiceStates;

impl Message<ClearServiceStates> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: ClearServiceStates,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::debug!(
            ecu = %self.ecu_name,
            "Clearing all service states"
        );
        std_ext::lock_write(&self.state.service_states).clear();
    }
}

/// ECU disconnected event -> sets connectivity to Offline.
///
/// Transitions from `Online` or `AssumedOnline` to `Offline`. If already `Offline`, this
/// is a no-op. An ECU that was online in the current session keeps its variant and is
/// reported as Disconnected. An `AssumedOnline` ECU loses its restored variant and is
/// reported as Offline, see [`EcuState::mark_unreachable`].
pub struct EcuDisconnected;

impl Message<EcuDisconnected> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: EcuDisconnected,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.suppress_disconnect {
            tracing::debug!(
                ecu = %self.ecu_name,
                "ECU disconnect suppressed during variant detection"
            );
            return;
        }

        self.mark_disconnected();
    }
}

/// The transport lost the connection to the ECU's gateway -> sets connectivity to Offline.
///
/// Unlike [`EcuDisconnected`] this is applied during variant detection too. A send
/// timeout there says little, and the members of a duplicate group sharing the
/// transport would stay offline without a reconnect event. A lost connection is
/// reported once and is followed by [`EcuConnected`] after the reconnect.
pub struct EcuConnectionLost;

impl Message<EcuConnectionLost> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: EcuConnectionLost,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.mark_disconnected();
    }
}

/// ECU connected event -> sets connectivity to Online and clears variant for re-detection.
///
/// Only transitions from `Offline` to `Online`. If already `Online` or `AssumedOnline`,
/// this is a no-op: an `AssumedOnline` ECU keeps its restored variant until it is
/// contacted, so connecting its gateway does not trigger a re-detection.
/// Variant state is cleared to `NotTested` because the ECU may have rebooted while offline
/// (e.g. into a different session/variant).
///
/// Replies with `true` when an actual `Offline` -> `Online` transition happened, so the
/// caller can push a variant re-detection; the pre-send guard alone would leave the ECU
/// `NotTested` until the next UDS request arrives.
///
/// The cleared state is also published to the variant-state watch channel, so
/// the two stores in [`EcuRuntimeState`] stay consistent - see
/// [`MarkAsDuplicate`] for why that matters.
pub struct EcuConnected;

impl Message<EcuConnected> for EcuCoordinator {
    type Reply = bool;

    async fn handle(
        &mut self,
        _msg: EcuConnected,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let transitioned = {
            let mut ecu_state = std_ext::lock_write(&self.state.ecu_state);

            if ecu_state.connectivity == Connectivity::Offline {
                tracing::info!(
                    ecu = %self.ecu_name,
                    dlt_context = dlt_ctx!("UDS"),
                    "ECU online"
                );
                ecu_state.connectivity = Connectivity::Online;
                ecu_state.variant_state = VariantState::NotTested;
                ecu_state.variant_index = None;
                true
            } else {
                tracing::debug!(
                    ecu = %self.ecu_name,
                    current = ?ecu_state.connectivity,
                    "ECU connected received but already (assumed) Online..skipping"
                );
                false
            }
        };

        // Publish outside the write lock, only for a real transition.
        // `uds_ecu_handle_variant_detection_concluded` takes its verdict from
        // the watch channel, so leaving the pre-reconnect `Detected` there
        // would let a request through against a variant this reconnect just
        // invalidated.
        if transitioned {
            self.state.publish_variant_state(VariantState::NotTested);
        }

        transitioned
    }
}

/// ECU replied to a diagnostic request -> confirms an `AssumedOnline` ECU as `Online`.
///
/// Any other connectivity is left unchanged: `Online` stays `Online`, and `Offline` is
/// only left through a connect or variant detection.
pub struct EcuResponded;

impl Message<EcuResponded> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: EcuResponded,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let mut ecu_state = std_ext::lock_write(&self.state.ecu_state);
        if ecu_state.connectivity == Connectivity::AssumedOnline {
            tracing::info!(
                ecu = %self.ecu_name,
                dlt_context = dlt_ctx!("UDS"),
                "ECU online, the restored ECU responded"
            );
            ecu_state.connectivity = Connectivity::Online;
        }
    }
}

/// Suppress disconnect events for this ECU during variant detection.
///
/// Uses `ask` (request-response) to guarantee the suppression is active
/// before variant detection sends begin.
pub struct SuppressDisconnectHandling;

impl Message<SuppressDisconnectHandling> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: SuppressDisconnectHandling,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::trace!(
            ecu = %self.ecu_name,
            "Variant detection starting. Suppressing disconnect events"
        );
        self.suppress_disconnect = true;
    }
}

/// Re-enable disconnect events after variant detection completes.
pub struct RestoreDisconnectHandling;

impl Message<RestoreDisconnectHandling> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RestoreDisconnectHandling,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::trace!(
            ecu = %self.ecu_name,
            "Variant detection finished. Re-enabling disconnect events"
        );
        self.suppress_disconnect = false;
    }
}

/// Mark ECU as having duplicate logical addresses.
///
/// Writes both halves of [`EcuRuntimeState`]'s variant state: the `EcuState`
/// snapshot and the watch channel. They are independent stores, and
/// `uds_ecu_handle_variant_detection_concluded` reads the snapshot for its
/// early-out but the channel for its verdict, so a writer that updates only
/// one can make that gate report a conclusion the ECU never reached.
pub struct MarkAsDuplicate;

impl Message<MarkAsDuplicate> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: MarkAsDuplicate,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::warn!(
            ecu = %self.ecu_name,
            "Marking ECU as duplicate"
        );
        {
            let mut ecu_state = std_ext::lock_write(&self.state.ecu_state);
            ecu_state.variant_state = VariantState::Duplicate;
            ecu_state.variant_index = None;
        }
        // Keep the watch channel in step with `ecu_state`; published outside
        // the write lock.
        self.state.publish_variant_state(VariantState::Duplicate);
    }
}

/// Mark ECU as having no variant detected (detection failed, no fallback).
///
/// Writes both the `EcuState` snapshot and the watch channel; see
/// [`MarkAsDuplicate`].
pub struct MarkAsNoVariantDetected;

impl Message<MarkAsNoVariantDetected> for EcuCoordinator {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: MarkAsNoVariantDetected,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        tracing::warn!(
            ecu = %self.ecu_name,
            "Marking ECU as no-variant-detected"
        );
        {
            let mut ecu_state = std_ext::lock_write(&self.state.ecu_state);
            ecu_state.variant_state = VariantState::NotDetected;
            ecu_state.variant_index = None;
        }
        // Keep the watch channel in step with `ecu_state`; published outside
        // the write lock.
        self.state.publish_variant_state(VariantState::NotDetected);
    }
}

#[cfg(test)]
mod tests {
    use cda_interfaces::{Connectivity, VariantState, service_ids};

    use super::*;

    fn spawn_test_coordinator(ecu_name: &str) -> EcuCoordinatorHandle {
        EcuCoordinatorHandle::spawn(ecu_name.to_owned())
    }

    #[tokio::test]
    async fn initial_state_is_offline_not_tested() {
        let handle = spawn_test_coordinator("TestECU");
        let status = handle.ecu_status();
        assert_eq!(status.connectivity, Connectivity::Offline);
        assert_eq!(status.variant_state, VariantState::NotTested);
    }

    #[tokio::test]
    async fn set_service_state_updates_state() {
        let handle = spawn_test_coordinator("TestECU");
        handle
            .actor_ref
            .tell(SetServiceState {
                sid: service_ids::SESSION_CONTROL,
                value: "extended".to_owned(),
            })
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        let session = handle.get_service_state(service_ids::SESSION_CONTROL);
        assert_eq!(session, Some("extended".to_owned()));
    }

    #[tokio::test]
    async fn set_default_states_does_not_override_existing() {
        let handle = spawn_test_coordinator("TestECU");

        handle
            .actor_ref
            .tell(SetServiceState {
                sid: service_ids::SESSION_CONTROL,
                value: "programming".to_owned(),
            })
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        handle
            .actor_ref
            .tell(SetDefaultStates {
                defaults: vec![
                    (service_ids::SESSION_CONTROL, "default".to_owned()),
                    (service_ids::SECURITY_ACCESS, "locked".to_owned()),
                ],
            })
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(
            handle.get_service_state(service_ids::SESSION_CONTROL),
            Some("programming".to_owned()),
            "Existing state must not be overridden"
        );
        assert_eq!(
            handle.get_service_state(service_ids::SECURITY_ACCESS),
            Some("locked".to_owned()),
            "Missing state should be inserted"
        );
    }

    #[tokio::test]
    async fn clear_service_states_empties_map() {
        let handle = spawn_test_coordinator("TestECU");
        handle
            .actor_ref
            .tell(SetServiceState {
                sid: service_ids::SESSION_CONTROL,
                value: "extended".to_owned(),
            })
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        handle
            .actor_ref
            .tell(ClearServiceStates)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert!(
            handle
                .get_service_state(service_ids::SESSION_CONTROL)
                .is_none()
        );
    }

    #[tokio::test]
    async fn ecu_disconnected_transitions_online_to_offline() {
        let handle = spawn_test_coordinator("TestECU");
        // Set to Online first
        handle.state.ecu_state.write().unwrap().connectivity = Connectivity::Online;

        handle
            .actor_ref
            .tell(EcuDisconnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.connectivity(), Connectivity::Offline);
        // Variant state should be untouched
        assert_eq!(handle.ecu_status().variant_state, VariantState::NotTested);
    }

    #[tokio::test]
    async fn ecu_disconnected_resets_authentication_state() {
        use cda_interfaces::authentication::{AuthenticationState, AuthenticationStatus};

        let handle = spawn_test_coordinator("TestECU");
        handle.state.ecu_state.write().unwrap().connectivity = Connectivity::Online;
        handle.state.authentication.write().unwrap().status = AuthenticationStatus::Authenticated;

        handle
            .actor_ref
            .tell(EcuDisconnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(
            *handle.state.authentication.read().unwrap(),
            AuthenticationState::default()
        );
    }

    #[tokio::test]
    async fn ecu_disconnected_is_noop_when_already_offline() {
        let handle = spawn_test_coordinator("TestECU");
        // Initial state is Offline

        handle
            .actor_ref
            .tell(EcuDisconnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.connectivity(), Connectivity::Offline);
    }

    #[tokio::test]
    async fn ecu_disconnected_preserves_variant() {
        let handle = spawn_test_coordinator("TestECU");
        // Set Online + Detected variant
        {
            let mut ecu_state = handle.state.ecu_state.write().unwrap();
            ecu_state.connectivity = Connectivity::Online;
            ecu_state.variant_state = VariantState::Detected {
                name: "MyVariant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            };
            ecu_state.variant_index = Some(3);
        }

        handle
            .actor_ref
            .tell(EcuDisconnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        let status = handle.ecu_status();
        assert_eq!(status.connectivity, Connectivity::Offline);
        assert_eq!(
            status.variant_state,
            VariantState::Detected {
                name: "MyVariant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            }
        );
        assert_eq!(status.variant_index, Some(3));
    }

    /// An `AssumedOnline` ECU was never confirmed in this session: a disconnect
    /// discards its restored variant, so it is reported Offline, not Disconnected.
    /// [[ test~ecu-state-assumed-online-unreachable-is-offline, An unreachable assumed online ECU becomes Offline and loses its restored variant, test ]]
    #[tokio::test]
    async fn ecu_disconnected_resets_assumed_online_to_offline() {
        let handle = spawn_test_coordinator("TestECU");
        {
            let mut ecu_state = handle.state.ecu_state.write().unwrap();
            ecu_state.connectivity = Connectivity::AssumedOnline;
            ecu_state.variant_state = VariantState::Detected {
                name: "RestoredVariant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            };
            ecu_state.variant_index = Some(3);
        }
        let mut variant_rx = handle.state.variant_state_rx();
        variant_rx.mark_unchanged();

        handle
            .actor_ref
            .ask(EcuDisconnected)
            .await
            .expect("Actor should be alive");

        let status = handle.ecu_status();
        assert_eq!(status.connectivity, Connectivity::Offline);
        assert_eq!(status.variant_state, VariantState::NotTested);
        assert_eq!(status.variant_index, None);
        assert!(
            variant_rx.has_changed().unwrap(),
            "the reset variant must be published"
        );
        assert_eq!(*variant_rx.borrow(), VariantState::NotTested);
    }

    #[tokio::test]
    async fn mark_as_duplicate_sets_state() {
        let handle = spawn_test_coordinator("TestECU");
        handle
            .actor_ref
            .tell(MarkAsDuplicate)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.ecu_status().variant_state, VariantState::Duplicate);
        assert_eq!(
            *handle.state.variant_state_rx().borrow(),
            VariantState::Duplicate,
            "watch channel must track the EcuState snapshot"
        );
    }

    #[tokio::test]
    async fn ecu_connected_transitions_offline_to_online() {
        let handle = spawn_test_coordinator("TestECU");
        // Initial state is Offline + NotTested

        handle
            .actor_ref
            .tell(EcuConnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.connectivity(), Connectivity::Online);
        assert_eq!(handle.ecu_status().variant_state, VariantState::NotTested);
    }

    #[tokio::test]
    async fn ecu_connected_clears_variant_for_redetection() {
        let handle = spawn_test_coordinator("TestECU");
        // Simulate: was Online+Detected, then disconnected (Offline+Detected)
        {
            let mut ecu_state = handle.state.ecu_state.write().unwrap();
            ecu_state.connectivity = Connectivity::Offline;
            ecu_state.variant_state = VariantState::Detected {
                name: "Application".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            };
            ecu_state.variant_index = Some(2);
        }

        handle
            .actor_ref
            .tell(EcuConnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        let status = handle.ecu_status();
        assert_eq!(status.connectivity, Connectivity::Online);
        assert_eq!(status.variant_state, VariantState::NotTested);
        assert_eq!(status.variant_index, None);
    }

    /// Regression: `EcuConnected` used to clear `EcuState::variant_state` to
    /// `NotTested` without publishing, leaving the pre-reconnect `Detected` in
    /// the watch channel. `uds_ecu_handle_variant_detection_concluded` takes
    /// its verdict from that channel, so it reported "detection concluded" for
    /// an ECU that had just been invalidated, and the send went out against the
    /// stale variant's service definitions.
    #[tokio::test]
    async fn ecu_connected_publishes_the_cleared_variant_state() {
        let handle = spawn_test_coordinator("TestECU");
        let detected = VariantState::Detected {
            name: "Application".to_owned(),
            is_base_variant: false,
            is_fallback: false,
        };
        // A concluded detection leaves both stores in agreement, the way the
        // cda-core writers do; then the ECU drops.
        {
            let mut ecu_state = handle.state.ecu_state.write().unwrap();
            ecu_state.connectivity = Connectivity::Offline;
            ecu_state.variant_state = detected.clone();
            ecu_state.variant_index = Some(2);
        }
        handle.state.publish_variant_state(detected);
        let rx = handle.state.variant_state_rx();

        handle
            .actor_ref
            .tell(EcuConnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.ecu_status().variant_state, VariantState::NotTested);
        assert_eq!(
            *rx.borrow(),
            VariantState::NotTested,
            "a reconnect must invalidate the variant in both stores"
        );
    }

    /// The no-op branch changes nothing, so it must not wake watchers either.
    #[tokio::test]
    async fn ecu_connected_noop_does_not_publish() {
        let handle = spawn_test_coordinator("TestECU");
        let detected = VariantState::Detected {
            name: "Application".to_owned(),
            is_base_variant: false,
            is_fallback: false,
        };
        {
            let mut ecu_state = handle.state.ecu_state.write().unwrap();
            ecu_state.connectivity = Connectivity::Online;
            ecu_state.variant_state = detected.clone();
        }
        handle.state.publish_variant_state(detected.clone());
        // `subscribe` marks the current value as seen, so `has_changed` below
        // reports only what this message published.
        let rx = handle.state.variant_state_rx();

        handle
            .actor_ref
            .tell(EcuConnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert!(
            !rx.has_changed().expect("sender is alive"),
            "an already-Online ECU must not publish a variant-state change"
        );
        assert_eq!(*rx.borrow(), detected);
    }

    #[tokio::test]
    async fn ecu_connected_is_noop_when_already_online() {
        let handle = spawn_test_coordinator("TestECU");
        handle.state.ecu_state.write().unwrap().connectivity = Connectivity::Online;

        handle
            .actor_ref
            .tell(EcuConnected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.connectivity(), Connectivity::Online);
    }

    #[tokio::test]
    async fn mark_as_no_variant_detected_sets_state() {
        let handle = spawn_test_coordinator("TestECU");
        handle
            .actor_ref
            .tell(MarkAsNoVariantDetected)
            .await
            .expect("Actor should be alive");
        tokio::task::yield_now().await;

        assert_eq!(handle.ecu_status().variant_state, VariantState::NotDetected);
        assert_eq!(
            *handle.state.variant_state_rx().borrow(),
            VariantState::NotDetected,
            "watch channel must track the EcuState snapshot"
        );
    }

    // begin_detection: serialization + trigger coalescing

    #[tokio::test]
    async fn begin_detection_grants_the_guard_when_uncontended() {
        let handle = spawn_test_coordinator("TestECU");
        let guard = handle.begin_detection().await;
        assert!(guard.is_some(), "sole entrant must get the guard");
        // Releasing and re-entering works (generation moved on, no stale skip).
        // The lock is not reentrant: calling again while this guard is alive
        // would block until it is dropped - here, forever.
        drop(guard);
        assert!(handle.begin_detection().await.is_some());
    }

    #[tokio::test]
    async fn begin_detection_coalesces_a_burst_to_the_newest_trigger() {
        let handle = spawn_test_coordinator("TestECU");

        // Entrant 1 runs and holds the lock.
        let in_flight = handle.begin_detection().await.expect("first entrant");

        // Entrants 2 and 3 queue up behind it, in order (each is polled
        // until it is parked on the lock before the next one bumps the
        // generation, so the mutex queue order matches the trigger order).
        let h2 = handle.clone();
        let waiter2 = tokio::spawn(async move { h2.begin_detection().await });
        tokio::task::yield_now().await;
        let h3 = handle.clone();
        let waiter3 = tokio::spawn(async move { h3.begin_detection().await });
        tokio::task::yield_now().await;

        // The in-flight run finishes; the queued triggers resolve.
        // Awaiting the waiters below before dropping the guard would hang.
        drop(in_flight);
        let second = waiter2.await.expect("waiter 2 must not panic");
        let third = waiter3.await.expect("waiter 3 must not panic");

        // The stale intermediate trigger is skipped, the newest one runs.
        assert!(second.is_none(), "superseded trigger must be skipped");
        assert!(third.is_some(), "newest trigger must run");
    }
}

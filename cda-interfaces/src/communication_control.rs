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

//! Shared contracts for managed diagnostic communication lifecycle control.
//!
//! [[ dimpl~communication-control-contracts, Communication lifecycle contracts, dimpl ]]
pub mod access;
pub mod doip_connect;
pub mod error;
pub mod operation;
// Private: `SwappableGateway` is minted only via `ComponentSlot::transport_control`.
mod swappable_gateway;

use std::time::Duration;

pub mod disable;

pub use access::{
    CommunicationAccess, CommunicationError, CommunicationGuard, CommunicationState,
    PreemptibleCommunicationGuard,
};
use async_trait::async_trait;
pub use disable::{
    CommunicationInUse, DisableCommunication, DisableError, DisableGuard, DisableReason,
};
pub use doip_connect::{DoipConnect, DoipEndpoint};
pub use error::CommControlError;
pub use operation::{
    ActivationCause, CommunicationOperation, CommunicationOperationFailure, DetectionPhase,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

/// Physical diagnostic transport state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportState {
    /// Communication is disabled (connections torn down, no traffic).
    Disabled,
    /// Communication is being enabled (gateway sequence in progress).
    Enabling,
    /// Communication is active and operational.
    Enabled,
    /// Communication is being disabled (connections being torn down).
    Disabling,
    /// Communication initialization or runtime failed.
    Failed,
}

/// Tracks the transport status.
///
/// # Ownership model
///
/// Each layer owns its own, unshared tracker: the diagnostic transport router
/// one, and each gateway (`DoipDiagGateway`, `CanDiagGateway`) one. When the
/// router calls `gateway.enable()`, both transition their own tracker. External
/// consumers only ever observe the router's, via the transport-control view
/// minted from `ComponentSlot::transport_control`.
///
/// A gateway's own tracker serves its `enable()` idempotency short-circuit, and
/// is the only source of truth when the gateway is used without a router (tests,
/// shutdown).
///
/// This type only tracks state. Serializing a complete lifecycle operation is
/// the job of the operation mutex each layer already owns.
pub struct TransportStateTracker {
    state: RwLock<TransportState>,
}

impl TransportStateTracker {
    /// Creates a tracker initialized to `state`.
    #[must_use]
    pub fn new(state: TransportState) -> Self {
        Self {
            state: RwLock::new(state),
        }
    }

    /// Updates the communication state.
    pub async fn transition(&self, state: TransportState) {
        *self.state.write().await = state;
    }

    /// Returns the current communication state.
    pub async fn state(&self) -> TransportState {
        *self.state.read().await
    }

    /// Returns whether communication is enabled.
    pub async fn active(&self) -> bool {
        self.state().await == TransportState::Enabled
    }
}

/// Restartable-transport lifecycle scaffolding shared by gateway
/// implementations (`DoipDiagGateway`, `CanDiagGateway`): one mutex serializing
/// `enable`/`disable` transitions and holding the transport-specific
/// background-task state `Operation`, alongside a [`TransportStateTracker`].
pub struct GatewayLifecycle<Operation> {
    /// Serializes lifecycle transitions and protects `Operation`'s background-task handles.
    pub operation: Mutex<Operation>,
    /// Transport-state tracker. See [`TransportStateTracker`].
    pub coordinator: TransportStateTracker,
}

impl<Operation: Default> GatewayLifecycle<Operation> {
    /// Creates lifecycle scaffolding starting at `initial`, with a
    /// default-initialized (empty) `Operation`.
    #[must_use]
    pub fn new(initial: TransportState) -> Self {
        Self {
            operation: Mutex::new(Operation::default()),
            coordinator: TransportStateTracker::new(initial),
        }
    }
}

/// Controls when diagnostic transport network activation begins.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub enum CommunicationInitMode {
    /// Whole-vehicle communication is initialized immediately during startup,
    /// always with a full VIR/VAM discovery. A persisted ECU topology
    /// is never used to skip that discovery, but detection results are still
    /// persisted when [`EcuListPersistenceSettings::enabled`] is set.
    #[default]
    Always,
    /// Whole-vehicle communication is initialized immediately during startup.
    /// A full VIR/VAM discovery only runs when no persisted ECU
    /// topology exists. Otherwise the persisted gateways are reconnected
    /// directly and their ECUs restored from the persisted state.
    ///
    /// Equivalent to [`Always`](Self::Always) while
    /// [`EcuListPersistenceSettings::enabled`] is `false`, since no persisted
    /// topology can exist then.
    WhenNotPersisted,
    /// Communication stays uninitialized at startup. HTTP/SOVD start first, and
    /// the first qualifying ECU diagnostic request, or an explicit
    /// `CommunicationPlugin::activate()` call, triggers one whole-vehicle
    /// initialization.
    OnDemand,
    /// Communication stays uninitialized at startup and ordinary activation
    /// (startup, plugin `activate()`, ECU diagnostic requests) is rejected
    /// without any vehicle-network activity.
    ///
    /// Plugin policy, not a framework invariant. The default plugin implements
    /// this mode by rejecting `activate()` and `request_activate()`. A custom
    /// plugin may choose a different policy.
    Disabled,
}

/// Controls whether whole-vehicle variant detection runs *automatically* when
/// communication is enabled.
///
/// Independent of [`CommunicationInitMode`], which decides *when* communication
/// comes up. Gates only the registered [`CommunicationVariantDetection`]
/// implementation, never the transport or the [`CommunicationLifecycle`] hooks.
///
/// Neither value disables detection outright. An explicit
/// `CommunicationPlugin::trigger_detection()` runs the detector in both.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub enum VariantDetectionMode {
    /// The registered detector runs as the last stage of every activation.
    #[default]
    Always,
    /// Activation brings the transport and the lifecycle hooks up only.
    ///
    /// Nothing settles [`VariantState`](crate::ecumanager::VariantState) on its
    /// own, so variant-dependent surfaces (resource listings under an ECU,
    /// request/response schemas) report not-ready until detection is triggered
    /// explicitly. Intended for deployments whose communication plugin owns the
    /// detection decision itself.
    Never,
}

/// Controls behavior of diagnostic transport after a runtime database update.
///
/// An update always takes the exclusive disable lease, so communication is
/// unavailable for its duration. This decides only what happens to the lease
/// once the update finishes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum PostUpdateCommunicationMode {
    /// After update, bring communication back up. Resumes the transport the
    /// update displaced, and requests activation if it started from a deferred
    /// runtime. That request is subject to `init_mode`, so under `Disabled`
    /// communication stays down regardless.
    #[default]
    Enabled,
    /// After update, leave communication deferred, even if the update displaced
    /// an enabled runtime. The transport stays down until triggered.
    Deferred,
}

/// Controls how spontaneous vehicle announcements (VAMs received outside of a
/// VIR/VAM discovery) are handled once communication is enabled.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub enum VamHandlingMode {
    /// Every announcement of a known gateway connects it and triggers variant
    /// detection (default).
    #[default]
    Always,
    /// Announcements are only handled while a persisted topology exists, then
    /// like `always`. Behaves like `never` while ECU list persistence is disabled.
    PersistedOnly,
    /// The spontaneous VAM listener is not started.
    Never,
}

/// Default retry hint for requests deferred while communication starts.
pub const DEFAULT_DEFERRED_RETRY_AFTER: Duration = Duration::from_secs(30);

/// Default upper bound for each `networkreset` rediscovery wait.
pub const DEFAULT_NETWORK_RESET_REDISCOVERY_TIMEOUT: Duration = Duration::from_secs(60);
/// Default time (in milliseconds) an exclusive disable waits for in-flight
/// diagnostic requests to finish, see
/// [`CommunicationSettings::disable_drain_timeout_ms`].
pub const DEFAULT_DISABLE_DRAIN_TIMEOUT_MS: u64 = 5000;

/// Persistence of the detected ECU/gateway topology across restarts.
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, schemars::JsonSchema,
)]
pub struct EcuListPersistenceSettings {
    /// When `true`, the detected topology is persisted after every detection
    /// run and `last_seen` timestamps are written back at shutdown. With
    /// `init_mode = "WhenNotPersisted"` (or `OnDemand`/`Disabled` once
    /// triggered), a persisted topology is reused instead of a full
    /// VIR/VAM discovery. When `false` (default), the persisted
    /// topology is never read or written. Requires `DoIP` (`doip.enabled =
    /// true`); without `DoIP` it behaves as `false`.
    pub enabled: bool,
}

/// Settings read by the topology plugin. They are part of the `communication`
/// config section (flattened into [`CommunicationSettings`]).
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, schemars::JsonSchema,
)]
pub struct TopologySettings {
    /// Persistence of the detected ECU/gateway topology.
    pub ecu_list_persistence: EcuListPersistenceSettings,
    /// Handling of spontaneous vehicle announcements (VAMs):
    /// - "Always": connect announced gateways and detect their ECUs (default).
    /// - "PersistedOnly": only while a persisted topology exists; like "Never"
    ///   while `ecu_list_persistence` is disabled.
    /// - "Never": do not listen for spontaneous announcements.
    pub vam_handling_mode: VamHandlingMode,
}

/// Transport initialization and runtime settings.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, schemars::JsonSchema)]
pub struct CommunicationSettings {
    /// Controls when diagnostic transport network activation begins:
    /// - "Always": whole-vehicle communication initializes eagerly at startup,
    ///   always with a full VIR discovery (default).
    /// - "WhenNotPersisted": like "Always", but a persisted topology (see
    ///   `ecu_list_persistence`) is reused instead of a VIR discovery.
    /// - "OnDemand": HTTP/SOVD starts first. The first qualifying ECU diagnostic
    ///   request, or an explicit `activate()` call, triggers initialization.
    /// - "Disabled": HTTP/SOVD starts first. The default communication plugin
    ///   provides no activation path. Only an explicit detection request
    ///   (`trigger_detection()`) or a `networkreset` rediscovery brings the
    ///   transport up.
    pub init_mode: CommunicationInitMode,
    /// Controls whether enabling communication also runs whole-vehicle variant
    /// detection:
    /// - "Always": the registered detector runs as the last stage of every
    ///   activation (default).
    /// - "Never": activation brings the transport and its lifecycle hooks up
    ///   only, so variant-dependent surfaces report not-ready until detection is
    ///   triggered explicitly.
    pub variant_detection: VariantDetectionMode,
    /// Controls transport behavior after a runtime database update:
    /// - "Enabled": resume the transport the update displaced, requesting
    ///   activation if it started from a deferred runtime, subject to `init_mode`
    ///   (default).
    /// - "Deferred": leave communication deferred even if the update displaced
    ///   an enabled runtime. The transport stays down until triggered.
    pub post_update_mode: PostUpdateCommunicationMode,
    /// The value (in seconds) for the HTTP `Retry-After` header returned when a
    /// diagnostic request arrives while initialization is still pending.
    pub deferred_retry_after_seconds: u64,
    /// Upper bound in seconds of each `networkreset` wait, must be greater than 0: first for
    /// the bring-up of the rediscovery, including its variant detection, then for the
    /// resulting rediscovery to settle (and be persisted, if enabled).
    pub network_reset_rediscovery_timeout_seconds: u64,
    /// How long (in milliseconds) an exclusive disable, i.e. for a runtime
    /// update or a network reset, waits for in-flight diagnostic requests and variant detection
    /// to finish before refusing. New requests are refused while it waits.
    /// Background tester present never blocks a disable. `0` refuses
    /// immediately while any request is in flight.
    pub disable_drain_timeout_ms: u64,
    /// Topology plugin settings (`ecu_list_persistence`, `vam_handling_mode`).
    #[serde(flatten)]
    pub topology: TopologySettings,
}

impl Default for CommunicationSettings {
    fn default() -> Self {
        Self {
            init_mode: CommunicationInitMode::default(),
            variant_detection: VariantDetectionMode::default(),
            post_update_mode: PostUpdateCommunicationMode::default(),
            deferred_retry_after_seconds: DEFAULT_DEFERRED_RETRY_AFTER.as_secs(),
            network_reset_rediscovery_timeout_seconds: DEFAULT_NETWORK_RESET_REDISCOVERY_TIMEOUT
                .as_secs(),
            disable_drain_timeout_ms: DEFAULT_DISABLE_DRAIN_TIMEOUT_MS,
            topology: TopologySettings::default(),
        }
    }
}

/// Trait for controlling the diagnostic transport lifecycle.
///
/// # Layered implementations
///
/// The intended call chain is:
///
/// ```text
/// CommunicationHandle -> SwappableGateway -> DiagnosticTransportRouter -> Gateways
/// ```
///
/// The coordinator calls `state()` on the outermost implementor to populate
/// operation results. It never reaches through to query individual gateway state.
#[async_trait]
pub trait TransportControl: Send + Sync + 'static {
    /// Start the diagnostic transport sequence.
    /// This must be idempotent.
    ///
    /// Implementations must prevent concurrent `enable` and `disable` calls
    /// from racing. For example, they may serialize the complete operations
    /// behind a single mutex, or `disable` may cancel an in-flight `enable`
    /// before tearing down any resources it created.
    async fn enable(&self) -> Result<(), CommControlError>;

    /// Tear down all connections and disable transport.
    /// This must be idempotent.
    ///
    /// Implementations must prevent this operation from racing with
    /// [`enable`](Self::enable). See that method for one possible strategy.
    async fn disable(&self) -> Result<(), CommControlError>;

    /// Returns the current communication state of **this** layer's tracker.
    ///
    /// When called on the router, this reflects the router-level lifecycle state.
    /// Individual gateway states are not visible through this method.
    async fn state(&self) -> TransportState;

    /// Connects the given ECU directly to `endpoint`, bypassing discovery.
    ///
    /// Only transports with a notion of a network endpoint for an ECU (`DoIP`)
    /// implement this. The default reports it as unsupported. Exposed to the
    /// SOVD layer only through the narrower [`DoipConnect`].
    ///
    /// # Errors
    /// See [`DoipConnect::connect_ecu`].
    async fn connect_ecu_direct(
        &self,
        _ecu_name: &str,
        _endpoint: DoipEndpoint,
    ) -> Result<(), crate::DiagServiceError> {
        Err(crate::DiagServiceError::RequestNotSupported(
            "Direct connection is not supported by this transport".to_owned(),
        ))
    }
}

/// Application-level hook into the communication transport lifecycle.
///
/// Registered implementations run in registration order on every transport
/// enable and in reverse order on every transport disable.
///
/// [`initialize`](Self::initialize) and [`deinitialize`](Self::deinitialize) are
/// a matched pair. The framework never calls `initialize` twice without a
/// `deinitialize` in between, so implementations need not be re-entrant.
#[async_trait]
pub trait CommunicationLifecycle: Send + Sync + 'static {
    /// Stable name used in diagnostics.
    fn name(&self) -> &str;

    /// Called after the transport is successfully enabled.
    ///
    /// The lifecycle state is still `Enabling` at this point: whole-vehicle
    /// variant detection, and every other hook's `initialize`, may still run
    /// after this returns, so [`CommunicationAccess::acquire`] fails here.
    /// Work that needs the state to actually be `Enabled` belongs in
    /// [`on_enabled`](Self::on_enabled) instead.
    async fn initialize(&self) -> Result<(), CommControlError>;

    /// Called once the lifecycle state has been published as `Enabled`, after
    /// every hook's [`initialize`](Self::initialize) and any variant
    /// detection have completed successfully.
    ///
    /// Runs in registration order, on the lifecycle worker, so it must not
    /// fail and should finish quickly: it delays every later lifecycle
    /// command, including a disable requested while it runs. The framework
    /// guarantees it completes before the next matching
    /// [`deinitialize`](Self::deinitialize), so work started here safely
    /// assumes communication stays enabled until then.
    ///
    /// Not called when a hook's `initialize`, or variant detection, fails; nor
    /// for an explicit re-detection, which never deinitializes hooks in the
    /// first place.
    async fn on_enabled(&self);

    /// Called before the transport is disabled.
    ///
    /// Implementations should stop any work that requires an active transport
    /// (e.g. tester-present keep-alive tasks). Restarting that work once
    /// communication is enabled again belongs in
    /// [`on_enabled`](Self::on_enabled), not in
    /// [`initialize`](Self::initialize), which runs too early for it.
    ///
    /// Defaults to a no-op.
    async fn deinitialize(&self) {}
}

/// Whole-vehicle variant detection: the last stage of an activation, and the
/// only thing an explicit detection request runs.
///
/// Separate from [`CommunicationLifecycle`], because the two have different
/// lifetimes. A hook runs on every enable and has a matching teardown, while
/// detection is optional (see [`VariantDetectionMode`]), repeatable, and has no
/// teardown counterpart. That lets an enable skip detection, and a detection run
/// without re-entering any hook's
/// [`initialize`](CommunicationLifecycle::initialize).
#[async_trait]
pub trait CommunicationVariantDetection: Send + Sync + 'static {
    /// Stable name used in diagnostics.
    fn name(&self) -> &str;

    /// Runs whole-vehicle variant detection against the live transport.
    ///
    /// Called after every registered [`CommunicationLifecycle`] hook has
    /// initialized, so implementations may rely on the transport and on hook
    /// state being up. `phase` tells an activation's detection apart from an
    /// explicit re-detection.
    ///
    /// # Errors
    ///
    /// Returns an error when detection cannot be started or completed. The
    /// framework treats this as an activation failure: hooks are deinitialized
    /// and the transport is taken back down.
    async fn detect(&self, phase: DetectionPhase) -> Result<(), CommControlError>;
}

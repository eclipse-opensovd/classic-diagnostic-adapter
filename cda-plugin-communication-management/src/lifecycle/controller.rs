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

//! [`CommunicationHandle`] claims lifecycle-state transitions synchronously and
//! submits the resulting work to the `worker`, which owns the transport and the
//! initializer list.

use std::{fmt::Display, sync::Arc};

use cda_interfaces::{
    communication_control::{
        CommunicationError, CommunicationGuard, CommunicationInUse, CommunicationInitMode,
        CommunicationLifecycle, CommunicationOperation, CommunicationOperationFailure,
        CommunicationState, CommunicationVariantDetection, PreemptibleCommunicationGuard,
        TransportControl, VariantDetectionMode,
    },
    dlt_ctx,
};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

use super::{
    disable::{DisableError, DisableLease, DisableLeaseId, DisableOwner, DisableReason},
    guard::{ActiveGuard, PreemptibleGuard},
    state::{
        ActivationKind, CommunicationStateData, CommunicationStateStore, LifecyclePhase,
        OperationResultReceiver, detection_mode,
    },
    transition::{self, LifecycleDecision, LifecycleRequest},
    worker::{self, LifecycleCommand, WorkerSender},
};
use crate::plugin::{CommunicationPlugin, CommunicationPluginBuilder};

/// Test helpers for downstream plugin implementors. [`CommunicationHandle`]'s
/// constructor is private, so production code goes through
/// `build_communication_runtime`.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

#[cfg(test)]
mod drain_tests;

/// Result of applying a [`LifecycleDecision`].
enum ClaimOutcome {
    /// The operation already settled. Nothing to await.
    Settled(Result<CommunicationState, CommunicationOperationFailure>),
    /// An exclusive disable lease owns the state, which is either
    /// [`CommunicationState::Disabling`] or
    /// [`CommunicationState::DisabledExclusive`].
    LeaseHeld(CommunicationState),
    /// An operation was claimed or joined. Await the receiver for the result.
    ///
    /// The receiver also identifies the attempt, via
    /// [`watch::Receiver::same_channel`].
    Pending(OperationResultReceiver),
}

/// The capability a [`CommunicationPlugin`] uses to perform lifecycle
/// operations. Passed to [`CommunicationPluginBuilder::build`]. Plugins
/// typically retain it and delegate their operations to it.
/// [[ dimpl~communication-lifecycle-controller, Serialized communication lifecycle controller, dimpl ]]
#[derive(Clone)]
pub struct CommunicationHandle {
    state: Arc<CommunicationStateStore>,
    worker: WorkerSender,
    worker_task: Arc<tokio::sync::Mutex<Option<JoinHandle<()>>>>,
}

/// Failure while constructing the authoritative communication plugin runtime.
#[derive(thiserror::Error, Debug)]
pub enum BuildCommunicationRuntimeError<E: Display> {
    /// The selected plugin builder failed.
    #[error("Communication plugin construction failed: {0}")]
    Plugin(E),
}

impl CommunicationHandle {
    /// Returns the current authoritative communication lifecycle state.
    #[must_use]
    pub fn state(&self) -> CommunicationState {
        self.state.lock().state()
    }

    /// Acquires diagnostic communication while it is enabled.
    ///
    /// Holding a guard refuses a `disable()` and a new whole-vehicle detection.
    /// A detection already in flight does not refuse guards.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is not enabled.
    pub fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
        let mut state = self.state.lock();
        transition::guard_admission(state.phase())?;
        // Must be atomic with the admission check above. Otherwise a
        // `disable()` could claim `Enabled -> Disabling` in the gap.
        Ok(ActiveGuard::register(&mut state, Arc::clone(&self.state)))
    }

    /// Acquires communication for preemptible background work, such as tester
    /// present.
    ///
    /// The guard blocks neither a `disable()` nor a new whole-vehicle
    /// detection. It is admitted while `Enabled` and while a disable waits for
    /// in-flight requests. A disable that proceeds stops its holder during
    /// deinitialization.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is not available for preemptible
    /// work.
    pub fn acquire_preemptible(&self) -> Result<PreemptibleCommunicationGuard, CommunicationError> {
        let mut state = self.state.lock();
        transition::preemptible_guard_admission(&state)?;
        Ok(PreemptibleGuard::register(
            &mut state,
            Arc::clone(&self.state),
        ))
    }

    /// Sets how long a `disable()` waits for in-flight requests and detection
    /// to finish before refusing with [`DisableError::InUse`]. Zero refuses
    /// immediately.
    pub fn set_disable_drain_timeout(&self, timeout: std::time::Duration) {
        self.state.lock().disable_drain_timeout = timeout;
    }

    /// Registers a hook that runs during subsequent lifecycle transitions.
    ///
    /// Hooks run in registration order during activation and detection, and in
    /// reverse order during deinitialization. Registering the same hook twice
    /// runs it twice.
    ///
    /// # Errors
    ///
    /// Returns an error when the lifecycle worker is shutting down or unavailable.
    pub async fn register_lifecycle_hook(
        &self,
        initializer: Arc<dyn CommunicationLifecycle>,
    ) -> Result<(), CommunicationOperationFailure> {
        self.submit_and_await(CommunicationOperation::RegisterLifecycleHook, |reply| {
            LifecycleCommand::RegisterLifecycleHook { initializer, reply }
        })
        .await
    }

    /// Installs the whole-vehicle variant detector.
    ///
    /// A single slot. Registering a second detector replaces the first. Until
    /// one is registered, no operation settles any ECU's variant and
    /// [`variant_detection`](Self::variant_detection) reports `Never`.
    ///
    /// # Errors
    ///
    /// Returns an error when the lifecycle worker is shutting down or unavailable.
    pub async fn register_variant_detection(
        &self,
        detector: Arc<dyn CommunicationVariantDetection>,
    ) -> Result<(), CommunicationOperationFailure> {
        self.submit_and_await(CommunicationOperation::RegisterVariantDetection, |reply| {
            LifecycleCommand::RegisterVariantDetection { detector, reply }
        })
        .await
    }

    fn construct_worker_failure(
        &self,
        operation: CommunicationOperation,
    ) -> CommunicationOperationFailure {
        if self.worker.is_shutting_down() {
            CommunicationOperationFailure::ShuttingDown { operation }
        } else {
            CommunicationOperationFailure::WorkerUnavailable { operation }
        }
    }

    /// Sends a worker command built from a fresh reply channel, mapping a send
    /// failure to [`worker_failure`](Self::construct_worker_failure). Returns the reply
    /// channel un-awaited, for the callers that handle the receive side
    /// themselves. See [`submit_and_await`](Self::submit_and_await) for the
    /// common case.
    async fn submit<T>(
        &self,
        operation: CommunicationOperation,
        build: impl FnOnce(
            oneshot::Sender<Result<T, CommunicationOperationFailure>>,
        ) -> LifecycleCommand,
    ) -> Result<
        oneshot::Receiver<Result<T, CommunicationOperationFailure>>,
        CommunicationOperationFailure,
    > {
        let (tx, rx) = oneshot::channel();
        self.worker
            .send(build(tx))
            .await
            .map_err(|_| self.construct_worker_failure(operation))?;
        Ok(rx)
    }

    /// As [`submit`](Self::submit), but awaits the reply, mapping a closed
    /// channel to [`worker_failure`](Self::construct_worker_failure).
    async fn submit_and_await<T>(
        &self,
        operation: CommunicationOperation,
        build: impl FnOnce(
            oneshot::Sender<Result<T, CommunicationOperationFailure>>,
        ) -> LifecycleCommand,
    ) -> Result<T, CommunicationOperationFailure> {
        self.submit(operation, build)
            .await?
            .await
            .unwrap_or_else(|_| Err(self.construct_worker_failure(operation)))
    }

    /// Activates communication, joining an already in-flight activation if one exists.
    ///
    /// Runs all three stages: transport, lifecycle hooks, then variant
    /// detection. The last is subject to the configured
    /// [`VariantDetectionMode`]. Use [`enable`](Self::enable) to bring
    /// communication up without detecting.
    ///
    /// Stages run only when this claims a transition. Called while already
    /// `Enabled`, it returns `Ok(Enabled)` and runs no detector. Use
    /// [`redetect`](Self::redetect) to detect against a live transport.
    /// Detection concludes per ECU and asynchronously, so `VariantState` is the
    /// readiness signal, not this method's return value.
    ///
    /// # Errors
    ///
    /// Returns an error when the transport, a lifecycle hook, or detection
    /// fails, an exclusive disable lease currently owns the state, or the
    /// lifecycle worker is shutting down.
    #[tracing::instrument(skip_all, fields(dlt_context = dlt_ctx!("COMM")))]
    pub async fn enable_and_detect(
        &self,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        self.run_claimed(LifecycleRequest::EnableAndDetect).await
    }

    /// Non-awaiting counterpart to
    /// [`enable_and_detect`](Self::enable_and_detect). Claims the transition or
    /// joins an in-flight one, then returns immediately and drives the work on a
    /// detached task.
    ///
    /// A returned [`CommunicationState::Enabled`] means there was nothing to
    /// claim, so no detector ran.
    ///
    /// If the detached task panics or is aborted before any caller joins it, the
    /// state stays `Enabling(_)` until the next caller claims or joins the same
    /// operation.
    #[must_use]
    pub fn request_enable_and_detect(&self) -> CommunicationState {
        self.request_claimed(LifecycleRequest::EnableAndDetect)
    }

    /// Enables communication without running variant detection. The transport
    /// comes up and every registered lifecycle hook initializes, but nothing
    /// settles any ECU's variant.
    ///
    /// Every ECU stays `NotTested` afterwards and
    /// [`variant_detection`](Self::variant_detection) reports `Never`, so
    /// variant-dependent SOVD requests fail fast rather than wait.
    ///
    /// # Errors
    ///
    /// Returns an error when the transport or a lifecycle hook fails, an
    /// exclusive disable lease currently owns the state, or the lifecycle
    /// worker is shutting down.
    pub async fn enable(&self) -> Result<CommunicationState, CommunicationOperationFailure> {
        self.run_claimed(LifecycleRequest::Enable).await
    }

    /// Non-awaiting counterpart to [`enable`](Self::enable), mirroring
    /// [`request_enable_and_detect`](Self::request_enable_and_detect).
    #[must_use]
    pub fn request_enable(&self) -> CommunicationState {
        self.request_claimed(LifecycleRequest::Enable)
    }

    /// Runs whole-vehicle variant detection.
    ///
    /// The detection stage on its own. It touches neither the transport nor the
    /// lifecycle hooks and is valid only while `Enabled`. From any other state
    /// it fails with
    /// [`TransitionFailure`](CommunicationOperationFailure::TransitionFailure)
    /// rather than enabling communication first.
    ///
    /// Not a lifecycle transition. The runtime stays `Enabled` throughout, so
    /// single sends keep being served and only multi-request activities are
    /// held off. A failure also leaves it `Enabled` and publishes
    /// [`variant_detection`](Self::variant_detection) as `Never`.
    ///
    /// # Errors
    ///
    /// Returns an error when detection fails, communication is not `Enabled`,
    /// an exclusive disable lease currently owns the state, a multi-request
    /// activity guard is currently held (see
    /// [`CommunicationOperationFailure::GuardsHeld`]), or the lifecycle worker
    /// is shutting down.
    pub async fn redetect(&self) -> Result<CommunicationState, CommunicationOperationFailure> {
        self.run_claimed(LifecycleRequest::Detect).await
    }

    /// Ensures communication is enabled and runs explicit variant detection.
    ///
    /// This ignores the automatic detection policy. It joins a running
    /// detection. It also joins a running activation (including a lease
    /// `Resume`), and makes that activation run the detection stage if it was
    /// not going to, so the joined result covers detection. If no detector is
    /// registered, detection is a successful no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when activation or detection fails, a lease or guard
    /// prevents the operation, or the lifecycle worker is shutting down.
    ///
    /// A failure of a joined operation is returned unchanged, so it carries
    /// that operation's label (e.g. `Enable` or `Resume`) rather than
    /// `EnableAndDetect`. A joined `Resume` that fails leaves the runtime in
    /// `RecoveryRequired`.
    pub async fn ensure_detected(
        &self,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        self.run_claimed(LifecycleRequest::EnsureDetected).await
    }

    /// Returns the effective detection policy for the runtime that is currently
    /// enabled, or being enabled.
    ///
    /// `Never` means nothing is currently going to settle any ECU's
    /// `VariantState`. Consumers use it to answer immediately instead of waiting
    /// out a readiness timeout. It is not permanent, because an explicit
    /// [`redetect`](Self::redetect) runs the detector regardless of
    /// configuration.
    #[must_use]
    pub fn variant_detection(&self) -> VariantDetectionMode {
        self.state.lock().variant_detection
    }

    async fn run_claimed(
        &self,
        request: LifecycleRequest,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        let operation = request.operation();
        let mut rx = match self.claim_or_join(request) {
            ClaimOutcome::Settled(result) => return result,
            ClaimOutcome::LeaseHeld(_) => {
                return Err(CommunicationOperationFailure::DisableLeaseHeld { operation });
            }
            ClaimOutcome::Pending(rx) => rx,
        };

        loop {
            if let Some(result) = rx.borrow_and_update().clone() {
                return result;
            }
            if rx.changed().await.is_err() {
                return Err(self.fail_closed_enabling_attempt(operation, &rx));
            }
        }
    }

    fn request_claimed(&self, request: LifecycleRequest) -> CommunicationState {
        match self.claim_or_join(request) {
            ClaimOutcome::Settled(Ok(settled)) => settled,
            ClaimOutcome::Settled(Err(failure)) => CommunicationState::Error(failure),
            ClaimOutcome::LeaseHeld(current) => current,
            ClaimOutcome::Pending(_) => self.state(),
        }
    }

    /// Applies the verdict [`transition::decide`] returns for `request`. All
    /// joined callers observe the same final result via the returned receiver.
    fn claim_or_join(&self, request: LifecycleRequest) -> ClaimOutcome {
        let operation = request.operation();
        let mut state = self.state.lock();
        match transition::decide(&state, self.worker.is_shutting_down(), request) {
            // Detection leaves transport, hooks and the public state untouched.
            LifecycleDecision::ClaimDetection => self.spawn_redetect(&mut state),
            LifecycleDecision::JoinDetection => Self::join_detection(&mut state),
            LifecycleDecision::Claim(shape) => self.spawn_enabling(
                &mut state,
                shape,
                request == LifecycleRequest::EnsureDetected,
            ),
            LifecycleDecision::Join(in_flight) => Self::join_in_flight(
                &mut state,
                in_flight,
                operation,
                request == LifecycleRequest::EnsureDetected,
            ),
            LifecycleDecision::AlreadyEnabled => {
                ClaimOutcome::Settled(Ok(CommunicationState::Enabled))
            }
            LifecycleDecision::LeaseHeld(current) => ClaimOutcome::LeaseHeld(current),
            LifecycleDecision::GuardsHeld => {
                ClaimOutcome::Settled(Err(CommunicationOperationFailure::GuardsHeld { operation }))
            }
            LifecycleDecision::ShuttingDown => {
                ClaimOutcome::Settled(Err(CommunicationOperationFailure::ShuttingDown {
                    operation,
                }))
            }
            // `NotEnabled` covers a `Detect` against a down transport. The
            // remaining verdicts belong to lease requests, never activation.
            LifecycleDecision::NotEnabled
            | LifecycleDecision::ClaimDisable { .. }
            | LifecycleDecision::SettleDisabled
            | LifecycleDecision::Conflict => {
                ClaimOutcome::Settled(Err(CommunicationOperationFailure::TransitionFailure {
                    operation,
                }))
            }
        }
    }

    /// Joins the in-flight activation. With `detects`, the joined attempt also
    /// runs the detection stage, so the shared result covers detection.
    fn join_in_flight(
        state: &mut std::sync::MutexGuard<'_, super::state::CommunicationStateData>,
        in_flight: ActivationKind,
        requested: CommunicationOperation,
        detects: bool,
    ) -> ClaimOutcome {
        match state.activation().map(|attempt| attempt.result.clone()) {
            Some(rx) if rx.has_changed().is_ok() => {
                // Detecting within the joined attempt rather than retrying
                // after it settled: a guard taken in between, e.g. by any UDS
                // send, would refuse the retry although the transport is up.
                if detects {
                    state.request_activation_detection();
                }
                ClaimOutcome::Pending(rx)
            }
            Some(rx) => {
                let failure = CommunicationOperationFailure::WorkerUnavailable {
                    operation: in_flight.operation(),
                };
                let _ = state.publish_enabling_result(Err(failure.clone()), in_flight, &rx);
                ClaimOutcome::Settled(Err(failure))
            }
            // Unreachable: `decide` returned `Join` under this same lock, so the
            // phase is `Enabling`. Kept as a non-panicking fallback.
            None => ClaimOutcome::Settled(Err(CommunicationOperationFailure::ShuttingDown {
                operation: requested,
            })),
        }
    }

    fn spawn_enabling(
        &self,
        state: &mut std::sync::MutexGuard<'_, super::state::CommunicationStateData>,
        kind: ActivationKind,
        explicit_detection: bool,
    ) -> ClaimOutcome {
        let operation = kind.operation();
        let (tx, rx) = watch::channel(None);
        let detector = (explicit_detection || state.runs_detection_for(operation))
            .then(|| state.variant_detector())
            .flatten();

        if let Err(failure) =
            state.claim_activation(kind, rx.clone(), detection_mode(detector.as_ref()))
        {
            return ClaimOutcome::Settled(Err(failure));
        }

        let handle = self.clone();
        let attempt = rx.clone();
        cda_interfaces::spawn_named!(
            &format!("communication-enabling-{operation:?}"),
            async move {
                let result = handle
                    .run_enabling_operation(kind, detector, &attempt)
                    .await;
                let _ = tx.send(Some(result));
            }
        );
        ClaimOutcome::Pending(rx)
    }

    /// Claims detection without changing the public state. The runtime
    /// stays `Enabled` throughout, so communication that does not depend on the
    /// variant remains available.
    fn spawn_redetect(
        &self,
        state: &mut std::sync::MutexGuard<'_, super::state::CommunicationStateData>,
    ) -> ClaimOutcome {
        let (tx, rx) = watch::channel(None);
        let detector = state.variant_detector();

        if let Err(failure) = state.claim_detection(rx.clone(), detection_mode(detector.as_ref())) {
            return ClaimOutcome::Settled(Err(failure));
        }

        let handle = self.clone();
        let attempt = rx.clone();
        cda_interfaces::spawn_named!("communication-redetect", async move {
            let result = handle.run_redetect_operation(detector, &attempt).await;
            let result = handle
                .state
                .lock()
                .publish_detection_result(result, &attempt);
            let _ = tx.send(Some(result));
        });
        ClaimOutcome::Pending(rx)
    }

    /// Joins the detection already in flight.
    ///
    /// Separate from `join_in_flight`, which reads a different slot. This one
    /// never publishes a lifecycle state, because a dead detection task leaves
    /// the runtime `Enabled` just as a failed one does.
    fn join_detection(
        state: &mut std::sync::MutexGuard<'_, super::state::CommunicationStateData>,
    ) -> ClaimOutcome {
        let failure = CommunicationOperationFailure::WorkerUnavailable {
            operation: CommunicationOperation::Detect,
        };
        match state.detection().cloned() {
            Some(rx) if rx.has_changed().is_ok() => ClaimOutcome::Pending(rx),
            Some(rx) => ClaimOutcome::Settled(state.publish_detection_result(Err(failure), &rx)),
            None => ClaimOutcome::Settled(Err(failure)),
        }
    }

    /// Runs the physical operation on the worker, isolating the caller from a
    /// send/reply failure (worker shutdown mid-flight).
    ///
    /// The worker publishes the final state itself before replying (and, on a
    /// successful activation, calls every hook's `on_enabled()`), so its reply
    /// is returned unchanged. When the worker cannot be reached (a send
    /// failure, or a reply channel dropped without an answer), the attempt is
    /// failed via [`fail_closed_enabling_attempt`](Self::fail_closed_enabling_attempt),
    /// which only publishes failure while `attempt` still owns the state.
    async fn run_enabling_operation(
        &self,
        kind: ActivationKind,
        detector: Option<Arc<dyn CommunicationVariantDetection>>,
        attempt: &OperationResultReceiver,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        let operation = kind.operation();
        let Ok(rx) = self
            .submit(operation, |reply| LifecycleCommand::Activate {
                kind,
                attempt: attempt.clone(),
                detector,
                reply,
            })
            .await
        else {
            return Err(self.fail_closed_enabling_attempt(operation, attempt));
        };
        rx.await
            .unwrap_or_else(|_| Err(self.fail_closed_enabling_attempt(operation, attempt)))
    }

    /// Runs variant detection on the worker (detector only, no transport
    /// change), isolating the caller from a send/reply failure.
    async fn run_redetect_operation(
        &self,
        detector: Option<Arc<dyn CommunicationVariantDetection>>,
        attempt: &OperationResultReceiver,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        self.submit_and_await(CommunicationOperation::Detect, |reply| {
            LifecycleCommand::Redetect {
                detector,
                attempt: attempt.clone(),
                reply,
            }
        })
        .await
    }

    /// Fails the current enabling attempt when the worker could not be reached,
    /// or the watch channel closed before a result was published.
    ///
    /// State is changed only when the current slot belongs to the same channel,
    /// so neither a stale finalizer nor this fallback can overwrite a newer
    /// attempt, a result the worker already published, or shutdown's terminal
    /// state (shutdown clears the slot).
    fn fail_closed_enabling_attempt(
        &self,
        operation: CommunicationOperation,
        failed: &OperationResultReceiver,
    ) -> CommunicationOperationFailure {
        let mut state = self.state.lock();
        let kind = state
            .activation()
            .filter(|attempt| attempt.result.same_channel(failed))
            .map(|attempt| attempt.kind);
        let operation = if state
            .detection()
            .is_some_and(|attempt| attempt.same_channel(failed))
        {
            CommunicationOperation::Detect
        } else {
            kind.map_or(operation, ActivationKind::operation)
        };
        let failure = self.construct_worker_failure(operation);
        // Detection changes nothing physical and publishes no lifecycle state,
        // not even a failed one.
        if operation == CommunicationOperation::Detect {
            let _ = state.publish_detection_result(Err(failure.clone()), failed);
            return failure;
        }
        if let Some(kind) = kind {
            let _ = state.publish_enabling_result(Err(failure.clone()), kind, failed);
        }
        failure
    }

    /// Acquires the sole exclusive disable lease, taking the physical transport
    /// offline if it was up.
    ///
    /// Granted from `Enabled`, `Disabled`, `RecoveryRequired(_)` and
    /// `Error(_)`. The lease is exclusive ownership of the runtime, not an
    /// operation on the transport, so a consumer such as a runtime update does
    /// not have to bring the vehicle network up to become eligible.
    ///
    /// `DisableOwner::resumes_transport` records what `release()` means. A lease
    /// taken from `Enabled` resumes, one taken from any other state returns to
    /// `Disabled`. `Error(_)` has an unknown transport state, so its lease
    /// tears hooks and transport down defensively before it is granted.
    ///
    /// `Enabling(_)`, `Disabling` and `DisabledExclusive` are conflicts.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is in use or cannot be disabled.
    #[tracing::instrument(skip_all, fields(dlt_context = dlt_ctx!("COMM")))]
    pub async fn disable(&self, reason: DisableReason) -> Result<DisableLease, DisableError> {
        let id = DisableLeaseId::new();
        {
            let mut state = self.state.lock();
            match transition::decide(
                &state,
                self.worker.is_shutting_down(),
                LifecycleRequest::Disable,
            ) {
                LifecycleDecision::ClaimDisable {
                    resumes_transport,
                    tears_down,
                    drain: _,
                } => {
                    // Decide under one lock whether releasing brings the
                    // transport back, and whether it detects when it does.
                    let resume_detects = state.variant_detection == VariantDetectionMode::Always;
                    state.claim_disable(DisableOwner {
                        id,
                        resumes_transport,
                        tears_down,
                        resume_detects,
                    })?;
                }
                LifecycleDecision::GuardsHeld => {
                    return Err(DisableError::InUse(in_use_snapshot(
                        &state,
                        std::time::Duration::ZERO,
                    )));
                }
                LifecycleDecision::ShuttingDown => {
                    return Err(DisableError::Failed(
                        CommunicationOperationFailure::ShuttingDown {
                            operation: CommunicationOperation::Disable,
                        },
                    ));
                }
                // Every remaining verdict means this state cannot grant a
                // lease.
                LifecycleDecision::Conflict
                | LifecycleDecision::Claim(_)
                | LifecycleDecision::ClaimDetection
                | LifecycleDecision::Join(_)
                | LifecycleDecision::JoinDetection
                | LifecycleDecision::AlreadyEnabled
                | LifecycleDecision::SettleDisabled
                | LifecycleDecision::LeaseHeld(_)
                | LifecycleDecision::NotEnabled => {
                    tracing::debug!(
                        phase = ?state.phase(),
                        ?reason,
                        "Disable rejected: current state does not permit an exclusive lease"
                    );
                    return Err(DisableError::Conflict);
                }
            }
        }

        match self.spawn_disable(id, reason).await {
            Ok(result) => result,
            Err(join_error) => {
                tracing::error!(%join_error, "Communication disable task failed");
                let failure = CommunicationOperationFailure::TransitionFailure {
                    operation: CommunicationOperation::Disable,
                };
                self.finish_failed_disable_locally(id, failure.clone());
                Err(DisableError::Failed(failure))
            }
        }
    }

    fn spawn_disable(
        &self,
        id: DisableLeaseId,
        reason: DisableReason,
    ) -> JoinHandle<Result<DisableLease, DisableError>> {
        let handle = self.clone();
        cda_interfaces::spawn_named!("communication-disable", async move {
            handle.run_disable_operation(id, reason).await
        })
    }

    /// Runs detached from the `disable()` caller so that cancelling the caller
    /// cannot lose the resulting `DisableLease`. The lease is constructed here,
    /// so an abandoned task still finishes and the lease's `Drop` still defers
    /// back to `Disabled`.
    async fn run_disable_operation(
        &self,
        id: DisableLeaseId,
        reason: DisableReason,
    ) -> Result<DisableLease, DisableError> {
        self.drain_for_disable(id).await?;
        self.run_disable_on_worker(id, reason)
            .await
            .map_err(DisableError::Failed)
    }

    /// Waits until no request guard is held and no detection runs, then lets
    /// the claimed disable proceed. A no-op when the disable did not claim a
    /// wait.
    ///
    /// Runs in the detached disable task, so a caller that gives up cannot
    /// leave the state stuck: every exit either proceeds or restores
    /// `Enabled`.
    ///
    /// [[ dimpl~communication-disable-drain, Disable waits for in-flight requests, dimpl ]]
    async fn drain_for_disable(&self, id: DisableLeaseId) -> Result<(), DisableError> {
        let (timeout, idle) = {
            let state = self.state.lock();
            if !state.is_draining(id) {
                return Ok(());
            }
            (state.disable_drain_timeout, Arc::clone(&state.idle))
        };
        let started = tokio::time::Instant::now();
        let deadline = started.checked_add(timeout).unwrap_or(started);
        // Restores `Enabled` unless disarmed, also if this task is aborted.
        let mut rollback = DrainRollback {
            handle: self,
            id,
            armed: true,
        };

        tracing::debug!(
            timeout_ms = timeout.as_millis(),
            "Disable waiting for in-flight requests to finish"
        );
        loop {
            // Registered before the check, so a release between the check and
            // the await below still wakes this task.
            let notified = idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state.lock();
                if state.shutting_down || self.worker.is_shutting_down() {
                    return Err(DisableError::Failed(
                        CommunicationOperationFailure::ShuttingDown {
                            operation: CommunicationOperation::Disable,
                        },
                    ));
                }
                if !state.is_draining(id) {
                    // Someone else (shutdown) already took the state over.
                    rollback.armed = false;
                    return Err(DisableError::Failed(
                        CommunicationOperationFailure::TransitionFailure {
                            operation: CommunicationOperation::Disable,
                        },
                    ));
                }
                // Committing under the lock: from here preemptible guards are
                // refused too.
                if state.commit_drain(id) {
                    rollback.armed = false;
                    tracing::debug!(
                        waited_ms = started.elapsed().as_millis(),
                        "In-flight requests finished, disable proceeds"
                    );
                    return Ok(());
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let state = self.state.lock();
                if state.blocks_disable() {
                    let in_use = in_use_snapshot(&state, started.elapsed());
                    drop(state);
                    tracing::info!(%in_use, "Disable refused, communication still in use");
                    return Err(DisableError::InUse(in_use));
                }
                // Became idle exactly at the deadline. Re-check and proceed.
            }
        }
    }

    async fn run_disable_on_worker(
        &self,
        id: DisableLeaseId,
        reason: DisableReason,
    ) -> Result<DisableLease, CommunicationOperationFailure> {
        let operation = CommunicationOperation::Disable;
        // `submit` rather than `submit_and_await`, because
        // `finish_failed_disable_locally` must run only for a locally
        // synthesized failure. The worker's `execute_disable` publishes its own.
        let rx = match self
            .submit(operation, |reply| LifecycleCommand::Disable {
                id,
                reason,
                reply,
            })
            .await
        {
            Ok(rx) => rx,
            Err(failure) => {
                self.finish_failed_disable_locally(id, failure.clone());
                return Err(failure);
            }
        };
        match rx.await {
            Ok(Ok(())) => Ok(DisableLease::new(self.clone(), id)),
            Ok(Err(failure)) => Err(failure),
            Err(_) => {
                let failure = self.construct_worker_failure(operation);
                self.finish_failed_disable_locally(id, failure.clone());
                Err(failure)
            }
        }
    }

    /// Publishes `Error` for a claimed disable whose outcome is unknown because
    /// the worker could not be reached. A transport failure the worker did
    /// report is published by the worker instead.
    fn finish_failed_disable_locally(
        &self,
        id: DisableLeaseId,
        failure: CommunicationOperationFailure,
    ) {
        let mut state = self.state.lock();
        if state.shutting_down {
            return;
        }
        let _ = state.publish_disable_result(id, Err(failure));
    }

    pub(super) async fn submit_release(
        &self,
        id: DisableLeaseId,
        request: LifecycleRequest,
    ) -> Result<
        oneshot::Receiver<Result<CommunicationState, CommunicationOperationFailure>>,
        CommunicationOperationFailure,
    > {
        self.submit(request.operation(), |reply| {
            LifecycleCommand::ReleaseDisableLease { id, request, reply }
        })
        .await
    }

    pub(super) async fn submit_finish(
        &self,
        id: DisableLeaseId,
    ) -> Result<
        oneshot::Receiver<Result<(), CommunicationOperationFailure>>,
        CommunicationOperationFailure,
    > {
        self.submit(CommunicationOperation::FinishDisableLease, |reply| {
            LifecycleCommand::FinishDisableLease { id, reply }
        })
        .await
    }

    pub(super) fn defer_disable(
        &self,
        id: DisableLeaseId,
    ) -> Result<(), CommunicationOperationFailure> {
        let mut state = self.state.lock();

        // Shutdown already clears ownership and publishes the terminal state. A
        // lease dropped alongside it must not overwrite that.
        if state.shutting_down {
            return Ok(());
        }

        // Not disabled -> no-op
        let Some(owner) = state.disable_owner() else {
            return Ok(());
        };

        if owner.id != id {
            tracing::debug!("Resume permission denied");
            return Err(CommunicationOperationFailure::PermissionFailure {
                operation: CommunicationOperation::Resume,
            });
        }

        state.settle_disabled(id);
        Ok(())
    }

    /// Requests the out-of-band lifecycle shutdown barrier and awaits its
    /// completion (see `worker`): closes admission, fails queued
    /// commands deterministically, then best-effort disables the transport.
    #[tracing::instrument(skip_all, fields(dlt_context = dlt_ctx!("COMM")))]
    pub async fn shutdown(&self) {
        // Set under the state lock before the worker starts tearing down. Every
        // racing state write then either lands before it and is overwritten by
        // the worker's terminal write, or observes the flag and skips.
        {
            let mut state = self.state.lock();
            state.shutting_down = true;
            // Stops a disable that is waiting for requests to finish.
            state.idle.notify_waiters();
        }
        self.worker.shutdown().await;
        if let Some(task) = self.worker_task.lock().await.take()
            && let Err(error) = task.await
        {
            tracing::error!(%error, "Communication lifecycle worker terminated unexpectedly");
            let mut state = self.state.lock();
            // Only `Enabling` names its own operation. From every other state
            // the teardown that just failed was the disable-shaped one.
            let operation = match state.state() {
                CommunicationState::Enabling(operation) => operation,
                CommunicationState::Enabled
                | CommunicationState::Disabled
                | CommunicationState::Disabling
                | CommunicationState::DisabledExclusive
                | CommunicationState::RecoveryRequired(_)
                | CommunicationState::Error(_) => CommunicationOperation::Disable,
            };
            state.publish_shutdown(Err(CommunicationOperationFailure::WorkerUnavailable {
                operation,
            }));
        }
    }
}

/// Reports what still blocks a disable, for [`DisableError::InUse`].
fn in_use_snapshot(
    state: &CommunicationStateData,
    waited: std::time::Duration,
) -> CommunicationInUse {
    CommunicationInUse {
        requests_in_flight: state.active_guards.len(),
        detection_in_flight: state.detection().is_some(),
        waited,
    }
}

/// Restores `Enabled` when a disable stops waiting without proceeding: on a
/// timeout, an error, or when its task is aborted.
struct DrainRollback<'a> {
    handle: &'a CommunicationHandle,
    id: DisableLeaseId,
    armed: bool,
}

impl Drop for DrainRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.handle.state.lock().rollback_drain(self.id);
        }
    }
}

/// The constructed authoritative plugin.
pub struct CommunicationRuntime {
    /// The selected, `Arc`-wrapped authoritative communication plugin.
    pub plugin: Arc<dyn CommunicationPlugin>,
}

struct WorkerBuildGuard(Option<WorkerSender>);

impl Drop for WorkerBuildGuard {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            worker.request_shutdown();
        }
    }
}

/// Constructs the framework and the startup-selected communication plugin.
///
/// The lifecycle worker is started before the plugin builder receives its
/// fully functional [`CommunicationHandle`].
///
/// `init_mode` is passed through unchanged for the plugin to interpret.
/// `variant_detection` is framework policy, applied by the worker.
/// `disable_drain_timeout` is how long a disable waits for in-flight requests.
///
/// # Errors
///
/// Returns an error when the plugin builder fails.
pub async fn build_communication_runtime<B>(
    builder: B,
    transport_control: Arc<dyn TransportControl>,
    init_mode: CommunicationInitMode,
    variant_detection: VariantDetectionMode,
    disable_drain_timeout: std::time::Duration,
) -> Result<CommunicationRuntime, BuildCommunicationRuntimeError<B::Error>>
where
    B: CommunicationPluginBuilder,
{
    let resources = worker::new_resources(transport_control);
    let state = Arc::new(CommunicationStateStore::new(
        LifecyclePhase::Disabled,
        variant_detection,
    ));
    state.lock().disable_drain_timeout = disable_drain_timeout;
    let (sender, receivers) = worker::channel();
    let worker_task = Arc::new(tokio::sync::Mutex::new(None));
    let handle = CommunicationHandle {
        state: Arc::clone(&state),
        worker: sender,
        worker_task: Arc::clone(&worker_task),
    };

    *worker_task.lock().await = Some(worker::spawn(state, resources, receivers));

    let mut build_guard = WorkerBuildGuard(Some(handle.worker.clone()));

    let built = match builder.build(handle.clone(), init_mode).await {
        Ok(plugin) => plugin,
        Err(error) => {
            handle.shutdown().await;
            build_guard.0 = None;
            return Err(BuildCommunicationRuntimeError::Plugin(error));
        }
    };
    build_guard.0 = None;

    let plugin: Arc<dyn CommunicationPlugin> = Arc::new(built);

    Ok(CommunicationRuntime { plugin })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use cda_interfaces::communication_control::{
        DetectionPhase, TransportControl, TransportState, error::CommControlError,
    };
    use tokio::sync::Notify;

    use super::*;
    use crate::lifecycle::controller::test_utils::{
        communication_handle_new, communication_handle_with_detection_mode,
    };

    /// Test helper: polls state until it matches, with a timeout.
    async fn poll_until_state(handle: &CommunicationHandle, expected: CommunicationState) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if handle.state() == expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed out waiting for expected state");
    }

    struct RecordingControl {
        enable_count: AtomicUsize,
        disable_count: AtomicUsize,
        fail_enable: AtomicBool,
    }
    #[async_trait]
    impl TransportControl for RecordingControl {
        async fn enable(&self) -> Result<(), CommControlError> {
            self.enable_count.fetch_add(1, Ordering::Relaxed);
            if self.fail_enable.load(Ordering::Relaxed) {
                Err(CommControlError::InitFailed("failed".to_owned()))
            } else {
                Ok(())
            }
        }
        async fn disable(&self) -> Result<(), CommControlError> {
            self.disable_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        async fn state(&self) -> TransportState {
            TransportState::Disabled
        }
    }
    fn handle() -> (CommunicationHandle, Arc<RecordingControl>) {
        let control = Arc::new(RecordingControl {
            enable_count: AtomicUsize::new(0),
            disable_count: AtomicUsize::new(0),
            fail_enable: AtomicBool::new(false),
        });
        (
            communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>),
            control,
        )
    }

    #[derive(Default)]
    struct BlockingEnableControl {
        entered: Notify,
        proceed: Notify,
        completed: Notify,
        enable_count: AtomicUsize,
        disable_count: AtomicUsize,
    }

    #[async_trait]
    impl TransportControl for BlockingEnableControl {
        async fn enable(&self) -> Result<(), CommControlError> {
            self.enable_count.fetch_add(1, Ordering::Relaxed);
            self.entered.notify_one();
            self.proceed.notified().await;
            self.completed.notify_one();
            Ok(())
        }

        async fn disable(&self) -> Result<(), CommControlError> {
            self.disable_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn state(&self) -> TransportState {
            TransportState::Disabled
        }
    }

    /// An activation whose attempt was failed closed while the worker brought
    /// communication up must not leave hooks and transport up under `Error`.
    #[tokio::test]
    async fn activation_completing_for_a_failed_closed_attempt_is_torn_down() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        let initializer = Arc::new(DeinitTrackingInitializer::default());
        handle
            .register_lifecycle_hook(Arc::clone(&initializer) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable().await }
        });
        control.entered.notified().await;

        // A joiner whose channel died fails the attempt closed meanwhile.
        let ClaimOutcome::Pending(joined) = handle.claim_or_join(LifecycleRequest::Enable) else {
            panic!("enable must join the running activation");
        };
        let failure = handle.fail_closed_enabling_attempt(CommunicationOperation::Enable, &joined);
        assert_eq!(handle.state(), CommunicationState::Error(failure));

        control.proceed.notify_one();
        assert!(activation.await.unwrap().is_err());

        assert!(matches!(handle.state(), CommunicationState::Error(_)));
        assert_eq!(initializer.init_calls.load(Ordering::Relaxed), 1);
        assert_eq!(initializer.deinit_calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);
    }

    /// A detached fallback write must not overwrite the worker's
    /// shutdown-sequence write, which would leave `state == Enabled` on a
    /// torn-down transport.
    #[tokio::test]
    async fn shutdown_racing_in_flight_activation_finishes_disabled_not_enabled() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);

        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        // The worker is now blocked inside transport.enable(), mid-`handle_command`.
        control.entered.notified().await;

        // Sets `shutting_down` synchronously, then queues behind the worker.
        let shutdown = tokio::spawn({
            let handle = handle.clone();
            async move { handle.shutdown().await }
        });
        // Let the shutdown task set the flag before unblocking the transport.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        // The worker finishes Activate and the detached task races the
        // shutdown-sequence write.
        control.proceed.notify_one();

        assert!(matches!(
            activation.await.unwrap(),
            Err(CommunicationOperationFailure::ShuttingDown {
                operation: CommunicationOperation::EnableAndDetect
            })
        ));
        shutdown.await.unwrap();

        assert_eq!(
            handle.state(),
            CommunicationState::Disabled,
            "shutdown must have the last word, never leaving state Enabled after the transport \
             was torn down"
        );
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);
        assert!(handle.acquire().is_err());
    }

    #[derive(Default)]
    struct BlockingDisableControl {
        entered: Notify,
        proceed: Notify,
        disable_completed: Notify,
        resume_entered: Notify,
        resume_proceed: Notify,
        enable_count: AtomicUsize,
        disable_count: AtomicUsize,
        fail_resume: AtomicBool,
    }

    #[async_trait]
    impl TransportControl for BlockingDisableControl {
        async fn enable(&self) -> Result<(), CommControlError> {
            if self.enable_count.fetch_add(1, Ordering::Relaxed) == 1 {
                self.resume_entered.notify_one();
                self.resume_proceed.notified().await;
                if self.fail_resume.load(Ordering::Relaxed) {
                    return Err(CommControlError::InitFailed("resume failed".to_owned()));
                }
            }
            Ok(())
        }

        async fn disable(&self) -> Result<(), CommControlError> {
            self.disable_count.fetch_add(1, Ordering::Relaxed);
            self.entered.notify_one();
            self.proceed.notified().await;
            self.disable_completed.notify_one();
            Ok(())
        }

        async fn state(&self) -> TransportState {
            TransportState::Enabled
        }
    }

    #[tokio::test]
    async fn activation_joins_in_flight_lease_resume() {
        let control = Arc::new(BlockingDisableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let disable = tokio::spawn({
            let handle = handle.clone();
            async move { handle.disable(DisableReason::RuntimeUpdate).await }
        });
        control.entered.notified().await;
        control.proceed.notify_one();
        let lease = disable.await.unwrap().unwrap();

        let release = tokio::spawn(async move { lease.release().await });
        control.resume_entered.notified().await;
        assert_eq!(
            handle.state(),
            CommunicationState::Enabling(CommunicationOperation::Resume)
        );

        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        tokio::task::yield_now().await;
        control.resume_proceed.notify_one();

        assert_eq!(release.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(activation.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
    }

    /// Explicit detection joining a lease `Resume` that would not detect makes
    /// it detect, so a guard taken after it settled cannot refuse detection.
    #[tokio::test]
    async fn ensure_detected_joining_a_non_detecting_resume_detects_within_it() {
        let (handle, control, lease) = enabled_lease_with_blocked_resume().await;
        let detector = with_detector(&handle).await;
        let release = tokio::spawn(async move { lease.release().await });
        control.resume_entered.notified().await;
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);

        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
        control.resume_proceed.notify_one();

        assert_eq!(release.await.unwrap(), Ok(CommunicationState::Enabled));
        let guard = handle.acquire().expect("guard on an enabled runtime");
        assert_eq!(detection.await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
        drop(guard);
    }

    /// Explicit detection joining a lease `Resume` that fails gets the
    /// `Resume` failure, and the runtime requires recovery.
    #[tokio::test]
    async fn ensure_detected_joining_a_failed_resume_reports_the_resume_failure() {
        let (handle, control, lease) = enabled_lease_with_blocked_resume().await;
        let detector = with_detector(&handle).await;
        control.fail_resume.store(true, Ordering::Relaxed);
        let release = tokio::spawn(async move { lease.release().await });
        control.resume_entered.notified().await;

        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        control.resume_proceed.notify_one();

        let failure = release.await.unwrap().unwrap_err();
        assert!(matches!(
            failure,
            CommunicationOperationFailure::TransportFailure {
                operation: CommunicationOperation::Resume,
                ..
            }
        ));
        assert_eq!(detection.await, Err(failure.clone()));
        assert_eq!(
            handle.state(),
            CommunicationState::RecoveryRequired(failure)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 0);
    }

    async fn enabled_lease_with_blocked_resume() -> (
        CommunicationHandle,
        Arc<BlockingDisableControl>,
        DisableLease,
    ) {
        let control = Arc::new(BlockingDisableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        handle.enable().await.unwrap();
        control.proceed.notify_one();
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        (handle, control, lease)
    }

    #[tokio::test]
    async fn failed_resume_and_its_joiners_require_an_exclusive_recovery_lease() {
        for finish_recovery in [true, false] {
            let (handle, control, lease) = enabled_lease_with_blocked_resume().await;
            control.fail_resume.store(true, Ordering::Relaxed);
            let release = tokio::spawn(async move { lease.release().await });
            control.resume_entered.notified().await;
            let ClaimOutcome::Pending(joined) =
                handle.claim_or_join(LifecycleRequest::EnableAndDetect)
            else {
                panic!("activation must join the running resume");
            };

            control.resume_proceed.notify_one();
            let failure = release.await.unwrap().unwrap_err();
            assert_eq!(joined.borrow().clone(), Some(Err(failure.clone())));
            assert_eq!(
                handle.state(),
                CommunicationState::RecoveryRequired(failure)
            );
            assert!(handle.enable().await.is_err());
            assert!(handle.enable_and_detect().await.is_err());
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);

            let recovery = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
            if finish_recovery {
                recovery.finish().await.unwrap();
            } else {
                assert_eq!(recovery.release().await, Ok(CommunicationState::Disabled));
            }
            assert_eq!(handle.state(), CommunicationState::Disabled);
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
            assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);
            control.fail_resume.store(false, Ordering::Relaxed);
            assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        }
    }

    #[tokio::test]
    async fn a_dead_resume_channel_also_enters_fail_closed_recovery() {
        let (handle, control) = handle();
        let (tx, rx) = watch::channel(None);
        {
            // Reach `DisabledExclusive` the way a granted lease does, so the
            // resume claim starts from a phase `decide` admits it from.
            let mut state = handle.state.lock();
            let id = DisableLeaseId::new();
            state
                .claim_disable(DisableOwner {
                    id,
                    resumes_transport: true,
                    tears_down: true,
                    resume_detects: false,
                })
                .unwrap();
            state.publish_disable_result(id, Ok(())).unwrap();
            state
                .claim_activation(ActivationKind::Resume, rx, VariantDetectionMode::Never)
                .unwrap();
        }
        drop(tx);
        assert!(matches!(
            handle.claim_or_join(LifecycleRequest::Enable),
            ClaimOutcome::Settled(Err(CommunicationOperationFailure::WorkerUnavailable {
                operation: CommunicationOperation::Resume
            }))
        ));
        assert!(matches!(
            handle.state(),
            CommunicationState::RecoveryRequired(_)
        ));
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn shutdown_racing_failed_resume_does_not_publish_recovery_after_shutdown() {
        let (handle, control, lease) = enabled_lease_with_blocked_resume().await;
        control.fail_resume.store(true, Ordering::Relaxed);
        let release = tokio::spawn(async move { lease.release().await });
        control.resume_entered.notified().await;

        // Establish shutdown's barrier before allowing the failed completion.
        handle.state.lock().shutting_down = true;
        let shutdown = tokio::spawn({
            let handle = handle.clone();
            async move { handle.shutdown().await }
        });
        control.proceed.notify_one();
        control.resume_proceed.notify_one();
        assert!(matches!(
            release.await.unwrap(),
            Err(CommunicationOperationFailure::ShuttingDown {
                operation: CommunicationOperation::Resume,
            })
        ));
        shutdown.await.unwrap();
        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert!(handle.state.lock().activation().is_none());
    }

    #[tokio::test]
    async fn cancelling_an_accepted_release_does_not_cancel_worker_owned_resume() {
        let (handle, control, lease) = enabled_lease_with_blocked_resume().await;
        let release = tokio::spawn(async move { lease.release().await });
        control.resume_entered.notified().await;
        release.abort();
        assert!(release.await.unwrap_err().is_cancelled());
        assert_eq!(
            handle.state(),
            CommunicationState::Enabling(CommunicationOperation::Resume)
        );
        control.resume_proceed.notify_one();
        // A subsequent command is served only after the accepted resume finishes.
        handle
            .register_lifecycle_hook(Arc::new(CountingInitializer))
            .await
            .unwrap();
        assert_eq!(handle.state(), CommunicationState::Enabled);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn cancelling_an_accepted_disable_eventually_defers_its_abandoned_lease() {
        let control = Arc::new(BlockingDisableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        handle.enable().await.unwrap();
        let disable = tokio::spawn({
            let handle = handle.clone();
            async move { handle.disable(DisableReason::RuntimeUpdate).await }
        });
        control.entered.notified().await;
        disable.abort();
        assert!(disable.await.unwrap_err().is_cancelled());
        control.proceed.notify_one();
        poll_until_state(&handle, CommunicationState::Disabled).await;
        assert!(handle.state.lock().disable_owner().is_none());
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelling_an_accepted_finish_leaves_finalization_to_the_worker() {
        let (handle, _) = handle();
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        {
            let finish = lease.finish();
            tokio::pin!(finish);
            // The empty mailbox accepts Finish immediately, but its reply needs
            // the worker to run. Cancel at that pending receive, not before send.
            tokio::select! {
                biased;
                result = &mut finish => panic!("worker has not run yet: {result:?}"),
                () = std::future::ready(()) => {}
            }
        }
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        handle
            .register_lifecycle_hook(Arc::new(CountingInitializer))
            .await
            .unwrap();
        assert_eq!(handle.state(), CommunicationState::Disabled);
    }

    #[tokio::test]
    async fn disable_rejected_during_shutdown_reports_the_requested_operation() {
        let (handle, _) = handle();
        handle.shutdown().await;

        assert_eq!(
            handle.disable(DisableReason::RuntimeUpdate).await.err(),
            Some(DisableError::Failed(
                CommunicationOperationFailure::ShuttingDown {
                    operation: CommunicationOperation::Disable,
                }
            ))
        );
    }

    /// A lease is granted from `Disabled` too, and releasing it returns to
    /// `Disabled`. A release that activated would let a consumer holding only
    /// `DisableCommunication` start communication `init_mode` never
    /// authorized.
    #[tokio::test]
    async fn lease_from_disabled_touches_no_transport_and_releases_back_to_disabled() {
        let (handle, control) = handle();
        assert_eq!(handle.state(), CommunicationState::Disabled);

        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("a lease must be granted from a deferred runtime");
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        assert_eq!(
            control.disable_count.load(Ordering::Relaxed),
            0,
            "nothing was up, so nothing may be taken down"
        );

        // Exclusivity still holds while the lease is out.
        assert!(matches!(
            handle.disable(DisableReason::RuntimeUpdate).await,
            Err(DisableError::Conflict)
        ));
        assert_eq!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::DisableLeaseHeld {
                operation: CommunicationOperation::EnableAndDetect
            })
        );

        assert_eq!(lease.release().await, Ok(CommunicationState::Disabled));
        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            0,
            "releasing must never enable a runtime the releaser did not find enabled"
        );
    }

    /// A lease over a runtime that was never enabled must not deinitialize its
    /// hooks. `deinitialize()` without a preceding `initialize()` breaks
    /// `CommunicationLifecycle`'s paired contract.
    #[tokio::test]
    async fn lease_from_disabled_does_not_deinitialize_uninitialized_hooks() {
        let (handle, _control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        assert_eq!(hook.init_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            hook.deinit_calls.load(Ordering::Relaxed),
            0,
            "a hook that never initialized must not be deinitialized"
        );

        assert_eq!(lease.release().await, Ok(CommunicationState::Disabled));
        assert_eq!(hook.init_calls.load(Ordering::Relaxed), 0);
        assert_eq!(hook.deinit_calls.load(Ordering::Relaxed), 0);
    }

    /// Dropping a lease taken from `Disabled` is the same no-op resume as
    /// releasing it.
    #[tokio::test]
    async fn dropping_a_lease_from_disabled_leaves_it_disabled() {
        let (handle, control) = handle();
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        drop(lease);
        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 0);
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn stale_lease_cannot_resume_a_later_disable() {
        let (handle, _) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        let first = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        let stale_id = first.identity().unwrap();
        assert_eq!(first.release().await, Ok(CommunicationState::Enabled));

        let second = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        // The stale id must be rejected without disturbing the current lease,
        // also when it asks for a hand-over with detection.
        for request in [LifecycleRequest::Resume, LifecycleRequest::ResumeAndDetect] {
            let reply = handle.submit_release(stale_id, request).await.unwrap();
            assert_eq!(
                reply.await.unwrap(),
                Err(CommunicationOperationFailure::TransitionFailure {
                    operation: request.operation(),
                }),
                "{request:?}"
            );
            assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        }
        assert_eq!(second.release().await, Ok(CommunicationState::Enabled));
    }

    #[tokio::test]
    async fn stale_lease_finish_reports_the_exact_finish_operation() {
        let (handle, _) = handle();
        let first = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        let stale_id = first.identity().unwrap();
        assert_eq!(first.finish().await, Ok(()));

        let second = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        let reply = handle.submit_finish(stale_id).await.unwrap();
        assert_eq!(
            reply.await.unwrap(),
            Err(CommunicationOperationFailure::TransitionFailure {
                operation: CommunicationOperation::FinishDisableLease,
            })
        );
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        assert_eq!(second.finish().await, Ok(()));
    }

    /// A `release()` future abandoned before its first poll must still defer. It
    /// owns the lease and never reached the `self.id = None` that hands
    /// ownership to the worker, so dropping it runs the lease's `Drop`.
    #[tokio::test]
    async fn dropping_unpolled_release_future_defers_synchronously() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();

        let release_future = lease.release();
        drop(release_future);

        // Asserted without polling. Deferring must not need a later await.
        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// A release that reaches the worker after teardown has begun must refuse
    /// rather than bring the transport back up.
    ///
    /// The flag is set directly rather than via `shutdown()`, which would also
    /// close admission and refuse the release at the mailbox.
    #[tokio::test]
    async fn release_reaching_the_worker_after_shutdown_began_does_not_resume() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        let enables_before = control.enable_count.load(Ordering::Relaxed);

        handle.state.lock().shutting_down = true;

        assert!(
            matches!(
                lease.release().await,
                Err(CommunicationOperationFailure::ShuttingDown {
                    operation: CommunicationOperation::Resume
                })
            ),
            "a release racing teardown must report shutdown, not a stale lease"
        );
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            enables_before,
            "the transport must not be re-enabled once teardown has begun"
        );
        // The refused release must not publish a state of its own.
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
    }

    #[tokio::test]
    async fn shutdown_fails_queued_commands_deterministically() {
        let (handle, _control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        handle.shutdown().await;

        assert!(matches!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::ShuttingDown { .. })
        ));
        assert!(matches!(
            handle.disable(DisableReason::RuntimeUpdate).await,
            Err(DisableError::Failed(
                CommunicationOperationFailure::ShuttingDown { .. }
            ))
        ));
        assert_eq!(
            handle
                .register_lifecycle_hook(Arc::new(CountingInitializer))
                .await,
            Err(CommunicationOperationFailure::ShuttingDown {
                operation: CommunicationOperation::RegisterLifecycleHook,
            })
        );
    }

    struct CountingInitializer;
    #[async_trait]
    impl CommunicationLifecycle for CountingInitializer {
        fn name(&self) -> &'static str {
            "counting"
        }
        async fn initialize(&self) -> Result<(), CommControlError> {
            Ok(())
        }
        async fn on_enabled(&self) {}
    }

    #[tokio::test]
    async fn registration_reports_unavailable_worker_after_unexpected_exit() {
        let (handle, _control) = handle();
        let task = handle
            .worker_task
            .lock()
            .await
            .take()
            .expect("test handle must own a worker task");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        assert_eq!(
            handle
                .register_lifecycle_hook(Arc::new(CountingInitializer))
                .await,
            Err(CommunicationOperationFailure::WorkerUnavailable {
                operation: CommunicationOperation::RegisterLifecycleHook,
            })
        );
    }

    /// Admission backpressures instead of dropping commands. With the mailbox
    /// filled to `LIFECYCLE_WORKER_CAPACITY` and nothing draining it, a further
    /// registration blocks until capacity frees up, and is then served.
    #[tokio::test]
    async fn admission_blocks_at_capacity_instead_of_losing_commands() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);

        // Occupy the worker with a slow Activate so nothing drains the mailbox.
        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        control.entered.notified().await;

        // Fill the mailbox exactly to capacity. Uses the raw sender, because
        // `register_lifecycle_hook` also awaits the worker's reply, which never
        // arrives while the worker is blocked.
        for _ in 0..worker::LIFECYCLE_WORKER_CAPACITY {
            let (reply, _rx) = oneshot::channel();
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                handle.worker.send(LifecycleCommand::RegisterLifecycleHook {
                    initializer: Arc::new(CountingInitializer),
                    reply,
                }),
            )
            .await
            .expect("filling to capacity must not block")
            .unwrap();
        }

        // One more admission must block. Through the public API, because it is
        // the handle's admission path that has to backpressure.
        let over_capacity = handle.register_lifecycle_hook(Arc::new(CountingInitializer));
        tokio::pin!(over_capacity);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut over_capacity)
                .await
                .is_err(),
            "admission beyond capacity must block, not be accepted immediately"
        );

        // Unblocking the worker drains the mailbox and the pending admission is
        // served.
        control.proceed.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), over_capacity)
            .await
            .expect("blocked admission must be admitted once capacity frees up")
            .expect("the admitted registration must succeed");

        activation.await.unwrap().unwrap();
    }

    /// Concurrent `activate()` callers arriving while an activation is in flight
    /// must all join it and observe the same result.
    #[tokio::test]
    async fn concurrent_activate_calls_join_one_operation_and_share_result() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);

        let first = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        control.entered.notified().await;

        // These arrive while the first activation is in flight.
        let joiners: Vec<_> = (0..4)
            .map(|_| {
                tokio::spawn({
                    let handle = handle.clone();
                    async move { handle.enable_and_detect().await }
                })
            })
            .collect();
        assert_eq!(
            handle.state(),
            CommunicationState::Enabling(CommunicationOperation::EnableAndDetect)
        );

        control.proceed.notify_one();
        assert_eq!(first.await.unwrap(), Ok(CommunicationState::Enabled));
        for joiner in joiners {
            assert_eq!(joiner.await.unwrap(), Ok(CommunicationState::Enabled));
        }

        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// `request_activate` called while communication is `Error` must claim and
    /// retry rather than return the stale `Error` state.
    /// [[ test~deferred-activation-retry, Failed deferred activation can be retried, test ]]
    #[tokio::test]
    async fn repeated_failure_returns_to_error_and_is_retried_again() {
        let (handle, control) = handle();
        control.fail_enable.store(true, Ordering::Relaxed);
        assert!(handle.enable_and_detect().await.is_err());
        assert!(matches!(handle.state(), CommunicationState::Error(_)));

        assert_eq!(
            handle.request_enable_and_detect(),
            CommunicationState::Enabling(CommunicationOperation::EnableAndDetect)
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if matches!(handle.state(), CommunicationState::Error(_)) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed out waiting for Error state");
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);

        control.fail_enable.store(false, Ordering::Relaxed);
        assert_eq!(
            handle.request_enable_and_detect(),
            CommunicationState::Enabling(CommunicationOperation::EnableAndDetect)
        );
        poll_until_state(&handle, CommunicationState::Enabled).await;
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 3);
    }

    /// `disable` rejects active guards, grants exactly one exclusive lease and
    /// blocks re-activation while it is held. Only the matching lease may
    /// re-activate. Dropping it leaves communication unowned `Disabled`.
    #[tokio::test]
    async fn disable_rejects_active_guards_and_blocks_activate_while_leased() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let guard = handle.acquire().unwrap();
        assert!(matches!(
            handle.disable(DisableReason::RuntimeUpdate).await,
            Err(DisableError::InUse(_))
        ));
        drop(guard);

        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("disable must succeed once no guard is active");
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);

        assert_eq!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::DisableLeaseHeld {
                operation: CommunicationOperation::EnableAndDetect
            })
        );
        assert_eq!(
            handle.request_enable_and_detect(),
            CommunicationState::DisabledExclusive
        );

        assert!(matches!(
            handle.disable(DisableReason::RuntimeUpdate).await,
            Err(DisableError::Conflict)
        ));

        assert_eq!(lease.release().await, Ok(CommunicationState::Enabled));
        assert_eq!(handle.state(), CommunicationState::Enabled);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
    }

    /// `finish` must never enable the transport, even though this lease was taken
    /// from an enabled runtime.
    #[tokio::test]
    async fn finish_stays_disabled_and_leaves_the_runtime_reusable() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);

        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("disable must succeed once no guard is active");
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);

        assert_eq!(lease.finish().await, Ok(()));

        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            1,
            "finish must not re-enable the transport"
        );

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
    }

    /// A lease taken from an already-disabled runtime also stays disabled under
    /// `finish`.
    #[tokio::test]
    async fn finish_from_already_disabled_stays_disabled() {
        let (handle, _control) = handle();

        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("disable must succeed from Disabled");
        assert_eq!(handle.state(), CommunicationState::DisabledExclusive);

        assert_eq!(lease.finish().await, Ok(()));

        assert_eq!(handle.state(), CommunicationState::Disabled);
    }

    #[derive(Default)]
    struct DeinitTrackingInitializer {
        fail: AtomicBool,
        init_calls: AtomicUsize,
        deinit_calls: AtomicUsize,
    }

    #[async_trait]
    impl CommunicationLifecycle for DeinitTrackingInitializer {
        fn name(&self) -> &'static str {
            "deinit-tracking"
        }
        async fn initialize(&self) -> Result<(), CommControlError> {
            self.init_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                Err(CommControlError::InitFailed("simulated failure".to_owned()))
            } else {
                Ok(())
            }
        }
        async fn on_enabled(&self) {}
        async fn deinitialize(&self) {
            self.deinit_calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Shutdown must notify registered hooks before tearing down the transport,
    /// so keep-alive work started in `initialize()` does not outlive it.
    #[tokio::test]
    async fn shutdown_deinitializes_registered_hooks() {
        let (handle, _control) = handle();
        let initializer = Arc::new(DeinitTrackingInitializer::default());
        handle
            .register_lifecycle_hook(Arc::clone(&initializer) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(initializer.deinit_calls.load(Ordering::Relaxed), 0);

        handle.shutdown().await;

        assert_eq!(initializer.deinit_calls.load(Ordering::Relaxed), 1);
    }

    /// When a later initializer fails during activation, the ones that already
    /// succeeded must be deinitialized before the transport goes back down.
    #[tokio::test]
    async fn activation_rollback_deinitializes_succeeded_prefix() {
        let (handle, _control) = handle();
        let first = Arc::new(DeinitTrackingInitializer::default());
        let second = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(true),
            ..Default::default()
        });
        handle
            .register_lifecycle_hook(Arc::clone(&first) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        handle
            .register_lifecycle_hook(Arc::clone(&second) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert!(matches!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::InitializerFailure { .. })
        ));

        assert_eq!(
            first.deinit_calls.load(Ordering::Relaxed),
            1,
            "the already-succeeded initializer must be deinitialized on rollback"
        );
        assert_eq!(
            second.deinit_calls.load(Ordering::Relaxed),
            0,
            "the failing initializer was never successfully initialized, so it is not \
             deinitialized"
        );
    }

    // Variant detection

    struct FailingDetector {
        fail: AtomicBool,
        calls: AtomicUsize,
    }

    impl FailingDetector {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                fail: AtomicBool::new(fail),
                calls: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl CommunicationVariantDetection for FailingDetector {
        fn name(&self) -> &'static str {
            "failing-detector"
        }
        async fn detect(&self, _phase: DetectionPhase) -> Result<(), CommControlError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                Err(CommControlError::InitFailed("simulated failure".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    struct BlockingDetector {
        entered: Notify,
        proceed: Notify,
    }
    #[async_trait]
    impl CommunicationVariantDetection for BlockingDetector {
        fn name(&self) -> &'static str {
            "blocking-detector"
        }
        async fn detect(&self, _phase: DetectionPhase) -> Result<(), CommControlError> {
            self.entered.notify_one();
            self.proceed.notified().await;
            Ok(())
        }
    }

    /// Registers a detector that always succeeds and reports its call count.
    async fn with_detector(handle: &CommunicationHandle) -> Arc<FailingDetector> {
        let detector = FailingDetector::new(false);
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("detector registration must succeed");
        detector
    }

    async fn blocked_activation_fixture(
        mode: VariantDetectionMode,
    ) -> (
        Arc<BlockingEnableControl>,
        CommunicationHandle,
        Arc<FailingDetector>,
    ) {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_with_detection_mode(Arc::clone(&control) as _, mode);
        let detector = with_detector(&handle).await;
        (control, handle, detector)
    }

    async fn assert_detection_joins_blocked_activation(
        detection: impl Future<Output = Result<CommunicationState, CommunicationOperationFailure>>,
    ) {
        tokio::pin!(detection);
        // Poll once while activation is blocked to establish the join before release.
        tokio::select! {
            biased;
            result = &mut detection => panic!("activation is still blocked: {result:?}"),
            () = std::future::ready(()) => {}
        }
    }

    /// [[ test~communication-ensure-detection-joins-enable, Explicit detection follows an in-flight plain activation, test ]]
    #[tokio::test]
    async fn ensure_detected_joins_plain_enable_then_detects() {
        let (control, handle, detector) =
            blocked_activation_fixture(VariantDetectionMode::Always).await;
        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable().await }
        });
        control.entered.notified().await;

        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        assert_eq!(detector.calls.load(Ordering::Relaxed), 0);
        control.proceed.notify_one();
        assert_eq!(detection.await, Ok(CommunicationState::Enabled));
        assert_eq!(
            activation.await.expect("activation task"),
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// [[ test~communication-ensure-detection-joins-never, Explicit detection follows an activation suppressed by Never, test ]]
    #[tokio::test]
    async fn ensure_detected_joins_automatic_enable_with_never_policy() {
        let (control, handle, detector) =
            blocked_activation_fixture(VariantDetectionMode::Never).await;
        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        control.entered.notified().await;
        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        control.proceed.notify_one();
        assert_eq!(detection.await, Ok(CommunicationState::Enabled));
        assert_eq!(
            activation.await.expect("activation task"),
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// [[ test~communication-ensure-detection-joins-detecting-activation, Explicit detection joins an activation already detecting, test ]]
    #[tokio::test]
    async fn ensure_detected_joins_activation_that_detects() {
        let (control, handle, detector) =
            blocked_activation_fixture(VariantDetectionMode::Always).await;
        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        control.entered.notified().await;
        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        control.proceed.notify_one();
        assert_eq!(detection.await, Ok(CommunicationState::Enabled));
        assert_eq!(
            activation.await.expect("activation task"),
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
    }

    /// [[ test~communication-ensure-detection-after-plain-enable, Explicit detection detects after a completed plain activation, test ]]
    #[tokio::test]
    async fn ensure_detected_after_plain_enable_detects() {
        let (handle, control) = handle();
        let detector = with_detector(&handle).await;
        assert_eq!(handle.state(), CommunicationState::Disabled);
        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        assert_eq!(
            handle.ensure_detected().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// [[ test~communication-ensure-detection-disabled-race, Explicit detection is refused while a lease is held and re-enables after it finishes, test ]]
    #[tokio::test]
    async fn ensure_detected_refused_while_leased_then_reenables_after_finish() {
        let (handle, control) = handle();
        let detector = with_detector(&handle).await;
        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        assert_eq!(handle.state(), CommunicationState::Enabled);
        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("disable");
        assert!(matches!(
            handle.ensure_detected().await,
            Err(CommunicationOperationFailure::DisableLeaseHeld { .. })
        ));
        lease.finish().await.expect("finish disable");
        assert_eq!(
            handle.ensure_detected().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
    }

    /// [[ test~communication-ensure-detection-join-state-change, Joined detection completes within the activation and ignores later state changes, test ]]
    #[tokio::test]
    async fn ensure_detected_joined_enable_ignores_later_state_changes() {
        let (control, handle, detector) =
            blocked_activation_fixture(VariantDetectionMode::Always).await;
        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable().await }
        });
        control.entered.notified().await;
        let detection = handle.ensure_detected();
        tokio::pin!(detection);
        assert_detection_joins_blocked_activation(detection.as_mut()).await;
        control.proceed.notify_one();
        assert_eq!(
            activation.await.expect("activation task"),
            Ok(CommunicationState::Enabled)
        );
        // The joined activation already ran the detector before it settled.
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("disable");
        lease.finish().await.expect("finish disable");
        assert_eq!(detection.await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(handle.state(), CommunicationState::Disabled);
    }

    /// A guard taken after the joined activation settled, as every UDS send
    /// does, must not refuse the joined detection (the `networkreset`
    /// rediscovery path).
    #[tokio::test]
    async fn ensure_detected_joined_enable_survives_a_guard_taken_after_it_settled() {
        for mode in [VariantDetectionMode::Always, VariantDetectionMode::Never] {
            let (control, handle, detector) = blocked_activation_fixture(mode).await;
            // Plain `Enable`, and `EnableAndDetect` suppressed by `Never`: both
            // claim an activation that would not detect on its own.
            let activation = tokio::spawn({
                let handle = handle.clone();
                async move {
                    if mode == VariantDetectionMode::Always {
                        handle.enable().await
                    } else {
                        handle.enable_and_detect().await
                    }
                }
            });
            control.entered.notified().await;
            assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);
            let detection = handle.ensure_detected();
            tokio::pin!(detection);
            assert_detection_joins_blocked_activation(detection.as_mut()).await;
            assert_eq!(
                handle.variant_detection(),
                VariantDetectionMode::Always,
                "the join must publish that the activation now settles a variant"
            );
            control.proceed.notify_one();
            assert_eq!(
                activation.await.expect("activation task"),
                Ok(CommunicationState::Enabled)
            );

            let guard = handle.acquire().expect("guard on an enabled runtime");
            assert_eq!(detection.await, Ok(CommunicationState::Enabled), "{mode:?}");
            assert_eq!(detector.calls.load(Ordering::Relaxed), 1, "{mode:?}");
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1, "{mode:?}");
            drop(guard);
        }
    }

    /// [[ test~communication-ensure-detection-dead-sweep, A failed explicit detection waiter clears its detection slot, test ]]
    #[tokio::test]
    async fn ensure_detected_clears_a_dead_detection_attempt() {
        let (handle, _) = handle();
        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        let (tx, rx) = watch::channel(None);
        handle
            .state
            .lock()
            .claim_detection(rx.clone(), VariantDetectionMode::Always)
            .expect("detection claim");
        drop(tx);
        assert_eq!(
            handle.fail_closed_enabling_attempt(CommunicationOperation::EnableAndDetect, &rx),
            CommunicationOperationFailure::WorkerUnavailable {
                operation: CommunicationOperation::Detect
            }
        );
        assert!(handle.state.lock().detection().is_none());
        assert_eq!(handle.state(), CommunicationState::Enabled);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);
    }

    /// `enable()` brings the transport up and initializes the lifecycle hooks, but runs no detection.
    #[tokio::test]
    async fn enable_runs_lifecycle_hooks_but_not_detection() {
        let (handle, control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = with_detector(&handle).await;

        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));

        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            hook.init_calls.load(Ordering::Relaxed),
            1,
            "a lifecycle hook follows the transport and must run on every enable"
        );
        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            0,
            "enable() must not run variant detection"
        );
        assert_eq!(
            handle.variant_detection(),
            VariantDetectionMode::Never,
            "an enable-only runtime must report that nothing will settle a variant"
        );
    }

    /// `activate()` runs all three stages, and reports that detection is live.
    #[tokio::test]
    async fn activate_runs_detection_after_hooks() {
        let (handle, control) = handle();
        let detector = with_detector(&handle).await;

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
    }

    /// `redetect` while `Enabled` runs the detector without calling
    /// `TransportControl::enable()` again or re-entering a lifecycle hook's
    /// `initialize()`.
    #[tokio::test]
    async fn redetect_runs_detector_without_reinitializing_hooks() {
        let (handle, control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = with_detector(&handle).await;

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));

        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            2,
            "re-detection must run the detector again"
        );
        assert_eq!(
            hook.init_calls.load(Ordering::Relaxed),
            1,
            "re-detection must not re-initialize lifecycle hooks: there was no deinitialize \
             between, and the trait promises the calls come in pairs"
        );
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            1,
            "re-detection must never call TransportControl::enable() again"
        );
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 0);
    }

    /// Detection is refused while an activity guard is held. That guard is the
    /// only lock spanning a whole multi-request sequence.
    #[tokio::test]
    async fn redetect_refused_while_activity_guard_held() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let guard = handle.acquire().unwrap();
        assert_eq!(
            handle.redetect().await,
            Err(CommunicationOperationFailure::GuardsHeld {
                operation: CommunicationOperation::Detect
            })
        );
        assert_eq!(handle.state(), CommunicationState::Enabled);
        drop(guard);

        // Once released, detection proceeds.
        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// `redetect` is the detection stage alone, so from `Disabled` and `Error`
    /// it refuses rather than widening itself into an activation.
    #[tokio::test]
    async fn detect_rejected_when_not_enabled() {
        let (handle, control) = handle();
        let detector = with_detector(&handle).await;

        assert_eq!(
            handle.redetect().await,
            Err(CommunicationOperationFailure::TransitionFailure {
                operation: CommunicationOperation::Detect
            })
        );
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            0,
            "a refused detection must not touch the transport"
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 0);
        assert_eq!(handle.state(), CommunicationState::Disabled);

        // Same refusal from `Error`.
        control.fail_enable.store(true, Ordering::Relaxed);
        assert!(handle.enable_and_detect().await.is_err());
        assert!(matches!(handle.state(), CommunicationState::Error(_)));
        assert_eq!(
            handle.redetect().await,
            Err(CommunicationOperationFailure::TransitionFailure {
                operation: CommunicationOperation::Detect
            })
        );
    }

    /// Concurrent detections join the in-flight attempt and observe the same
    /// result rather than claiming a second one.
    #[tokio::test]
    async fn concurrent_redetect_calls_join_one_operation_and_share_result() {
        let control = Arc::new(BlockingEnableControl {
            entered: Notify::new(),
            proceed: Notify::new(),
            completed: Notify::new(),
            enable_count: AtomicUsize::new(0),
            disable_count: AtomicUsize::new(0),
        });
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        // Reach Enabled first, so the blocking below comes from the slow
        // detector rather than the transport enable.
        control.proceed.notify_one();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let detector = Arc::new(BlockingDetector {
            entered: Notify::new(),
            proceed: Notify::new(),
        });
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");

        let first = tokio::spawn({
            let handle = handle.clone();
            async move { handle.redetect().await }
        });
        detector.entered.notified().await;

        let joiners: Vec<_> = (0..4)
            .map(|_| {
                tokio::spawn({
                    let handle = handle.clone();
                    async move { handle.redetect().await }
                })
            })
            .collect();
        // The runtime stays `Enabled` throughout variant detection, so guards
        // keep being granted. Moving to `Enabling` would fail this acquisition.
        assert_eq!(handle.state(), CommunicationState::Enabled);
        let guard = handle
            .acquire()
            .expect("diagnostics must keep being served during a sweep");
        drop(guard);

        detector.proceed.notify_one();
        assert_eq!(first.await.unwrap(), Ok(CommunicationState::Enabled));
        for joiner in joiners {
            assert_eq!(joiner.await.unwrap(), Ok(CommunicationState::Enabled));
        }
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// A detector failure during a `Detect` leaves the transport enabled. The
    /// operation did not bring it up, so it does not tear it down.
    #[tokio::test]
    async fn redetect_detection_failure_leaves_runtime_enabled_and_transport_up() {
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let detector = FailingDetector::new(true);
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");

        assert!(matches!(
            handle.redetect().await,
            Err(CommunicationOperationFailure::DetectionFailure { .. })
        ));
        assert_eq!(
            handle.state(),
            CommunicationState::Enabled,
            "a failed re-detection changed nothing physical, so the runtime is still enabled - \
             publishing `Error` here would claim a transport that is up is down"
        );
        assert_eq!(
            handle.variant_detection(),
            VariantDetectionMode::Never,
            "nothing is going to settle a variant now, and the readiness gate has to be able to \
             say so instead of advertising a sweep that is never coming"
        );
        assert_eq!(
            control.disable_count.load(Ordering::Relaxed),
            0,
            "a failed re-detection must not disable the transport it did not enable itself"
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);

        assert!(handle.acquire().is_ok());
        assert!(handle.acquire().is_ok());
    }

    /// A failed detection must not publish `Error(_)`. `Error` means the
    /// transport is down, so `decide` would admit a recovery activation and
    /// `run_activation` would re-run `initialize()` on hooks that are still
    /// initialized. Staying `Enabled` makes the readiness gate's
    /// `request_activate` settle as `AlreadyEnabled` instead.
    #[tokio::test]
    async fn failed_redetect_does_not_let_recovery_reinitialize_live_hooks() {
        let (handle, control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(hook.init_calls.load(Ordering::Relaxed), 1);

        let detector = FailingDetector::new(true);
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");
        assert!(handle.redetect().await.is_err());

        // What the readiness gate does on the next ECU request.
        assert_eq!(
            handle.request_enable_and_detect(),
            CommunicationState::Enabled
        );
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        assert_eq!(
            hook.init_calls.load(Ordering::Relaxed),
            1,
            "initialize() must not run a second time without a deinitialize() between - the trait \
             documents implementations as not having to be re-entrant"
        );
        assert_eq!(hook.deinit_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            1,
            "nothing was claimed, so no stage ran at all"
        );
    }

    /// A lease must not be granted while variant detection runs. The state stays
    /// `Enabled` throughout, so `decide` checks the detection slot explicitly.
    #[tokio::test]
    async fn disable_is_refused_while_a_redetection_is_in_flight() {
        // Only the detector needs to block. The lease resume at the end has to
        // be able to enable again without deadlocking.
        let (handle, control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let detector = Arc::new(BlockingDetector {
            entered: Notify::new(),
            proceed: Notify::new(),
        });
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");

        let sweep = tokio::spawn({
            let handle = handle.clone();
            async move { handle.redetect().await }
        });
        detector.entered.notified().await;

        assert!(
            matches!(
                handle.disable(DisableReason::RuntimeUpdate).await,
                Err(DisableError::InUse(_))
            ),
            "detection is a use of communication, so a lease must wait for it"
        );
        assert_eq!(
            control.disable_count.load(Ordering::Relaxed),
            0,
            "the transport must not be taken down underneath a running sweep"
        );

        detector.proceed.notify_one();
        assert_eq!(sweep.await.unwrap(), Ok(CommunicationState::Enabled));

        // Dropped rather than released. A resume would repeat the detecting
        // shape and re-enter the blocking detector with nobody left to unblock
        // it.
        let lease = handle
            .disable(DisableReason::RuntimeUpdate)
            .await
            .expect("the lease must be grantable once detection settles");
        drop(lease);
        assert_eq!(handle.state(), CommunicationState::Disabled);
    }

    /// A detector failure during a full activation unwinds all hooks and takes
    /// the transport back down, since this operation brought it up.
    #[tokio::test]
    async fn detector_failure_deinitializes_hooks_and_downs_transport() {
        let (handle, control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = FailingDetector::new(true);
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");

        assert!(matches!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::DetectionFailure { .. })
        ));
        assert_eq!(hook.init_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            hook.deinit_calls.load(Ordering::Relaxed),
            1,
            "every successfully initialized hook must be unwound when detection fails"
        );
        assert_eq!(control.disable_count.load(Ordering::Relaxed), 1);
    }

    /// Releasing a disable lease repeats the shape of the enable it resumes, so
    /// an enable-only runtime does not become a detecting one.
    #[tokio::test]
    async fn enable_only_runtime_resumes_without_detection() {
        let (handle, control) = handle();
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = with_detector(&handle).await;

        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        assert_eq!(lease.release().await, Ok(CommunicationState::Enabled));

        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            0,
            "resuming an enable-only runtime must not start detecting behind the plugin's back"
        );
        assert_eq!(
            hook.init_calls.load(Ordering::Relaxed),
            2,
            "hooks follow the transport, so a resume re-initializes them"
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 2);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);
    }

    /// A lease restores the runtime it displaced, not the one that was first
    /// brought up.
    ///
    /// The resume shape is captured from the effective detection mode when the
    /// lease is granted. A lease taken after an explicit `redetect()` therefore
    /// resumes detecting rather than repeating the original `enable()`.
    #[tokio::test]
    async fn lease_granted_after_redetect_resumes_detecting() {
        let (handle, _control) = handle();
        let detector = with_detector(&handle).await;

        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);

        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);

        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        assert_eq!(lease.release().await, Ok(CommunicationState::Enabled));

        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            2,
            "the lease displaced a detecting runtime, so releasing it detects again"
        );
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
    }

    /// Every stage runs only when the operation claims a transition. From
    /// `Enabled` there is nothing to claim, so `enable_and_detect()` runs no
    /// detector. Detection against a live transport is `redetect()`.
    #[tokio::test]
    async fn enable_and_detect_does_not_detect_an_already_enabled_runtime() {
        let (handle, _control) = handle();
        let detector = with_detector(&handle).await;

        assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 0);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            0,
            "an already-enabled runtime claims nothing, so nothing detects"
        );
        assert_eq!(
            handle.variant_detection(),
            VariantDetectionMode::Never,
            "and the reported policy still says nothing will settle a variant"
        );

        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
    }

    /// `VariantDetectionMode::Never` gates the detector stage of an activation
    /// only, never the transport, the lifecycle hooks or an explicit
    /// `redetect()`.
    #[tokio::test]
    async fn variant_detection_never_config_skips_detector_not_hooks() {
        let control = Arc::new(RecordingControl {
            enable_count: AtomicUsize::new(0),
            disable_count: AtomicUsize::new(0),
            fail_enable: AtomicBool::new(false),
        });
        let handle = communication_handle_with_detection_mode(
            Arc::clone(&control) as Arc<dyn TransportControl>,
            VariantDetectionMode::Never,
        );
        let hook = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(false),
            init_calls: AtomicUsize::new(0),
            deinit_calls: AtomicUsize::new(0),
        });
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = with_detector(&handle).await;

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            hook.init_calls.load(Ordering::Relaxed),
            1,
            "the configured detection policy must not gate lifecycle hooks"
        );
        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            0,
            "activation must not detect automatically in Never mode"
        );
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);

        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));
        assert_eq!(
            detector.calls.load(Ordering::Relaxed),
            1,
            "an explicit detection must run even where automatic detection is configured off"
        );
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
    }

    /// With no detector registered nothing settles a variant, whatever the
    /// configuration says, and the runtime reports `Never`.
    #[tokio::test]
    async fn variant_detection_reports_never_without_a_registered_detector() {
        let (handle, _control) = handle();
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);
    }

    /// Lifecycle events recorded by test hooks.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum LifecycleEvent {
        Initialized,
        Enabled,
        Deinitialized,
    }

    /// Records lifecycle call order into a shared, cloneable log.
    #[derive(Clone, Default)]
    struct RecordingHook {
        events: Arc<std::sync::Mutex<Vec<LifecycleEvent>>>,
    }

    #[async_trait]
    impl CommunicationLifecycle for RecordingHook {
        fn name(&self) -> &'static str {
            "recording"
        }
        async fn initialize(&self) -> Result<(), CommControlError> {
            self.events
                .lock()
                .unwrap()
                .push(LifecycleEvent::Initialized);
            Ok(())
        }
        async fn on_enabled(&self) {
            self.events.lock().unwrap().push(LifecycleEvent::Enabled);
        }
        async fn deinitialize(&self) {
            self.events
                .lock()
                .unwrap()
                .push(LifecycleEvent::Deinitialized);
        }
    }

    /// `on_enabled` must observe the state already published as `Enabled`, and
    /// must be able to acquire a guard: both are false while still `Enabling`.
    #[tokio::test]
    async fn on_enabled_runs_after_enabled_is_published() {
        struct ObservingHook {
            handle: CommunicationHandle,
            observed_state: Arc<std::sync::Mutex<Option<CommunicationState>>>,
            observed_acquire_ok: Arc<AtomicBool>,
        }
        #[async_trait]
        impl CommunicationLifecycle for ObservingHook {
            fn name(&self) -> &'static str {
                "observing"
            }
            async fn initialize(&self) -> Result<(), CommControlError> {
                Ok(())
            }
            async fn on_enabled(&self) {
                *self.observed_state.lock().unwrap() = Some(self.handle.state());
                self.observed_acquire_ok
                    .store(self.handle.acquire().is_ok(), Ordering::Relaxed);
            }
        }

        let (handle, _control) = handle();
        let observed_state = Arc::new(std::sync::Mutex::new(None));
        let observed_acquire_ok = Arc::new(AtomicBool::new(false));
        handle
            .register_lifecycle_hook(Arc::new(ObservingHook {
                handle: handle.clone(),
                observed_state: Arc::clone(&observed_state),
                observed_acquire_ok: Arc::clone(&observed_acquire_ok),
            }) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        assert_eq!(
            *observed_state.lock().unwrap(),
            Some(CommunicationState::Enabled),
            "on_enabled must observe the state already published as Enabled"
        );
        assert!(
            observed_acquire_ok.load(Ordering::Relaxed),
            "on_enabled must be able to acquire a guard once Enabled is published"
        );
    }

    /// By the time an activation call returns, every registered hook's
    /// `on_enabled` has already run.
    #[tokio::test]
    async fn on_enabled_runs_before_activation_caller_returns() {
        let (handle, _control) = handle();
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![LifecycleEvent::Initialized, LifecycleEvent::Enabled]
        );
    }

    /// A hook that blocks inside `on_enabled` until released.
    #[derive(Default)]
    struct BlockingOnEnabledHook {
        events: Arc<std::sync::Mutex<Vec<LifecycleEvent>>>,
        entered_on_enabled: Notify,
        proceed_on_enabled: Notify,
    }

    #[async_trait]
    impl CommunicationLifecycle for BlockingOnEnabledHook {
        fn name(&self) -> &'static str {
            "blocking-on-enabled"
        }
        async fn initialize(&self) -> Result<(), CommControlError> {
            self.events
                .lock()
                .unwrap()
                .push(LifecycleEvent::Initialized);
            Ok(())
        }
        async fn on_enabled(&self) {
            self.entered_on_enabled.notify_one();
            self.proceed_on_enabled.notified().await;
            self.events.lock().unwrap().push(LifecycleEvent::Enabled);
        }
        async fn deinitialize(&self) {
            self.events
                .lock()
                .unwrap()
                .push(LifecycleEvent::Deinitialized);
        }
    }

    /// A disable requested while `on_enabled` is still running must not
    /// deinitialize hooks until `on_enabled` finishes. `Enabled` is already
    /// published by the time `on_enabled` starts, so a disable can be claimed
    /// concurrently; the worker handles one lifecycle command at a time, so the
    /// claimed `Disable` cannot reach `execute_disable` before `on_enabled`
    /// returns.
    #[tokio::test]
    async fn disable_requested_during_on_enabled_deinitializes_afterwards() {
        let (handle, _control) = handle();
        let hook = Arc::new(BlockingOnEnabledHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        hook.entered_on_enabled.notified().await;

        let disable = tokio::spawn({
            let handle = handle.clone();
            async move { handle.disable(DisableReason::RuntimeUpdate).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while handle.state() != CommunicationState::Disabling {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disable must claim Disabling while on_enabled is still running");

        hook.proceed_on_enabled.notify_one();

        assert_eq!(activation.await.unwrap(), Ok(CommunicationState::Enabled));
        let lease = disable
            .await
            .unwrap()
            .expect("disable must succeed once on_enabled finishes");

        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![
                LifecycleEvent::Initialized,
                LifecycleEvent::Enabled,
                LifecycleEvent::Deinitialized,
            ],
            "deinitialize must never run before on_enabled finishes"
        );
        drop(lease);
    }

    /// `on_enabled` must not run when a later initializer fails: the
    /// activation never reached `Enabled`.
    #[tokio::test]
    async fn on_enabled_not_called_when_initializer_fails() {
        let (handle, _control) = handle();
        let failing = Arc::new(DeinitTrackingInitializer {
            fail: AtomicBool::new(true),
            ..Default::default()
        });
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&failing) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert!(matches!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::InitializerFailure { .. })
        ));

        assert!(
            hook.events.lock().unwrap().is_empty(),
            "on_enabled must not run when an earlier initializer failed"
        );
    }

    /// `on_enabled` must not run when detection fails: the activation never
    /// reached `Enabled`.
    #[tokio::test]
    async fn on_enabled_not_called_when_detection_fails() {
        let (handle, _control) = handle();
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = FailingDetector::new(true);
        handle
            .register_variant_detection(
                Arc::clone(&detector) as Arc<dyn CommunicationVariantDetection>
            )
            .await
            .expect("registration must succeed");

        assert!(matches!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::DetectionFailure { .. })
        ));

        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![LifecycleEvent::Initialized, LifecycleEvent::Deinitialized],
            "a failed detection unwinds the hook that already initialized, but must not call \
             on_enabled on it"
        );
    }

    /// A redetect never deinitializes hooks, so it must not call `on_enabled`
    /// either: the state was `Enabled` throughout and the hook was never
    /// deinitialized.
    #[tokio::test]
    async fn on_enabled_not_called_on_redetect() {
        let (handle, _control) = handle();
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");
        let detector = with_detector(&handle).await;

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![LifecycleEvent::Initialized, LifecycleEvent::Enabled]
        );
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);

        assert_eq!(handle.redetect().await, Ok(CommunicationState::Enabled));
        assert_eq!(detector.calls.load(Ordering::Relaxed), 2);

        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![LifecycleEvent::Initialized, LifecycleEvent::Enabled],
            "redetect must not call on_enabled again"
        );
    }

    /// Releasing an exclusive disable lease that resumes communication calls
    /// `on_enabled` too, just like a fresh activation.
    #[tokio::test]
    async fn on_enabled_called_on_lease_release_resume() {
        let (handle, _control) = handle();
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![LifecycleEvent::Initialized, LifecycleEvent::Enabled]
        );

        let lease = handle.disable(DisableReason::RuntimeUpdate).await.unwrap();
        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![
                LifecycleEvent::Initialized,
                LifecycleEvent::Enabled,
                LifecycleEvent::Deinitialized,
            ]
        );

        assert_eq!(lease.release().await, Ok(CommunicationState::Enabled));

        assert_eq!(
            *hook.events.lock().unwrap(),
            vec![
                LifecycleEvent::Initialized,
                LifecycleEvent::Enabled,
                LifecycleEvent::Deinitialized,
                LifecycleEvent::Initialized,
                LifecycleEvent::Enabled,
            ],
            "releasing a lease that resumes communication must call on_enabled again"
        );
    }

    /// Shutdown racing an in-flight activation must win the publish, and
    /// `on_enabled` must then not run. Companion to
    /// `shutdown_racing_in_flight_activation_finishes_disabled_not_enabled`,
    /// which asserts the resulting state.
    #[tokio::test]
    async fn on_enabled_not_called_when_shutdown_wins_publish() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        let hook = Arc::new(RecordingHook::default());
        handle
            .register_lifecycle_hook(Arc::clone(&hook) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        let activation = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable_and_detect().await }
        });
        control.entered.notified().await;

        let shutdown = tokio::spawn({
            let handle = handle.clone();
            async move { handle.shutdown().await }
        });
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        control.proceed.notify_one();

        assert!(matches!(
            activation.await.unwrap(),
            Err(CommunicationOperationFailure::ShuttingDown { .. })
        ));
        shutdown.await.unwrap();

        assert!(
            !hook
                .events
                .lock()
                .unwrap()
                .contains(&LifecycleEvent::Enabled),
            "on_enabled must not run when shutdown won the publish for this activation"
        );
    }

    /// When the worker cannot be reached at all, the controller still
    /// publishes the failure itself, through `fail_closed_enabling_attempt`, for
    /// a send failure or a dropped reply.
    #[tokio::test]
    async fn worker_unreachable_still_publishes_error() {
        let (handle, _control) = handle();
        let task = handle
            .worker_task
            .lock()
            .await
            .take()
            .expect("test handle must own a worker task");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        assert_eq!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::WorkerUnavailable {
                operation: CommunicationOperation::EnableAndDetect,
            })
        );
        assert!(matches!(handle.state(), CommunicationState::Error(_)));
    }

    /// The worker publishes `Enabled` before it calls `on_enabled()`. If it
    /// then dies before replying (here: a hook panics), the caller sees the
    /// dropped reply, but the fallback must not overwrite the state the worker
    /// already published.
    #[tokio::test]
    async fn fallback_does_not_overwrite_a_result_the_worker_published() {
        struct PanicOnEnabled;

        #[async_trait]
        impl CommunicationLifecycle for PanicOnEnabled {
            fn name(&self) -> &'static str {
                "panic-on-enabled"
            }
            async fn initialize(&self) -> Result<(), CommControlError> {
                Ok(())
            }
            async fn on_enabled(&self) {
                panic!("hook panicked in on_enabled");
            }
        }

        let (handle, _control) = handle();
        handle
            .register_lifecycle_hook(Arc::new(PanicOnEnabled) as Arc<dyn CommunicationLifecycle>)
            .await
            .expect("registration must succeed");

        assert_eq!(
            handle.enable_and_detect().await,
            Err(CommunicationOperationFailure::WorkerUnavailable {
                operation: CommunicationOperation::EnableAndDetect,
            })
        );
        assert_eq!(
            handle.state(),
            CommunicationState::Enabled,
            "the fallback must not overwrite the result the worker published"
        );
    }

    /// A failed activation leaves `Error`, whose transport state is unknown. An
    /// exclusive lease is still granted from there, tearing hooks and transport
    /// down first, so a network reset (handing the lease over with detection)
    /// brings communication back, and a released lease settles to `Disabled`.
    #[tokio::test]
    async fn lease_from_error_tears_down_and_recovers_communication() {
        for hand_over in [true, false] {
            let (handle, control) = handle();
            control.fail_enable.store(true, Ordering::Relaxed);
            assert!(handle.enable().await.is_err());
            assert!(
                matches!(handle.state(), CommunicationState::Error(_)),
                "{:?}",
                handle.state()
            );
            control.fail_enable.store(false, Ordering::Relaxed);
            let disabled_before = control.disable_count.load(Ordering::Relaxed);

            let lease = handle
                .disable(DisableReason::Custom("networkreset".to_owned()))
                .await
                .expect("a lease must be granted from Error");
            assert_eq!(
                control.disable_count.load(Ordering::Relaxed),
                disabled_before.saturating_add(1),
                "the lease must tear the transport down defensively"
            );
            assert_eq!(handle.state(), CommunicationState::DisabledExclusive);

            if hand_over {
                // The networkreset rediscovery hands the lease over directly.
                assert_eq!(
                    lease.release_with_detection().await,
                    Ok(CommunicationState::Enabled)
                );
                assert_eq!(handle.state(), CommunicationState::Enabled);
            } else {
                assert_eq!(lease.release().await, Ok(CommunicationState::Disabled));
                assert_eq!(handle.state(), CommunicationState::Disabled);
            }
        }
    }

    /// Handing a lease over with detection brings communication up and detects,
    /// whatever the lease displaced and whatever the detection policy is.
    /// [[ test~communication-release-with-detection-detects, Handing a lease over with detection detects whatever the lease displaced and the policy, test ]]
    #[tokio::test]
    async fn release_with_detection_detects_whatever_the_lease_displaced() {
        for mode in [VariantDetectionMode::Always, VariantDetectionMode::Never] {
            for enabled_before in [true, false] {
                let control = Arc::new(RecordingControl {
                    enable_count: AtomicUsize::new(0),
                    disable_count: AtomicUsize::new(0),
                    fail_enable: AtomicBool::new(false),
                });
                let handle = communication_handle_with_detection_mode(
                    Arc::clone(&control) as Arc<dyn TransportControl>,
                    mode,
                );
                let detector = with_detector(&handle).await;
                if enabled_before {
                    assert_eq!(handle.enable().await, Ok(CommunicationState::Enabled));
                }
                let enabled = control.enable_count.load(Ordering::Relaxed);
                let lease = handle
                    .disable(DisableReason::Custom("networkreset".to_owned()))
                    .await
                    .expect("lease");

                assert_eq!(
                    lease.release_with_detection().await,
                    Ok(CommunicationState::Enabled),
                    "{mode:?} enabled_before {enabled_before}"
                );
                assert_eq!(handle.state(), CommunicationState::Enabled);
                assert_eq!(
                    control.enable_count.load(Ordering::Relaxed),
                    enabled.saturating_add(1)
                );
                assert_eq!(
                    detector.calls.load(Ordering::Relaxed),
                    1,
                    "{mode:?} enabled_before {enabled_before}"
                );
                assert_eq!(handle.variant_detection(), VariantDetectionMode::Always);
            }
        }
    }

    /// Exclusivity ends only as the activation starts: the lease goes straight to
    /// the activation, so while the hand-over brings the transport up no
    /// diagnostic guard can be acquired, and another activation request joins it
    /// instead of bringing communication up a second time.
    /// [[ test~communication-release-with-detection-no-window, Handing a lease over with detection leaves no window for another bring-up or a guard, test ]]
    #[tokio::test]
    async fn release_with_detection_leaves_no_window_for_guards() {
        let control = Arc::new(BlockingEnableControl::default());
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        let detector = with_detector(&handle).await;
        let lease = handle
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .expect("lease");

        let handover = tokio::spawn(lease.release_with_detection());
        control.entered.notified().await;
        assert!(
            matches!(handle.state(), CommunicationState::Enabling(_)),
            "{:?}",
            handle.state()
        );
        assert!(handle.acquire().is_err());
        // The activation is already claimed: an enable joins it.
        let joined = tokio::spawn({
            let handle = handle.clone();
            async move { handle.enable().await }
        });
        tokio::task::yield_now().await;

        control.proceed.notify_one();
        assert_eq!(handover.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(joined.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(detector.calls.load(Ordering::Relaxed), 1);
        assert!(handle.acquire().is_ok());
    }

    /// A failed hand-over is an ordinary failed activation: `Error`, from which a
    /// new lease recovers.
    /// [[ test~communication-release-with-detection-failure, A failed hand-over with detection is an ordinary failed activation, test ]]
    #[tokio::test]
    async fn failed_release_with_detection_is_a_failed_activation() {
        let (handle, control) = handle();
        with_detector(&handle).await;
        let lease = handle
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .expect("lease");
        control.fail_enable.store(true, Ordering::Relaxed);

        assert!(matches!(
            lease.release_with_detection().await,
            Err(CommunicationOperationFailure::TransportFailure {
                operation: CommunicationOperation::EnableAndDetect,
                ..
            })
        ));
        assert!(
            matches!(handle.state(), CommunicationState::Error(_)),
            "{:?}",
            handle.state()
        );
        assert_eq!(handle.variant_detection(), VariantDetectionMode::Never);

        control.fail_enable.store(false, Ordering::Relaxed);
        let lease = handle
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .expect("a new lease recovers from Error");
        assert_eq!(
            lease.release_with_detection().await,
            Ok(CommunicationState::Enabled)
        );
    }
}

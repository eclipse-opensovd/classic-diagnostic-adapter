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

//! Generic communication plugin contract.

pub mod default;

use std::sync::Arc;

use async_trait::async_trait;
use cda_interfaces::communication_control::{
    ActivationCause, CommunicationError, CommunicationGuard, CommunicationInitMode,
    CommunicationLifecycle, CommunicationOperationFailure, CommunicationState,
    CommunicationVariantDetection, PreemptibleCommunicationGuard, VariantDetectionMode,
};

// Re-export CommunicationHandle for plugin builders
pub use crate::lifecycle::controller::CommunicationHandle;
use crate::lifecycle::disable::{DisableError, DisableLease, DisableReason};

/// A replaceable communication plugin wired into the CDA runtime.
///
/// The default implementation is
/// [`DefaultCommunicationPlugin`](default::DefaultCommunicationPlugin), which
/// applies `init_mode` policy. The framework itself never inspects `init_mode`
/// except for the `Always`-mode startup call. Diagnostic operations
/// request activation directly via
/// [`CommunicationAccess::request_activate`](cda_interfaces::communication_control::CommunicationAccess::request_activate).
///
/// Every implementation must also implement [`cda_interfaces::Shutdown`], which
/// the framework calls once before any other runtime task cleanup. The default
/// plugin disables the transport there.
#[async_trait]
pub trait CommunicationPlugin: cda_interfaces::Shutdown {
    /// Returns the authoritative lifecycle state.
    fn state(&self) -> CommunicationState;

    /// Acquires diagnostic communication while it is enabled.
    /// The returned [`CommunicationGuard`] ensures that communication remains
    /// enabled for the duration of its lifetime.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is not enabled.
    fn acquire(&self) -> Result<CommunicationGuard, CommunicationError>;

    /// Acquires communication for preemptible background work, such as tester
    /// present, which a disable may cut off at any time. See
    /// [`PreemptibleCommunicationGuard`].
    ///
    /// The default falls back to [`acquire`](Self::acquire), which keeps
    /// custom plugins correct but lets the work block a disable.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is not available for preemptible
    /// work.
    fn acquire_preemptible(&self) -> Result<PreemptibleCommunicationGuard, CommunicationError> {
        self.acquire().map(PreemptibleCommunicationGuard::new)
    }

    /// Activates communication or attempts recovery from an error.
    ///
    /// Returns `Ok(CommunicationState::Enabled)` on success (including when
    /// communication was already enabled)
    ///
    /// # Errors
    /// `Err` when the transport or an
    /// initializer fails, or `init_mode` does not authorize this cause.
    async fn activate(
        &self,
        cause: ActivationCause,
    ) -> Result<CommunicationState, CommunicationOperationFailure>;

    /// Non-blocking activation request: claims the transition (or joins an
    /// in-flight one) and returns immediately, driving the work in the
    /// background. Honors `init_mode` exactly as [`activate`](Self::activate)
    /// does, for callers that cannot block through a full activation
    /// sequence.
    ///
    /// Returns the current state: `Enabled` when nothing needed to be done,
    /// `Enabling(operation)` once an activation operation has been submitted, or
    /// the pre-existing state unchanged when `init_mode` does not authorize
    /// this cause.
    fn request_activate(&self, cause: ActivationCause) -> CommunicationState;

    /// Requests whole-vehicle (re-)detection.
    ///
    /// The request is an explicit authorization to communicate. The default
    /// plugin holds the following in every `init_mode`:
    ///
    /// | State                             | Effect                                            |
    /// |-----------------------------------|---------------------------------------------------|
    /// | `Enabled`                         | run the detector; transport and hooks untouched   |
    /// | `Disabled` / `Error`              | enable the transport with a full initialization   |
    /// | `Enabling(_)`                     | join the in-flight operation, which also detects  |
    /// | `Disabling` / `DisabledExclusive` | `DisableLeaseHeld`                                |
    /// | `RecoveryRequired`                | `TransitionFailure` (recover via exclusive lease) |
    ///
    /// # Errors
    ///
    /// Returns an error when enabling or detection itself fails, or while an
    /// exclusive disable lease is held.
    ///
    /// The `RecoveryRequired` refusal is labeled `EnableAndDetect`. A joined
    /// operation's failure is returned unchanged, so it carries that
    /// operation's label (e.g. `Enable` or `Resume`) rather than
    /// `EnableAndDetect`.
    async fn trigger_detection(&self) -> Result<CommunicationState, CommunicationOperationFailure>;

    /// Acquires exclusive disable ownership, which makes sure the communication cannot
    /// be re-enabled as long as the [`DisableLease`] is held.
    ///
    /// # Errors
    ///
    /// Returns an error when communication is in use, a disable lease is
    /// already held, or disabling the transport fails.
    async fn disable(&self, reason: DisableReason) -> Result<DisableLease, DisableError>;

    /// Hands an exclusive disable lease granted by [`disable`](Self::disable) over to a
    /// full activation with variant detection. A `networkreset` rediscovery ends its
    /// lease this way. The hook applies to leases obtained through
    /// [`CommunicationDisableView`](crate::lifecycle::disable::CommunicationDisableView),
    /// which the framework uses for every lease; a caller holding a concrete
    /// [`DisableLease`] can call [`DisableLease::release_with_detection`] directly.
    ///
    /// The hook for a plugin's policy on that bring-up. The default forwards to
    /// [`DisableLease::release_with_detection`], which ends exclusivity only as the
    /// activation starts, so nothing else can bring communication up in between and it
    /// detects whatever the automatic detection policy.
    ///
    /// An override may add work around the hand-over or refuse it, but must use the
    /// lease up within the call: forward it, `release` or `finish` it, or drop it. It
    /// must not keep the lease (stored or moved into a task), which would keep every
    /// later activation and lease out. If it ends the lease without forwarding it, it
    /// must not then bring communication up another way, which would reopen the window
    /// the hand-over closes. Refuse with
    /// [`CommunicationOperationFailure::PermissionFailure`] for `EnableAndDetect`.
    ///
    /// # Errors
    ///
    /// Returns an error when the hand-over fails, the lease is stale, the lifecycle
    /// worker is shutting down, or the plugin refuses the hand-over.
    async fn release_with_detection(
        &self,
        lease: DisableLease,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        lease.release_with_detection().await
    }

    /// Registers a framework-enforced lifecycle hook (initialization and deinitialization).
    ///
    /// Hooks follow the transport and run on every enable, including one that
    /// runs no detection. Work that should follow detection is registered via
    /// [`register_variant_detection`](Self::register_variant_detection).
    ///
    /// Returns a typed error when the worker has stopped accepting registrations.
    async fn register_lifecycle_hook(
        &self,
        initializer: Arc<dyn CommunicationLifecycle>,
    ) -> Result<(), CommunicationOperationFailure>;

    /// Installs the whole-vehicle variant detector: the last stage of an
    /// activation, and the only thing `trigger_detection` runs.
    ///
    /// A single slot, so a second registration replaces the first. Until one is
    /// registered, nothing can settle any ECU's variant and
    /// [`variant_detection`](Self::variant_detection) reports `Never`.
    ///
    /// Returns a typed error when the worker has stopped accepting registrations.
    async fn register_variant_detection(
        &self,
        detector: Arc<dyn CommunicationVariantDetection>,
    ) -> Result<(), CommunicationOperationFailure>;

    /// Returns the effective detection policy for the communication runtime
    /// that is currently enabled, or currently being enabled.
    ///
    /// `Never` tells a consumer that nothing is going to settle any ECU's
    /// variant, so it can fail fast instead of waiting for a readiness signal
    /// that will never arrive.
    fn variant_detection(&self) -> VariantDetectionMode;
}

/// Factory for a communication plugin that needs the authoritative handle.
pub trait CommunicationPluginBuilder: Send {
    /// Plugin produced by this factory.
    type Plugin: CommunicationPlugin;
    /// Construction error.
    type Error: std::fmt::Display + Send;

    /// Builds the plugin after the passive transport and communication handle exist.
    fn build(
        self,
        handle: CommunicationHandle,
        mode: CommunicationInitMode,
    ) -> impl Future<Output = Result<Self::Plugin, Self::Error>> + Send;
}

// Unused in this code base, kept as an extension point for OEM plugins.

/// Closure adapter for [`CommunicationPluginBuilder`].
pub struct CommunicationPluginFn<F>(F);

/// Wraps an async closure as a [`CommunicationPluginBuilder`].
pub fn communication_plugin_fn<F>(factory: F) -> CommunicationPluginFn<F> {
    CommunicationPluginFn(factory)
}

impl<F, Fut, P, E> CommunicationPluginBuilder for CommunicationPluginFn<F>
where
    F: FnOnce(CommunicationHandle, CommunicationInitMode) -> Fut + Send,
    Fut: Future<Output = Result<P, E>> + Send,
    P: CommunicationPlugin,
    E: std::fmt::Display + Send,
{
    type Plugin = P;
    type Error = E;

    async fn build(self, handle: CommunicationHandle, mode: CommunicationInitMode) -> Result<P, E> {
        self.0(handle, mode).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        lifecycle::controller::test_utils::communication_handle_new_noop,
        plugin::default::DefaultCommunicationPlugin,
    };

    /// The closure adapter forwards handle and mode unchanged, and propagates
    /// the closure's result.
    #[tokio::test]
    async fn forwards_handle_mode_and_result_to_the_wrapped_closure() {
        let handle = communication_handle_new_noop();

        let builder = communication_plugin_fn(|handle, mode| async move {
            Ok::<_, std::convert::Infallible>(DefaultCommunicationPlugin::new(handle, mode))
        });
        let plugin = builder
            .build(handle.clone(), CommunicationInitMode::OnDemand)
            .await
            .expect("the wrapped closure never fails");
        assert_eq!(plugin.state(), handle.state());

        let failing_builder = communication_plugin_fn(|_handle, _mode| async move {
            Err::<DefaultCommunicationPlugin, _>("construction failed")
        });
        let Err(error) = failing_builder
            .build(handle, CommunicationInitMode::OnDemand)
            .await
        else {
            panic!("the wrapped closure's failure must propagate");
        };
        assert_eq!(error, "construction failed");
    }
}

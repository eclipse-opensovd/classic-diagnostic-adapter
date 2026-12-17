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

//! Default communication plugin: applies `init_mode` policy.
//!
//! [`DefaultCommunicationPlugin`] is the only place `init_mode` policy is
//! applied. The framework itself never inspects `init_mode`, except for the
//! `Always`-mode startup call.
//!
//! Required mode semantics:
//!
//! | Mode               | `activate()`                   | first ECU request               | `trigger_detection()`     |
//! |--------------------|--------------------------------|---------------------------------|---------------------------|
//! | `Always`           | joins or repeats current state | requests use current readiness  | enables if needed, detect |
//! | `WhenNotPersisted` | joins or repeats current state | requests use current readiness  | enables if needed, detect |
//! | `OnDemand`         | initializes the whole vehicle  | returns pending, triggers once  | enables if needed, detect |
//! | `Disabled`         | rejected, no network activity  | returns pending, never triggers | enables if needed, detect |
//!
//! `WhenNotPersisted` differs from `Always` only in how the transport discovers
//! gateways, which is not a plugin concern.
//!
//! Only the first two columns vary by mode. `trigger_detection()` never
//! consults `init_mode`: an explicit detection request enables a down transport
//! with a full initialization in every mode, including `Disabled`.
//!
//! Other plugins can be substituted via `Setup::with_communication_plugin`.

use std::sync::Arc;

use async_trait::async_trait;
use cda_interfaces::communication_control::{
    ActivationCause, CommunicationError, CommunicationGuard, CommunicationInitMode,
    CommunicationLifecycle, CommunicationOperation, CommunicationOperationFailure,
    CommunicationState, CommunicationVariantDetection, PreemptibleCommunicationGuard,
    VariantDetectionMode,
};

use super::{CommunicationPlugin, CommunicationPluginBuilder};
use crate::lifecycle::{
    controller::CommunicationHandle,
    disable::{DisableError, DisableLease, DisableReason},
};

/// Default communication plugin: applies `init_mode` policy on top of the
/// framework-serialized lifecycle handle.
/// [[ dimpl~default-communication-policy, Default deferred communication policy, dimpl ]]
pub struct DefaultCommunicationPlugin {
    handle: CommunicationHandle,
    mode: CommunicationInitMode,
}

impl DefaultCommunicationPlugin {
    /// Creates the default plugin for the given `init_mode`. It delegates all
    /// lifecycle operations to the framework handle and worker.
    #[must_use]
    pub fn new(handle: CommunicationHandle, mode: CommunicationInitMode) -> Self {
        Self { handle, mode }
    }
}

#[async_trait]
impl CommunicationPlugin for DefaultCommunicationPlugin {
    fn state(&self) -> CommunicationState {
        self.handle.state()
    }

    fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
        self.handle.acquire()
    }

    fn acquire_preemptible(&self) -> Result<PreemptibleCommunicationGuard, CommunicationError> {
        self.handle.acquire_preemptible()
    }

    async fn activate(
        &self,
        cause: ActivationCause,
    ) -> Result<CommunicationState, CommunicationOperationFailure> {
        match self.mode {
            CommunicationInitMode::Always
            | CommunicationInitMode::WhenNotPersisted
            | CommunicationInitMode::OnDemand => {
                tracing::debug!(?cause, mode = ?self.mode, "Activating communication");
                self.handle.enable_and_detect().await
            }
            // `Disabled` authorizes no bring-up through this plugin.
            CommunicationInitMode::Disabled => {
                tracing::debug!(?cause, "activate rejected: init_mode is Disabled");
                Err(CommunicationOperationFailure::ModeDisabled {
                    operation: CommunicationOperation::EnableAndDetect,
                })
            }
        }
    }

    fn request_activate(&self, cause: ActivationCause) -> CommunicationState {
        match self.mode {
            CommunicationInitMode::Always
            | CommunicationInitMode::WhenNotPersisted
            | CommunicationInitMode::OnDemand => {
                tracing::debug!(?cause, mode = ?self.mode, "Requesting activation (non-blocking)");
                self.handle.request_enable_and_detect()
            }
            // See the `Disabled` arm of `activate` above.
            CommunicationInitMode::Disabled => {
                tracing::debug!(?cause, "request_activate rejected: init_mode is Disabled");
                self.handle.state()
            }
        }
    }

    async fn trigger_detection(&self) -> Result<CommunicationState, CommunicationOperationFailure> {
        // The request is an explicit authorization to communicate, so a stopped
        // transport is brought up in every `init_mode`.
        // [[ dimpl~communication-explicit-detection-enables, Explicit detection brings a stopped transport up, dimpl ]]
        tracing::debug!(mode = ?self.mode, "Triggering whole-vehicle detection");
        self.handle.ensure_detected().await
    }

    async fn disable(&self, reason: DisableReason) -> Result<DisableLease, DisableError> {
        self.handle.disable(reason).await
    }

    async fn register_lifecycle_hook(
        &self,
        initializer: Arc<dyn CommunicationLifecycle>,
    ) -> Result<(), CommunicationOperationFailure> {
        self.handle.register_lifecycle_hook(initializer).await
    }

    async fn register_variant_detection(
        &self,
        detector: Arc<dyn CommunicationVariantDetection>,
    ) -> Result<(), CommunicationOperationFailure> {
        self.handle.register_variant_detection(detector).await
    }

    fn variant_detection(&self) -> VariantDetectionMode {
        self.handle.variant_detection()
    }
}

#[async_trait]
impl cda_interfaces::Shutdown for DefaultCommunicationPlugin {
    async fn shutdown(&self) {
        self.handle.shutdown().await;
    }
}

/// Factory for the default communication plugin.
#[derive(Default)]
pub struct DefaultCommunicationPluginBuilder;

impl CommunicationPluginBuilder for DefaultCommunicationPluginBuilder {
    type Plugin = DefaultCommunicationPlugin;
    type Error = std::convert::Infallible;

    fn build(
        self,
        handle: CommunicationHandle,
        mode: CommunicationInitMode,
    ) -> impl Future<Output = Result<Self::Plugin, Self::Error>> + Send {
        std::future::ready(Ok(DefaultCommunicationPlugin::new(handle, mode)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use cda_interfaces::communication_control::{
        CommControlError, TransportControl, TransportState,
    };

    use super::*;
    use crate::lifecycle::{
        controller::test_utils::{
            communication_handle_new, communication_handle_with_detection_mode,
        },
        disable::{CommunicationDisableView, DisableCommunication},
    };

    struct RecordingControl {
        enable_count: AtomicUsize,
        disable_count: AtomicUsize,
        fail_enable: AtomicBool,
    }

    #[async_trait]
    impl TransportControl for RecordingControl {
        async fn enable(&self) -> Result<(), CommControlError> {
            if self.fail_enable.load(Ordering::Relaxed) {
                return Err(CommControlError::InitFailed("simulated failure".to_owned()));
            }
            self.enable_count.fetch_add(1, Ordering::Relaxed);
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

    /// Returns the plugin, its transport, and a second handle to the same
    /// runtime.
    ///
    /// The extra handle stands in for whatever brings communication up out of
    /// band, which under `init_mode = Disabled` is the only way to reach an
    /// enabled transport.
    fn plugin_with_mode(
        mode: CommunicationInitMode,
    ) -> (
        DefaultCommunicationPlugin,
        Arc<RecordingControl>,
        CommunicationHandle,
    ) {
        let control = Arc::new(RecordingControl {
            enable_count: AtomicUsize::new(0),
            disable_count: AtomicUsize::new(0),
            fail_enable: AtomicBool::new(false),
        });
        let handle = communication_handle_new(Arc::clone(&control) as Arc<dyn TransportControl>);
        (
            DefaultCommunicationPlugin::new(handle.clone(), mode),
            control,
            handle,
        )
    }

    /// Both admitting modes bring the transport up for the cause they admit.
    /// `Disabled` refuses, covered separately below.
    /// [[ test~deferred-admitting-modes-activate, Eager and on-demand modes admit communication activation, test ]]
    #[tokio::test]
    async fn admitting_modes_activate_the_transport() {
        for (mode, cause) in [
            (CommunicationInitMode::Always, ActivationCause::Startup),
            (
                CommunicationInitMode::WhenNotPersisted,
                ActivationCause::Startup,
            ),
            (CommunicationInitMode::OnDemand, ActivationCause::Explicit),
        ] {
            let (plugin, control, _handle) = plugin_with_mode(mode);
            assert_eq!(
                plugin.activate(cause).await,
                Ok(CommunicationState::Enabled),
                "{mode:?}"
            );
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1, "{mode:?}");
        }
    }

    /// Ordinary `activate()` in `Disabled` mode is rejected without any network
    /// activity. The transport must never see an `enable()` call.
    /// [[ test~deferred-disabled-rejects-activation, Disabled mode rejects communication activation, test ]]
    #[tokio::test]
    async fn disabled_mode_activate_rejected_without_network_activity() {
        let (plugin, control, _handle) = plugin_with_mode(CommunicationInitMode::Disabled);
        assert_eq!(
            plugin.activate(ActivationCause::Explicit).await,
            Err(CommunicationOperationFailure::ModeDisabled {
                operation: CommunicationOperation::EnableAndDetect
            })
        );
        assert_eq!(
            control.enable_count.load(Ordering::Relaxed),
            0,
            "Disabled mode must not touch the transport on an ordinary activate()"
        );
        assert_eq!(plugin.state(), CommunicationState::Disabled);
    }

    /// [[ test~deferred-request-activation-policy, Nonblocking activation follows the configured initialization mode, test ]]
    #[tokio::test]
    async fn request_activate_follows_init_mode() {
        for mode in [
            CommunicationInitMode::Always,
            CommunicationInitMode::WhenNotPersisted,
            CommunicationInitMode::OnDemand,
        ] {
            let (plugin, control, handle) = plugin_with_mode(mode);
            assert!(matches!(
                plugin.request_activate(ActivationCause::DiagnosticRequest),
                CommunicationState::Enabling(CommunicationOperation::EnableAndDetect)
                    | CommunicationState::Enabled
            ));
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while handle.state() != CommunicationState::Enabled {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("activation did not complete");
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1, "{mode:?}");
        }

        let (plugin, control, _handle) = plugin_with_mode(CommunicationInitMode::Disabled);
        assert_eq!(
            plugin.request_activate(ActivationCause::DiagnosticRequest),
            CommunicationState::Disabled
        );
        tokio::task::yield_now().await;
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 0);
    }

    /// Counts the detections.
    #[derive(Default)]
    struct CountingDetector(AtomicUsize);

    impl CountingDetector {
        fn runs(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[async_trait]
    impl CommunicationVariantDetection for CountingDetector {
        fn name(&self) -> &'static str {
            "counting"
        }

        async fn detect(
            &self,
            _phase: cda_interfaces::communication_control::DetectionPhase,
        ) -> Result<(), CommControlError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// An explicit detection request brings a stopped transport
    /// up with a full initialization in every `init_mode`.
    /// [[ test~communication-explicit-detection-enables, Explicit detection brings a stopped transport up, test ]]
    #[tokio::test]
    async fn explicit_detection_enables_a_stopped_transport() {
        for mode in [
            CommunicationInitMode::Always,
            CommunicationInitMode::WhenNotPersisted,
            CommunicationInitMode::OnDemand,
            CommunicationInitMode::Disabled,
        ] {
            let (plugin, control, _handle) = plugin_with_mode(mode);
            let detector = Arc::new(CountingDetector::default());
            plugin
                .register_variant_detection(Arc::clone(&detector) as _)
                .await
                .unwrap();
            assert_eq!(plugin.state(), CommunicationState::Disabled);
            assert_eq!(
                plugin.trigger_detection().await,
                Ok(CommunicationState::Enabled),
                "{mode:?}"
            );
            assert_eq!(
                detector.runs(),
                1,
                "{mode:?}: the registered detector must have run"
            );
            assert_eq!(
                control.enable_count.load(Ordering::Relaxed),
                1,
                "{mode:?}: the transport must have been enabled once"
            );
            assert_eq!(plugin.state(), CommunicationState::Enabled);

            // Enabled now: a second request re-detects without re-enabling.
            assert_eq!(
                plugin.trigger_detection().await,
                Ok(CommunicationState::Enabled),
                "{mode:?}"
            );
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
            assert_eq!(detector.runs(), 2, "{mode:?}: re-detected");
        }
    }

    /// [[ test~communication-explicit-detection-never, Explicit detection overrides automatic detection policy, test ]]
    #[tokio::test]
    async fn explicit_detection_overrides_never_policy() {
        let control = Arc::new(RecordingControl {
            enable_count: AtomicUsize::new(0),
            disable_count: AtomicUsize::new(0),
            fail_enable: AtomicBool::new(false),
        });
        let handle = communication_handle_with_detection_mode(
            Arc::clone(&control) as _,
            VariantDetectionMode::Never,
        );
        let plugin = DefaultCommunicationPlugin::new(handle, CommunicationInitMode::Disabled);
        let detector = Arc::new(CountingDetector::default());
        plugin
            .register_variant_detection(Arc::clone(&detector) as _)
            .await
            .expect("detector registration");
        assert_eq!(
            plugin.trigger_detection().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.runs(), 1);
        assert_eq!(plugin.variant_detection(), VariantDetectionMode::Always);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            plugin.trigger_detection().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(detector.runs(), 2);
    }

    /// From `Enabled`, `trigger_detection` detects without touching the
    /// transport, in every `init_mode`.
    #[tokio::test]
    async fn trigger_detection_redetects_while_enabled_in_every_init_mode() {
        for mode in [
            CommunicationInitMode::Always,
            CommunicationInitMode::OnDemand,
            CommunicationInitMode::Disabled,
        ] {
            let (plugin, control, handle) = plugin_with_mode(mode);

            // Out of band, since `Disabled` authorizes no bring-up here.
            assert_eq!(
                handle.enable_and_detect().await,
                Ok(CommunicationState::Enabled)
            );
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1, "{mode:?}");

            assert_eq!(
                plugin.trigger_detection().await,
                Ok(CommunicationState::Enabled),
                "{mode:?}: detection must be allowed while already enabled"
            );
            assert_eq!(
                control.enable_count.load(Ordering::Relaxed),
                1,
                "{mode:?}: re-detection must not re-enable the transport"
            );
            assert_eq!(control.disable_count.load(Ordering::Relaxed), 0, "{mode:?}");
        }
    }

    /// `Error(_)` is a stopped transport too: an explicit detection request
    /// recovers it, in every `init_mode`.
    #[tokio::test]
    async fn explicit_detection_recovers_from_error_in_every_init_mode() {
        for mode in [
            CommunicationInitMode::Always,
            CommunicationInitMode::OnDemand,
            CommunicationInitMode::Disabled,
        ] {
            let (plugin, control, handle) = plugin_with_mode(mode);
            control.fail_enable.store(true, Ordering::Relaxed);
            assert!(handle.enable_and_detect().await.is_err(), "{mode:?}");
            assert!(matches!(plugin.state(), CommunicationState::Error(_)));

            control.fail_enable.store(false, Ordering::Relaxed);
            assert_eq!(
                plugin.trigger_detection().await,
                Ok(CommunicationState::Enabled),
                "{mode:?}"
            );
            assert_eq!(control.enable_count.load(Ordering::Relaxed), 1, "{mode:?}");
        }
    }

    /// An exclusive disable lease outranks detection. The request is refused
    /// rather than re-enabling a transport somebody else took down.
    #[tokio::test]
    async fn trigger_detection_rejected_while_disable_lease_held() {
        let (plugin, control, _handle) = plugin_with_mode(CommunicationInitMode::OnDemand);
        assert_eq!(
            plugin.activate(ActivationCause::Explicit).await,
            Ok(CommunicationState::Enabled)
        );
        let lease = plugin.disable(DisableReason::RuntimeUpdate).await.unwrap();

        assert_eq!(
            plugin.trigger_detection().await,
            Err(CommunicationOperationFailure::DisableLeaseHeld {
                operation: CommunicationOperation::EnableAndDetect
            })
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);

        assert_eq!(lease.release().await, Ok(CommunicationState::Enabled));
    }

    /// Repeated `trigger_detection()` calls join the in-flight variant detection
    /// rather than starting a second one.
    #[tokio::test]
    async fn repeated_trigger_detection_coalesces() {
        let (plugin, control, handle) = plugin_with_mode(CommunicationInitMode::Disabled);
        assert_eq!(
            handle.enable_and_detect().await,
            Ok(CommunicationState::Enabled)
        );

        let plugin = Arc::new(plugin);
        let a = {
            let plugin = Arc::clone(&plugin);
            tokio::spawn(async move { plugin.trigger_detection().await })
        };
        let b = {
            let plugin = Arc::clone(&plugin);
            tokio::spawn(async move { plugin.trigger_detection().await })
        };
        assert_eq!(a.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(b.await.unwrap(), Ok(CommunicationState::Enabled));
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
    }

    /// Wraps the default plugin and refuses the hand-over with detection
    /// through the hook, the way a downstream plugin may apply its policy.
    struct RefusingHandOver {
        inner: DefaultCommunicationPlugin,
        hand_overs: AtomicUsize,
    }

    #[async_trait]
    impl cda_interfaces::Shutdown for RefusingHandOver {
        async fn shutdown(&self) {
            self.inner.shutdown().await;
        }
    }

    #[async_trait]
    impl CommunicationPlugin for RefusingHandOver {
        fn state(&self) -> CommunicationState {
            self.inner.state()
        }
        fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
            self.inner.acquire()
        }
        async fn activate(
            &self,
            cause: ActivationCause,
        ) -> Result<CommunicationState, CommunicationOperationFailure> {
            self.inner.activate(cause).await
        }
        fn request_activate(&self, cause: ActivationCause) -> CommunicationState {
            self.inner.request_activate(cause)
        }
        async fn trigger_detection(
            &self,
        ) -> Result<CommunicationState, CommunicationOperationFailure> {
            self.inner.trigger_detection().await
        }
        async fn disable(&self, reason: DisableReason) -> Result<DisableLease, DisableError> {
            self.inner.disable(reason).await
        }
        async fn release_with_detection(
            &self,
            lease: DisableLease,
        ) -> Result<CommunicationState, CommunicationOperationFailure> {
            self.hand_overs.fetch_add(1, Ordering::Relaxed);
            lease.finish().await?;
            Err(CommunicationOperationFailure::PermissionFailure {
                operation: CommunicationOperation::EnableAndDetect,
            })
        }
        async fn register_lifecycle_hook(
            &self,
            initializer: Arc<dyn CommunicationLifecycle>,
        ) -> Result<(), CommunicationOperationFailure> {
            self.inner.register_lifecycle_hook(initializer).await
        }
        async fn register_variant_detection(
            &self,
            detector: Arc<dyn CommunicationVariantDetection>,
        ) -> Result<(), CommunicationOperationFailure> {
            self.inner.register_variant_detection(detector).await
        }
        fn variant_detection(&self) -> VariantDetectionMode {
            self.inner.variant_detection()
        }
    }

    /// A lease granted through the disable view hands over through the
    /// plugin's hook: the default forwards it, an override can refuse it.
    /// [[ test~communication-release-with-detection-plugin-hook, The hand-over with detection goes through the communication plugin's hook, test ]]
    #[tokio::test]
    async fn release_with_detection_goes_through_the_plugin_hook() {
        let (plugin, control, _handle) = plugin_with_mode(CommunicationInitMode::Disabled);
        let detector = Arc::new(CountingDetector::default());
        plugin
            .register_variant_detection(Arc::clone(&detector) as _)
            .await
            .unwrap();
        let view = CommunicationDisableView::new(Arc::new(plugin));
        let lease = view
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .unwrap();
        assert_eq!(
            lease.release_with_detection().await,
            Ok(CommunicationState::Enabled)
        );
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 1);
        assert_eq!(detector.runs(), 1);

        let (inner, control, _handle) = plugin_with_mode(CommunicationInitMode::Disabled);
        let refusing = Arc::new(RefusingHandOver {
            inner,
            hand_overs: AtomicUsize::new(0),
        });
        let view = CommunicationDisableView::new(Arc::clone(&refusing) as _);
        let lease = view
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .unwrap();
        assert_eq!(
            lease.release_with_detection().await,
            Err(CommunicationOperationFailure::PermissionFailure {
                operation: CommunicationOperation::EnableAndDetect,
            })
        );
        assert_eq!(refusing.hand_overs.load(Ordering::Relaxed), 1);
        assert_eq!(control.enable_count.load(Ordering::Relaxed), 0);
        assert_eq!(refusing.state(), CommunicationState::Disabled);

        // The refusal ended exclusivity, and only the hand-over goes through the
        // hook: a plain release of the next lease does not.
        let lease = view
            .disable(DisableReason::Custom("networkreset".to_owned()))
            .await
            .expect("the refusal must have ended exclusivity");
        assert_eq!(lease.release().await, Ok(CommunicationState::Disabled));
        assert_eq!(refusing.hand_overs.load(Ordering::Relaxed), 1);
    }
}

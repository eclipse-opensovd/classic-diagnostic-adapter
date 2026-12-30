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

//! Diagnostic transport router that can route UDS messages over `DoIP`, CAN or
//! K-Line.
//!
//! This module provides `DiagnosticTransportRouter` which implements the `EcuGateway`
//! trait and can route messages to ECUs over multiple transports (`DoIP`, CAN
//! and/or K-Line).
//!
//! # Routing Strategy
//!
//! 1. An explicit per-ECU **transport override** from the config is a hard
//!    pin: the ECU always uses that transport.
//! 2. Without a pin, the ECU is bound to the transport it is **first
//!    detected** on. When several transports know the ECU at that moment,
//!    `DoIP` is preferred, then CAN, then K-Line; a CAN-mapped ECU that never
//!    appeared over `DoIP` is probed on demand.
//! 3. The binding is **sticky**: `ecu_online` and all subsequent sends use
//!    the bound transport. There is no automatic failover - if the bound
//!    transport loses the ECU it is reported offline until that same
//!    transport detects it again.
//!
//! # Usage
//!
//! ```ignore
//! use cda_interfaces::HashMap;
//! let overrides = HashMap::default(); // or populate from config
//! let gateway = DiagnosticTransportRouter::new(overrides)
//!     .with_doip(doip_gateway)
//!     .with_can(can_gateway);
//! ```

use std::{pin::Pin, sync::Arc};

use async_trait::async_trait;
pub use cda_interfaces::TransportType;
use cda_interfaces::{
    DiagServiceError, DummyGateway, EcuAddresses, EcuGateway, FunctionalTransport, HashMap,
    NetworkTopology, PhysicalTransport, RouteStatus, ServicePayload, Shutdown,
    TransmissionParameters, TransportProbe, TransportResponse,
    communication_control::{
        DoipEndpoint, TransportControl, TransportState, TransportStateTracker,
        error::CommControlError,
    },
};
use tokio::sync::{Mutex, RwLock, mpsc};

/// A router that can route diagnostic messages over multiple transports.
///
/// This router wraps `DoIP`, CAN and K-Line gateways. Each ECU is either pinned
/// to a transport via config override or bound to the transport it was first
/// detected on (`DoIP` preferred); see the module docs for the full strategy.
#[doc(alias = "MultiTransportGateway")]
pub struct DiagnosticTransportRouter<
    D: EcuGateway + TransportProbe,
    C: EcuGateway + TransportProbe,
    K: EcuGateway + TransportProbe = DummyGateway,
> {
    /// Optional `DoIP` gateway
    doip_gateway: Option<D>,
    /// Optional CAN gateway
    can_gateway: Option<C>,
    /// Optional K-Line gateway
    kline_gateway: Option<K>,
    /// Per-ECU transport overrides (ECU name lowercase -> transport).
    /// ECUs not in this map are bound at first detection.
    transport_overrides: Arc<HashMap<String, TransportType>>,
    /// Transport each un-pinned ECU was first detected on (lowercase name ->
    /// transport). Entries are written once per transport cycle and cleared by
    /// [`TransportControl::disable`], so
    /// a diagnostic session can never silently switch transports.
    ecu_bindings: Arc<RwLock<HashMap<String, TransportType>>>,
    /// Authoritative router lifecycle state.
    transport_state: Arc<TransportStateTracker>,
    /// Serializes a complete lifecycle operation (status check, gateway
    /// fan-out, final transition) against concurrent enable/disable callers.
    operation_lock: Arc<Mutex<()>>,
}

impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    DiagnosticTransportRouter<D, C, K>
{
    /// Creates a new diagnostic transport router with the given per-ECU transport overrides.
    #[must_use]
    pub fn new(transport_overrides: HashMap<String, TransportType>) -> Self {
        let tracker = TransportStateTracker::new(TransportState::Disabled);
        Self {
            doip_gateway: None,
            can_gateway: None,
            kline_gateway: None,
            transport_overrides: Arc::new(transport_overrides),
            ecu_bindings: Arc::new(RwLock::new(HashMap::default())),
            transport_state: Arc::new(tracker),
            operation_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Adds a `DoIP` gateway to this diagnostic transport router.
    #[must_use]
    pub fn with_doip(mut self, gateway: D) -> Self {
        self.doip_gateway = Some(gateway);
        self
    }

    /// Adds a CAN gateway to this diagnostic transport router.
    #[must_use]
    pub fn with_can(mut self, gateway: C) -> Self {
        self.can_gateway = Some(gateway);
        self
    }

    /// Adds a K-Line gateway to this diagnostic transport router.
    #[must_use]
    pub fn with_kline(mut self, gateway: K) -> Self {
        self.kline_gateway = Some(gateway);
        self
    }

    /// Binds the ECU to a transport, sticky: if another task bound it first,
    /// the earlier binding wins and is returned.
    async fn bind(&self, ecu_name: &str, transport: TransportType) -> TransportType {
        let bound = *self
            .ecu_bindings
            .write()
            .await
            .entry(ecu_name.to_owned())
            .or_insert(transport);
        tracing::debug!(
            ecu = %ecu_name,
            transport = ?bound,
            "ECU bound to transport (first detection)"
        );
        bound
    }

    /// Returns the network address for an ECU given its bound transport type.
    async fn network_address_for_transport(
        &self,
        ecu_name: &str,
        transport: TransportType,
    ) -> Option<String> {
        match transport {
            TransportType::DoIP => {
                ecu_network_address_via(self.doip_gateway.as_ref(), ecu_name, transport).await
            }
            TransportType::Can => {
                ecu_network_address_via(self.can_gateway.as_ref(), ecu_name, transport).await
            }
            TransportType::KLine => {
                ecu_network_address_via(self.kline_gateway.as_ref(), ecu_name, transport).await
            }
        }
    }

    /// Tries to detect and bind an ECU on a single transport; without a
    /// gateway the transport detects nothing.
    async fn try_bind_transport(
        &self,
        ecu_name: &str,
        gateway: Option<&(impl EcuGateway + TransportProbe)>,
        transport: TransportType,
    ) -> Option<TransportType> {
        let gateway = gateway?;
        match gateway.route_status(ecu_name).await {
            RouteStatus::Ready => Some(self.bind(ecu_name, transport).await),
            RouteStatus::ProbeRequired => {
                if gateway.probe_ecu(ecu_name).await {
                    Some(self.bind(ecu_name, transport).await)
                } else {
                    None
                }
            }
            RouteStatus::NotConfigured | RouteStatus::Unavailable => None,
        }
    }

    /// Resolves the transport for an ECU using the unified detection logic.
    ///
    /// 1. Check for explicit override
    /// 2. Check for existing binding
    /// 3. First-detection: check transports in priority order (`DoIP` first, then CAN,
    ///    then K-Line)
    ///    - Ready: bind and return
    ///    - `ProbeRequired`: probe, then bind and return if successful
    ///    - NotConfigured/Unavailable: continue to next transport
    async fn resolve_transport(&self, ecu_name: &str) -> Result<TransportType, DiagServiceError> {
        let ecu_name_lower = ecu_name.to_lowercase();

        // 1. Check override
        if let Some(&pinned) = self.transport_overrides.get(&ecu_name_lower) {
            return Ok(pinned);
        }

        // 2. Check existing binding
        if let Some(&bound) = self.ecu_bindings.read().await.get(&ecu_name_lower) {
            return Ok(bound);
        }

        // 3. First-detection: check transports in priority order (DoIP first)
        if let Some(transport) = self
            .try_bind_transport(
                &ecu_name_lower,
                self.doip_gateway.as_ref(),
                TransportType::DoIP,
            )
            .await
        {
            return Ok(transport);
        }

        if let Some(transport) = self
            .try_bind_transport(
                &ecu_name_lower,
                self.can_gateway.as_ref(),
                TransportType::Can,
            )
            .await
        {
            return Ok(transport);
        }

        self.try_bind_transport(
            &ecu_name_lower,
            self.kline_gateway.as_ref(),
            TransportType::KLine,
        )
        .await
        .ok_or_else(|| DiagServiceError::EcuOffline(ecu_name.to_owned()))
    }

    /// Router-level send gate, rejecting datapath traffic while communication is
    /// inhibited.
    async fn ensure_communication_active(&self) -> Result<(), DiagServiceError> {
        if self.transport_state.active().await {
            Ok(())
        } else {
            Err(DiagServiceError::CommunicationDisabled(
                "Diagnostic communication disabled".to_owned(),
            ))
        }
    }
}

/// Forwards a send to the gateway of the ECU's transport, if there is one.
async fn send_via(
    gateway: Option<&impl PhysicalTransport>,
    transmission_params: TransmissionParameters,
    message: ServicePayload,
    response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
    expect_uds_reply: bool,
) -> Result<tokio::task::JoinHandle<()>, DiagServiceError> {
    let gateway = gateway
        .ok_or_else(|| DiagServiceError::EcuOffline(transmission_params.ecu_name.clone()))?;
    gateway
        .send(
            transmission_params,
            message,
            response_sender,
            expect_uds_reply,
        )
        .await
}

/// Asks the gateway of the ECU's transport whether the ECU is online; without
/// a gateway it is offline.
async fn ecu_online_via<E: EcuAddresses>(
    gateway: Option<&impl PhysicalTransport>,
    ecu_name: &str,
    ecu_db: &RwLock<E>,
) -> Result<(), DiagServiceError> {
    match gateway {
        Some(gateway) => gateway.ecu_online(ecu_name, ecu_db).await,
        None => Err(DiagServiceError::EcuOffline(ecu_name.to_owned())),
    }
}

/// The address of a `transport` gateway as the router reports it: `DoIP`
/// addresses verbatim, the others behind the scheme of their transport.
fn with_scheme(transport: TransportType, address: String) -> String {
    match transport {
        TransportType::DoIP => address,
        TransportType::Can => format!("can://{address}"),
        TransportType::KLine => format!("kline://{address}"),
    }
}

/// The network address the gateway of `transport` knows for the ECU.
async fn ecu_network_address_via(
    gateway: Option<&impl NetworkTopology>,
    ecu_name: &str,
    transport: TransportType,
) -> Option<String> {
    let address = gateway?.get_ecu_network_address(ecu_name).await?;
    Some(with_scheme(transport, address))
}

/// The network address the gateway of `transport` knows for a logical address.
async fn gateway_network_address_via(
    gateway: Option<&impl NetworkTopology>,
    logical_address: u16,
    transport: TransportType,
) -> Option<String> {
    let address = gateway?
        .get_gateway_network_address(logical_address)
        .await?;
    Some(with_scheme(transport, address))
}

/// Runs a lifecycle operation on the gateway, if there is one, and records
/// its error. Returns whether it ran and succeeded.
async fn apply_lifecycle_op<F>(
    gateway: Option<&impl TransportControl>,
    gateway_op: &F,
    errors: &mut Vec<String>,
) -> bool
where
    F: for<'a> Fn(
        &'a dyn TransportControl,
    ) -> Pin<Box<dyn Future<Output = Result<(), CommControlError>> + Send + 'a>>,
{
    let Some(gateway) = gateway else {
        return false;
    };
    match gateway_op(gateway as &dyn TransportControl).await {
        Ok(()) => true,
        Err(e) => {
            errors.push(e.to_string());
            false
        }
    }
}

/// Disables a gateway that an incomplete enable left enabled, and shuts it
/// down when that fails, so no background work outlives the failed enable.
async fn roll_back<G: TransportControl + Shutdown>(
    gateway: Option<&G>,
    enabled: bool,
    transport: TransportType,
) {
    if enabled
        && let Some(gateway) = gateway
        && let Err(error) = gateway.disable().await
    {
        tracing::error!(
            error = %error,
            "Failed to roll back partially enabled {transport} gateway"
        );
        gateway.shutdown().await;
    }
}

impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    PhysicalTransport for DiagnosticTransportRouter<D, C, K>
{
    #[tracing::instrument(level = "debug", skip_all, fields(
        ecu = %transmission_params.ecu_name,
        gateway_addr = transmission_params.gateway_address
    ))]
    async fn send(
        &self,
        transmission_params: TransmissionParameters,
        message: ServicePayload,
        response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
        expect_uds_reply: bool,
    ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError> {
        self.ensure_communication_active().await?;
        let ecu_name = transmission_params.ecu_name.to_lowercase();
        let transport = self.resolve_transport(&ecu_name).await?;

        match transport {
            TransportType::DoIP => {
                send_via(
                    self.doip_gateway.as_ref(),
                    transmission_params,
                    message,
                    response_sender,
                    expect_uds_reply,
                )
                .await
            }
            TransportType::Can => {
                send_via(
                    self.can_gateway.as_ref(),
                    transmission_params,
                    message,
                    response_sender,
                    expect_uds_reply,
                )
                .await
            }
            TransportType::KLine => {
                send_via(
                    self.kline_gateway.as_ref(),
                    transmission_params,
                    message,
                    response_sender,
                    expect_uds_reply,
                )
                .await
            }
        }
    }

    async fn ecu_online<E: EcuAddresses>(
        &self,
        ecu_name: &str,
        ecu_db: &RwLock<E>,
    ) -> Result<(), DiagServiceError> {
        // resolve_transport handles: overrides -> existing bindings -> first detection
        self.ensure_communication_active().await?;
        let transport = self.resolve_transport(ecu_name).await?;

        // Online check on the resolved transport only (no failover)
        match transport {
            TransportType::DoIP => {
                ecu_online_via(self.doip_gateway.as_ref(), ecu_name, ecu_db).await
            }
            TransportType::Can => ecu_online_via(self.can_gateway.as_ref(), ecu_name, ecu_db).await,
            TransportType::KLine => {
                ecu_online_via(self.kline_gateway.as_ref(), ecu_name, ecu_db).await
            }
        }
    }
}

impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    FunctionalTransport for DiagnosticTransportRouter<D, C, K>
{
    async fn send_functional(
        &self,
        transmission_params: TransmissionParameters,
        message: ServicePayload,
        expected_ecu_logical_addrs: HashMap<u16, String>,
        timeout: std::time::Duration,
        expect_positive_response: bool,
    ) -> Result<HashMap<String, Result<ServicePayload, DiagServiceError>>, DiagServiceError> {
        self.ensure_communication_active().await?;
        // The caller groups the ECUs by transport and names it for the whole
        // group, so no ECU is looked up (or probed) here.
        let Some(transport) = transmission_params.transport else {
            return Err(DiagServiceError::RequestNotSupported(
                "Functional request without a transport".to_owned(),
            ));
        };
        let not_configured = || {
            DiagServiceError::EcuOffline(format!(
                "No {transport:?} transport configured for functional request"
            ))
        };
        match transport {
            TransportType::Can => {
                self.can_gateway
                    .as_ref()
                    .ok_or_else(not_configured)?
                    .send_functional(
                        transmission_params,
                        message,
                        expected_ecu_logical_addrs,
                        timeout,
                        expect_positive_response,
                    )
                    .await
            }
            TransportType::DoIP => {
                self.doip_gateway
                    .as_ref()
                    .ok_or_else(not_configured)?
                    .send_functional(
                        transmission_params,
                        message,
                        expected_ecu_logical_addrs,
                        timeout,
                        expect_positive_response,
                    )
                    .await
            }
            // Functional communication over K-Line is not implemented yet.
            TransportType::KLine => Err(DiagServiceError::RequestNotSupported(
                "K-Line transport does not support functional communication".to_owned(),
            )),
        }
    }
}

impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    NetworkTopology for DiagnosticTransportRouter<D, C, K>
{
    async fn get_gateway_network_address(&self, logical_address: u16) -> Option<String> {
        // DoIP addresses are returned verbatim (bare IP) to keep the SOVD
        // network-structure API compatible with pre-multi-transport releases.
        if let Some(addr) = gateway_network_address_via(
            self.doip_gateway.as_ref(),
            logical_address,
            TransportType::DoIP,
        )
        .await
        {
            return Some(addr);
        }

        if let Some(addr) = gateway_network_address_via(
            self.can_gateway.as_ref(),
            logical_address,
            TransportType::Can,
        )
        .await
        {
            return Some(addr);
        }

        gateway_network_address_via(
            self.kline_gateway.as_ref(),
            logical_address,
            TransportType::KLine,
        )
        .await
    }

    async fn get_ecu_network_address(&self, ecu_name: &str) -> Option<String> {
        // Answer for the transport the ECU is pinned or bound to, so the
        // reported address always agrees with where send() routes (an ECU
        // can be known to several transports, e.g. a CAN mapping alongside its
        // DoIP identity). Same scheme convention as the address-based
        // lookup: DoIP addresses verbatim (the default impl yields None
        // today), CAN and K-Line addresses behind a can:// or kline:// scheme.
        let ecu_name = ecu_name.to_lowercase();

        // Check override or existing binding first
        if let Some(&pinned) = self.transport_overrides.get(&ecu_name) {
            return self.network_address_for_transport(&ecu_name, pinned).await;
        }

        if let Some(&bound) = self.ecu_bindings.read().await.get(&ecu_name) {
            return self.network_address_for_transport(&ecu_name, bound).await;
        }

        // No binding yet - try DoIP first, then CAN, then K-Line
        if let Some(addr) = self
            .network_address_for_transport(&ecu_name, TransportType::DoIP)
            .await
        {
            return Some(addr);
        }
        if let Some(addr) = self
            .network_address_for_transport(&ecu_name, TransportType::Can)
            .await
        {
            return Some(addr);
        }
        self.network_address_for_transport(&ecu_name, TransportType::KLine)
            .await
    }

    async fn ecu_transport(&self, ecu_name: &str) -> Option<TransportType> {
        let ecu_name = ecu_name.to_lowercase();
        if let Some(&pinned) = self.transport_overrides.get(&ecu_name) {
            return Some(pinned);
        }
        self.ecu_bindings.read().await.get(&ecu_name).copied()
    }
}

#[async_trait]
impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    Shutdown for DiagnosticTransportRouter<D, C, K>
{
    async fn shutdown(&self) {
        if let Some(ref doip) = self.doip_gateway {
            doip.shutdown().await;
        }
        if let Some(ref can) = self.can_gateway {
            can.shutdown().await;
        }
        if let Some(ref kline) = self.kline_gateway {
            kline.shutdown().await;
        }
    }
}

impl<D: EcuGateway + TransportProbe, C: EcuGateway + TransportProbe, K: EcuGateway + TransportProbe>
    Clone for DiagnosticTransportRouter<D, C, K>
{
    fn clone(&self) -> Self {
        Self {
            doip_gateway: self.doip_gateway.clone(),
            can_gateway: self.can_gateway.clone(),
            kline_gateway: self.kline_gateway.clone(),
            transport_overrides: Arc::clone(&self.transport_overrides),
            ecu_bindings: Arc::clone(&self.ecu_bindings),
            transport_state: Arc::clone(&self.transport_state),
            operation_lock: Arc::clone(&self.operation_lock),
        }
    }
}

impl<
    D: EcuGateway + FunctionalTransport + TransportProbe + TransportControl,
    C: EcuGateway + TransportProbe + TransportControl,
    K: EcuGateway + TransportProbe + TransportControl,
> DiagnosticTransportRouter<D, C, K>
{
    /// Shared body for [`TransportControl::enable`] and [`TransportControl::disable`].
    ///
    /// * `in_progress`   - state to enter before fanning out to gateways.
    /// * `gateway_op`    - the [`TransportControl`] method to call on each gateway.
    /// * `success_state` - state to enter when all gateways succeed.
    async fn run_lifecycle_operation<F>(
        &self,
        in_progress: TransportState,
        gateway_op: F,
        target_state: TransportState,
    ) -> Result<(), CommControlError>
    where
        F: for<'a> Fn(
            &'a dyn TransportControl,
        )
            -> Pin<Box<dyn Future<Output = Result<(), CommControlError>> + Send + 'a>>,
    {
        let _lifecycle = self.operation_lock.lock().await;
        // After acquiring the guard, so concurrent callers observe the operation
        // completed by whoever acquired it first.
        if self.transport_state.state().await == target_state {
            return Ok(());
        }

        self.transport_state.transition(in_progress).await;

        let mut errors = Vec::new();
        let doip_succeeded =
            apply_lifecycle_op(self.doip_gateway.as_ref(), &gateway_op, &mut errors).await;
        let can_succeeded =
            apply_lifecycle_op(self.can_gateway.as_ref(), &gateway_op, &mut errors).await;
        let kline_succeeded =
            apply_lifecycle_op(self.kline_gateway.as_ref(), &gateway_op, &mut errors).await;

        if errors.is_empty() {
            self.transport_state.transition(target_state).await;
            Ok(())
        } else {
            if target_state == TransportState::Enabled {
                // An incomplete enable must not leave a gateway's background work
                // running while the router rejects all diagnostic traffic.
                roll_back(
                    self.doip_gateway.as_ref(),
                    doip_succeeded,
                    TransportType::DoIP,
                )
                .await;
                roll_back(self.can_gateway.as_ref(), can_succeeded, TransportType::Can).await;
                roll_back(
                    self.kline_gateway.as_ref(),
                    kline_succeeded,
                    TransportType::KLine,
                )
                .await;
            }
            self.transport_state
                .transition(TransportState::Failed)
                .await;
            Err(CommControlError::InitFailedMultipleComponents(errors))
        }
    }
}

/// Delegates the communication lifecycle to every configured gateway.
///
/// `enable`/`disable` fan out to the `DoIP`, CAN and K-Line gateways. The router owns
/// its own [`TransportStateTracker`], which is the one external consumers
/// observe. The data-path gate
/// ([`ensure_communication_active`](DiagnosticTransportRouter::ensure_communication_active))
/// checks only the router-level status.
#[async_trait]
impl<
    D: EcuGateway + FunctionalTransport + TransportProbe + TransportControl,
    C: EcuGateway + TransportProbe + TransportControl,
    K: EcuGateway + TransportProbe + TransportControl,
> TransportControl for DiagnosticTransportRouter<D, C, K>
{
    async fn enable(&self) -> Result<(), CommControlError> {
        self.run_lifecycle_operation(
            TransportState::Enabling,
            |g| Box::pin(g.enable()),
            TransportState::Enabled,
        )
        .await
    }

    async fn disable(&self) -> Result<(), CommControlError> {
        self.run_lifecycle_operation(
            TransportState::Disabling,
            |g| Box::pin(g.disable()),
            TransportState::Disabled,
        )
        .await?;
        // Bindings are observed, not derived: only re-detection can rebuild
        // them, so clearing is their counterpart to swapping derived data on an update.
        // The router outlives every update to keep
        // the transports stable, and an update always disables first, so this
        // is what stops a stale binding from routing a re-added ECU.
        self.ecu_bindings.write().await.clear();
        Ok(())
    }

    async fn state(&self) -> TransportState {
        self.transport_state.state().await
    }

    async fn connect_ecu_direct(
        &self,
        ecu_name: &str,
        endpoint: DoipEndpoint,
    ) -> Result<(), DiagServiceError> {
        if let Some(&pinned) = self.transport_overrides.get(&ecu_name.to_lowercase())
            && pinned != TransportType::DoIP
        {
            return Err(DiagServiceError::RequestNotSupported(format!(
                "ECU {ecu_name} is configured for {pinned}, direct DoIP connection is not possible"
            )));
        }
        let Some(ref doip) = self.doip_gateway else {
            return Err(DiagServiceError::RequestNotSupported(
                "DoIP is not enabled".to_owned(),
            ));
        };
        doip.connect_ecu_direct(ecu_name, endpoint).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use cda_interfaces::{
        EcuAddresses, RouteStatus, communication_control::DoipEndpoint, uds::TransportResponse,
    };

    use super::*;

    #[test]
    fn test_transport_type_debug() {
        assert_eq!(format!("{:?}", TransportType::DoIP), "DoIP");
        assert_eq!(format!("{:?}", TransportType::Can), "Can");
        assert_eq!(format!("{:?}", TransportType::KLine), "KLine");
    }

    /// Lifecycle calls of several gateways in call order, e.g. `"can.enable"`.
    type CallLog = Arc<std::sync::Mutex<Vec<String>>>;

    /// A gateway with configurable outcomes and observable call counts, so a
    /// test can tell "never called" from "called and failed".
    #[derive(Clone)]
    struct FakeGateway {
        enable_fails: bool,
        disable_fails: bool,
        route: RouteStatus,
        probe_succeeds: bool,
        address: Option<String>,
        log: Option<(&'static str, CallLog)>,
        send_calls: Arc<AtomicUsize>,
        online_calls: Arc<AtomicUsize>,
        enable_calls: Arc<AtomicUsize>,
        disable_calls: Arc<AtomicUsize>,
        shutdown_calls: Arc<AtomicUsize>,
        functional_calls: Arc<AtomicUsize>,
        state: Arc<RwLock<TransportState>>,
    }

    impl FakeGateway {
        fn new(enable_fails: bool) -> Self {
            Self {
                enable_fails,
                disable_fails: false,
                route: RouteStatus::NotConfigured,
                probe_succeeds: false,
                address: None,
                log: None,
                send_calls: Arc::new(AtomicUsize::new(0)),
                online_calls: Arc::new(AtomicUsize::new(0)),
                enable_calls: Arc::new(AtomicUsize::new(0)),
                disable_calls: Arc::new(AtomicUsize::new(0)),
                shutdown_calls: Arc::new(AtomicUsize::new(0)),
                functional_calls: Arc::new(AtomicUsize::new(0)),
                state: Arc::new(RwLock::new(TransportState::Disabled)),
            }
        }

        fn with_failing_disable(mut self) -> Self {
            self.disable_fails = true;
            self
        }

        fn with_route(mut self, route: RouteStatus) -> Self {
            self.route = route;
            self
        }

        fn with_address(mut self, address: &str) -> Self {
            self.address = Some(address.to_owned());
            self
        }

        fn with_successful_probe(mut self) -> Self {
            self.probe_succeeds = true;
            self
        }

        fn logged_as(mut self, name: &'static str, log: &CallLog) -> Self {
            self.log = Some((name, Arc::clone(log)));
            self
        }

        fn record(&self, call: &str) {
            if let Some((name, log)) = &self.log {
                log.lock().unwrap().push(format!("{name}.{call}"));
            }
        }
    }

    #[async_trait]
    impl Shutdown for FakeGateway {
        async fn shutdown(&self) {
            self.record("shutdown");
            self.shutdown_calls.fetch_add(1, Ordering::Relaxed);
            *self.state.write().await = TransportState::Disabled;
        }
    }

    impl cda_interfaces::PhysicalTransport for FakeGateway {
        fn send(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            _response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
            _expect_uds_reply: bool,
        ) -> impl Future<Output = Result<tokio::task::JoinHandle<()>, DiagServiceError>> {
            self.send_calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Err(DiagServiceError::RequestNotSupported(
                "fake gateway".to_owned(),
            )))
        }

        fn ecu_online<T: EcuAddresses>(
            &self,
            ecu_name: &str,
            _ecu_db: &RwLock<T>,
        ) -> impl Future<Output = Result<(), DiagServiceError>> {
            self.online_calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Err(DiagServiceError::EcuOffline(ecu_name.to_owned())))
        }
    }

    impl FunctionalTransport for FakeGateway {
        fn send_functional(
            &self,
            _transmission_params: TransmissionParameters,
            _message: ServicePayload,
            _expected_ecu_logical_addrs: HashMap<u16, String>,
            _timeout: Duration,
            _expect_positive_response: bool,
        ) -> impl Future<
            Output = Result<
                HashMap<String, Result<ServicePayload, DiagServiceError>>,
                DiagServiceError,
            >,
        > {
            self.functional_calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok(HashMap::default()))
        }
    }

    impl cda_interfaces::NetworkTopology for FakeGateway {
        fn get_gateway_network_address(
            &self,
            _logical_address: u16,
        ) -> impl Future<Output = Option<String>> {
            std::future::ready(self.address.clone())
        }

        fn get_ecu_network_address(&self, _ecu_name: &str) -> impl Future<Output = Option<String>> {
            std::future::ready(self.address.clone())
        }
    }

    impl TransportProbe for FakeGateway {
        fn route_status(&self, _ecu_name: &str) -> impl Future<Output = RouteStatus> {
            std::future::ready(self.route)
        }

        fn probe_ecu(&self, _ecu_name: &str) -> impl Future<Output = bool> {
            std::future::ready(self.probe_succeeds)
        }
    }

    #[async_trait]
    impl TransportControl for FakeGateway {
        async fn enable(&self) -> Result<(), CommControlError> {
            self.record("enable");
            self.enable_calls.fetch_add(1, Ordering::Relaxed);
            if self.enable_fails {
                return Err(CommControlError::InitFailed(
                    "fake enable failure".to_owned(),
                ));
            }
            *self.state.write().await = TransportState::Enabled;
            Ok(())
        }

        async fn disable(&self) -> Result<(), CommControlError> {
            self.record("disable");
            self.disable_calls.fetch_add(1, Ordering::Relaxed);
            if self.disable_fails {
                return Err(CommControlError::InitFailed(
                    "fake disable failure".to_owned(),
                ));
            }
            *self.state.write().await = TransportState::Disabled;
            Ok(())
        }

        async fn state(&self) -> TransportState {
            *self.state.read().await
        }

        async fn connect_ecu_direct(
            &self,
            _ecu_name: &str,
            _endpoint: DoipEndpoint,
        ) -> Result<(), DiagServiceError> {
            Ok(())
        }
    }

    fn test_endpoint() -> DoipEndpoint {
        DoipEndpoint {
            address: "10.0.0.5".parse().unwrap(),
            protocol_version: 0x02,
        }
    }

    #[tokio::test]
    async fn direct_connect_is_delegated_to_the_doip_gateway() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false));

        assert_eq!(
            router.connect_ecu_direct("ecu_a", test_endpoint()).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn direct_connect_is_unsupported_without_a_doip_gateway() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_can(FakeGateway::new(false));

        assert!(matches!(
            router.connect_ecu_direct("ecu_a", test_endpoint()).await,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
    }

    #[tokio::test]
    async fn direct_connect_is_delegated_for_doip_pinned_ecus() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(
            HashMap::from_iter([("ecu_a".to_owned(), TransportType::DoIP)]),
        )
        .with_doip(FakeGateway::new(false))
        .with_can(FakeGateway::new(false));

        assert_eq!(
            router.connect_ecu_direct("ECU_A", test_endpoint()).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn direct_connect_is_unsupported_for_can_pinned_ecus() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(
            HashMap::from_iter([("ecu_a".to_owned(), TransportType::Can)]),
        )
        .with_doip(FakeGateway::new(false))
        .with_can(FakeGateway::new(false));

        assert!(matches!(
            router.connect_ecu_direct("ECU_A", test_endpoint()).await,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
    }

    #[tokio::test]
    async fn direct_connect_is_unsupported_for_kline_pinned_ecus() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(
            HashMap::from_iter([("ecu_a".to_owned(), TransportType::KLine)]),
        )
        .with_doip(FakeGateway::new(false))
        .with_can(FakeGateway::new(false));

        assert!(matches!(
            router.connect_ecu_direct("ECU_A", test_endpoint()).await,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
    }

    /// A runtime update disables the transport before replacing the ECU data.
    /// This router is never rebuilt, so a binding left over from the previous
    /// ECU set would decide the transport for a re-added ECU without ever
    /// re-detecting it.
    #[tokio::test]
    async fn disable_clears_transport_bindings_so_the_next_cycle_re_detects() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false));
        router.enable().await.unwrap();
        router.bind("ecu_a", TransportType::Can).await;
        assert_eq!(
            router.ecu_bindings.read().await.get("ecu_a"),
            Some(&TransportType::Can),
            "precondition: the ECU is bound to CAN"
        );

        router.disable().await.unwrap();

        assert!(
            router.ecu_bindings.read().await.is_empty(),
            "a disabled transport must not carry bindings into the next ECU set"
        );
    }

    /// When one gateway's `enable()` fails partway through the fan-out, the
    /// router must roll back the gateway that already succeeded rather than
    /// leave it live underneath a router that reports the operation failed.
    #[tokio::test]
    async fn failed_enable_rolls_back_the_gateway_that_already_succeeded() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(true);
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(doip.clone())
            .with_can(can.clone());

        let result = router.enable().await;

        assert!(matches!(
            result,
            Err(CommControlError::InitFailedMultipleComponents(_))
        ));
        assert_eq!(
            doip.enable_calls.load(Ordering::Relaxed),
            1,
            "the DoIP gateway must have been asked to enable"
        );
        assert_eq!(
            doip.disable_calls.load(Ordering::Relaxed),
            1,
            "the DoIP gateway succeeded, so it must be rolled back once CAN fails"
        );
        assert_eq!(can.enable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            can.disable_calls.load(Ordering::Relaxed),
            0,
            "CAN never succeeded, so there is nothing on it to roll back"
        );
        assert_eq!(
            router.state().await,
            TransportState::Failed,
            "the router itself must report the overall operation as failed"
        );
    }

    /// Rolling back the gateway that already enabled can itself fail. The
    /// router must then fall back to the shutdown path, so no background work
    /// outlives a router that reports the enable as failed.
    #[tokio::test]
    async fn failed_rollback_falls_back_to_the_gateway_shutdown_path() {
        let doip = FakeGateway::new(false).with_failing_disable();
        let can = FakeGateway::new(true);
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(doip.clone())
            .with_can(can.clone());

        assert!(router.enable().await.is_err());

        assert_eq!(
            doip.disable_calls.load(Ordering::Relaxed),
            1,
            "the DoIP gateway succeeded, so the rollback must have tried to disable it"
        );
        assert_eq!(
            doip.shutdown_calls.load(Ordering::Relaxed),
            1,
            "a rollback that fails must still terminate the gateway's background work"
        );
        assert_eq!(
            can.shutdown_calls.load(Ordering::Relaxed),
            0,
            "CAN never enabled, so there is nothing on it to shut down"
        );
        assert_eq!(doip.state().await, TransportState::Disabled);
        assert_eq!(router.state().await, TransportState::Failed);
    }

    /// A gateway that never succeeded must not be rolled back, and a fully
    /// successful enable must roll back nothing.
    #[tokio::test]
    async fn successful_enable_rolls_back_nothing() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(doip.clone())
            .with_can(can.clone());

        assert_eq!(router.enable().await, Ok(()));

        assert_eq!(doip.disable_calls.load(Ordering::Relaxed), 0);
        assert_eq!(can.disable_calls.load(Ordering::Relaxed), 0);
        assert_eq!(router.state().await, TransportState::Enabled);
    }

    fn kline_test_params(ecu_name: &str) -> TransmissionParameters {
        TransmissionParameters {
            gateway_address: 0x0010,
            timeout_ack: Duration::from_millis(100),
            ecu_name: ecu_name.to_owned(),
            repeat_request_count_transmission: 0,
            transport: None,
        }
    }

    async fn send_to<K: EcuGateway + TransportProbe>(
        router: &DiagnosticTransportRouter<FakeGateway, FakeGateway, K>,
        ecu_name: &str,
    ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError> {
        let (response_sender, _response_receiver) = mpsc::channel(1);
        router
            .send(
                kline_test_params(ecu_name),
                ServicePayload {
                    data: vec![0x3E, 0x00],
                    source_address: 0x00F1,
                    target_address: 0x0010,
                    new_session: None,
                    new_security: None,
                },
                response_sender,
                true,
            )
            .await
    }

    #[tokio::test]
    async fn an_ecu_only_the_kline_gateway_knows_binds_to_kline() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let kline = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(doip.clone())
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(doip.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(can.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            router.ecu_bindings.read().await.get("ecu_k"),
            Some(&TransportType::KLine)
        );
    }

    #[tokio::test]
    async fn doip_takes_precedence_over_can_and_kline_at_first_detection() {
        let doip = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let can = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let kline = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(doip.clone())
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(doip.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(can.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            router.ecu_bindings.read().await.get("ecu_k"),
            Some(&TransportType::DoIP)
        );
    }

    #[tokio::test]
    async fn can_takes_precedence_over_kline_at_first_detection() {
        let can = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let kline = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(can.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_successful_can_probe_binds_can_before_kline() {
        let can = FakeGateway::new(false)
            .with_route(RouteStatus::ProbeRequired)
            .with_successful_probe();
        let kline = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(can.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            router.ecu_bindings.read().await.get("ecu_k"),
            Some(&TransportType::Can)
        );
    }

    #[tokio::test]
    async fn a_failed_can_probe_falls_through_to_kline() {
        let can = FakeGateway::new(false).with_route(RouteStatus::ProbeRequired);
        let kline = FakeGateway::new(false).with_route(RouteStatus::Ready);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(can.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            router.ecu_bindings.read().await.get("ecu_k"),
            Some(&TransportType::KLine)
        );
    }

    #[tokio::test]
    async fn a_kline_pin_routes_to_the_kline_gateway_without_detection() {
        let kline = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::new(HashMap::from_iter([(
            "ecu_k".to_owned(),
            TransportType::KLine,
        )]))
        .with_doip(FakeGateway::new(false).with_route(RouteStatus::Ready))
        .with_can(FakeGateway::new(false))
        .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(send_to(&router, "ECU_K").await.is_err());

        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_kline_pin_without_a_kline_gateway_is_offline() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(
            HashMap::from_iter([("ecu_k".to_owned(), TransportType::KLine)]),
        )
        .with_doip(FakeGateway::new(false))
        .with_can(FakeGateway::new(false));
        router.enable().await.unwrap();

        assert!(matches!(
            send_to(&router, "ECU_K").await,
            Err(DiagServiceError::EcuOffline(_))
        ));
    }

    #[tokio::test]
    async fn failed_enable_rolls_back_an_enabled_kline_gateway() {
        let can = FakeGateway::new(true);
        let kline = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(can)
            .with_kline(kline.clone());

        assert!(router.enable().await.is_err());

        assert_eq!(kline.enable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(kline.disable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(kline.state().await, TransportState::Disabled);
    }

    struct FakeEcu;

    impl EcuAddresses for FakeEcu {
        fn tester_address(&self) -> u16 {
            0x0E80
        }

        fn logical_address(&self) -> u16 {
            0x0010
        }

        fn logical_gateway_address(&self) -> u16 {
            0x0010
        }

        fn logical_functional_address(&self) -> u16 {
            0xE400
        }

        fn ecu_name(&self) -> String {
            "ecu_k".to_owned()
        }

        fn logical_address_eq<T: EcuAddresses>(&self, other: &T) -> bool {
            self.logical_address() == other.logical_address()
        }
    }

    fn kline_pinned() -> HashMap<String, TransportType> {
        HashMap::from_iter([("ecu_k".to_owned(), TransportType::KLine)])
    }

    #[tokio::test]
    async fn kline_addresses_carry_the_kline_scheme() {
        let router = DiagnosticTransportRouter::new(kline_pinned())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false))
            .with_kline(FakeGateway::new(false).with_address("COM3:16"));

        assert_eq!(
            router.get_ecu_network_address("ECU_K").await,
            Some("kline://COM3:16".to_owned())
        );
        assert_eq!(
            router.get_ecu_network_address("unbound").await,
            Some("kline://COM3:16".to_owned())
        );
        assert_eq!(
            router.get_gateway_network_address(0x0010).await,
            Some("kline://COM3:16".to_owned())
        );
    }

    #[tokio::test]
    async fn a_kline_pin_without_a_kline_gateway_has_no_address_and_is_offline() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(kline_pinned())
            .with_doip(FakeGateway::new(false).with_address("10.0.0.5"))
            .with_can(FakeGateway::new(false).with_address("vcan0:0x7E0"));
        router.enable().await.unwrap();

        assert_eq!(router.get_ecu_network_address("ECU_K").await, None);
        assert!(matches!(
            router.ecu_online("ECU_K", &RwLock::new(FakeEcu)).await,
            Err(DiagServiceError::EcuOffline(_))
        ));
    }

    #[tokio::test]
    async fn a_kline_pin_the_kline_gateway_does_not_know_is_offline() {
        let doip = FakeGateway::new(false)
            .with_route(RouteStatus::Ready)
            .with_address("10.0.0.5");
        let can = FakeGateway::new(false).with_address("vcan0:0x7E0");
        let kline = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::new(kline_pinned())
            .with_doip(doip.clone())
            .with_can(can.clone())
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(matches!(
            router.ecu_online("ECU_K", &RwLock::new(FakeEcu)).await,
            Err(DiagServiceError::EcuOffline(ecu)) if ecu == "ECU_K"
        ));
        assert!(send_to(&router, "ECU_K").await.is_err());
        assert_eq!(kline.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(doip.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(can.send_calls.load(Ordering::Relaxed), 0);
        assert_eq!(router.get_ecu_network_address("ECU_K").await, None);
    }

    #[tokio::test]
    async fn ecu_online_of_a_kline_pin_asks_the_kline_gateway() {
        let doip = FakeGateway::new(false);
        let kline = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::new(kline_pinned())
            .with_doip(doip.clone())
            .with_can(FakeGateway::new(false))
            .with_kline(kline.clone());
        router.enable().await.unwrap();

        assert!(
            router
                .ecu_online("ECU_K", &RwLock::new(FakeEcu))
                .await
                .is_err()
        );

        assert_eq!(kline.online_calls.load(Ordering::Relaxed), 1);
        assert_eq!(doip.online_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn functional_requests_are_unsupported_with_only_a_kline_gateway() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway, FakeGateway>::new(
            HashMap::default(),
        )
        .with_kline(FakeGateway::new(false));
        router.enable().await.unwrap();

        assert!(matches!(
            router
                .send_functional(
                    kline_test_params("ECU_K"),
                    ServicePayload {
                        data: vec![0x3E, 0x00],
                        source_address: 0x00F1,
                        target_address: 0x0010,
                        new_session: None,
                        new_security: None,
                    },
                    HashMap::default(),
                    Duration::from_millis(100),
                    true,
                )
                .await,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
    }

    #[tokio::test]
    async fn a_failed_kline_rollback_falls_back_to_the_gateway_shutdown_path() {
        let kline = FakeGateway::new(false).with_failing_disable();
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(true))
            .with_kline(kline.clone());

        assert!(router.enable().await.is_err());

        assert_eq!(kline.disable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(kline.shutdown_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn an_ecu_no_gateway_knows_stays_offline_with_a_kline_gateway() {
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false))
            .with_kline(FakeGateway::new(false));
        router.enable().await.unwrap();

        assert!(matches!(
            send_to(&router, "ECU_X").await,
            Err(DiagServiceError::EcuOffline(_))
        ));
        assert_eq!(router.get_gateway_network_address(0x0010).await, None);
    }

    #[tokio::test]
    async fn an_ecu_no_gateway_knows_stays_offline_without_a_kline_gateway() {
        let router = DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false));
        router.enable().await.unwrap();

        assert!(matches!(
            send_to(&router, "ECU_X").await,
            Err(DiagServiceError::EcuOffline(_))
        ));
    }

    #[tokio::test]
    async fn an_unbound_ecu_takes_the_can_address_before_the_kline_one() {
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false).with_address("vcan0:0x7E0"))
            .with_kline(FakeGateway::new(false).with_address("COM3:16"));

        assert_eq!(
            router.get_ecu_network_address("unbound").await,
            Some("can://vcan0:0x7E0".to_owned())
        );
    }

    #[tokio::test]
    async fn enable_and_disable_reach_the_gateways_in_order() {
        let log = CallLog::default();
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false).logged_as("doip", &log))
            .with_can(FakeGateway::new(false).logged_as("can", &log))
            .with_kline(FakeGateway::new(false).logged_as("kline", &log));

        router.enable().await.unwrap();
        router.disable().await.unwrap();

        assert_eq!(
            *log.lock().unwrap(),
            [
                "doip.enable",
                "can.enable",
                "kline.enable",
                "doip.disable",
                "can.disable",
                "kline.disable",
            ]
        );
    }

    #[tokio::test]
    async fn a_failing_kline_enable_rolls_back_the_others_in_order() {
        let log = CallLog::default();
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false).logged_as("doip", &log))
            .with_can(FakeGateway::new(false).logged_as("can", &log))
            .with_kline(FakeGateway::new(true).logged_as("kline", &log));

        assert!(router.enable().await.is_err());

        assert_eq!(
            *log.lock().unwrap(),
            [
                "doip.enable",
                "can.enable",
                "kline.enable",
                "doip.disable",
                "can.disable",
            ]
        );
        assert_eq!(router.state().await, TransportState::Failed);
    }

    #[tokio::test]
    async fn a_failed_rollback_shuts_its_gateway_down_before_the_next_rollback() {
        let log = CallLog::default();
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(
                FakeGateway::new(false)
                    .with_failing_disable()
                    .logged_as("doip", &log),
            )
            .with_can(FakeGateway::new(true).logged_as("can", &log))
            .with_kline(FakeGateway::new(false).logged_as("kline", &log));

        assert!(router.enable().await.is_err());

        assert_eq!(
            *log.lock().unwrap(),
            [
                "doip.enable",
                "can.enable",
                "kline.enable",
                "doip.disable",
                "doip.shutdown",
                "kline.disable",
            ]
        );
    }

    #[tokio::test]
    async fn shutdown_reaches_the_kline_gateway() {
        let kline = FakeGateway::new(false);
        let router = DiagnosticTransportRouter::new(HashMap::default())
            .with_doip(FakeGateway::new(false))
            .with_can(FakeGateway::new(false))
            .with_kline(kline.clone());

        router.shutdown().await;

        assert_eq!(kline.shutdown_calls.load(Ordering::Relaxed), 1);
    }

    async fn send_functional_for<K: EcuGateway + TransportProbe>(
        router: &DiagnosticTransportRouter<FakeGateway, FakeGateway, K>,
        transport: Option<TransportType>,
    ) -> Result<HashMap<String, Result<ServicePayload, DiagServiceError>>, DiagServiceError> {
        let params = TransmissionParameters {
            gateway_address: 0x1000,
            timeout_ack: Duration::from_millis(100),
            // Pinned to CAN in some tests: the router must not look it up.
            ecu_name: "ecu_a".to_owned(),
            repeat_request_count_transmission: 0,
            transport,
        };
        let payload = ServicePayload {
            data: vec![0x3E, 0x80],
            source_address: 0x0E80,
            target_address: 0x07DF,
            new_session: None,
            new_security: None,
        };
        router
            .send_functional(
                params,
                payload,
                HashMap::default(),
                Duration::from_millis(100),
                false,
            )
            .await
    }

    fn router_with_all(
        doip: &FakeGateway,
        can: &FakeGateway,
        kline: &FakeGateway,
    ) -> DiagnosticTransportRouter<FakeGateway, FakeGateway, FakeGateway> {
        DiagnosticTransportRouter::new(HashMap::from_iter([(
            "ecu_a".to_owned(),
            TransportType::Can,
        )]))
        .with_doip(doip.clone())
        .with_can(can.clone())
        .with_kline(kline.clone())
    }

    /// A functional request for CAN goes to the CAN gateway only.
    ///
    /// [[ test~router-functional-to-can, Functional request for CAN goes to the CAN gateway, test ]]
    #[tokio::test]
    async fn functional_request_for_can_goes_to_can() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let kline = FakeGateway::new(false);
        let router = router_with_all(&doip, &can, &kline);
        router.enable().await.expect("enable router");

        let result = send_functional_for(&router, Some(TransportType::Can)).await;

        assert!(result.expect("CAN gateway accepts the request").is_empty());
        assert_eq!(can.functional_calls.load(Ordering::Relaxed), 1);
        assert_eq!(doip.functional_calls.load(Ordering::Relaxed), 0);
        assert_eq!(kline.functional_calls.load(Ordering::Relaxed), 0);
    }

    /// A functional request for `DoIP` goes to the `DoIP` gateway only, even
    /// when the ECU named in the parameters is pinned to CAN.
    ///
    /// [[ test~router-functional-to-doip, Functional request for `DoIP` goes to the `DoIP` gateway, test ]]
    #[tokio::test]
    async fn functional_request_for_doip_goes_to_doip() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let kline = FakeGateway::new(false);
        let router = router_with_all(&doip, &can, &kline);
        router.enable().await.expect("enable router");

        let result = send_functional_for(&router, Some(TransportType::DoIP)).await;

        assert!(result.expect("DoIP gateway accepts the request").is_empty());
        assert_eq!(doip.functional_calls.load(Ordering::Relaxed), 1);
        assert_eq!(can.functional_calls.load(Ordering::Relaxed), 0);
        assert_eq!(kline.functional_calls.load(Ordering::Relaxed), 0);
    }

    /// Functional communication over K-Line is not implemented yet: a
    /// functional request for K-Line is rejected as not supported, even with
    /// a K-Line gateway configured, and reaches no gateway.
    ///
    /// [[ test~router-functional-kline-unsupported, Functional request for K-Line reaches no gateway, test ]]
    #[tokio::test]
    async fn functional_request_for_kline_is_not_supported() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let kline = FakeGateway::new(false);
        let router = router_with_all(&doip, &can, &kline);
        router.enable().await.expect("enable router");

        let result = send_functional_for(&router, Some(TransportType::KLine)).await;

        assert!(matches!(
            result,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
        assert_eq!(doip.functional_calls.load(Ordering::Relaxed), 0);
        assert_eq!(can.functional_calls.load(Ordering::Relaxed), 0);
        assert_eq!(kline.functional_calls.load(Ordering::Relaxed), 0);
    }

    /// Functional requests fail without a transport, without a gateway for
    /// the transport and while communication is disabled. No other gateway
    /// is used instead.
    ///
    /// [[ test~router-functional-unavailable, Functional request without transport or while disabled, test ]]
    #[tokio::test]
    async fn functional_request_fails_without_transport_or_while_disabled() {
        let doip = FakeGateway::new(false);
        let doip_only =
            DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
                .with_doip(doip.clone());
        doip_only.enable().await.expect("enable router");
        assert!(matches!(
            send_functional_for(&doip_only, Some(TransportType::Can)).await,
            Err(DiagServiceError::EcuOffline(_))
        ));
        assert!(matches!(
            send_functional_for(&doip_only, None).await,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
        assert_eq!(doip.functional_calls.load(Ordering::Relaxed), 0);

        let can = FakeGateway::new(false);
        let disabled =
            DiagnosticTransportRouter::<FakeGateway, FakeGateway>::new(HashMap::default())
                .with_can(can.clone());
        assert!(matches!(
            send_functional_for(&disabled, Some(TransportType::Can)).await,
            Err(DiagServiceError::CommunicationDisabled(_))
        ));
        assert_eq!(can.functional_calls.load(Ordering::Relaxed), 0);
    }

    /// The transport of an ECU comes from its override or binding, without
    /// probing or binding the ECU.
    ///
    /// [[ test~router-ecu-transport, Bound transport of an ECU without probing, test ]]
    #[tokio::test]
    async fn ecu_transport_reports_override_and_binding_only() {
        let doip = FakeGateway::new(false);
        let can = FakeGateway::new(false);
        let kline = FakeGateway::new(false);
        let router = router_with_all(&doip, &can, &kline);

        assert_eq!(
            router.ecu_transport("ECU_A").await,
            Some(TransportType::Can)
        );
        assert_eq!(router.ecu_transport("ecu_b").await, None);
        assert!(router.ecu_bindings.read().await.is_empty());

        router.bind("ecu_b", TransportType::DoIP).await;
        assert_eq!(
            router.ecu_transport("ecu_b").await,
            Some(TransportType::DoIP)
        );
        router.bind("ecu_c", TransportType::KLine).await;
        assert_eq!(
            router.ecu_transport("ecu_c").await,
            Some(TransportType::KLine)
        );
    }
}

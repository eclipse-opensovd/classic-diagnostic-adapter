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

use std::{sync::Arc, time::Duration};

use cda_interfaces::{
    DiagServiceError, DoipComParams, EcuAddresses, EcuConnectivityHandler, HashMap,
    VariantDetectionRequest, VariantDetectionSender, dlt_ctx, topology::logical_address_hex,
};
use doip_definitions::{
    header::PayloadType,
    payload::{DoipPayload, VehicleIdentificationRequest},
};
use tokio::sync::Mutex;

use crate::{
    DiscoveredGateway, DoipGatewaySetupError, DoipGatewayState, DoipTransportConfig,
    gateway_session::{EcuAddressing, GatewaySession, ecu_addressing, ecu_names_by_gateway},
    socket::DoIPUdpSocket,
    spawn_connection_task,
};

pub(crate) fn is_gateway(ecu: &impl EcuAddresses) -> bool {
    ecu.logical_gateway_address() == ecu.logical_address()
}

fn add_discovered_gateway(gateways: &mut Vec<DiscoveredGateway>, gateway: DiscoveredGateway) {
    if gateways
        .iter()
        .any(|known| known.logical_address == gateway.logical_address)
    {
        tracing::debug!(
            gateway = %logical_address_hex(gateway.logical_address),
            gateway_ip = %gateway.ip,
            "Ignoring duplicate VAM"
        );
        return;
    }
    gateways.push(gateway);
}

pub(crate) async fn get_vehicle_identification<F>(
    socket: &mut DoIPUdpSocket,
    netmask: u32,
    gateway_port: u16,
    ecus: &[EcuAddressing],
    mut shutdown_signal: futures::future::Shared<F>,
) -> Result<Vec<DiscoveredGateway>, DiagServiceError>
where
    F: Future<Output = ()> + Send + 'static,
{
    // send VIR
    tracing::info!("Broadcasting VIR");
    let broadcast_ip = "255.255.255.255";
    socket
        .send(
            DoipPayload::VehicleIdentificationRequest(VehicleIdentificationRequest {}),
            format!("{broadcast_ip}:{gateway_port}")
                .parse()
                .map_err(|_| DiagServiceError::SendFailed("Invalid port".to_owned()))?,
        )
        .await
        .map_err(|e| DiagServiceError::SendFailed(format!("Failed to send VIR: {e:?}")))?;

    let mut gateways = Vec::new();

    let vam_timeout = Duration::from_secs(1); // not the actual timeout from the spec ...

    tokio::select! {
        // Use `biased` to prioritize shutdown signal over the VIR receive loop.
        // This ensures that if shutdown is already signaled when entering the
        // select, we exit immediately without starting unnecessary work.
        biased;
        () = &mut shutdown_signal => {
            tracing::info!("Shutdown signal received");
        },
        () = cda_interfaces::util::tokio_ext::sleep_for(vam_timeout) => {
            tracing::debug!("Finished waiting for VIRs");
        },
        () = async { // loop until timeout is exceeded or shutdown signal is received
                loop {
                    tracing::trace!("Waiting for VIRs...");
                    match socket.recv().await {
                        Some(Ok((doip_msg, source_addr))) => {
                            if let PayloadType::VehicleIdentificationRequest =
                                doip_msg.header.payload_type {
                                // skip our own VIR
                                tracing::trace!("Skipping own VIR");
                                continue;
                            }
                            match handle_vam(ecus, &doip_msg, source_addr, netmask) {
                                Ok(Some(gateway)) => add_discovered_gateway(&mut gateways, gateway),
                                Ok(None) => { /* ignore non-matching VAMs */ }
                                Err(e) => tracing::error!(error = ?e, "Failed to handle VAM"),
                            }
                        }
                        Some(Err(e)) => {
                            tracing::warn!("Failed to receive VAMs: {e:?}");
                        },
                        None => {
                            tracing::warn!("Incomplete VAM due to connection closure/error");
                            break;
                        }
                    }
                }
            } => { /* nothing else to do once finished */ }
    }

    tracing::info!(
        gateway_count = gateways.len(),
        "Vehicle identification finished"
    );
    Ok(gateways)
}

/// Selects the socket spontaneous VAMs are received on. VAMs are sent to the
/// discovery port (ISO 13400-2 REQ 4.DoIP-009/010), so the VIR socket is only
/// reused if it is bound to the unspecified address and the discovery port.
/// Otherwise a shared socket on `0.0.0.0:<gateway_port>` is bound.
///
/// `vir_port` is `None` if no VIR socket is bound. Returns `None` if no socket
/// is available to receive VAMs on; a failed bind never fails the caller.
pub(crate) fn vam_listener_socket(
    transport_config: &DoipTransportConfig,
    vir_port: Option<u16>,
    vir_socket: &Arc<Mutex<Option<DoIPUdpSocket>>>,
) -> Option<Arc<Mutex<Option<DoIPUdpSocket>>>> {
    let broadcast_ip = "0.0.0.0";
    let vir_on_discovery_port = vir_port == Some(transport_config.port);
    if vir_on_discovery_port && transport_config.tester_ip == broadcast_ip {
        return Some(Arc::clone(vir_socket));
    }
    match crate::create_udp_vir_socket(broadcast_ip, transport_config.port) {
        Ok(sock) => Some(Arc::new(Mutex::new(Some(sock)))),
        Err(e) if vir_on_discovery_port => {
            tracing::warn!(
                broadcast_ip = %broadcast_ip,
                tester_ip = %transport_config.tester_ip,
                gateway_port = %transport_config.port,
                error = ?e,
                "Failed to bind broadcast socket, falling back to the VIR socket, \
                 this can lead to missed VAMs"
            );
            Some(Arc::clone(vir_socket))
        }
        Err(e) => {
            // The VIR socket (if any) is not bound to the discovery port and
            // would never receive spontaneous VAMs.
            tracing::error!(
                broadcast_ip = %broadcast_ip,
                gateway_port = %transport_config.port,
                error = ?e,
                "Failed to bind the VAM listener socket on the discovery port, spontaneous VAMs \
                 are ignored"
            );
            None
        }
    }
}

/// Handles the announcement of a configured gateway: refreshes its variant
/// detection if it is connected, and otherwise connects it, see
/// [`connect_announced`].
pub(crate) async fn handle_announcement<
    T: EcuAddresses + DoipComParams,
    C: EcuConnectivityHandler,
>(
    state: &DoipGatewayState<T, C>,
    session: &Arc<GatewaySession>,
    doip_target: DiscoveredGateway,
    gateway_ecu_name_map: &HashMap<u16, Vec<String>>,
    variant_detection: &VariantDetectionSender,
) {
    let logical_address = doip_target.logical_address;
    if state.has_connection(logical_address).await {
        warn_if_other_address(state, &doip_target).await;
        // Repeated announcements and VIR responses received on both UDP
        // sockets must not trigger variant detection again.
        if !session.try_mark_variant_detection(logical_address) {
            tracing::debug!(
                gateway = %logical_address_hex(logical_address),
                "Variant detection was triggered recently, ignoring repeated VAM"
            );
            return;
        }
        // sending variant detection, will update the ECU state
        // (i.e. disconnected -> connected)
        send_variant_detection(gateway_ecu_name_map, variant_detection, logical_address).await;
    } else {
        tracing::info!(
            gateway = %logical_address_hex(logical_address),
            gateway_ip = %doip_target.ip,
            "New gateway announced"
        );
        connect_announced(state, session, doip_target);
    }
}

/// A VAM never replaces a connection, but the operator should know if it
/// contradicts one, e.g. a direct connect to the wrong address.
async fn warn_if_other_address<T: EcuAddresses + DoipComParams, C: EcuConnectivityHandler>(
    state: &DoipGatewayState<T, C>,
    doip_target: &DiscoveredGateway,
) {
    if let Some(connected_ip) = state.connection_ip(doip_target.logical_address).await
        && connected_ip != doip_target.ip
    {
        tracing::warn!(
            gateway = %logical_address_hex(doip_target.logical_address),
            %connected_ip,
            vam_ip = %doip_target.ip,
            "VAM received from a different address than the existing connection, \
             the connection is kept"
        );
    }
}

/// Connects an announced gateway in a task, so the listener receives the next
/// announcement meanwhile. The task waits for the gateway's connect lock and
/// then connects the newest announced address, unless the gateway is connected
/// by then. One task per gateway waits; later announcements only replace the
/// address. Requests variant detection once connected. A failure is reported
/// unreachable without a VIR search: the gateway has just announced itself,
/// unless a persisted reconnect still covers the gateway; then the reconnect
/// reports it.
/// [[ dimpl~doip-vam-during-connect-connects-after-failure, An announcement during a connect in flight connects the gateway if that connect fails, dimpl ]]
/// [[ dimpl~doip-failed-announcement-connect-reported, A failed announcement connect is reported unreachable without a VIR search unless a persisted reconnect still covers the gateway (then the reconnect reports it), dimpl ]]
fn connect_announced<T: EcuAddresses + DoipComParams, C: EcuConnectivityHandler>(
    state: &DoipGatewayState<T, C>,
    session: &Arc<GatewaySession>,
    doip_target: DiscoveredGateway,
) {
    let logical_address = doip_target.logical_address;
    if session
        .lock_pending_announcements()
        .insert(logical_address, doip_target)
        .is_some()
    {
        return;
    }
    let state = state.clone();
    let task_session = Arc::clone(session);
    spawn_connection_task(
        &session.connection_tasks,
        &format!(
            "doip-announced-connect-{}",
            logical_address_hex(logical_address)
        ),
        async move {
            let connection_guard = task_session.acquire_connect_guard(logical_address).await;
            let Some(announced) = task_session
                .lock_pending_announcements()
                .remove(&logical_address)
            else {
                return;
            };
            if state.has_connection(logical_address).await {
                warn_if_other_address(&state, &announced).await;
                return;
            }
            if state
                .connect_locked(&connection_guard, announced)
                .await
                .is_err()
            {
                // If a persisted reconnect covers the gateway, it reports it together with
                // its own failures.
                if !task_session.defer_report(logical_address) {
                    state
                        .report_unreachable(&task_session, [logical_address])
                        .await;
                }
            }
        },
    );
}

#[tracing::instrument(skip_all,
    fields(dlt_context = dlt_ctx!("DOIP"))
)]
async fn send_variant_detection(
    gateway_ecu_name_map: &HashMap<u16, Vec<String>>,
    variant_detection: &VariantDetectionSender,
    logical_address: u16,
) {
    let Some(ecus) = gateway_ecu_name_map.get(&logical_address) else {
        tracing::warn!(
            logical_address = %logical_address_hex(logical_address),
            "No ECU names found for announced gateway, variant detection not sent"
        );
        return;
    };

    if let Err(e) = variant_detection
        .send(VariantDetectionRequest::new(ecus.clone()))
        .await
    {
        tracing::warn!(
            error = ?e,
            "Failed to send variant detection request"
        );
    } else {
        tracing::debug!(
            ecus = ?ecus,
            "Variant detection request sent"
        );
    }
}

#[derive(Debug)]
struct DoipMessageContext {
    doip_msg: doip_definitions::message::DoipMessage,
    source_addr: std::net::SocketAddr,
}

#[tracing::instrument(
    skip_all,
    fields(
        dlt_context = dlt_ctx!("DOIP")
    )
)]
async fn handle_doip_response<T: EcuAddresses + DoipComParams, C: EcuConnectivityHandler>(
    state: &DoipGatewayState<T, C>,
    session: &Arc<GatewaySession>,
    doip_msg_ctx: DoipMessageContext,
    variant_detection: &VariantDetectionSender,
) {
    let DoipMessageContext {
        doip_msg,
        source_addr,
    } = doip_msg_ctx;
    // `PersistedOnly`: ignored until a topology has been persisted, then
    // handled without a restart.
    if !state.topology.accepts_vams() {
        tracing::debug!(
            source_ip = %source_addr.ip(),
            "Ignoring spontaneous VAM, no persisted topology (vam_handling_mode)"
        );
        return;
    }
    // Checked before the ECUs are read, so a VAM from outside the subnet does
    // not wait for ECU locks.
    if !in_tester_subnet(source_addr, state.netmask) {
        return;
    }
    // Copied out and released before the announcement is handled, which may
    // wait (e.g. for the variant detection channel).
    let (ecus, gateway_ecu_name_map) = {
        let data = state.ecu_data.read().await;
        (
            ecu_addressing(data.ecus()).await,
            ecu_names_by_gateway(data.ecus()).await,
        )
    };
    match handle_vam(&ecus, &doip_msg, source_addr, state.netmask) {
        Ok(Some(doip_target)) => {
            tracing::debug!(
                gateway = %logical_address_hex(doip_target.logical_address),
                gateway_ip = %doip_target.ip,
                "VAM received"
            );
            handle_announcement(
                state,
                session,
                doip_target,
                &gateway_ecu_name_map,
                variant_detection,
            )
            .await;
        }
        Ok(None) => { /* ignore non-matching VAMs */ }
        Err(e) => tracing::warn!(error = ?e, "Failed to handle VAM"),
    }
}

pub(crate) fn listen_for_vams<T, C, F>(
    state: DoipGatewayState<T, C>,
    vam_socket: Arc<Mutex<Option<DoIPUdpSocket>>>,
    session: Arc<GatewaySession>,
    variant_detection: VariantDetectionSender,
    mut shutdown_signal: futures::future::Shared<F>,
) -> tokio::task::JoinHandle<()>
where
    T: EcuAddresses + DoipComParams,
    C: EcuConnectivityHandler,
    F: Future<Output = ()> + Send + 'static,
{
    tracing::debug!("Listening for spontaneous VAMs");

    cda_interfaces::spawn_named!(
        "vam-listen",
        Box::pin(async move {
            let broadcast_socket = vam_socket;

            loop {
                let mut socket_guard = broadcast_socket.lock().await;
                // `start()` only spawns this task with a bound VAM listener socket
                // (its own or the VIR socket on the discovery port), and `stop()`
                // ends this task before unbinding the VIR socket, so this is
                // unreachable. Log and stop rather than panic.
                let Some(socket) = socket_guard.as_mut() else {
                    tracing::error!("Broadcast socket unexpectedly unbound; stopping vam listener");
                    break;
                };
                tokio::select! {
                    // Use `biased` to prioritize shutdown signal and cancel handling
                    // over processing the VAM
                    biased;
                    () = &mut shutdown_signal => {
                        break
                    },
                    response = socket.recv() => {
                        match response {
                            Some(Ok((doip_msg, source_addr))) => {
                                if let DoipPayload::VehicleAnnouncementMessage(_) = &doip_msg.payload {
                                    handle_doip_response(
                                        &state,
                                        &session,
                                        DoipMessageContext {
                                            doip_msg,
                                            source_addr,
                                        },
                                        &variant_detection,
                                    ).await;
                                }
                            }
                            Some(Err(error)) => tracing::warn!(?error, "Failed to receive VAM"),
                            None => {
                                tracing::warn!("VAM socket closed");
                                break;
                            }
                        }
                    },
                }
            }
        })
    )
}

/// Whether a VAM from `source_addr` comes from the tester subnet; logs it if not.
fn in_tester_subnet(source_addr: std::net::SocketAddr, netmask: u32) -> bool {
    match source_addr {
        std::net::SocketAddr::V4(socket_addr_v4) => {
            if socket_addr_v4.ip().to_bits() & netmask != netmask {
                tracing::warn!(
                    source_ip = %source_addr.ip(),
                    subnet_mask = ?netmask,
                    "Ignoring VAM from outside tester subnet"
                );
                return false;
            }
            true
        }
        // ipv6 is not expected nor supported
        std::net::SocketAddr::V6(_) => false,
    }
}

#[tracing::instrument(skip_all,
    fields(dlt_context = dlt_ctx!("DOIP"))
)]
fn handle_vam(
    ecus: &[EcuAddressing],
    doip_msg: &doip_definitions::message::DoipMessage,
    source_addr: std::net::SocketAddr,
    netmask: u32,
) -> Result<Option<DiscoveredGateway>, DoipGatewaySetupError> {
    if !in_tester_subnet(source_addr, netmask) {
        return Ok(None);
    }
    match &doip_msg.payload {
        DoipPayload::VehicleAnnouncementMessage(vam) => {
            tracing::trace!("VAM received, parsing ...");
            let mut matched_ecu = None;
            for ecu in ecus {
                if ecu.logical_address.to_be_bytes() == vam.logical_address {
                    if ecu.gateway_address != ecu.logical_address {
                        tracing::warn!(
                            ecu_name = %ecu.name,
                            logical_address = %format!("{:#06x}", ecu.logical_address),
                            gateway_address = %format!("{:#06x}", ecu.gateway_address),
                            "Ignoring VAM from non-gateway ECU"
                        );
                        return Ok(None);
                    }
                    matched_ecu = Some(ecu.name.clone());
                    break;
                }
            }
            if let Some(ecu) = matched_ecu {
                let logical_address = u16::from_be_bytes(vam.logical_address);
                tracing::debug!(
                    ecu_name = %ecu,
                    source_ip = %source_addr.ip(),
                    logical_address = %format!("{:#06x}", logical_address),
                    protocol_version = ?doip_msg.header.protocol_version,
                    "Matching ECU found"
                );
                Ok(Some(DiscoveredGateway {
                    ip: source_addr.ip().to_string(),
                    ecu_name: ecu.clone(),
                    logical_address,
                    doip_protocol_version: doip_msg.header.protocol_version,
                }))
            } else {
                tracing::warn!("VAM received but no matching ECU found");
                Err(DoipGatewaySetupError::UnknownECU {
                    logical_address: u16::from_be_bytes(vam.logical_address),
                    protocol_version: u8::from(doip_msg.header.protocol_version),
                })
            }
        }
        _ => Err(DoipGatewaySetupError::ResourceError(format!(
            "Expected VAM, got: {doip_msg:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cda_interfaces::VariantDetectionSender;
    use doip_definitions::{
        builder::DoipMessageBuilder,
        header::ProtocolVersion,
        payload::{ActionCode, DoipPayload, VehicleAnnouncementMessage},
    };
    use tokio::sync::mpsc;

    use super::{DoipMessageContext, add_discovered_gateway, handle_doip_response, is_gateway};
    use crate::{
        DiscoveredGateway,
        test_helpers::{FakeGateway, TestEcu, gateway_with_two_ecus, session_for},
    };

    fn gateway(ecu_name: &str, logical_address: u16) -> DiscoveredGateway {
        DiscoveredGateway {
            ip: "127.0.0.1".to_owned(),
            ecu_name: ecu_name.to_owned(),
            logical_address,
            doip_protocol_version: ProtocolVersion::Iso13400_2012,
        }
    }

    #[test]
    fn duplicate_vams_create_only_one_gateway() {
        let mut gateways = Vec::new();

        add_discovered_gateway(&mut gateways, gateway("first", 0x110A));
        add_discovered_gateway(&mut gateways, gateway("duplicate", 0x110A));
        add_discovered_gateway(&mut gateways, gateway("other", 0x1163));

        assert_eq!(gateways.len(), 2);
        assert_eq!(
            gateways.first().map(|gateway| gateway.ecu_name.as_str()),
            Some("first")
        );
        assert_eq!(
            gateways.get(1).map(|gateway| gateway.ecu_name.as_str()),
            Some("other")
        );
    }

    #[test]
    fn ecu_with_own_gateway_address_is_a_gateway() {
        assert!(is_gateway(&TestEcu::new(0x110A, 0x110A)));
    }

    #[test]
    fn ecu_behind_another_gateway_is_not_a_gateway() {
        assert!(!is_gateway(&TestEcu::new(0x1163, 0x110A)));
    }

    #[tokio::test(start_paused = true)]
    async fn out_of_subnet_vam_does_not_wait_for_unrelated_ecu() {
        let gateway = gateway_with_two_ecus().await;
        let fake = FakeGateway::start().await;
        let session = session_for(&fake);
        let (sender, _receiver) = mpsc::channel(8);
        let sender = VariantDetectionSender::new(sender);
        assert!(gateway.state.topology.accepts_vams());

        let data = gateway.state.ecu_data.read().await;
        let ecu = data.ecus().get("ecu_a").expect("test ECU");
        let _write_guard = ecu.write().await;
        let doip_msg = DoipMessageBuilder::new()
            .protocol_version(ProtocolVersion::Iso13400_2012)
            .payload(DoipPayload::VehicleAnnouncementMessage(
                VehicleAnnouncementMessage {
                    vin: [b'V'; 17],
                    logical_address: 0x1000u16.to_be_bytes(),
                    eid: [0; 6],
                    gid: [0; 6],
                    further_action: ActionCode::NoFurtherActionRequired,
                    vin_gid_sync: None,
                },
            ))
            .build();
        let context = DoipMessageContext {
            doip_msg,
            source_addr: "10.0.0.1:13400".parse().expect("source address"),
        };

        tokio::time::timeout(
            Duration::from_secs(1),
            handle_doip_response(&gateway.state, &session, context, &sender),
        )
        .await
        .expect("out-of-subnet VAM should not wait for ECU locks");
    }
}

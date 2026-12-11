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
    DataParseError, DiagServiceError, DoipComParams, EcuAddresses, EcuConnectivityHandler, HashMap,
    HashMapExtensions, VariantDetectionRequest, VariantDetectionSender, dlt_ctx,
    is_tester_present_nrc, topology::logical_address_hex,
};
use doip_definitions::payload::{ActivationType, DoipPayload, RoutingActivationRequest};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::{
    ConnectionError, ConnectionTasks, DiagnosticResponse, DiscoveredGateway, DoipConnection,
    DoipEcu, DoipTransportConfig, EcuActivityReporter, EcuTimeouts, GatewayConnectionConfig,
    GatewayDoipConfig, GatewaySetup,
    connection_receiver::spawn_gateway_receiver_task,
    connection_sender::spawn_gateway_sender_task,
    connections::EcuError::EcuConnectionError,
    ecu_connection::{self, ECUConnectionRead, EcuConnectionTarget},
};

pub(crate) type ConnectionResetReason = String;

/// What a gateway connect needs from the ECU databases.
///
/// Copied out under the ECU data read guard, so the connect (TCP, routing
/// activation, retries) does not hold the guard across network I/O.
pub(crate) struct GatewayEcus {
    /// Tester address of the gateway ECU, used for the routing activation.
    tester_address: u16,
    /// Connection timeouts of the gateway ECU.
    ecu_timeouts: EcuTimeouts,
    /// Logical addresses of the ECUs reachable behind the gateway.
    ecu_ids: Vec<u16>,
    /// Names of the ECUs with one of `ecu_ids`, sorted.
    ecu_names: Vec<String>,
    /// The same names by logical address.
    ecu_names_by_address: HashMap<u16, Vec<String>>,
    /// Lowercase names of the ECUs routed through the gateway, with their
    /// logical functional address.
    routed_ecus: HashMap<String, u16>,
}

impl GatewayEcus {
    /// Resolves what connecting `gateway` needs from `ecus`.
    pub(crate) async fn resolve<T: EcuAddresses + DoipComParams>(
        ecus: &HashMap<String, RwLock<T>>,
        gateway: &DiscoveredGateway,
    ) -> Result<Self, EcuError> {
        let gateway_ecu = ecus
            .get(&gateway.ecu_name)
            .ok_or_else(|| {
                EcuError::ResourceNotFound(format!("ECU '{}' not found", gateway.ecu_name))
            })?
            .read()
            .await;
        let tester_address = gateway_ecu.tester_address();
        let ecu_timeouts = EcuTimeouts {
            routing_activation: gateway_ecu.routing_activation_timeout(),
            retry_delay: gateway_ecu.connection_retry_delay(),
            connection: gateway_ecu.connection_timeout(),
            max_retry_attempts: gateway_ecu.connection_retry_attempts(),
        };
        // Released before the other ECUs are read, so the gateway ECU is not
        // locked twice by this task.
        drop(gateway_ecu);

        let ecu_ids = crate::gateway_session::ecu_addresses_by_gateway(ecus)
            .await
            .remove(&gateway.logical_address)
            .ok_or_else(|| {
                EcuError::ResourceNotFound(format!(
                    "No ECUs found for gateway address {}. Skipping, as the gateway cannot be \
                     used.",
                    gateway.logical_address
                ))
            })?;

        // Build list of ECU names behind this gateway for notifications
        let mut ecu_names = Vec::new();
        let mut ecu_names_by_address: HashMap<u16, Vec<String>> = HashMap::new();
        let mut routed_ecus = HashMap::new();
        for (name, ecu_lock) in ecus {
            let ecu = ecu_lock.read().await;
            let logical_address = ecu.logical_address();
            if ecu_ids.contains(&logical_address) {
                ecu_names.push(name.clone());
                ecu_names_by_address
                    .entry(logical_address)
                    .or_default()
                    .push(name.clone());
            }
            if ecu.logical_gateway_address() == gateway.logical_address {
                routed_ecus.insert(name.to_lowercase(), ecu.logical_functional_address());
            }
        }
        ecu_names.sort_unstable();

        Ok(Self {
            tester_address,
            ecu_timeouts,
            ecu_ids,
            ecu_names,
            ecu_names_by_address,
            routed_ecus,
        })
    }
}

/// Runtime state for managing active gateway connections and ECU mappings.
pub(crate) struct GatewayState {
    /// All established gateway connections. A connection is appended once its
    /// gateway is connected; its index is what `logical_address_to_connection` refers to.
    pub doip_connections: Arc<RwLock<Vec<Arc<DoipConnection>>>>,
    /// Routes a gateway's logical address to its index in `doip_connections`.
    /// Registered together with the connection, before the ECUs are announced online.
    pub logical_address_to_connection: Arc<RwLock<HashMap<u16, usize>>>,
    /// The ECUs of the gateway being connected.
    pub gateway_ecus: GatewayEcus,
    /// Owns the sender, receiver and reset tasks of all connections, so they
    /// are stopped together on shutdown.
    pub connection_tasks: Arc<ConnectionTasks>,
    /// Canceled when the transport start this connect belongs to ends.
    pub cancel_token: CancellationToken,
}

/// Direct connects bound the initial network handshake, before any tasks are spawned.
pub(crate) struct ConnectControl {
    pub cancel: CancellationToken,
    pub headroom: Duration,
}

struct GatewayConnectionHandles {
    /// Not registered yet: the caller registers them once the connection is
    /// accepted, and aborts them otherwise.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    sender: mpsc::Sender<DoipPayload>,
    receivers: HashMap<u16, broadcast::Receiver<Result<DiagnosticResponse, EcuError>>>,
}

/// Channels used by the gateway receiver task for bidirectional flow control.
pub(crate) struct ReceiverChannels {
    pub(crate) send_pending_rx: watch::Receiver<bool>,
    pub(crate) reset_tx: mpsc::Sender<ConnectionResetReason>,
}

#[derive(Error, Debug, Clone)]
pub enum EcuError {
    #[error("Resource not found: `{0}`")]
    ResourceNotFound(String),
    #[error("Connection error: `{0}`")]
    EcuConnectionError(ConnectionError),
}

impl From<ConnectionError> for EcuError {
    fn from(value: ConnectionError) -> Self {
        EcuConnectionError(value)
    }
}

impl From<EcuError> for DiagServiceError {
    fn from(value: EcuError) -> Self {
        match value {
            EcuError::ResourceNotFound(res) => DiagServiceError::ResourceError(res),
            EcuConnectionError(connection_error) => match connection_error {
                ConnectionError::Decoding(err) => DiagServiceError::DataError(DataParseError {
                    value: err,
                    details: String::new(),
                }),
                ConnectionError::InvalidMessage(msg) => {
                    DiagServiceError::UnexpectedResponse(Some(msg))
                }
                ConnectionError::Timeout(_) => DiagServiceError::Timeout,
                // map arbitrary connection errors to connection closed
                ConnectionError::ConnectionFailed(msg) => {
                    DiagServiceError::ConnectionClosed(format!("ConnectionFailed {msg}"))
                }
                ConnectionError::RoutingError(msg) => {
                    DiagServiceError::ConnectionClosed(format!("RoutingError {msg}"))
                }
                ConnectionError::SendFailed(msg) => {
                    DiagServiceError::ConnectionClosed(format!("SendFailed {msg}"))
                }
                ConnectionError::Closed => DiagServiceError::ConnectionClosed(String::new()),
            },
        }
    }
}

/// Connects the gateway and registers its connection and route. Returns the
/// names of the ECUs behind it; reporting them connected is up to the caller.
#[tracing::instrument(
    skip_all,
    fields(
        gateway = %logical_address_hex(discovered_gateway.logical_address),
        gateway_ip = %discovered_gateway.ip,
        tester_ip = %transport.tester_ip,
        dlt_context = dlt_ctx!("DOIP")
    )
)]
pub(crate) async fn handle_gateway_connection(
    discovered_gateway: DiscoveredGateway,
    transport: &DoipTransportConfig,
    state: &GatewayState,
    connectivity_handler: Arc<dyn EcuConnectivityHandler>,
    variant_detection: VariantDetectionSender,
    control: Option<&ConnectControl>,
) -> Result<Vec<String>, EcuError> {
    let GatewayEcus {
        tester_address,
        ecu_timeouts,
        ecu_ids,
        ecu_names: ecu_names_for_gateway,
        ecu_names_by_address,
        routed_ecus,
    } = &state.gateway_ecus;

    let routing_activation_request = RoutingActivationRequest {
        source_address: tester_address.to_be_bytes(),
        activation_type: ActivationType::Default,
        buffer: [0, 0, 0, 0],
    };

    let activity = EcuActivityReporter::new(
        Arc::clone(&connectivity_handler),
        ecu_names_by_address.clone(),
    );

    let gateway = GatewaySetup {
        connection: GatewayConnectionConfig {
            doip: GatewayDoipConfig {
                gateway_ip: discovered_gateway.ip.clone(),
                name: logical_address_hex(discovered_gateway.logical_address),
                tester_address: tester_address.to_be_bytes(),
                protocol_version: discovered_gateway.doip_protocol_version,
                transport: transport.clone(),
            },
            routing_activation_request,
            ecu_timeouts: *ecu_timeouts,
        },
        ecus: ecu_ids.clone(),
        ecu_names: ecu_names_for_gateway.clone(),
        connectivity_handler: Arc::clone(&connectivity_handler),
        variant_detection,
        activity_reporter: activity.clone(),
    };
    let GatewayConnectionHandles {
        tasks,
        sender,
        receivers,
    } = connection_handler(gateway, control).await?;
    let abort_tasks = |tasks: &[tokio::task::JoinHandle<()>]| {
        for task in tasks {
            task.abort();
        }
    };

    // The transport start ended meanwhile: its tasks are aborted by the shutdown,
    // and the connection must not appear in the maps of the next start.
    if state.cancel_token.is_cancelled() {
        abort_tasks(&tasks);
        return Err(EcuError::EcuConnectionError(ConnectionError::Closed));
    }

    let doip_ecus = create_ecu_receiver_map(ecu_ids.clone(), &sender, &receivers);
    // Without a route the gateway is not reachable.
    if !doip_ecus.contains_key(&discovered_gateway.logical_address) {
        tracing::warn!("Gateway has no route after connecting, treating it as not connected");
        abort_tasks(&tasks);
        return Err(EcuError::EcuConnectionError(ConnectionError::Closed));
    }

    for task in tasks {
        state.connection_tasks.push(task);
    }

    tracing::info!(ecus = %ecu_names_for_gateway.join(","), "Connected to gateway");
    // Register the connection and its route in one step, before the ECUs are
    // announced as online: the announcement triggers variant detection, which
    // must already find the route to the gateway.
    {
        let mut connections = state.doip_connections.write().await;
        state
            .logical_address_to_connection
            .write()
            .await
            .insert(discovered_gateway.logical_address, connections.len());
        connections.push(Arc::new(DoipConnection {
            ecus: doip_ecus,
            routed_ecus: routed_ecus.clone(),
            ip: discovered_gateway.ip,
            activity,
        }));
    }

    Ok(ecu_names_for_gateway.clone())
}

#[tracing::instrument(skip_all,
    fields(
        ecu_count = ecus.len(),
        dlt_context = dlt_ctx!("DOIP")
    )
)]
fn create_ecu_receiver_map(
    ecus: Vec<u16>,
    sender: &mpsc::Sender<DoipPayload>, // sender is shared between all ecus of a gateway
    receiver: &HashMap<u16, broadcast::Receiver<Result<DiagnosticResponse, EcuError>>>,
) -> HashMap<u16, Arc<Mutex<DoipEcu>>> {
    let mut doip_ecus: HashMap<u16, Arc<Mutex<DoipEcu>>> = HashMap::new();
    for logical_address in ecus {
        match receiver.get(&logical_address) {
            Some(ecu_receiver) => {
                doip_ecus.insert(
                    logical_address,
                    Arc::new(Mutex::new(DoipEcu {
                        sender: sender.clone(),
                        receiver: ecu_receiver.resubscribe(),
                    })),
                );
            }
            None => {
                tracing::warn!(logical_address = %format!("{:#06x}", logical_address),
                    "ECU not found in receiver map");
            }
        }
    }

    doip_ecus
}

#[tracing::instrument(
    skip_all,
    fields(
        gateway_ip = %gateway.connection.doip.gateway_ip,
        gateway = %gateway.connection.doip.name,
        tester_ip = %gateway.connection.doip.transport.tester_ip,
        ecu_count = gateway.ecus.len(),
        dlt_context = dlt_ctx!("DOIP"),
    )
)]
async fn connection_handler(
    gateway: GatewaySetup,
    control: Option<&ConnectControl>,
) -> Result<GatewayConnectionHandles, EcuError> {
    // channel to send messages to the gateway / ecus
    let (intx, inrx) = mpsc::channel::<DoipPayload>(50);

    // channel to receive messages from the gateway / ecus
    let mut outrx: HashMap<u16, broadcast::Receiver<Result<DiagnosticResponse, EcuError>>> =
        HashMap::new();
    // channel used by the receiver task to distribute messages to the correct ecu,
    // counterpart to outrx
    let mut outtx: HashMap<u16, broadcast::Sender<Result<DiagnosticResponse, EcuError>>> =
        HashMap::new();

    // create ecu response channels
    for &ecu in &gateway.ecus {
        let (tx, rx) = broadcast::channel::<Result<DiagnosticResponse, EcuError>>(10);

        outtx.insert(ecu, tx);
        outrx.insert(ecu, rx);
    }

    // setting up initial gateway connection
    let establish = ecu_connection::establish_ecu_connection(&gateway.connection);
    let established = if let Some(control) = control {
        let budget = gateway
            .connection
            .ecu_timeouts
            .connection
            .saturating_add(gateway.connection.ecu_timeouts.routing_activation)
            .saturating_add(control.headroom);
        tokio::select! {
            biased;
            () = control.cancel.cancelled() => Err(ConnectionError::ConnectionFailed(
                "DoIP communication was disabled while connecting".to_owned()
            )),
            result = tokio::time::timeout(budget, establish) => result.unwrap_or_else(|_| {
                Err(ConnectionError::Timeout(format!("No connection within {} ms", budget.as_millis())))
            }),
        }
    } else {
        establish.await
    };
    let gateway_conn = Arc::new(established.inspect_err(|error| {
        tracing::error!(
            "Failed to connect to gateway at {}: {error:?}",
            gateway.connection.doip.gateway_ip
        );
    })?);

    // used by receiver / sender task to reset the connection
    let (conn_reset_tx, conn_reset_rx) = mpsc::channel::<ConnectionResetReason>(1);
    // task to handle connection resets and reconnects
    let conn_reset = Arc::<EcuConnectionTarget>::clone(&gateway_conn);

    let reset_task = spawn_connection_reset_task(gateway.clone(), conn_reset_rx, conn_reset);

    // communication between send / receiver task to unlock the connection in the receiver task
    // when sender task wants to send something
    let (send_pending_tx, send_pending_rx) = watch::channel::<bool>(false);
    let sender_task = spawn_gateway_sender_task(
        Arc::<EcuConnectionTarget>::clone(&gateway_conn),
        inrx,
        conn_reset_tx.clone(),
        send_pending_tx.clone(),
    );
    let receiver_task = spawn_gateway_receiver_task(
        gateway,
        outtx,
        Arc::<EcuConnectionTarget>::clone(&gateway_conn),
        ReceiverChannels {
            send_pending_rx,
            reset_tx: conn_reset_tx,
        },
    );
    // no need to wait until the connection is alive, we will reconnect automatically anyway
    Ok(GatewayConnectionHandles {
        tasks: vec![reset_task, sender_task, receiver_task],
        sender: intx,
        receivers: outrx,
    })
}

#[tracing::instrument(
    skip_all,
    fields(
        dlt_context = dlt_ctx!("DOIP")
    )
)]
fn spawn_connection_reset_task(
    gateway: GatewaySetup,
    mut conn_reset_rx: mpsc::Receiver<ConnectionResetReason>,
    conn_reset: Arc<EcuConnectionTarget>,
) -> tokio::task::JoinHandle<()> {
    let gateway_ip = gateway.connection.doip.gateway_ip.clone();
    cda_interfaces::spawn_named!(
        &format!("doip-connection-reset-{gateway_ip}"),
        Box::pin(async move {
            loop {
                let mut reconnect_attempts = 0u32;
                if let Some(reason) = conn_reset_rx.recv().await {
                    tracing::info!(reason = %reason, "Resetting connection");
                    // This task owns the connectivity notifications for the
                    // gateway lifecycle: disconnected here, connected after a
                    // successful reset. Emitting them from one place keeps
                    // their order strict - notifications racing in from the
                    // dying connection's IO tasks used to arrive after the
                    // reconnect's connected and pinned healthy ECUs Offline.
                    gateway
                        .connectivity_handler
                        .on_gateway_disconnected(&gateway.ecu_names)
                        .await;
                    let mut conn_guard = conn_reset.lock_connection().await;

                    'reconnect: loop {
                        let new_connection =
                            ecu_connection::establish_ecu_connection(&gateway.connection).await;

                        match new_connection {
                            Ok(conn) => {
                                tracing::info!("Connection reset successful");
                                ecu_connection::EcuConnectionTarget::reconnect(
                                    &mut conn_guard,
                                    conn,
                                );
                                let report = gateway
                                    .connectivity_handler
                                    .on_gateway_connected(&gateway.ecu_names)
                                    .await;
                                if !report.needs_detection.is_empty()
                                    && let Err(error) = gateway
                                        .variant_detection
                                        .send(VariantDetectionRequest::new(report.needs_detection))
                                        .await
                                {
                                    tracing::warn!(
                                        error = ?error,
                                        "Failed to trigger variant detection after connection reset"
                                    );
                                }
                                while !conn_reset_rx.is_empty() {
                                    // drain the receiver to avoid resetting the connection again
                                    // immediately after a reset
                                    if conn_reset_rx.recv().await.is_none() {
                                        tracing::warn!("Connection reset receiver closed");
                                        return;
                                    }
                                }
                                break 'reconnect;
                            }
                            Err(e) => {
                                tracing::error!(
                                    error = ?e,
                                    retry_delay = ?gateway.connection.ecu_timeouts.retry_delay,
                                    "Failed to reset connection, retrying"
                                );
                                cda_interfaces::util::tokio_ext::sleep_for(
                                    gateway.connection.ecu_timeouts.retry_delay,
                                )
                                .await;
                                reconnect_attempts = reconnect_attempts.saturating_add(1);
                                if reconnect_attempts
                                    >= gateway.connection.ecu_timeouts.max_retry_attempts
                                {
                                    // Do NOT end the task here: it is the only
                                    // reconnect path for this gateway, and the
                                    // outage may simply outlast the retry
                                    // budget (e.g. a restarting gateway). Keep
                                    // listening so the next reset request - a
                                    // failed send, or the pending ones already
                                    // queued - starts a fresh retry round.
                                    tracing::error!(
                                        attempts = reconnect_attempts,
                                        max_attempts =
                                            gateway.connection.ecu_timeouts.max_retry_attempts,
                                        "Max reconnect attempts reached, giving up until the next \
                                         reset request"
                                    );
                                    break 'reconnect;
                                }
                            }
                        }
                    }
                } else {
                    tracing::warn!("Connection reset receiver closed");
                    break;
                }
            }
        })
    )
}

#[tracing::instrument(
    level = "debug",
    skip_all,
    fields(dlt_context = dlt_ctx!("DOIP"))
)]
pub(crate) async fn try_read(
    timeout: Duration,
    reader: &mut impl ECUConnectionRead,
) -> Option<Result<DiagnosticResponse, ConnectionError>> {
    async fn read_response(
        reader: &mut impl ECUConnectionRead,
    ) -> Result<DiagnosticResponse, ConnectionError> {
        match reader.read().await {
            Some(Ok(msg)) => match msg.payload {
                DoipPayload::DiagnosticMessage(msg) => {
                    let source_address = u16::from_be_bytes(msg.source_address);
                    let target_address = u16::from_be_bytes(msg.target_address);

                    // TesterPresent NRCs (7F 3E xx) arrive from the functional
                    // broadcast keep-alive on the shared TCP connection. They
                    // carry a real ECU source address but are unrelated to any
                    // pending physical request. Intercept them as a dedicated
                    // event so the receiver can log them, report them as a
                    // reply of the ECU and drop them without routing them to
                    // a per-ECU channel.
                    if is_tester_present_nrc(&msg.message) {
                        let nrc = msg.message.get(2).copied().unwrap_or(0);
                        return Ok(DiagnosticResponse::TesterPresentNRC {
                            source_address,
                            nrc,
                        });
                    }

                    Ok(DiagnosticResponse::Msg {
                        data: msg.message,
                        source_address,
                        target_address,
                    })
                }
                DoipPayload::DiagnosticMessageNack(nack) => Ok(DiagnosticResponse::Nack(nack)),
                DoipPayload::GenericNack(nack) => Ok(DiagnosticResponse::GenericNack(nack)),
                DoipPayload::DiagnosticMessageAck(ack) => {
                    tracing::trace!("Received diagnostic message ack");
                    Ok(DiagnosticResponse::Ack((
                        u16::from_be_bytes(ack.source_address),
                        ack.previous_message,
                    )))
                }
                DoipPayload::AliveCheckResponse(_) => Ok(DiagnosticResponse::AliveCheckResponse),
                _ => Err(ConnectionError::InvalidMessage(format!(
                    "Received non-diagnostic message: {msg:?}"
                ))),
            },
            Some(Err(e)) => Err(ConnectionError::Decoding(format!(
                "Error reading from gateway: {e:?}"
            ))),
            None => Err(ConnectionError::Closed),
        }
    }

    tokio::time::timeout(timeout, read_response(reader))
        .await
        .ok()
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use cda_interfaces::{
        EcuConnectivityHandler, GatewayConnectReport, VariantDetectionSender,
        util::test_utils::wait_until,
    };
    use doip_definitions::{
        header::ProtocolVersion,
        payload::{ActivationType, RoutingActivationRequest},
    };
    use tokio::sync::mpsc;

    use super::{ConnectionResetReason, spawn_connection_reset_task};
    use crate::{
        DoipTransportConfig, EcuTimeouts, GatewayConnectionConfig, GatewayDoipConfig, GatewaySetup,
        ecu_connection::establish_ecu_connection,
        test_helpers::{FakeGateway, no_activity},
    };

    /// Answers `on_gateway_connected` with a fixed report and counts the calls.
    struct FixedReport {
        report: GatewayConnectReport,
        connected: std::sync::Mutex<Vec<Vec<String>>>,
        disconnected: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl EcuConnectivityHandler for FixedReport {
        async fn on_gateway_connected(&self, ecu_names: &[String]) -> GatewayConnectReport {
            self.connected.lock().unwrap().push(ecu_names.to_vec());
            self.report.clone()
        }

        async fn on_gateway_disconnected(&self, _ecu_names: &[String]) {
            self.disconnected
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        async fn on_ecu_replied(&self, _ecu_name: &str) {}
    }

    fn setup(
        fake: &FakeGateway,
        handler: Arc<dyn EcuConnectivityHandler>,
        variant_detection: VariantDetectionSender,
    ) -> GatewaySetup {
        GatewaySetup {
            connection: GatewayConnectionConfig {
                doip: GatewayDoipConfig {
                    gateway_ip: "127.0.0.1".to_owned(),
                    name: "gw".to_owned(),
                    tester_address: 0x0E80u16.to_be_bytes(),
                    protocol_version: ProtocolVersion::Iso13400_2012,
                    transport: DoipTransportConfig {
                        tester_ip: "127.0.0.1".to_owned(),
                        port: fake.port(),
                        vir_source_port: crate::config::VirSourcePort::default(),
                        tls_port: 0,
                        send_diagnostic_message_ack: false,
                        send_timeout: Duration::from_secs(1),
                        alive_check_interval: Duration::ZERO,
                    },
                },
                routing_activation_request: RoutingActivationRequest {
                    source_address: 0x0E80u16.to_be_bytes(),
                    activation_type: ActivationType::Default,
                    buffer: [0, 0, 0, 0],
                },
                ecu_timeouts: EcuTimeouts {
                    routing_activation: Duration::from_secs(1),
                    retry_delay: Duration::from_millis(10),
                    connection: Duration::from_secs(1),
                    max_retry_attempts: 3,
                },
            },
            ecus: vec![0x1000, 0x1001],
            ecu_names: vec!["gw".to_owned(), "ecu_a".to_owned(), "ecu_b".to_owned()],
            connectivity_handler: handler,
            variant_detection,
            activity_reporter: no_activity(),
        }
    }

    /// Resets the connection of a gateway with the handler answering `report`,
    /// and returns the detection requests that went out.
    async fn requests_after_reset(report: GatewayConnectReport) -> Vec<Vec<String>> {
        let fake = FakeGateway::start().await;
        let handler = Arc::new(FixedReport {
            report,
            connected: std::sync::Mutex::new(Vec::new()),
            disconnected: std::sync::atomic::AtomicUsize::new(0),
        });
        let (detection_tx, mut detection_rx) = mpsc::channel(8);
        let gateway = setup(
            &fake,
            Arc::clone(&handler) as _,
            VariantDetectionSender::new(detection_tx),
        );
        let connection = Arc::new(
            establish_ecu_connection(&gateway.connection)
                .await
                .expect("connect to the fake gateway"),
        );
        let (reset_tx, reset_rx) = mpsc::channel::<ConnectionResetReason>(1);
        let task = spawn_connection_reset_task(gateway, reset_rx, connection);

        // The task reports the disconnect first thing for every reset, so the
        // second one shows that it finished the first, including its detection
        // request. A reset that arrives while the task is still draining is
        // discarded, hence the repeated sends.
        wait_until("the task to take a second reset", || async {
            let _ = reset_tx.try_send("test".to_owned());
            handler
                .disconnected
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        })
        .await;
        task.abort();
        let _ = task.await;

        let all_ecus = vec!["gw".to_owned(), "ecu_a".to_owned(), "ecu_b".to_owned()];
        let connected = handler.connected.lock().unwrap().clone();
        assert_ne!(connected, [] as [std::vec::Vec<std::string::String>; 0]);
        assert!(connected.iter().all(|names| *names == all_ecus));
        let mut requests = Vec::new();
        while let Ok(request) = detection_rx.try_recv() {
            requests.push(request.into_ecus());
        }
        requests
    }

    /// [[ test~doip-connection-reset-requests-detection-for-the-report, After a connection reset a variant detection is requested for exactly the ECUs the connect report lists, test ]]
    #[tokio::test]
    async fn reconnect_after_a_reset_requests_detection_for_the_report() {
        let requests = requests_after_reset(GatewayConnectReport {
            brought_online: vec!["ecu_a".to_owned(), "ecu_b".to_owned()],
            needs_detection: vec!["ecu_a".to_owned()],
        })
        .await;

        assert_ne!(requests, [] as [std::vec::Vec<std::string::String>; 0]);
        assert!(
            requests
                .iter()
                .all(|request| *request == vec!["ecu_a".to_owned()])
        );
    }

    #[tokio::test]
    async fn reconnect_after_a_reset_requests_nothing_if_no_ecu_needs_detection() {
        let requests = requests_after_reset(GatewayConnectReport {
            brought_online: vec!["ecu_a".to_owned()],
            needs_detection: Vec::new(),
        })
        .await;

        assert_eq!(requests, [] as [std::vec::Vec<std::string::String>; 0]);
    }

    #[tokio::test]
    async fn reconnect_retries_when_gateway_accepts_but_does_not_activate_routing() {
        let fake = FakeGateway::start().await;
        let handler = Arc::new(FixedReport {
            report: GatewayConnectReport {
                brought_online: vec!["ecu_a".to_owned()],
                needs_detection: vec!["ecu_a".to_owned()],
            },
            connected: std::sync::Mutex::new(Vec::new()),
            disconnected: std::sync::atomic::AtomicUsize::new(0),
        });
        let (detection_tx, mut detection_rx) = mpsc::channel(8);
        let mut gateway = setup(
            &fake,
            Arc::clone(&handler) as _,
            VariantDetectionSender::new(detection_tx),
        );
        gateway.connection.ecu_timeouts.routing_activation = Duration::from_millis(200);
        gateway.connection.ecu_timeouts.max_retry_attempts = 10;
        let connection = Arc::new(
            establish_ecu_connection(&gateway.connection)
                .await
                .expect("connect to the fake gateway"),
        );

        // Reconnects accept TCP but get no routing activation answer until released.
        fake.block_connects();
        let (reset_tx, reset_rx) = mpsc::channel::<ConnectionResetReason>(1);
        let task = spawn_connection_reset_task(gateway, reset_rx, connection);
        reset_tx.send("gateway reboot".to_owned()).await.unwrap();
        wait_until("a retry after routing activation timed out", || async {
            fake.connects() >= 3
        })
        .await;
        assert!(handler.connected.lock().unwrap().is_empty());

        // The next attempt can activate routing without another reset request.
        fake.release_connects();
        wait_until("the gateway to reconnect", || async {
            !handler.connected.lock().unwrap().is_empty()
        })
        .await;
        let request = tokio::time::timeout(Duration::from_secs(2), detection_rx.recv())
            .await
            .expect("variant detection should be requested")
            .expect("variant detection channel should remain open");
        assert_eq!(request.into_ecus(), vec!["ecu_a".to_owned()]);
        task.abort();
        let _ = task.await;
    }
}

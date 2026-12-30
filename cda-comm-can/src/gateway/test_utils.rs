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

use std::sync::Arc;

use cda_interfaces::{CanId, RouteStatus, TransportProbe};
use tokio::sync::{mpsc, oneshot};

use crate::{CanEcuAddressing, CanTopology, config::CanAddressingMode};

/// Longer than the 15 character interface name limit, so no backend can
/// resolve it and opening a socket fails immediately (no daemon connect).
pub(crate) const UNOPENABLE_INTERFACE: &str = "cda-test-does-not-exist0";

/// A topology with one ECU on [`UNOPENABLE_INTERFACE`]: `enable()` fails at
/// its socket check before any discovery or bus I/O.
pub(crate) fn unopenable_interface_topology() -> CanTopology {
    shared_topology(vec![(
        "ecu1",
        CanEcuAddressing::new(
            "ecu1".to_owned(),
            UNOPENABLE_INTERFACE.to_owned(),
            CanId::try_from(0x700).expect("valid test CAN ID"),
            CanId::try_from(0x708).expect("valid test CAN ID"),
            CanAddressingMode::Standard,
            cda_interfaces::CanFlowControl::default(),
        ),
    )])
}

pub(crate) fn shared_topology(connections: Vec<(&str, CanEcuAddressing)>) -> CanTopology {
    let connections = connections
        .into_iter()
        .map(|(name, addressing)| (name.to_lowercase(), Arc::new(addressing)))
        .collect();
    CanTopology::new(
        connections,
        cda_interfaces::HashMap::default(),
        cda_interfaces::HashMap::default(),
        cda_interfaces::CanId::try_from(0x7DF).expect("valid test CAN ID"),
    )
}

type ProbeReceiver = mpsc::UnboundedReceiver<(String, oneshot::Sender<bool>)>;

pub(super) struct ControlledProbe {
    started: mpsc::UnboundedSender<(String, oneshot::Sender<bool>)>,
}

impl ControlledProbe {
    /// Builds the shared ECU names and channels for controlled probe tests.
    pub(super) fn fixture() -> (Self, Vec<String>, ProbeReceiver) {
        let names = ["first", "second", "third"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let (started, receiver) = mpsc::unbounded_channel();
        (Self { started }, names, receiver)
    }
}

impl TransportProbe for ControlledProbe {
    fn route_status(&self, _ecu_name: &str) -> impl Future<Output = RouteStatus> {
        std::future::ready(RouteStatus::ProbeRequired)
    }

    async fn probe_ecu(&self, ecu_name: &str) -> bool {
        let (complete, response) = oneshot::channel();
        self.started
            .send((ecu_name.to_owned(), complete))
            .expect("record probe start");
        response.await.expect("complete probe")
    }
}

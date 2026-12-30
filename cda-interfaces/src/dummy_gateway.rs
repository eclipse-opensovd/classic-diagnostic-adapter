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

use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{RwLock, mpsc};

use crate::{
    DiagServiceError, EcuAddresses, FunctionalTransport, HashMap, NetworkTopology,
    PhysicalTransport, RouteStatus, ServicePayload, Shutdown, TransmissionParameters,
    TransportProbe,
    communication_control::{TransportControl, TransportState, error::CommControlError},
    uds::TransportResponse,
};

/// Transport-neutral stand-in for a gateway that is not part of the build.
///
/// It has no variants, so no value of it can exist: it only fills a gateway
/// type parameter whose slot stays empty.
#[derive(Clone, Debug)]
pub enum DummyGateway {}

impl PhysicalTransport for DummyGateway {
    async fn send(
        &self,
        _transmission_params: TransmissionParameters,
        _message: ServicePayload,
        _response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
        _expect_uds_reply: bool,
    ) -> Result<tokio::task::JoinHandle<()>, DiagServiceError> {
        match *self {}
    }

    async fn ecu_online<T: EcuAddresses>(
        &self,
        _ecu_name: &str,
        _ecu_db: &RwLock<T>,
    ) -> Result<(), DiagServiceError> {
        match *self {}
    }
}

impl FunctionalTransport for DummyGateway {
    async fn send_functional(
        &self,
        _transmission_params: TransmissionParameters,
        _message: ServicePayload,
        _expected_ecu_logical_addrs: HashMap<u16, String>,
        _timeout: Duration,
        _expect_positive_response: bool,
    ) -> Result<HashMap<String, Result<ServicePayload, DiagServiceError>>, DiagServiceError> {
        match *self {}
    }
}

impl NetworkTopology for DummyGateway {
    async fn get_gateway_network_address(&self, _logical_address: u16) -> Option<String> {
        match *self {}
    }
}

impl TransportProbe for DummyGateway {
    async fn route_status(&self, _ecu_name: &str) -> RouteStatus {
        match *self {}
    }

    async fn probe_ecu(&self, _ecu_name: &str) -> bool {
        match *self {}
    }
}

#[async_trait]
impl Shutdown for DummyGateway {
    async fn shutdown(&self) {
        match *self {}
    }
}

#[async_trait]
impl TransportControl for DummyGateway {
    async fn enable(&self) -> Result<(), CommControlError> {
        match *self {}
    }

    async fn disable(&self) -> Result<(), CommControlError> {
        match *self {}
    }

    async fn state(&self) -> TransportState {
        match *self {}
    }
}

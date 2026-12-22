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
/// It knows no ECUs: every route is [`RouteStatus::NotConfigured`], sends
/// report the ECU offline, and its lifecycle calls succeed without effect.
#[derive(Clone, Debug)]
pub struct DummyGateway;

impl PhysicalTransport for DummyGateway {
    fn send(
        &self,
        transmission_params: TransmissionParameters,
        _message: ServicePayload,
        _response_sender: mpsc::Sender<Result<Option<TransportResponse>, DiagServiceError>>,
        _expect_uds_reply: bool,
    ) -> impl Future<Output = Result<tokio::task::JoinHandle<()>, DiagServiceError>> + Send {
        std::future::ready(Err(DiagServiceError::EcuOffline(
            transmission_params.ecu_name,
        )))
    }

    fn ecu_online<T: EcuAddresses>(
        &self,
        ecu_name: &str,
        _ecu_db: &RwLock<T>,
    ) -> impl Future<Output = Result<(), DiagServiceError>> + Send {
        std::future::ready(Err(DiagServiceError::EcuOffline(ecu_name.to_owned())))
    }
}

impl FunctionalTransport for DummyGateway {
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
    > + Send {
        std::future::ready(Err(DiagServiceError::RequestNotSupported(
            "This transport does not support functional communication".to_owned(),
        )))
    }
}

impl NetworkTopology for DummyGateway {
    fn get_gateway_network_address(
        &self,
        _logical_address: u16,
    ) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }
}

impl TransportProbe for DummyGateway {
    fn route_status(&self, _ecu_name: &str) -> impl Future<Output = RouteStatus> + Send {
        std::future::ready(RouteStatus::NotConfigured)
    }

    fn probe_ecu(&self, _ecu_name: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }
}

#[async_trait]
impl Shutdown for DummyGateway {
    async fn shutdown(&self) {}
}

#[async_trait]
impl TransportControl for DummyGateway {
    async fn enable(&self) -> Result<(), CommControlError> {
        Ok(())
    }

    async fn disable(&self) -> Result<(), CommControlError> {
        Ok(())
    }

    async fn state(&self) -> TransportState {
        TransportState::Disabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> TransmissionParameters {
        TransmissionParameters {
            gateway_address: 0x0010,
            timeout_ack: Duration::from_millis(100),
            ecu_name: "ECU_A".to_owned(),
            repeat_request_count_transmission: 0,
            transport: None,
        }
    }

    fn payload() -> ServicePayload {
        ServicePayload {
            data: vec![0x3E, 0x00],
            source_address: 0x0E80,
            target_address: 0x0010,
            new_session: None,
            new_security: None,
        }
    }

    #[tokio::test]
    async fn knows_no_route_and_no_address() {
        assert_eq!(
            DummyGateway.route_status("ECU_A").await,
            RouteStatus::NotConfigured
        );
        assert!(!DummyGateway.probe_ecu("ECU_A").await);
        assert_eq!(DummyGateway.get_gateway_network_address(0x0010).await, None);
        assert_eq!(DummyGateway.get_ecu_network_address("ECU_A").await, None);
    }

    #[tokio::test]
    async fn physical_send_reports_the_ecu_offline() {
        let (response_sender, _response_receiver) = mpsc::channel(1);

        let result = DummyGateway
            .send(params(), payload(), response_sender, true)
            .await;

        assert!(matches!(
            result,
            Err(DiagServiceError::EcuOffline(ecu)) if ecu == "ECU_A"
        ));
    }

    #[tokio::test]
    async fn functional_send_is_not_supported() {
        let result = DummyGateway
            .send_functional(
                params(),
                payload(),
                HashMap::default(),
                Duration::from_millis(100),
                true,
            )
            .await;

        assert!(matches!(
            result,
            Err(DiagServiceError::RequestNotSupported(_))
        ));
    }

    #[tokio::test]
    async fn lifecycle_calls_succeed_and_it_stays_disabled() {
        assert_eq!(DummyGateway.enable().await, Ok(()));
        assert_eq!(DummyGateway.disable().await, Ok(()));
        DummyGateway.shutdown().await;
        assert_eq!(DummyGateway.state().await, TransportState::Disabled);
    }
}

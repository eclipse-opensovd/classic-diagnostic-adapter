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
use cda_interfaces::{
    DiagComm, DiagServiceError, DynamicPlugin, EcuGateway, EcuManager, ResetOutcome,
    SecurityAccess, SendKeyParameterInfo, UdsSecurity,
    communication_control::CommunicationGuard,
    diagservices::{DiagServiceResponse, DiagServiceResponseType, UdsPayloadData},
};

use crate::{UdsManager, VariantReadyEcu, types::ResetType};

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    #[allow(
        clippy::too_many_arguments,
        reason = "Mirrors the trait method's parameters, with the resolved ECU handle and the \
                  caller's communication guard in place of the ECU name"
    )]
    async fn set_ecu_security_access_resolved(
        &self,
        // Not used here beyond forwarding: holding the borrow for the whole
        // call keeps the caller's `CommunicationGuard` alive, so communication
        // cannot be disabled mid-request.
        communication: &CommunicationGuard,
        ecu: &VariantReadyEcu<'_, T>,
        level: &str,
        authentication_data: Option<UdsPayloadData>,
        request_seed_data: Option<UdsPayloadData>,
        security_plugin: &DynamicPlugin,
        expiration: Option<Duration>,
    ) -> Result<
        (
            SecurityAccess,
            <T as cda_interfaces::PayloadDecoder>::Response,
        ),
        DiagServiceError,
    > {
        let security_access = ecu
            .read()
            .await
            .lookup_security_access_change(level, authentication_data.is_some())
            .await?;
        match &security_access {
            SecurityAccess::RequestSeed(dc) => Ok((
                security_access.clone(),
                self.send_service(
                    communication,
                    ecu,
                    dc.clone(),
                    security_plugin,
                    request_seed_data,
                    false,
                )
                .await?,
            )),
            SecurityAccess::SendKey(dc) => {
                let result = self
                    .send_service(
                        communication,
                        ecu,
                        dc.clone(),
                        security_plugin,
                        authentication_data,
                        true,
                    )
                    .await?;
                match result.response_type() {
                    DiagServiceResponseType::Positive => {
                        self.start_reset_task(ecu.name(), expiration, ResetType::SecurityAccess)
                            .await;

                        Ok((security_access, result))
                    }
                    DiagServiceResponseType::Negative => Ok((security_access, result)),
                }
            }
        }
    }
}

#[async_trait]
impl<S: EcuGateway, T: EcuManager> UdsSecurity for UdsManager<S, T> {
    async fn reset_ecu_security_access(
        &self,
        ecu_name: &str,
    ) -> Result<ResetOutcome, DiagServiceError> {
        // Cancel any existing security access reset task to prevent double resetting
        self.cancel_reset(ecu_name, ResetType::SecurityAccess).await;

        // One snapshot for the check and the send. An ECU already at its default
        // security access needs no send, so neither communication nor a
        // concluded variant detection is required for it.
        let data = self.ecu_data.read().await;
        let ecu_read = Self::db_lookup(&data, ecu_name)?.read().await;
        let default_security_access = ecu_read.default_security_access()?;
        let current_security_access = ecu_read.security_access().await?;
        // The reset send below re-locks this ECU; a queued writer would deadlock it.
        drop(ecu_read);

        if current_security_access == default_security_access {
            tracing::debug!("Already at default security access, nothing to do");
            return Ok(ResetOutcome::Completed);
        }

        // Checked directly rather than through the send path, which would
        // request an activation: a reset must not switch communication on.
        let Ok(communication_guard) = self.communication_access.acquire() else {
            drop(data);
            self.defer_reset(ecu_name, ResetType::SecurityAccess).await;
            return Ok(ResetOutcome::Deferred);
        };
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;

        // A reset is housekeeping and must never be blocked by service validation or the
        // pre-send authorization.
        let void_plugin: DynamicPlugin = Box::new(());
        let (_, response) = self
            .set_ecu_security_access_resolved(
                &communication_guard,
                &ecu,
                &default_security_access,
                None,
                None,
                &void_plugin,
                None,
            )
            .await?;

        match response.response_type() {
            DiagServiceResponseType::Positive => {
                tracing::debug!(
                    ecu_name = %ecu_name,
                    security_access = %default_security_access,
                    "ECU security access reset to default"
                );
                Ok(ResetOutcome::Completed)
            }
            DiagServiceResponseType::Negative => Err(DiagServiceError::UnexpectedResponse(Some(
                "Security access reset negative response".to_owned(),
            ))),
        }
    }

    async fn set_ecu_security_access(
        &self,
        ecu_name: &str,
        level: &str,
        authentication_data: Option<UdsPayloadData>,
        request_seed_data: Option<UdsPayloadData>,
        security_plugin: &DynamicPlugin,
        expiration: Option<Duration>,
    ) -> Result<(SecurityAccess, Self::Response), DiagServiceError> {
        let communication_guard = self.acquire_communication_guard()?;
        let data = self.ecu_data.read().await;
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        self.set_ecu_security_access_resolved(
            &communication_guard,
            &ecu,
            level,
            authentication_data,
            request_seed_data,
            security_plugin,
            expiration,
        )
        .await
    }

    async fn get_send_key_parameter_info(
        &self,
        ecu_name: &str,
        level: &str,
    ) -> Result<SendKeyParameterInfo, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let ecu_diag_service = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        let security_access = ecu_diag_service
            .read()
            .await
            .lookup_security_access_change(level, true)
            .await?;
        let SecurityAccess::SendKey(diag_service) = security_access else {
            unreachable!("has_key is true for SendKey request size lookup")
        };
        ecu_diag_service
            .read()
            .await
            .get_send_key_parameter_info(&diag_service)
            .await
    }

    async fn get_request_seed_response_data_size(
        &self,
        ecu_name: &str,
        diag_service: &DiagComm,
    ) -> Result<Option<usize>, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let ecu_diag_service = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        ecu_diag_service
            .read()
            .await
            .get_request_seed_response_data_size(diag_service)
            .await
    }
}

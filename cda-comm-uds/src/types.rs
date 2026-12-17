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

use cda_interfaces::{
    HashMap, TesterPresentType, TransmissionParameters,
    communication_control::CommunicationGuard,
    datatypes::{DataTransferMetaData, RetryPolicy},
};
use strum::Display;
use tokio::{sync::watch, task::JoinHandle};

pub(crate) type EcuIdentifier = String;

#[derive(Copy, Clone, Display)]
pub(crate) enum ResetType {
    Session,
    SecurityAccess,
    Authentication,
}

/// State of a session, security-access or authentication reset entry, keyed by ECU.
pub(crate) enum ResetTask {
    /// A task that resets the ECU once its delay has passed: a timed reset
    /// after a session or security-access change with an expiration, or a
    /// deferred reset handed over from `on_enabled`.
    Scheduled(JoinHandle<()>),
    /// The reset was due while communication was not enabled. Nothing was
    /// sent; `on_enabled` turns this into a [`Self::Scheduled`] task.
    Deferred,
}

impl ResetTask {
    /// Returns the handle if this entry is [`Self::Scheduled`].
    pub(crate) fn into_scheduled(self) -> Option<JoinHandle<()>> {
        match self {
            Self::Scheduled(handle) => Some(handle),
            Self::Deferred => None,
        }
    }
}

pub(crate) struct UdsParameters {
    pub(crate) timeout_default: Duration,
    pub(crate) request_permit_timeout: Duration,
    pub(crate) rc_21_retry_policy: RetryPolicy,
    pub(crate) rc_21_completion_timeout: Duration,
    pub(crate) rc_21_repeat_request_time: Duration,
    pub(crate) rc_78_retry_policy: RetryPolicy,
    pub(crate) rc_78_completion_timeout: Duration,
    pub(crate) rc_78_timeout: Duration,
    pub(crate) rc_94_completion_timeout: Duration,
    pub(crate) rc_94_retry_policy: RetryPolicy,
    pub(crate) rc_94_repeat_request_time: Duration,
    /// `CP_RepeatReqCountApp`: number of times the application layer repeats
    /// the last request after a transmission failure, a raw receive error, or
    /// a plain timeout with no response at all (ISO 14229-2:2021, Table 9 -
    /// "Client error handling"). Independent of NRC 0x21/0x78/0x94 busy-repeat
    /// handling (`rc_21/78/94_*` above), which already have their own,
    /// time-bounded retry semantics.
    pub(crate) repeat_req_count_app: u32,
}

pub(crate) struct EcuDataTransfer {
    pub(crate) meta_data: DataTransferMetaData,
    /// Subject of the client that started the transfer.
    pub(crate) owner: String,
    pub(crate) status_receiver: watch::Receiver<bool>,
    pub(crate) task: JoinHandle<()>,
    pub(crate) _communication_guard: CommunicationGuard,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TesterPresentTaskId {
    pub(crate) type_: TesterPresentType,
    pub(crate) ecu: EcuIdentifier,
}

pub(crate) struct PerGatewayInfo {
    pub(crate) uds_params: UdsParameters,
    pub(crate) transmission_params: TransmissionParameters,
    pub(crate) source_address: u16,
    pub(crate) functional_address: u16,
    pub(crate) ecus: HashMap<u16, String>,
    pub(crate) request_lock_keys: Vec<String>,
}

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

//! CAN functional addressing (#417).
//!
//! A functional request is sent once, as an ISO-TP single frame, on the
//! functional broadcast CAN ID (`CP_CanFuncReqId`, default `0x7DF`). Every
//! ECU answers physically on its own response ID, and a long answer is
//! segmented - the tester must then send the flow control frame on that
//! ECU's physical request ID. So before the request goes out, one listening
//! ISO-TP socket per expected ECU is opened on its (response, request) ID
//! pair; each socket receives (and flow-controls) only its own ECU's answer.

use std::{sync::Arc, time::Duration};

use cda_interfaces::{
    DiagServiceError, HashMap, ServicePayload, util::uds_response_matches_request_sid,
};

use super::{
    CanDiagGateway, CanEcuAddressing, DiscoveredAs,
    connection::{CanEcuConnection, CanExchange},
    deadline_in,
    error::CanError,
    keepalive,
};
use crate::config::CanAddressingMode;

/// Largest request that fits a classic-CAN ISO-TP single frame with normal
/// addressing. Functional requests must not be segmented (ISO 15765-2): with
/// several receivers there is no single peer to send the flow control.
const MAX_FUNCTIONAL_PAYLOAD: usize = 7;

/// Window to collect negative responses when the request suppresses the
/// positive one (same value as the `DoIP` gateway).
const SUPPRESS_POSITIVE_RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Result map returned by a functional send, keyed by ECU name.
type FunctionalResults = HashMap<String, Result<ServicePayload, DiagServiceError>>;

impl CanDiagGateway {
    /// Sends `message` once on the functional CAN ID and collects the
    /// physical responses of all `expected_ecus` concurrently.
    ///
    /// Only the ECU names in `expected_ecus` are used; the logical-address
    /// keys are echoed back as the response source address.
    pub(super) async fn send_functional_can(
        &self,
        message: ServicePayload,
        expected_ecus: HashMap<u16, String>,
        timeout: Duration,
        expect_positive_response: bool,
    ) -> Result<FunctionalResults, DiagServiceError> {
        let mut results = FunctionalResults::default();
        if expected_ecus.is_empty() {
            return Ok(results);
        }
        validate_functional_payload(&message.data)?;

        // Resolve the addressing of every expected ECU and the functional ID
        // under one topology guard, then release it before any bus I/O (see
        // `CanDiagGateway::topology`).
        let (functional_id, targets) = {
            let topology = self.topology.read().await;
            let targets: Vec<(u16, String, Option<Arc<CanEcuAddressing>>)> = expected_ecus
                .into_iter()
                .map(|(logical_addr, ecu_name)| {
                    let addressing = topology.connection(&ecu_name.to_lowercase());
                    (logical_addr, ecu_name, addressing)
                })
                .collect();
            (topology.functional_id(), targets)
        };

        // 1. Listen first: open one ISO-TP socket per ECU before anything is
        //    sent, so no fast answer is missed.
        let mut listeners: Vec<(String, u16, CanExchange)> = Vec::new();
        for (logical_addr, ecu_name, addressing) in targets {
            let key = ecu_name.to_lowercase();
            let Some(addressing) = addressing else {
                results.insert(
                    ecu_name.clone(),
                    Err(DiagServiceError::EcuOffline(ecu_name)),
                );
                continue;
            };
            // The functional frame goes out on the broadcast socket with normal
            // addressing; an ECU with extended addressing would get it without
            // its address-extension byte.
            if let CanAddressingMode::Extended(_) = addressing.addressing_mode {
                results.insert(
                    ecu_name.clone(),
                    Err(DiagServiceError::RequestNotSupported(format!(
                        "Functional requests over CAN support normal addressing only, ECU \
                         {ecu_name} uses extended addressing"
                    ))),
                );
                continue;
            }
            let conn = CanEcuConnection::new(addressing);
            if !self
                .is_ecu_discovered_by_name(&key, DiscoveredAs::from(&conn))
                .await
            {
                results.insert(
                    ecu_name.clone(),
                    Err(DiagServiceError::EcuOffline(ecu_name)),
                );
                continue;
            }
            match conn.open_listener() {
                Ok(exchange) => listeners.push((ecu_name, logical_addr, exchange)),
                Err(e) => {
                    results.insert(ecu_name, Err(DiagServiceError::NoResponse(e.to_string())));
                }
            }
        }
        if listeners.is_empty() {
            return Ok(results);
        }

        // 2. Send the request once on the functional broadcast ID, on the same
        //    socket kind as the keep-alive broadcast.
        let socket = keepalive::open_broadcast_socket(&self.interface, functional_id)
            .map_err(|e| DiagServiceError::SendFailed(e.to_string()))?;
        tracing::debug!(
            functional_id = %functional_id,
            data = %hex::encode(&message.data),
            expected_ecus = listeners.len(),
            "Sending CAN functional request"
        );
        socket.write_packet(&message.data).await.map_err(|e| {
            DiagServiceError::SendFailed(format!(
                "Failed to send functional request on {functional_id}: {e}"
            ))
        })?;

        // 3. Collect all answers in parallel.
        let window = response_window(timeout, expect_positive_response);
        let sent_sid = message.data.first().copied().unwrap_or_default();
        let tester_address = message.source_address;
        let waits = listeners
            .into_iter()
            .map(|(ecu_name, logical_addr, exchange)| async move {
                let response = wait_for_functional_response(
                    &exchange,
                    sent_sid,
                    window,
                    logical_addr,
                    tester_address,
                )
                .await;
                (ecu_name, response)
            });
        for (ecu_name, response) in futures::future::join_all(waits).await {
            record_response(&mut results, ecu_name, response, expect_positive_response);
        }
        Ok(results)
    }
}

/// Checks that `data` fits one classic-CAN ISO-TP single frame.
fn validate_functional_payload(data: &[u8]) -> Result<(), DiagServiceError> {
    if data.is_empty() || data.len() > MAX_FUNCTIONAL_PAYLOAD {
        return Err(DiagServiceError::BadPayload(format!(
            "CAN functional request must be 1..={MAX_FUNCTIONAL_PAYLOAD} bytes (single frame), \
             got {} bytes",
            data.len()
        )));
    }
    Ok(())
}

/// How long to wait for the first answer: the full `timeout` when a positive
/// answer is expected, otherwise only the window for negative answers.
fn response_window(timeout: Duration, expect_positive_response: bool) -> Duration {
    if expect_positive_response {
        timeout
    } else {
        SUPPRESS_POSITIVE_RESPONSE_TIMEOUT
    }
}

/// What to do with one frame read for a functional request.
#[derive(Debug, PartialEq, Eq)]
enum FrameAction {
    /// The frame belongs to another request on the shared bus (e.g. a late
    /// `7F 3E 12` for the keep-alive): drop it and keep waiting.
    Foreign,
    /// The final answer of the ECU to our request.
    Answer,
}

/// Classifies `data` read on an ECU's exchange for the request `sent_sid`.
fn classify_frame(data: &[u8], sent_sid: u8) -> FrameAction {
    if uds_response_matches_request_sid(sent_sid, data) {
        FrameAction::Answer
    } else {
        FrameAction::Foreign
    }
}

/// Stores the outcome of one ECU. Silence is only an error when a positive
/// answer was expected.
fn record_response(
    results: &mut FunctionalResults,
    ecu_name: String,
    response: Result<Option<ServicePayload>, DiagServiceError>,
    expect_positive_response: bool,
) {
    match response {
        Ok(Some(payload)) => {
            results.insert(ecu_name, Ok(payload));
        }
        Ok(None) if expect_positive_response => {
            results.insert(ecu_name, Err(DiagServiceError::Timeout));
        }
        Ok(None) => {}
        Err(e) => {
            results.insert(ecu_name, Err(e));
        }
    }
}

/// Where the answers of one ECU come from: its ISO-TP exchange in operation,
/// a fake in the tests.
trait ResponseSource {
    /// Reads the next frame, or `CanError::Timeout` after `timeout`.
    fn read_response(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send;
}

impl ResponseSource for CanExchange {
    fn read_response(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send {
        CanExchange::read_response(self, timeout)
    }
}

/// Reads one ECU's answer to a functional request.
///
/// Frames that do not answer `sent_sid` are dropped (shared bus). The first
/// frame that answers it is returned as it is, negative responses included.
/// `Ok(None)` means the ECU stayed silent within `window`.
async fn wait_for_functional_response(
    source: &impl ResponseSource,
    sent_sid: u8,
    window: Duration,
    ecu_address: u16,
    tester_address: u16,
) -> Result<Option<ServicePayload>, DiagServiceError> {
    let deadline = deadline_in(window);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match source.read_response(remaining).await {
            Ok(data) => match classify_frame(&data, sent_sid) {
                FrameAction::Foreign => {
                    tracing::debug!(
                        data = %hex::encode(&data),
                        "Dropping frame not answering the functional request"
                    );
                }
                FrameAction::Answer => {
                    return Ok(Some(ServicePayload {
                        data,
                        source_address: ecu_address,
                        target_address: tester_address,
                        new_session: None,
                        new_security: None,
                    }));
                }
            },
            Err(CanError::Timeout) => return Ok(None),
            Err(e) => return Err(DiagServiceError::NoResponse(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use cda_interfaces::CanId;

    use super::*;
    use crate::{
        config::CanAddressingMode,
        gateway::{CanEcuAddressing, CanTopology},
    };

    const ECU: u16 = 0x1001;
    const TESTER: u16 = 0x0E80;

    /// Answers queued frames in order, then times out; records the timeout
    /// of every read.
    #[derive(Default)]
    struct FakeSource {
        frames: Mutex<VecDeque<Result<Vec<u8>, CanError>>>,
        timeouts: Mutex<Vec<Duration>>,
    }

    impl FakeSource {
        fn with(frames: Vec<Result<Vec<u8>, CanError>>) -> Self {
            Self {
                frames: Mutex::new(frames.into()),
                timeouts: Mutex::default(),
            }
        }
    }

    impl ResponseSource for FakeSource {
        fn read_response(
            &self,
            timeout: Duration,
        ) -> impl Future<Output = Result<Vec<u8>, CanError>> + Send {
            self.timeouts.lock().expect("lock").push(timeout);
            let next = self
                .frames
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or(Err(CanError::Timeout));
            std::future::ready(next)
        }
    }

    async fn wait(
        source: &FakeSource,
        window: Duration,
    ) -> Result<Option<ServicePayload>, DiagServiceError> {
        wait_for_functional_response(source, 0x10, window, ECU, TESTER).await
    }

    fn payload(data: &[u8]) -> ServicePayload {
        ServicePayload {
            data: data.to_vec(),
            source_address: TESTER,
            target_address: 0x7DF,
            new_session: None,
            new_security: None,
        }
    }

    fn expected(ecus: &[(u16, &str)]) -> HashMap<u16, String> {
        ecus.iter().map(|(a, n)| (*a, (*n).to_owned())).collect()
    }

    fn gateway(ecus: &[(&str, u16, u32, u32)], discovered: Vec<&str>) -> CanDiagGateway {
        gateway_with_mode(ecus, discovered, CanAddressingMode::Standard)
    }

    fn gateway_with_mode(
        ecus: &[(&str, u16, u32, u32)],
        discovered: Vec<&str>,
        mode: CanAddressingMode,
    ) -> CanDiagGateway {
        let mut connections = HashMap::default();
        let mut to_ecu = HashMap::default();
        let mut of_ecu = HashMap::default();
        for (name, logical, request, response) in ecus {
            let addressing = CanEcuAddressing::new(
                (*name).to_owned(),
                "test0".to_owned(),
                CanId::try_from(*request).expect("valid CAN id"),
                CanId::try_from(*response).expect("valid CAN id"),
                mode,
            );
            let key = name.to_lowercase();
            to_ecu.insert(*logical, key.clone());
            of_ecu.insert(key.clone(), *logical);
            connections.insert(key, Arc::new(addressing));
        }
        let topology = CanTopology::new(
            connections,
            to_ecu,
            of_ecu,
            CanId::try_from(0x7DF).expect("valid CAN id"),
        );
        CanDiagGateway::test_instance(
            topology,
            discovered,
            Arc::new(cda_interfaces::util::test_utils::RecordingConnectivityHandler::default()),
        )
    }

    /// [[ test~can-functional-payload-single-frame, Functional request fits one CAN frame, test ]]
    #[test]
    fn payload_must_fit_one_single_frame() {
        assert!(validate_functional_payload(&[0x10, 0x03]).is_ok());
        assert!(validate_functional_payload(&[0x3E; MAX_FUNCTIONAL_PAYLOAD]).is_ok());
        for bad in [&[][..], &[0x22; MAX_FUNCTIONAL_PAYLOAD + 1][..]] {
            assert!(matches!(
                validate_functional_payload(bad),
                Err(DiagServiceError::BadPayload(_))
            ));
        }
    }

    /// [[ test~can-functional-response-window, Window for suppressed positive answers, test ]]
    #[test]
    fn suppressed_positive_answer_uses_the_short_window() {
        let timeout = Duration::from_secs(5);
        assert_eq!(response_window(timeout, true), timeout);
        assert_eq!(
            response_window(timeout, false),
            SUPPRESS_POSITIVE_RESPONSE_TIMEOUT
        );
    }

    /// [[ test~can-functional-frame-classification, Frames of other requests and answers, test ]]
    #[test]
    fn frames_are_classified_by_service() {
        // Positive and negative responses to the sent service are the answer,
        // response pending (0x78), busy (0x21) and not available (0x94) included.
        for answer in [
            &[0x50, 0x03][..],
            &[0x7F, 0x10, 0x22],
            &[0x7F, 0x10, 0x78],
            &[0x7F, 0x10, 0x21],
            &[0x7F, 0x10, 0x94],
        ] {
            assert_eq!(classify_frame(answer, 0x10), FrameAction::Answer);
        }
        // Late keep-alive NRC, a pending NRC of another service and a response to
        // another service on the shared bus.
        for foreign in [&[0x7F, 0x3E, 0x12][..], &[0x7F, 0x22, 0x78], &[0x62, 0xF1]] {
            assert_eq!(classify_frame(foreign, 0x10), FrameAction::Foreign);
        }
    }

    /// [[ test~can-functional-collect-answer, Answer of an ECU after foreign frames, test ]]
    #[tokio::test]
    async fn answer_is_returned_after_foreign_frames() {
        let source = FakeSource::with(vec![Ok(vec![0x7F, 0x3E, 0x12]), Ok(vec![0x50, 0x03])]);
        let answer = wait(&source, Duration::from_secs(1))
            .await
            .expect("no error")
            .expect("an answer");
        assert_eq!(answer.data, vec![0x50, 0x03]);
        assert_eq!(answer.source_address, ECU);
        assert_eq!(answer.target_address, TESTER);
    }

    /// [[ test~can-functional-nrc-returned-as-is, Negative responses are returned as they are, test ]]
    #[tokio::test]
    async fn negative_responses_are_returned_as_they_are() {
        for nrc in [0x78, 0x21, 0x94] {
            let source = FakeSource::with(vec![Ok(vec![0x7F, 0x10, nrc]), Ok(vec![0x50, 0x03])]);
            let answer = wait(&source, Duration::from_millis(500))
                .await
                .expect("no error");
            assert_eq!(answer.map(|a| a.data), Some(vec![0x7F, 0x10, nrc]));
            // Only one read: the CDA does not wait for the final response.
            assert_eq!(source.timeouts.lock().expect("lock").len(), 1);
        }
    }

    /// [[ test~can-functional-silence, Silent ECU and read errors, test ]]
    #[tokio::test]
    async fn silence_and_read_errors() {
        let silent = FakeSource::default();
        assert!(matches!(
            wait(&silent, Duration::from_millis(10)).await,
            Ok(None)
        ));
        let broken = FakeSource::with(vec![Err(CanError::ReceiveFailed("bus off".to_owned()))]);
        assert!(matches!(
            wait(&broken, Duration::from_millis(10)).await,
            Err(DiagServiceError::NoResponse(_))
        ));
    }

    /// [[ test~can-functional-record-results, Results per ECU and suppressed answers, test ]]
    #[test]
    fn silence_is_an_error_only_when_a_positive_answer_is_expected() {
        let mut results = FunctionalResults::default();
        record_response(&mut results, "a".to_owned(), Ok(None), true);
        record_response(&mut results, "b".to_owned(), Ok(None), false);
        record_response(
            &mut results,
            "c".to_owned(),
            Ok(Some(payload(&[0x50]))),
            false,
        );
        record_response(
            &mut results,
            "d".to_owned(),
            Err(DiagServiceError::NoResponse("x".to_owned())),
            false,
        );
        assert!(matches!(
            results.get("a"),
            Some(Err(DiagServiceError::Timeout))
        ));
        assert!(!results.contains_key("b"));
        assert!(matches!(results.get("c"), Some(Ok(_))));
        assert!(matches!(
            results.get("d"),
            Some(Err(DiagServiceError::NoResponse(_)))
        ));
    }

    /// [[ test~can-functional-no-expected-ecus, No expected ECUs, test ]]
    #[tokio::test]
    async fn no_expected_ecus_sends_nothing() {
        let gw = gateway(&[], vec![]);
        let results = gw
            .send_functional_can(
                payload(&[0x3E, 0x80]),
                HashMap::default(),
                Duration::ZERO,
                false,
            )
            .await
            .expect("no error");
        assert!(results.is_empty());
    }

    /// [[ test~can-functional-rejects-long-payload, Too long functional request, test ]]
    #[tokio::test]
    async fn too_long_request_is_rejected_before_sending() {
        let gw = gateway(&[("ECU1", 0x1001, 0x700, 0x708)], vec!["ECU1"]);
        let result = gw
            .send_functional_can(
                payload(&[0x2E; MAX_FUNCTIONAL_PAYLOAD + 1]),
                expected(&[(0x1001, "ECU1")]),
                Duration::from_millis(10),
                true,
            )
            .await;
        assert!(matches!(result, Err(DiagServiceError::BadPayload(_))));
    }

    /// [[ test~can-functional-offline-ecus, Unknown and undiscovered ECUs are offline, test ]]
    #[tokio::test]
    async fn unknown_and_undiscovered_ecus_are_offline() {
        // ECU2 is known but not discovered; ECU9 has no CAN addressing. Neither
        // gets a socket, so the missing interface "test0" is never touched.
        let gw = gateway(&[("ECU2", 0x1002, 0x710, 0x718)], vec![]);
        let results = gw
            .send_functional_can(
                payload(&[0x10, 0x03]),
                expected(&[(0x1002, "ECU2"), (0x1009, "ECU9")]),
                Duration::from_millis(10),
                true,
            )
            .await
            .expect("no error");
        assert!(matches!(
            results.get("ECU2"),
            Some(Err(DiagServiceError::EcuOffline(_)))
        ));
        assert!(matches!(
            results.get("ECU9"),
            Some(Err(DiagServiceError::EcuOffline(_)))
        ));
    }

    /// [[ test~can-functional-rejects-extended-addressing, ECUs with extended addressing are rejected, test ]]
    #[tokio::test]
    async fn extended_addressing_ecus_are_rejected() {
        // Known and discovered, but with extended addressing: rejected before any
        // socket is opened, so the missing interface "test0" is never touched.
        let gw = gateway_with_mode(
            &[("ECU3", 0x1003, 0x720, 0x728)],
            vec!["ECU3"],
            CanAddressingMode::Extended(0x33),
        );
        let results = gw
            .send_functional_can(
                payload(&[0x10, 0x03]),
                expected(&[(0x1003, "ECU3")]),
                Duration::from_millis(10),
                true,
            )
            .await
            .expect("no error");
        assert!(matches!(
            results.get("ECU3"),
            Some(Err(DiagServiceError::RequestNotSupported(_)))
        ));
    }
}

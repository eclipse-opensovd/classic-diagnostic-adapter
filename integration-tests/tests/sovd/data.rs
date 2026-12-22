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

use http::{HeaderValue, Method, StatusCode, header};

use crate::{
    sovd::{COMPONENTS_FLXC1000_DATA, COMPONENTS_FLXC1000_DATA_VINDATAIDENTIFIER},
    util::{
        ecusim,
        http::{
            extract_field_from_json, response_to_json, send_authenticated_cda_request,
            send_cda_request,
        },
        locks::{self, create_lock, lock_operation},
        test_env::TestEnv,
    },
};

/// Tests that CDA correctly rejects ECU responses where the DID (Data Identifier)
/// in the positive response does not match the DID that was requested.
///
/// According to ISO 14229-1, a `ReadDataByIdentifier` positive response must echo
/// the same DID bytes as the request. If the ECU responds with a different DID,
/// the response is invalid and CDA should treat it as if no valid response was
/// received (timeout -> HTTP 504 Gateway Timeout).
///
/// This test verifies that the CDA correctly ignores an invalid DID and returns
/// HTTP 504 if no further correct message is received within the timeout period.
#[tokio::test]
async fn test_wrong_did_in_response_returns_504() {
    let test_env = TestEnv::builder().await.unwrap();

    // Install a raw response override on FLXC1000:
    // When the ECU receives ReadDataByIdentifier for DID 0xF190 (VIN),
    // respond with correct SID (0x62) but WRONG DID (0xF200) + fake data.
    //
    // Normal request:  22 F1 90  (ReadDataByIdentifier, DID=0xF190)
    // Normal response: 62 F1 90 <VIN data>
    // Override response: 62 F2 00 41 42 43 (correct SID, wrong DID 0xF200, fake data "ABC")
    ecusim::set_interceptor(
        &test_env.ecu_sim,
        "FLXC1000",
        "did_mismatch",
        "22f190",
        "62f20041424344",
    )
    .await
    .expect("Failed to install interceptor");

    // Attempt to read the VIN data from FLXC1000.
    // CDA should detect the DID mismatch and return 504 Gateway Timeout.
    let result = send_authenticated_cda_request(
        &test_env,
        COMPONENTS_FLXC1000_DATA_VINDATAIDENTIFIER,
        StatusCode::GATEWAY_TIMEOUT,
        Method::GET,
        None,
        None,
    )
    .await;

    assert!(
        result.is_ok(),
        "Expected 504 Gateway Timeout when ECU responds with wrong DID, got: {result:?}"
    );

    ecusim::clear_interceptor(&test_env.ecu_sim, "FLXC1000", "did_mismatch")
        .await
        .expect("Failed to remove interceptor");
}

/// Tests that CDA returns an error response when an ECU replies with a positive
/// `ReadDataByIdentifier` response that is too short to contain the expected data.
///
/// According to ISO 14229-1, a `ReadDataByIdentifier` positive response (`0x62`) must
/// include the DID echo bytes followed by the actual data record. If the ECU sends only
/// the SID and DID bytes (3 bytes total) without any data payload, CDA must return an
/// error indicating the payload was too short.
///
/// This test verifies that CDA correctly detects the truncated response and returns
/// HTTP 400 Bad Request.
#[tokio::test]
async fn test_short_ecu_response_returns_error() {
    let test_env = TestEnv::builder().await.unwrap();

    // Install a raw response override on FLXC1000:
    // When the ECU receives ReadDataByIdentifier for DID 0xF200 (FluxCapacitorPowerConsumption),
    // respond with correct SID+DID bytes only, no data payload.
    //
    // Normal request:  22 F2 00  (ReadDataByIdentifier, DID=0xF200)
    // Normal response: 62 F2 00 <4 data bytes>  (INT32 power consumption value)
    // Override response: 62 F2 00  (correct SID+DID, but missing the 4 data bytes)
    ecusim::set_interceptor(
        &test_env.ecu_sim,
        "FLXC1000",
        "truncated_response",
        "22f200",
        "62f200",
    )
    .await
    .expect("Failed to install interceptor");

    // Attempt to read the FluxCapacitorPowerConsumption data from FLXC1000.
    // CDA should detect the truncated payload and return an error, not 204 No Content.
    let result = send_authenticated_cda_request(
        &test_env,
        &format!("{COMPONENTS_FLXC1000_DATA}/fluxcapacitorpowerconsumption"),
        StatusCode::BAD_REQUEST,
        Method::GET,
        None,
        None,
    )
    .await;

    assert!(
        result.is_ok(),
        "Expected 400 Bad Request when ECU responds with truncated payload, got: {result:?}"
    );

    let mut raw_headers = test_env.auth_header().await.unwrap();
    raw_headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/octet-stream"),
    );
    let raw_result = send_cda_request(
        &test_env.config,
        &format!("{COMPONENTS_FLXC1000_DATA}/fluxcapacitorpowerconsumption"),
        StatusCode::BAD_REQUEST,
        Method::GET,
        None,
        Some(&raw_headers),
        None,
    )
    .await;

    assert!(
        raw_result.is_ok(),
        "Expected 400 Bad Request for truncated octet-stream response, got: {raw_result:?}"
    );

    ecusim::clear_interceptor(&test_env.ecu_sim, "FLXC1000", "truncated_response")
        .await
        .expect("Failed to remove interceptor");
}

/// A positive Write DID response contains only the positive SID and the echoed DID.
/// Those bytes confirm the UDS operation but are not application data for the client,
/// so the raw-response path should still return `204 No Content`.
#[tokio::test]
async fn test_write_did_positive_echo_returns_204_without_accept_header() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_lock = create_lock(
        Duration::from_secs(60),
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::OK,
        Method::GET,
    )
    .await;

    ecusim::set_interceptor(
        &test_env.ecu_sim,
        "FLXC1000",
        "write_did_positive_echo",
        "2ef190[]",
        "6ef190",
    )
    .await
    .expect("Failed to install Write DID response interceptor");

    let mut headers = test_env.auth_header().await.unwrap();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let result = send_cda_request(
        &test_env.config,
        COMPONENTS_FLXC1000_DATA_VINDATAIDENTIFIER,
        StatusCode::NO_CONTENT,
        Method::PUT,
        Some("TESTVIN1234567890"),
        Some(&headers),
        None,
    )
    .await;

    assert!(
        result.is_ok(),
        "Expected 204 No Content for a positive Write DID echo, got: {result:?}"
    );

    ecusim::clear_interceptor(&test_env.ecu_sim, "FLXC1000", "write_did_positive_echo")
        .await
        .expect("Failed to remove Write DID response interceptor");
}

/// Tests that frames of the ECU that do not answer a pending request do not
/// extend the time the CDA waits for the response to that request.
///
/// The ECU never answers `ReadDataByIdentifier` for the VIN. Instead it sends
/// a positive `TesterPresent` response (`7E 00`) every 500 ms, for 10 s, as an
/// ECU does that answers functional `TesterPresent` requests while a physical
/// request is pending. These frames are ignored, so the request must fail once
/// `CP_P6Max` (1 s) and its repetitions (`CP_RepeatReqCountApp`) have elapsed,
/// long before the ECU stops sending them.
#[tokio::test]
async fn test_unrelated_ecu_frames_do_not_extend_response_timeout() {
    const INTERCEPTOR: &str = "unrelated_frames_only";
    const UNRELATED_FRAMES: usize = 20;
    const UNRELATED_FRAME_INTERVAL: Duration = Duration::from_millis(500);
    // 3 attempts of 1 s each, plus the delays of the repetitions and some slack.
    const MAX_EXPECTED: Duration = Duration::from_secs(6);

    let test_env = TestEnv::builder().await.unwrap();

    ecusim::set_interceptor_config(
        &test_env.ecu_sim,
        "FLXC1000",
        INTERCEPTOR,
        &serde_json::json!({
            "request": "22f190",
            "response": "",
            "precedingResponses": vec!["7e00"; UNRELATED_FRAMES],
            "precedingIntervalMs": UNRELATED_FRAME_INTERVAL.as_millis(),
        }),
    )
    .await
    .expect("Failed to install interceptor");

    let started = std::time::Instant::now();
    let result = send_authenticated_cda_request(
        &test_env,
        COMPONENTS_FLXC1000_DATA_VINDATAIDENTIFIER,
        StatusCode::GATEWAY_TIMEOUT,
        Method::GET,
        None,
        None,
    )
    .await;
    let elapsed = started.elapsed();

    ecusim::clear_interceptor(&test_env.ecu_sim, "FLXC1000", INTERCEPTOR)
        .await
        .expect("Failed to remove interceptor");

    assert!(
        elapsed < MAX_EXPECTED,
        "The request timed out only after {elapsed:?} (expected < {MAX_EXPECTED:?}): unrelated \
         frames of the ECU restarted the response timeout"
    );
    assert!(
        result.is_ok(),
        "Expected 504 Gateway Timeout when the ECU sends only unrelated frames, got: {result:?}"
    );
}

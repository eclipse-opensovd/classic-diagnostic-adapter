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

use http::{Method, StatusCode};

use crate::{
    sovd::{self, ECU_FLXC1000, ECU_FSNR2000, ecu::switch_session},
    util::{
        TestingError, ecusim,
        http::{
            extract_field_from_json, poll_until, response_to_json, send_authenticated_cda_request,
            send_cda_request,
        },
        locks::{COMPONENTS_FLXC1000_LOCKS as ECU_LOCK_ENDPOINT, create_lock, lock_operation},
        test_env::{
            TestEnv, Transport, gateway_address, skip_unless, wait_for_ecu_offline,
            wait_for_ecus_online,
        },
    },
};

/// Tester Present frame: SID 0x3E with suppressPositiveResponse bit set (0x80)
const TESTER_PRESENT_FRAME: &str = "3e80";

/// Tester Present frame: SID 0x3E with the suppressPositiveResponse bit cleared
/// (0x00), i.e. a positive response is expected.
const TESTER_PRESENT_FRAME_RESPOND: &str = "3e00";

async fn wait_for_tester_present(recorder: ecusim::Recorder) -> Result<(), TestingError> {
    let result = poll_until(
        Duration::from_secs(10),
        Duration::from_millis(200),
        || async {
            let frames = recorder.frames().await?;
            Ok(
                if frames
                    .iter()
                    .any(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "waiting for Tester Present; recorded frames: {frames:?}"
                    ))
                },
            )
        },
    )
    .await;
    let stopped = recorder.stop().await;
    match (result, stopped) {
        (Err(error), Err(stop_error)) => {
            eprintln!("Failed to stop ECU sim recording: {stop_error}");
            Err(error)
        }
        (Err(error), Ok(_)) => Err(error),
        (Ok(()), stopped) => stopped.map(|_| ()),
    }
}

/// Verifies that Tester Present frames (0x3E 0x80) are sent to the ECU while
/// an ECU lock is held.
///
/// The SOVD specification requires that acquiring a lock on an ECU starts
/// periodic Tester Present messages to keep the diagnostic session alive.
/// This test reproduces a scenario where Tester Present frames were observed
/// to be missing despite an active lock.
#[tokio::test]
async fn tester_present_sent_while_ecu_lock_held() -> Result<(), TestingError> {
    let test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;

    // Start recording UDS frames on the ECU simulator before creating the lock
    // so we capture even the very first Tester Present frame.
    let recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start ECU sim recording");

    // Create an ECU lock - this should trigger Tester Present to start
    let lock_response = create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id = extract_field_from_json::<String>(&response_to_json(&lock_response)?, "id")?;

    // Wait long enough for multiple Tester Present intervals.
    // Default TP interval is 2 seconds; waiting 5 seconds should yield at least 2 frames.
    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(5)).await;

    // Stop recording and collect all UDS frames received by the ECU simulator
    let recorded_frames = recorder
        .stop()
        .await
        .expect("failed to stop ECU sim recording");

    // Cleanup: delete the lock regardless of the assertion outcome
    let _ = lock_operation(
        ECU_LOCK_ENDPOINT,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    // Assert that at least one Tester Present frame was received
    let tp_count = recorded_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();

    assert!(
        tp_count > 0,
        "Expected at least one Tester Present frame ({TESTER_PRESENT_FRAME}) to be sent while ECU \
         lock is held, but none were found in 5s of recording.\nRecorded frames: \
         {recorded_frames:?}",
    );

    Ok(())
}

/// Verifies that Tester Present frames continue to be sent after switching to
/// a programming session while the ECU lock is held.
///
/// The expectation is that Tester Present continues regardless of session changes
/// as long as the lock is held.
#[tokio::test]
async fn tester_present_sent_after_programming_session_switch() -> Result<(), TestingError> {
    let test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Create an ECU lock - this should trigger Tester Present to start
    create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;

    // Switch the ECU sim to BOOT variant (simulates ECU going into bootloader)
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "BOOT")
        .await
        .expect("failed to switch ECU sim to BOOT variant");

    // Force variant detection so the CDA picks up the boot variant
    sovd::force_variant_detection(&test_env, ecu_endpoint)
        .await
        .expect("failed to trigger variant detection");

    // Switch to programming session
    switch_session("programming", &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .expect("failed to switch to programming session");

    // Now start recording after the session switch to isolate the issue:
    // We want to verify that TP continues to be sent in the new session state.
    let recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start ECU sim recording");

    // Wait long enough for multiple Tester Present intervals.
    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(5)).await;

    // Stop recording and collect all UDS frames received by the ECU simulator
    let recorded_frames = recorder
        .stop()
        .await
        .expect("failed to stop ECU sim recording");

    // Assert that at least one Tester Present frame was received after session switch
    let tp_count = recorded_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();

    assert!(
        tp_count > 0,
        "Expected at least one Tester Present frame ({TESTER_PRESENT_FRAME}) to be sent after \
         switching to programming session while ECU lock is held, but none were found in 5s of \
         recording.\nRecorded frames: {recorded_frames:?}",
    );

    Ok(())
}

/// Verifies that Tester Present resumes after an ECU hard reset while the ECU
/// lock is held.
///
/// 1. An ECU lock is acquired, which starts Tester Present.
/// 2. A UDS `ECUReset` (0x11 0x01) reboots the ECU: ecu-sim takes its `DoIP`
///    entity offline for 5 s, closing the connection and the listener.
/// 3. The CDA reports the ECU offline, and online again once the rebooted
///    ECU can be reached.
/// 4. Tester Present is sent again for the held lock, without a further
///    diagnostic request.
///
/// Known flake: ecu-sim is built on `doip-sim-ecu-dsl` 0.25.1 (see
/// `testcontainer/ecu-sim/settings.gradle.kts`), which has a race in the
/// listener shutdown on a hard reset that can leave the rebooted entity
/// without a listener, so the ECU never comes back online. The fix is
/// expected in a release after 0.25.1; until ecu-sim is bumped to it, a
/// timeout waiting for the ECU to come back online after the reset is most
/// likely this race, not a CDA bug.
/// [[ itest~tester-present-after-hard-reset, Tester Present resumes after an ECU hard reset, itest ]]
#[tokio::test]
async fn tester_present_sent_after_doip_reconnection() -> Result<(), TestingError> {
    if skip_unless(Transport::uses_doip, "hard reset reboots a DoIP entity") {
        return Ok(());
    }
    let mut test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;

    let recorder = test_env.record(ECU_FLXC1000).await?;
    // Create an ECU lock - this should trigger Tester Present to start
    create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;

    wait_for_tester_present(recorder).await?;

    // Simulate an ECU reboot by closing its DoIP connection for 5 seconds.
    // Mark the environment dirty in case the reset is interrupted.
    test_env.set_hard_reset_duration("FLXC1000", 5).await?;

    // Trigger the reset via UDS ECU Reset (0x11 0x01) through genericservice.
    let mut reset_headers = test_env.auth_header().await?;
    reset_headers.insert(
        http::header::ACCEPT,
        http::HeaderValue::from_static("application/octet-stream"),
    );
    reset_headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/octet-stream"),
    );
    send_cda_request(
        &test_env.config,
        &format!("{}/genericservice", sovd::COMPONENTS_FLXC1000_BASE),
        StatusCode::OK,
        Method::PUT,
        Some("\x11\x01"),
        Some(&reset_headers),
        None,
    )
    .await?;

    // Observe the offline transition before waiting for reconnection.
    wait_for_ecu_offline(&test_env.config, "FLXC1000").await?;
    wait_for_ecus_online(&test_env.config).await?;

    // Start recording AFTER reconnection to verify TP resumes
    let recorder = test_env.record(ECU_FLXC1000).await?;
    wait_for_tester_present(recorder).await?;

    Ok(())
}

/// Tester Present must also recover when the gateway becomes unreachable.
/// [[ itest~tester-present-after-gateway-restart, Tester Present resumes after a gateway restart, itest ]]
#[tokio::test]
async fn tester_present_resumes_after_gateway_restart() -> Result<(), TestingError> {
    if skip_unless(Transport::uses_doip, "stops a DoIP gateway") {
        return Ok(());
    }
    let mut test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;
    let gateway = gateway_address(&test_env.config, "FLXC1000").await?;

    let recorder = test_env.record(ECU_FLXC1000).await?;
    create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    wait_for_tester_present(recorder).await?;

    test_env
        .stop_gateway_until_offline(&gateway, "FLXC1000", sovd::COMPONENTS_FLXC1000_BASE)
        .await?;
    test_env.start_gateway(&gateway).await?;
    wait_for_ecus_online(&test_env.config).await?;

    // Check Tester Present before sending another diagnostic request, so that
    // the request cannot itself trigger the recovery being tested.
    let recorder = test_env.record(ECU_FLXC1000).await?;
    wait_for_tester_present(recorder).await?;

    // Online topology alone does not prove that the ECU answers requests.
    send_authenticated_cda_request(
        &test_env,
        &format!("{}/data/identification", sovd::COMPONENTS_FLXC1000_BASE),
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await?;
    Ok(())
}

/// Verifies that Tester Present frames resume after a pure network-level `DoIP` TCP disconnect
/// (not triggered by a UDS ECU Reset) while the ECU lock is held.
///
/// Unlike `tester_present_sent_after_doip_reconnection`, which uses the UDS ECU Reset path
/// to trigger a disconnect, this test calls `ecusim::disconnect` directly to simulate a
/// transient network fault (e.g., cable pull, switch reset) where the ECU itself is still
/// running. The ECU re-announces via VAMs immediately and the CDA should re-establish the
/// `DoIP` connection without any lock disruption.
///
/// Two-phase assertion:
/// 1. TP is confirmed running before the disconnect.
/// 2. TP resumes after the reconnect.
#[tokio::test]
async fn tester_present_resumes_after_network_disconnect() -> Result<(), TestingError> {
    let test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;

    // Start recording before acquiring the lock to capture the very first TP frame.
    let recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start ECU sim recording");

    // Acquire an ECU lock - this should trigger Tester Present to start.
    let lock_response = create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id = extract_field_from_json::<String>(&response_to_json(&lock_response)?, "id")?;

    // Wait for multiple TP intervals to confirm TP is running before we disconnect.
    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(3)).await;

    let pre_disconnect_frames = recorder
        .stop()
        .await
        .expect("failed to stop pre-disconnect recording");

    let pre_tp_count = pre_disconnect_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();

    assert!(
        pre_tp_count > 0,
        "Precondition failed: expected Tester Present frames before disconnect but found none in \
         3s of recording.\nRecorded frames: {pre_disconnect_frames:?}"
    );

    // Force-close all active DoIP TCP connections - simulates a transient network fault.
    // The ECU is still running and will re-announce itself via VAMs immediately.
    ecusim::disconnect(&test_env.ecu_sim)
        .await
        .expect("failed to disconnect ECU sim");

    // Wait for the ECU to re-announce via VAM and the CDA to re-establish the DoIP connection.
    wait_for_ecus_online(&test_env.config).await?;

    // Record after reconnection to verify TP resumed.
    let recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start post-reconnect recording");

    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(10)).await;

    let post_reconnect_frames = recorder
        .stop()
        .await
        .expect("failed to stop post-reconnect recording");

    // Cleanup: delete the lock.
    let _ = lock_operation(
        ECU_LOCK_ENDPOINT,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    let post_tp_count = post_reconnect_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();

    assert!(
        post_tp_count > 0,
        "Expected at least one Tester Present frame ({TESTER_PRESENT_FRAME}) to be sent after \
         network-level DoIP disconnect while ECU lock is held, but none were found in 5s of \
         recording after reconnection.\nRecorded frames: {post_reconnect_frames:?}",
    );

    Ok(())
}

/// Verifies that the tester-present request honours the ECU communication
/// parameters, exercising both resolution paths in a single run:
///
/// * FLXC1000 carries `CP_TesterPresentMessage` and `CP_TesterPresentReqResp`
///   (`ReqResp = 0`) in its MDD, so the request suppresses the positive
///   response (`3e80`) - the database-provided path.
/// * FSNR2000 omits those com-params, so the CDA falls back to its configured
///   defaults (positive response expected, `3e00`) - the fallback path.
#[tokio::test]
async fn tester_present_honours_com_params_with_db_and_fallback() -> Result<(), TestingError> {
    let test_env = TestEnv::builder().await?;

    let fallback_lock_endpoint = format!("{}/locks", sovd::COMPONENTS_FSNR2000_BASE);

    // Record both ECUs before locking so the very first frame is captured.
    let db_recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start DB-provided ECU sim recording");
    let fallback_recorder = test_env
        .record(ECU_FSNR2000)
        .await
        .expect("failed to start fallback ECU sim recording");

    // Locking an ECU starts periodic Tester Present for it.
    let db_lock = create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let db_lock_id = extract_field_from_json::<String>(&response_to_json(&db_lock)?, "id")?;

    let fallback_lock = create_lock(
        Duration::from_secs(100),
        &fallback_lock_endpoint,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let fallback_lock_id =
        extract_field_from_json::<String>(&response_to_json(&fallback_lock)?, "id")?;

    // Default TP interval is 2 seconds; 5 seconds yields multiple frames.
    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(5)).await;

    let db_frames = db_recorder
        .stop()
        .await
        .expect("failed to stop DB-provided ECU sim recording");
    let fallback_frames = fallback_recorder
        .stop()
        .await
        .expect("failed to stop fallback ECU sim recording");

    // Cleanup: release both locks regardless of the assertion outcome.
    let _ = lock_operation(
        ECU_LOCK_ENDPOINT,
        Some(&db_lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
    let _ = lock_operation(
        &fallback_lock_endpoint,
        Some(&fallback_lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    // DB-provided ECU: MDD com-params suppress the positive response (3e80) and
    // never request one (3e00).
    let db_suppress = db_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();
    let db_respond = db_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME_RESPOND))
        .count();
    assert!(
        db_suppress > 0,
        "Expected the DB-provided ECU to send the configured Tester Present frame \
         ({TESTER_PRESENT_FRAME}), but none were found.\nRecorded frames: {db_frames:?}",
    );
    assert_eq!(
        db_respond, 0,
        "DB-provided ECU must not request a positive response ({TESTER_PRESENT_FRAME_RESPOND}); \
         the MDD com-param was ignored.\nRecorded frames: {db_frames:?}",
    );

    // Fallback ECU: no MDD com-params, so the CDA default expects a positive
    // response (3e00) and never suppresses it (3e80).
    let fallback_respond = fallback_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME_RESPOND))
        .count();
    let fallback_suppress = fallback_frames
        .iter()
        .filter(|frame| frame.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();
    assert!(
        fallback_respond > 0,
        "Expected the fallback ECU to send the default Tester Present frame \
         ({TESTER_PRESENT_FRAME_RESPOND}), but none were found.\nRecorded frames: \
         {fallback_frames:?}",
    );
    assert_eq!(
        fallback_suppress, 0,
        "Fallback ECU must use the default (positive response expected), not suppress \
         ({TESTER_PRESENT_FRAME}).\nRecorded frames: {fallback_frames:?}",
    );

    Ok(())
}

// Verifies that the database-provided Tester Present interval takes precedence over the configured fallback interval.
#[tokio::test]
async fn tester_present_honours_configured_interval() -> Result<(), TestingError> {
    let test_env = TestEnv::builder().await?;
    wait_for_ecus_online(&test_env.config).await?;

    let recorder = test_env
        .record(ECU_FLXC1000)
        .await
        .expect("failed to start ECU sim recording");

    let lock_response = create_lock(
        Duration::from_secs(100),
        ECU_LOCK_ENDPOINT,
        StatusCode::CREATED,
        &test_env,
    )
    .await;

    let lock_id = extract_field_from_json::<String>(&response_to_json(&lock_response)?, "id")?;

    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(12)).await;

    let frames = recorder
        .stop()
        .await
        .expect("failed to stop ECU sim recording");

    // Cleanup: release the ECU lock before asserting.
    let _ = lock_operation(
        ECU_LOCK_ENDPOINT,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    let tp_count = frames
        .iter()
        .filter(|frames| frames.eq_ignore_ascii_case(TESTER_PRESENT_FRAME))
        .count();

    assert!(
        tp_count >= 9,
        "Expected Tester Present to use the database-provided 1-second interval instead of the \
         2-second fallback, but received only {tp_count} frames in 12 seconds.\nRecorded frames: \
         {frames:?}"
    );

    Ok(())
}

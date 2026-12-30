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
use std::time::Duration;

use cda_sovd::VendorErrorCode;
use http::{Method, StatusCode};
use sovd_interfaces::components::ecu::{
    faults::{
        Fault,
        id::get::{ExtendedDataRecords, ExtendedFault, ExtendedSnapshots},
    },
    modes::dtcsetting,
};

use crate::{
    sovd::{
        self, ECU_FLXC1000, delete_faults,
        ecu::{get_dtc_setting, switch_session},
        get_extended_fault, get_fault, get_faults, set_dtc_setting,
    },
    util::{
        ecusim::{self, DtcExtended, DtcMinimal, ExtDataRecord, SnapshotData, SnapshotRecord},
        http::{
            QueryParams, extract_field_from_json, response_to_json, send_authenticated_cda_request,
        },
        locks,
        test_env::TestEnv,
    },
};

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Keep test together")]
async fn test_dtc_setting() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Without lock, the CDA should reject the request
    let dtcs_on = "on";
    set_dtc_setting(dtcs_on, &test_env, ecu_endpoint, StatusCode::CONFLICT)
        .await
        .unwrap();

    // Create and acquire lock
    let expiration_timeout = Duration::from_secs(60);
    let ecu_lock = locks::create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Test DTC Setting On - without setting session first, this should be not possible
    // as the service has a state precondition for Session == "Extended"
    let _ = set_dtc_setting(dtcs_on, &test_env, ecu_endpoint, StatusCode::BAD_REQUEST).await;

    switch_session("extended", &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap();

    // Sending an invalid value should return BAD_REQUEST with possible values
    sovd::validate_invalid_parameter_error(
        &test_env,
        ecu_endpoint,
        "dtcsetting",
        dtcsetting::put::Request {
            value: "invalid-value".to_owned(),
            parameters: None,
        },
        &["on", "off", "timetraveldtcson"],
    )
    .await
    .unwrap();

    // Test DTC Setting On, after switching to extended session, should work now.
    // Test remaining services without switching sessions.
    let result = set_dtc_setting(dtcs_on, &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.value.to_ascii_lowercase(), dtcs_on);

    let current_setting = get_dtc_setting(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_setting.value.to_lowercase(), dtcs_on);

    // Validate that ECU sim received and stored the DTC setting
    let ecu_state = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state");
    assert_eq!(
        ecu_state.dtc_setting_type,
        Some(ecusim::DtcSettingType::On),
        "ECU sim did not store the correct DTC setting type"
    );

    // Test DTC Setting Off
    let dtcs_off = "off";
    let result = set_dtc_setting(dtcs_off, &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.value.to_ascii_lowercase(), dtcs_off);

    let current_setting = get_dtc_setting(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_setting.value.to_lowercase(), dtcs_off);

    // Validate that ECU sim received and stored the DTC setting
    let ecu_state = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state");
    assert_eq!(
        ecu_state.dtc_setting_type,
        Some(ecusim::DtcSettingType::Off),
        "ECU sim did not store the correct DTC setting type"
    );

    // Test DTC Setting TimeTravelDTCsOn (custom vendor-specific)
    let dtcs_time_travel = "timetraveldtcson";
    let result = set_dtc_setting(dtcs_time_travel, &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.value.to_ascii_lowercase(), dtcs_time_travel);

    let current_setting = get_dtc_setting(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_setting.value.to_lowercase(), dtcs_time_travel);

    // Validate that ECU sim received and stored the DTC setting
    let ecu_state = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state");
    assert_eq!(
        ecu_state.dtc_setting_type,
        Some(ecusim::DtcSettingType::TimeTravelDtcsOn),
        "ECU sim did not store the correct DTC setting type"
    );

    // Delete the ECU lock
    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    // After deleting lock, we should not be able to set DTC setting
    set_dtc_setting(dtcs_on, &test_env, ecu_endpoint, StatusCode::CONFLICT)
        .await
        .unwrap();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Easier to understand the test if kept together"
)]
async fn test_dtc_deletion() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";

    // Create and acquire lock
    let expiration_timeout = Duration::from_secs(30);
    let ecu_lock = locks::create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Add test DTCs to the simulator
    // DTC 1: 0x1E240 with status mask 0x29
    // (testFailed=true, confirmedDtc=true, testFailedSinceLastClear=true)
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "01E240".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add DTC 0x01E240");

    // DTC 2: 0x39447 with status mask 0x0C (pendingDtc=true, confirmedDtc=true)
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "039447".into(),
            status_mask: "0C".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add DTC 0x039447");

    // Verify DTCs were added
    let dtcs_in_sim = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator");
    assert_eq!(
        dtcs_in_sim.dtcs.len(),
        2,
        "Expected 2 DTCs in simulator, got {}",
        dtcs_in_sim.dtcs.len()
    );

    // Get DTCs via SOVD API
    // expect 1 failed dtc
    let faults = get_faults(&test_env, ecu_endpoint)
        .await
        .map(filter_failed_faults)
        .expect("Failed to get faults via SOVD");
    assert_eq!(
        faults.len(),
        1,
        "Expected 1 fault via SOVD, got {}",
        faults.len()
    );

    // Test deletion of a single DTC
    delete_faults(
        &test_env,
        ecu_endpoint,
        Some("01E240"),
        None,
        StatusCode::NO_CONTENT,
    )
    .await
    .expect("Failed to delete fault 0x01E240");

    // Verify the DTC was deleted via ecu simulator
    let dtcs_in_sim_after_delete = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator after deletion");

    assert_eq!(
        dtcs_in_sim_after_delete.dtcs.len(),
        1,
        "Expected 1 fault after deleting one, got {}",
        dtcs_in_sim_after_delete.dtcs.len()
    );

    // Verify the correct DTC was deleted
    let deleted_dtc_still_exists = dtcs_in_sim_after_delete
        .dtcs
        .iter()
        .any(|f| f.id == "1E240");
    assert!(
        !deleted_dtc_still_exists,
        "DTC 0x01E240 should have been deleted"
    );

    // Verify the other DTCs still exist
    let second_dtc_still_exists = dtcs_in_sim_after_delete
        .dtcs
        .iter()
        .any(|f| f.id == "39447");
    assert!(second_dtc_still_exists, "DTC 0x039447 should still exist");

    // Verify that the DTCs are not set to failed in the SOVD API
    let fault_1 = get_fault(&test_env, ecu_endpoint, "01E240")
        .await
        .expect("Failed to get SOVD status for fault 0x01E240");

    let fault_1_failed = fault_1.status.and_then(|status| status.test_failed);
    assert_eq!(
        fault_1_failed,
        Some(false),
        "Expected 0x01E240 to have status test_failed 'false' after deletion, but got \
         {fault_1_failed:?}"
    );

    // Test deletion of all DTCs
    delete_faults(&test_env, ecu_endpoint, None, None, StatusCode::NO_CONTENT)
        .await
        .expect("Failed to delete all faults");

    // Verify all DTCs were deleted via SOVD API
    let dtcs_after_delete_all = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator after delete all");
    assert_eq!(
        dtcs_after_delete_all.dtcs.len(),
        0,
        "Expected 0 DTCs after deleting all, got {}",
        dtcs_after_delete_all.dtcs.len()
    );

    // Test deletion without lock (should fail)
    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    // Add a DTC for testing deletion without lock
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "999999".into(),
            status_mask: "01".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add DTC for lock test");

    // Attempt to delete without lock - should fail
    delete_faults(
        &test_env,
        ecu_endpoint,
        Some("999999"),
        None,
        StatusCode::CONFLICT,
    )
    .await
    .expect("Request should be forbidden");

    // Verify the DTC was NOT deleted
    let dtcs_after_forbidden = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator after forbidden deletion");
    assert_eq!(
        dtcs_after_forbidden.dtcs.len(),
        1,
        "Expected 1 fault to remain after forbidden deletion"
    );
}

/// Test GET /faults and GET /faults/{fault-code} with various DTC mask scenarios
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Keep test together")]
async fn test_get_faults_with_different_dtc_masks() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";
    let user_fault_memory = "UserMem";

    // Scenario 1: Test with testFailed=true, confirmedDtc=true, testFailedSinceLastClear=true
    // Status mask: 0x29 (binary: 00101001)
    // Bit 0 (testFailed) = 1
    // Bit 3 (confirmedDtc) = 1
    // Bit 5 (testFailedSinceLastClear) = 1
    let dtc1 = DtcMinimal {
        id: "01E240".into(),
        status_mask: "29".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc1)
        .await
        .expect("Failed to add DTC 0x01E240");

    // Scenario 2: Test with pendingDtc=true, confirmedDtc=true
    // Status mask: 0x0C (binary: 00001100)
    // Bit 2 (pendingDtc) = 1
    // Bit 3 (confirmedDtc) = 1
    let dtc2 = DtcMinimal {
        id: "039447".into(),
        status_mask: "0C".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc2)
        .await
        .expect("Failed to add DTC 0x039447");

    // Scenario 3: Test with all status flags set
    // Status mask: 0xFF (binary: 11111111)
    let dtc3 = DtcMinimal {
        id: "01E241".into(),
        status_mask: "FF".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc3)
        .await
        .expect("Failed to add DTC 0x01E241");

    // Scenario 4: Test with no status flags set
    // Status mask: 0x00 (binary: 00000000)
    let dtc4 = DtcMinimal {
        id: "01E242".into(),
        status_mask: "00".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc4)
        .await
        .expect("Failed to add DTC 01E242");

    // Scenario 5: Test with testFailed=true, testFailedThisOperationCycle=true
    // Status mask: 0x03 (binary: 00000011)
    // Bit 0 (testFailed) = 1
    // Bit 1 (testFailedThisOperationCycle) = 1
    let dtc5 = DtcMinimal {
        id: "01E243".into(),
        status_mask: "03".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc5)
        .await
        .expect("Failed to add DTC 0x01E243");

    // Scenario 6: Test with warningIndicatorRequested=true
    // Status mask: 0x80 (binary: 10000000)
    // Bit 7 (warningIndicatorRequested) = 1
    let dtc6 = DtcMinimal {
        id: "01E244".into(),
        status_mask: "80".into(),
        emissions_related: false,
    };
    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc6)
        .await
        .expect("Failed to add DTC 0x01E244");

    // Verify all DTCs were added in the simulator
    let dtcs_in_sim = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator");
    assert_eq!(
        dtcs_in_sim.dtcs.len(),
        6,
        "Expected 6 DTCs in simulator, got {}",
        dtcs_in_sim.dtcs.len()
    );

    // add UserMemory dtcs
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        user_fault_memory,
        &DtcMinimal {
            id: "01E245".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add UserMemory DTC 0x01E245");

    let user_memory_dtcs_in_sim = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, user_fault_memory)
        .await
        .expect("Failed to get UserMemory DTCs in Simulator");
    assert_eq!(
        user_memory_dtcs_in_sim.dtcs.len(),
        1,
        "Expected 1 UserMemory DTC in simulator, got {}",
        user_memory_dtcs_in_sim.dtcs.len()
    );

    // Test GET /faults - should return all 7 faults (6 from standard memory, 1 from user memory)
    let faults = get_faults(&test_env, ecu_endpoint)
        .await
        .expect("Failed to get faults via SOVD");
    assert_eq!(
        faults.len(),
        7,
        "Expected 7 faults via SOVD, got {}",
        faults.len()
    );

    // Verify DTC1 (0x01E240) - status mask 0x29
    let fault1 = get_fault(&test_env, ecu_endpoint, "01E240")
        .await
        .expect("Failed to get fault 0x01E240");
    assert_eq!(fault1.code, "01E240");
    let status1 = fault1.status.expect("Status should be present for DTC1");
    assert_eq!(
        status1.test_failed,
        Some(true),
        "DTC1: testFailed should be true"
    );
    assert_eq!(
        status1.confirmed_dtc,
        Some(true),
        "DTC1: confirmedDtc should be true"
    );
    assert_eq!(
        status1.test_failed_since_last_clear,
        Some(true),
        "DTC1: testFailedSinceLastClear should be true"
    );
    assert_eq!(
        status1.pending_dtc,
        Some(false),
        "DTC1: pendingDtc should be false"
    );
    assert_eq!(
        status1.mask,
        Some("29".to_string()),
        "DTC1: mask should be 29"
    );

    // Verify DTC2 (0x039447) - status mask 0x0C
    let fault2 = get_fault(&test_env, ecu_endpoint, "039447")
        .await
        .expect("Failed to get fault 0x039447");
    assert_eq!(fault2.code, "039447");
    let status2 = fault2.status.expect("Status should be present for DTC2");
    assert_eq!(
        status2.pending_dtc,
        Some(true),
        "DTC2: pendingDtc should be true"
    );
    assert_eq!(
        status2.confirmed_dtc,
        Some(true),
        "DTC2: confirmedDtc should be true"
    );
    assert_eq!(
        status2.test_failed,
        Some(false),
        "DTC2: testFailed should be false"
    );
    assert_eq!(
        status2.test_failed_since_last_clear,
        Some(false),
        "DTC2: testFailedSinceLastClear should be false"
    );
    assert_eq!(
        status2.mask,
        Some("0C".to_string()),
        "DTC2: mask should be 0C"
    );

    // Verify DTC3 (0x01E241) - status mask 0xFF (all flags set)
    let fault3 = get_fault(&test_env, ecu_endpoint, "01E241")
        .await
        .expect("Failed to get fault 0x01E241");
    assert_eq!(fault3.code, "01E241");
    let status3 = fault3.status.expect("Status should be present for DTC3");
    assert_eq!(
        status3.test_failed,
        Some(true),
        "DTC3: testFailed should be true"
    );
    assert_eq!(
        status3.test_failed_this_operation_cycle,
        Some(true),
        "DTC3: testFailedThisOperationCycle should be true"
    );
    assert_eq!(
        status3.pending_dtc,
        Some(true),
        "DTC3: pendingDtc should be true"
    );
    assert_eq!(
        status3.confirmed_dtc,
        Some(true),
        "DTC3: confirmedDtc should be true"
    );
    assert_eq!(
        status3.test_not_completed_since_last_clear,
        Some(true),
        "DTC3: testNotCompletedSinceLastClear should be true"
    );
    assert_eq!(
        status3.test_failed_since_last_clear,
        Some(true),
        "DTC3: testFailedSinceLastClear should be true"
    );
    assert_eq!(
        status3.test_not_completed_this_operation_cycle,
        Some(true),
        "DTC3: testNotCompletedThisOperationCycle should be true"
    );
    assert_eq!(
        status3.warning_indicator_requested,
        Some(true),
        "DTC3: warningIndicatorRequested should be true"
    );
    assert_eq!(
        status3.mask,
        Some("FF".to_string()),
        "DTC3: mask should be FF"
    );

    // Verify DTC4 (0x01E242) - status mask 0x00 (no flags set)
    let fault4 = get_fault(&test_env, ecu_endpoint, "01E242")
        .await
        .expect("Failed to get fault 0x01E242");
    assert_eq!(fault4.code, "01E242");
    let status4 = fault4.status.expect("Status should be present for DTC4");
    assert_eq!(
        status4.test_failed,
        Some(false),
        "DTC4: testFailed should be false"
    );
    assert_eq!(
        status4.test_failed_this_operation_cycle,
        Some(false),
        "DTC4: testFailedThisOperationCycle should be false"
    );
    assert_eq!(
        status4.pending_dtc,
        Some(false),
        "DTC4: pendingDtc should be false"
    );
    assert_eq!(
        status4.confirmed_dtc,
        Some(false),
        "DTC4: confirmedDtc should be false"
    );
    assert_eq!(
        status4.test_not_completed_since_last_clear,
        Some(false),
        "DTC4: testNotCompletedSinceLastClear should be false"
    );
    assert_eq!(
        status4.test_failed_since_last_clear,
        Some(false),
        "DTC4: testFailedSinceLastClear should be false"
    );
    assert_eq!(
        status4.test_not_completed_this_operation_cycle,
        Some(false),
        "DTC4: testNotCompletedThisOperationCycle should be false"
    );
    assert_eq!(
        status4.warning_indicator_requested,
        Some(false),
        "DTC4: warningIndicatorRequested should be false"
    );
    assert_eq!(
        status4.mask,
        Some("00".to_string()),
        "DTC4: mask should be 00"
    );

    // Verify DTC5 (0x01E243) - status mask 0x03
    let fault5 = get_fault(&test_env, ecu_endpoint, "01E243")
        .await
        .expect("Failed to get fault 0x01E243");
    assert_eq!(fault5.code, "01E243");
    let status5 = fault5.status.expect("Status should be present for DTC5");
    assert_eq!(
        status5.test_failed,
        Some(true),
        "DTC5: testFailed should be true"
    );
    assert_eq!(
        status5.test_failed_this_operation_cycle,
        Some(true),
        "DTC5: testFailedThisOperationCycle should be true"
    );
    assert_eq!(
        status5.pending_dtc,
        Some(false),
        "DTC5: pendingDtc should be false"
    );
    assert_eq!(
        status5.confirmed_dtc,
        Some(false),
        "DTC5: confirmedDtc should be false"
    );
    assert_eq!(
        status5.mask,
        Some("03".to_string()),
        "DTC5: mask should be 03"
    );

    // Verify DTC6 (0x01E244) - status mask 0x80
    let fault6 = get_fault(&test_env, ecu_endpoint, "01E244")
        .await
        .expect("Failed to get fault 0x01E244");
    assert_eq!(fault6.code, "01E244");
    let status6 = fault6.status.expect("Status should be present for DTC6");
    assert_eq!(
        status6.warning_indicator_requested,
        Some(true),
        "DTC6: warningIndicatorRequested should be true"
    );
    assert_eq!(
        status6.test_failed,
        Some(false),
        "DTC6: testFailed should be false"
    );
    assert_eq!(
        status6.confirmed_dtc,
        Some(false),
        "DTC6: confirmedDtc should be false"
    );
    assert_eq!(
        status6.mask,
        Some("80".to_string()),
        "DTC6: mask should be 80"
    );

    // Status filter: keys are case-insensitive, bits are OR combined and the
    // ECU returns DTCs where (status & mask) != 0.
    let filter_cases: [StatusFilterCase; 6] = [
        // confirmedDtc (0x08): DTC1 (0x29), DTC2 (0x0C), DTC3 (0xFF), user mem DTC (0x29)
        (
            &[("status[confirmedDtc]", "true")],
            &["01E240", "039447", "01E241", "01E245"],
        ),
        (
            &[("status[CONFIRMEDDTC]", "1")],
            &["01E240", "039447", "01E241", "01E245"],
        ),
        // warningIndicatorRequested (0x80): DTC3 (0xFF), DTC6 (0x80)
        (
            &[("status[warningindicatorrequested]", "true")],
            &["01E241", "01E244"],
        ),
        // pendingDtc | testFailedThisOperationCycle (0x06): DTC2, DTC3, DTC5
        (
            &[
                ("status[pendingDtc]", "1"),
                ("status[TestFailedThisOperationCycle]", "true"),
            ],
            &["039447", "01E241", "01E243"],
        ),
        // raw mask 0x80
        (&[("status[mask]", "80")], &["01E241", "01E244"]),
        // nothing selected -> all faults
        (
            &[("status[confirmedDtc]", "false")],
            &[
                "01E240", "039447", "01E241", "01E242", "01E243", "01E244", "01E245",
            ],
        ),
    ];
    for (params, expected) in filter_cases {
        let mut codes = get_faults_with_query(&test_env, ecu_endpoint, params)
            .await
            .into_iter()
            .map(|f| f.code)
            .collect::<Vec<_>>();
        codes.sort();
        let mut expected = expected.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(codes, expected, "Unexpected faults for filter {params:?}");
    }

    // Invalid status values must be rejected
    let query = QueryParams(
        [("status[confirmedDtc]".to_owned(), "yes".to_owned())]
            .into_iter()
            .collect(),
    );
    send_authenticated_cda_request(
        &test_env,
        &format!("{ecu_endpoint}/faults"),
        StatusCode::BAD_REQUEST,
        Method::GET,
        None,
        Some(&query),
    )
    .await
    .expect("Invalid status value should be rejected");
}

/// Status query parameters and the fault codes expected for them.
type StatusFilterCase = (
    &'static [(&'static str, &'static str)],
    &'static [&'static str],
);

async fn get_faults_with_query(
    test_env: &TestEnv,
    ecu_endpoint: &str,
    params: &[(&str, &str)],
) -> Vec<Fault> {
    let query = QueryParams(
        params
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    );
    let response = send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/faults"),
        StatusCode::OK,
        Method::GET,
        None,
        Some(&query),
    )
    .await
    .expect("Failed to get filtered faults");
    extract_field_from_json::<Vec<Fault>>(
        &response_to_json(&response).expect("Invalid JSON"),
        "items",
    )
    .expect("Failed to parse faults")
}

#[tokio::test]
async fn test_get_fault_with_extended_dtc() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";

    // Snapshot DID 19 FE for Record FE with 4 example bytes
    let rcd_data_1 = SnapshotData {
        did: "19FE".to_owned(),
        data: "10111213".to_owned(),
    };
    // Snapshot DID 19 FF for Record FE with 4 example bytes
    let rcd_data_2 = SnapshotData {
        did: "19FF".to_owned(),
        data: "14151617".to_owned(),
    };

    // Record FE (254)
    let snapshot_1 = SnapshotRecord {
        record_number: "FE".to_owned(),
        records: vec![rcd_data_1, rcd_data_2],
    };

    // Snapshot DID ABCD for Record FF with 4 example bytes
    let rcd_data_3 = SnapshotData {
        did: "ABCD".to_owned(),
        data: "10111213".to_owned(),
    };

    // Record FF (255)
    let snapshot_2 = SnapshotRecord {
        record_number: "FF".to_owned(),
        records: vec![rcd_data_3],
    };

    // Extended Data Record FF with 4 example bytes
    let ext_data_1 = ExtDataRecord {
        record_number: "FF".to_owned(),
        data: "20212223".to_owned(),
    };

    let ext_dtc = DtcExtended {
        id: "01E240".into(),
        status_mask: "29".into(),
        emissions_related: false,
        snapshots: vec![snapshot_1, snapshot_2],
        extended_data: vec![ext_data_1],
    };

    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &ext_dtc)
        .await
        .expect("Failed to add DTC 0x01E240");

    // Verify DTC 0x01E240 was added in the simulator
    let dtcs_in_sim = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get DTCs from simulator");
    assert_eq!(
        dtcs_in_sim.dtcs.len(),
        1,
        "Expected 1 DTCs in simulator, got {}",
        dtcs_in_sim.dtcs.len()
    );

    // Verify DTC1 (0x01E240)
    let fault = get_extended_fault(&test_env, ecu_endpoint, "01E240")
        .await
        .expect("Failed to get fault 0x01E240");
    assert_eq!(fault.item.code, "01E240");

    assert_fault_data(&ext_dtc, fault);

    for encoding in ["hex", "base64"] {
        let path = format!(
            "{ecu_endpoint}/faults/01E240?include-schema=true&include-snapshot-data=false&\
             x-sovd2uds-binary-encoding={encoding}"
        );
        let response = send_authenticated_cda_request(
            &test_env,
            &path,
            StatusCode::OK,
            Method::GET,
            None,
            None,
        )
        .await
        .unwrap();
        let json = response_to_json(&response).unwrap();
        let record_schema = json
            .pointer("/schema/environment_data/extended_data_records/data/additionalProperties")
            .expect("Extended-data schema must describe records keyed by record number");
        let variants = record_schema.get("anyOf").unwrap().as_array().unwrap();
        assert!(variants.iter().any(|variant| {
            variant.pointer(
                "/properties/DefaultTestExtDataStruct/properties/DTCExtDataRecordData/type",
            ) == Some(&serde_json::json!("integer"))
        }));
        assert!(
            variants
                .iter()
                .all(|variant| variant.pointer("/properties/Selector/type")
                    == Some(&serde_json::json!("integer")))
        );
    }
}

/// Asserts that a previously created extended DTC in ECU-Sim is received as expected from CDA
fn assert_fault_data(sim_dtc: &DtcExtended, result_fault: ExtendedFault<VendorErrorCode>) {
    let env_data = result_fault
        .environment_data
        .expect("Expected environment_data field, but it is None");

    let result_snapshots = env_data
        .snapshots
        .expect("Expected snapshots field, but it is None");

    let result_ext_data = env_data
        .extended_data_records
        .expect("Expected extended_data_records field, but it is None");

    assert_dtc_snapshot_data(&sim_dtc.snapshots, result_snapshots);
    assert_dtc_extended_data(&sim_dtc.extended_data, result_ext_data);
}

/// Asserts the Snapshot part of an Fault based on expected ECU-SIM Snapshot data
/// Snapshots section from CDA Fault Response have the following structure:
///     "`snapshots`": {
///         "data": {
///             "01": {
///                 "DTCSnapshotRecordNumberOfIdentifiers": 2,
///                 "DTCSnapshotRecord": [
///                     {
///                         "DTCSnapshotRecordDid": 6654,
///                         "DTCSnapshotRecordDidData": 269554195
///                     },
///                     {
///                         "DTCSnapshotRecordDid": 6655,
///                         "DTCSnapshotRecordDidData": 336926231
///                     }
///                 ]
///             }
///         }
///     }
fn assert_dtc_snapshot_data(
    sim_snapshots: &Vec<SnapshotRecord>,
    result_snapshots: ExtendedSnapshots,
) {
    let result_snapshots = result_snapshots
        .data
        .expect("Expected snapshots.data field, but it is None");

    assert_eq!(
        sim_snapshots.len(),
        result_snapshots.len(),
        "Expected {} snapshot record(s), got {}",
        sim_snapshots.len(),
        result_snapshots.len()
    );

    for sim_snapshot in sim_snapshots {
        // Alias for easier access
        let record_key = &sim_snapshot.record_number;

        // Check if Record Key (eg. "FF") is found in the CDA response
        let result_snapshot = result_snapshots
            .get(record_key)
            .unwrap_or_else(|| panic!("Expected snapshot record with key 0x{record_key}"));

        // number_of_identifiers must match the number of DID entries supplied
        assert_eq!(
            sim_snapshot.records.len() as u64,
            result_snapshot.number_of_identifiers,
            "Snapshot record {record_key}: expected {} identifier(s), got {}",
            sim_snapshot.records.len(),
            result_snapshot.number_of_identifiers
        );

        // Both records arrays should have the same size
        assert_eq!(
            sim_snapshot.records.len(),
            result_snapshot.record.len(),
            "Snapshot record {record_key}: expected {} DID entry/entries, got {}",
            sim_snapshot.records.len(),
            result_snapshot.record.len()
        );

        for (idx, (test_record, result_entry)) in sim_snapshot
            .records
            .iter()
            .zip(result_snapshot.record.iter())
            .enumerate()
        {
            let expected_did = u64::from_str_radix(&test_record.did, 16).unwrap_or_else(|_| {
                panic!("Invalid hex DID in snapshot record {record_key}, entry {idx}")
            });
            let expected_data = u64::from_str_radix(&test_record.data, 16).unwrap_or_else(|_| {
                panic!("Invalid hex data in snapshot record {record_key}, entry {idx}")
            });

            // Extract Snapshot DID (as defined in test ODX)
            let result_did = result_entry
                .get("DTCSnapshotRecordDid")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_else(|| {
                    panic!(
                        "Missing DTCSnapshotRecordDid in snapshot record {record_key}, entry {idx}"
                    )
                });
            // Extract Snapshot Data (as defined in test ODX)
            let result_did_data = result_entry
                .get("DTCSnapshotRecordDidData")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_else(|| {
                    panic!(
                        "Missing DTCSnapshotRecordDidData in snapshot record {record_key}, entry \
                         {idx}"
                    )
                });

            assert_eq!(
                expected_did, result_did,
                "Snapshot record {record_key}, entry {idx}: expected DID {expected_did:#06X}, got \
                 {result_did:#06X}"
            );
            assert_eq!(
                expected_data, result_did_data,
                "Snapshot record {record_key}, entry {idx}: expected data {expected_data:#010X}, \
                 got {result_did_data:#010X}"
            );
        }
    }
}

/// Asserts Fault Extended data based on ECU-Sim DTC Extended data
/// Extended Data section from CDA Fault response have the following structure:
///     "`extended_data_records`": {
///         "data": {
///             "01": {
///                 "DefaultTestExtDataStruct": {
///                     "DTCExtDataRecordData": 269554195
///                 },
///                 "Selector": 1
///             },
///             "02": {
///                 "DefaultTestExtDataStruct": {
///                     "DTCExtDataRecordData": 336926231
///                 },
///                 "Selector": 2
///             }
///         }
///     }
fn assert_dtc_extended_data(
    sim_ext_data: &Vec<ExtDataRecord>,
    result_extended_data: ExtendedDataRecords,
) {
    let result_ext_data = result_extended_data
        .data
        .expect("Expected extended_data_records.data field, but it is None");

    assert_eq!(
        sim_ext_data.len(),
        result_ext_data.len(),
        "Expected {} extended data record(s), got {}",
        sim_ext_data.len(),
        result_ext_data.len()
    );

    for test_ext in sim_ext_data {
        // Alias for easier access
        let record_key = &test_ext.record_number;

        // Record Number for comparison with Selector
        let expected_record_nr = u64::from_str_radix(record_key, 16).unwrap_or_else(|_| {
            panic!("Invalid hex record number '{record_key}' in test extended data")
        });

        // Convert expected Data into integer (as defined in ODX by DTCExtDataRecordData)
        let expected_data = u64::from_str_radix(&test_ext.data, 16)
            .unwrap_or_else(|_| panic!("Invalid hex data in extended data record {record_key}"));

        // Extract Ext Data entry based on record_number
        let result_entry = result_ext_data
            .get(record_key)
            .unwrap_or_else(|| panic!("Expected extended data entry with key '{record_key}'"));

        // Extract Record Data Structure object based on record_number
        let result_ext_data = result_entry
            .get("DefaultTestExtDataStruct")
            .unwrap_or_else(|| {
                panic!("Missing DefaultTestExtDataStruct in Extended Data record {record_key}")
            })
            // Extract Record Data into integer (as defined in ODX)
            .get("DTCExtDataRecordData")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| {
                panic!("Missing DTCExtDataRecordData in Extended Data record {record_key}")
            });

        // Extract Record Data Number (Selector) into integer (as defined in ODX)
        let result_ext_nr = result_entry
            .get("Selector")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| {
                panic!("Missing DTCExtDataRecordData in Extended Data record {record_key}")
            });

        assert_eq!(
            expected_record_nr, result_ext_nr,
            "Extended Data record {record_key}: expected Selector number {expected_record_nr}, \
             got {result_ext_nr}"
        );
        assert_eq!(
            expected_data, result_ext_data,
            "Extended Data record {record_key}: expected data {expected_data:#010X}, got \
             {result_ext_data:#010X}"
        );
    }
}

/// Test GET /faults/{fault-code} with non-existent fault code
#[tokio::test]
async fn test_get_nonexistent_fault() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Try to get a fault that doesn't exist - should return 400
    let path = format!("{ecu_endpoint}/faults/FFFFFF");
    let response = send_authenticated_cda_request(
        &test_env,
        &path,
        StatusCode::BAD_REQUEST,
        Method::GET,
        None,
        None,
    )
    .await;

    assert!(
        response.is_ok(),
        "Should return a BAD_REQUEST response for non-existent fault, but got {:?}",
        response.err(),
    );
}

/// Test GET /faults with empty fault memory. Every lease resets ecu-sim, which
/// empties the fault memories.
#[tokio::test]
async fn test_get_faults_empty() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Get faults - should return no faults with test_failed==true
    let faults = get_faults(&test_env, ecu_endpoint)
        .await
        .map(filter_failed_faults)
        .expect("Failed to get faults");
    assert_eq!(
        faults.len(),
        0,
        "Expected 0 failed faults when fault memory is empty, got {}",
        faults.len()
    );
}

fn filter_failed_faults(faults: Vec<Fault>) -> Vec<Fault> {
    faults
        .into_iter()
        .filter(|fault| fault.status.as_ref().and_then(|s| s.test_failed) == Some(true))
        .collect::<Vec<_>>()
}

/// Test that clearing faults with a user-defined scope works correctly.
///
/// This test verifies:
/// 1. Deleting a single DTC with a scope is rejected (`BadRequest`).
/// 2. Clearing all faults with a scope calls the configured service (31 01 42 00)
///    and clears only the `UserMem` faults in the ECU sim.
/// 3. Standard fault memory faults are not affected by the scoped clear.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Test scenario is easier to understand kept together"
)]
async fn test_dtc_deletion_user_memory() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";
    let user_memory = "UserMem";
    let scope = &test_env.config.faults.user_memory_scope;

    // Create and acquire lock
    let expiration_timeout = Duration::from_secs(30);
    let ecu_lock = locks::create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Add Standard DTCs
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "01E240".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add Standard DTC 0x01E240");

    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "039447".into(),
            status_mask: "0C".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add Standard DTC 0x039447");

    // Add UserMem DTCs
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        user_memory,
        &DtcMinimal {
            id: "0AA000".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add UserMem DTC 0x0AA000");

    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        user_memory,
        &DtcMinimal {
            id: "0BB111".into(),
            status_mask: "0C".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add UserMem DTC 0x0BB111");

    // Verify DTCs were added to both memories
    let standard_dtcs = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get Standard DTCs");
    assert_eq!(
        standard_dtcs.dtcs.len(),
        2,
        "Expected 2 Standard DTCs, got {}",
        standard_dtcs.dtcs.len()
    );

    let user_memory_dtcs = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, user_memory)
        .await
        .expect("Failed to get UserMem DTCs");
    assert_eq!(
        user_memory_dtcs.dtcs.len(),
        2,
        "Expected 2 UserMem DTCs, got {}",
        user_memory_dtcs.dtcs.len()
    );

    // Deleting all faults with an invalid scope should be rejected (BadRequest)
    delete_faults(
        &test_env,
        ecu_endpoint,
        None,
        Some("InvalidScope"),
        StatusCode::BAD_REQUEST,
    )
    .await
    .expect("Expected delete with invalid scope to be rejected");

    // Deleting a single DTC with a scope should be rejected (BadRequest)
    delete_faults(
        &test_env,
        ecu_endpoint,
        Some("0AA000"),
        Some(scope),
        StatusCode::BAD_REQUEST,
    )
    .await
    .expect("Expected single DTC deletion with scope to be rejected");

    // Verify nothing was deleted after the rejected request
    let user_memory_dtcs_after_reject = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, user_memory)
        .await
        .expect("Failed to get UserMem DTCs after rejected delete");
    assert_eq!(
        user_memory_dtcs_after_reject.dtcs.len(),
        2,
        "Expected 2 UserMem DTCs after rejected single delete, got {}",
        user_memory_dtcs_after_reject.dtcs.len()
    );

    // Clearing all faults with scope should clear UserMem faults only
    delete_faults(
        &test_env,
        ecu_endpoint,
        None,
        Some(scope),
        StatusCode::NO_CONTENT,
    )
    .await
    .expect("Failed to delete all faults with scope");

    // Verify UserMem faults were cleared
    let user_memory_dtcs_after_clear = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, user_memory)
        .await
        .expect("Failed to get UserMem DTCs after scoped clear");
    assert_eq!(
        user_memory_dtcs_after_clear.dtcs.len(),
        0,
        "Expected 0 UserMem DTCs after scoped clear, got {}",
        user_memory_dtcs_after_clear.dtcs.len()
    );

    // Standard fault memory should NOT be affected
    let standard_dtcs_after_clear = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get Standard DTCs after scoped clear");
    assert_eq!(
        standard_dtcs_after_clear.dtcs.len(),
        2,
        "Expected 2 Standard DTCs to remain after scoped clear, got {}",
        standard_dtcs_after_clear.dtcs.len()
    );

    // Verify the standard DTCs still exist
    let has_01e240 = standard_dtcs_after_clear
        .dtcs
        .iter()
        .any(|f| f.id == "1e240");
    assert!(has_01e240, "Standard DTC 0x01E240 should still exist");

    let has_039447 = standard_dtcs_after_clear
        .dtcs
        .iter()
        .any(|f| f.id == "39447");
    assert!(has_039447, "Standard DTC 0x039447 should still exist");

    // Now clear the standard fault memory by using the default scope
    let default_scope = &test_env.config.faults.default_scope;
    delete_faults(
        &test_env,
        ecu_endpoint,
        None,
        Some(default_scope),
        StatusCode::NO_CONTENT,
    )
    .await
    .expect("Failed to delete all faults with default scope");

    // Verify standard DTCs were cleared
    let standard_dtcs_after_default_scope_clear =
        ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
            .await
            .expect("Failed to get Standard DTCs after default scope clear");
    assert_eq!(
        standard_dtcs_after_default_scope_clear.dtcs.len(),
        0,
        "Expected 0 Standard DTCs after default scope clear, got {}",
        standard_dtcs_after_default_scope_clear.dtcs.len()
    );

    // Clean up - delete the ECU lock
    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// Returns the `ReadDTCInformation` (0x19) sub-functions of the recorded requests, in order.
///
/// The recorder stores each request as hex without separators, starting at the SID
/// (`WebserverRoutes.kt:117`), so the sub-function is characters 2..4.
/// Other services (e.g. `TesterPresent`) and consecutive identical requests (e.g. retries) are
/// ignored.
fn read_dtc_info_subfunctions(requests: &[String]) -> Vec<String> {
    let mut dtc_requests: Vec<_> = requests
        .iter()
        .map(|r| r.to_ascii_uppercase())
        .filter(|r| r.starts_with("19"))
        .collect();
    dtc_requests.dedup();
    dtc_requests
        .iter()
        .filter_map(|r| r.get(2..4).map(str::to_owned))
        .collect()
}

#[test]
fn test_read_dtc_info_subfunctions_ignores_only_identical_consecutive_requests() {
    let requests = [
        "1902ff",
        "1902FF",
        "3E00",
        "1902FF",
        "190401E240FF",
        "190401E241FF",
        "190601E240FF",
        "1902FF",
    ]
    .map(str::to_owned);

    assert_eq!(
        read_dtc_info_subfunctions(&requests),
        ["02", "04", "04", "06", "02"]
    );
}

#[test]
fn read_dtc_info_subfunctions_collapses_identical_retries() {
    let requests = [
        "1902ff",
        "1902FF",
        "190401E240FF",
        "3E00",
        "190401E240FF",
        "190601E240FF",
        "190601E241FF",
        "1917FF",
        "1902FF",
    ]
    .map(str::to_owned);

    assert_eq!(
        read_dtc_info_subfunctions(&requests),
        ["02", "04", "06", "06", "17", "02"]
    );
}

/// Test that reading DTCs by fault ID with a `UserFaultMemory` scope works correctly.
///
/// This test verifies:
/// 1. Reading a single DTC of `UserFaultMemory` requests only relevant subfunctions
///    0x19 0x17 followed by 0x19 0x18 and 0x19 0x19 and returns the correct DTC information.
/// 2. `FaultMem` read by status mask is not requested when reading by fault ID
///    with a `UserFaultMemory` scope.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "test scenario is easier to understand kept together"
)]
async fn test_dtc_read_by_fault_id_user_fault_memory() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let user_fault_memory = "UserMem";

    // create and acquire lock
    let expiration_timeout = Duration::from_secs(30);
    let ecu_lock = locks::create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // add UserMemory dtcs
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        user_fault_memory,
        &DtcMinimal {
            id: "01E245".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("failed to add UserMemory dtc 0x01E245");

    let user_memory_dtcs = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, user_fault_memory)
        .await
        .expect("failed to get UserMemory dtcs");
    assert_eq!(
        user_memory_dtcs.dtcs.len(),
        1,
        "expected 1 UserMemory dtc, got {}",
        user_memory_dtcs.dtcs.len()
    );

    // Start recording in ecu-sim to capture the requests made during the test
    let recorder = test_env
        .record(ecu_name)
        .await
        .expect("failed to start recording in ecu-sim");

    // Request Read of UserMemory DTC by fault ID
    let fault = get_fault(&test_env, ecu_endpoint, "01E245")
        .await
        .expect("Failed to get fault 0x01E245");

    assert_eq!(fault.code, "01E245");

    // Stop recording in ecu-sim to capture the requests made during the test
    let requests = recorder
        .stop()
        .await
        .expect("failed to stop recording in ecu-sim");

    // User Fault memory must be read with 0x17, 0x18, 0x19 only.
    assert_eq!(
        read_dtc_info_subfunctions(&requests),
        ["17", "18", "19"],
        "unexpected ReadDTCInformation requests for UserMem DTC 01E245, all requests: {requests:?}"
    );

    // clean up - delete the ecu lock
    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// Test that reading DTCs by fault ID with a Fault Memory scope works correctly.
///
/// This test verifies:
/// 1. Reading a single DTC of Fault Memory requests only relevant subfunctions 0x19 0x02
///    followed by 0x19 0x04 and 0x19 0x06 and returns the correct DTC information.
/// 2. `UserMemoryFaultMemory` read by status mask is not requested when reading by fault ID
///    with a `FaultMem` scope.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Test scenario is easier to understand kept together"
)]
async fn test_dtc_read_by_fault_id_fault_memory() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";

    // Create and acquire lock
    let expiration_timeout = Duration::from_secs(30);
    let ecu_lock = locks::create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Add Standard DTCs
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        fault_memory,
        &DtcMinimal {
            id: "01E240".into(),
            status_mask: "29".into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add Standard DTC 0x01E240");

    let std_dtcs = ecusim::get_dtcs(&test_env.ecu_sim, ecu_name, fault_memory)
        .await
        .expect("Failed to get Standard DTCs");
    assert!(
        !std_dtcs.dtcs.is_empty(),
        "Expected at least 1 Standard DTC, got 0"
    );

    // Start recording in ecu-sim to capture the requests made during the test
    let recorder = test_env
        .record(ecu_name)
        .await
        .expect("Failed to start recording in ecu-sim");

    // Request Read of Standard DTC by fault ID without specifying a scope (should default to Fault Memory)
    let fault = get_fault(&test_env, ecu_endpoint, "01E240")
        .await
        .expect("Failed to get fault 0x01E240");
    assert_eq!(fault.code, "01E240");

    // Stop recording in ecu-sim to capture the requests made during the test
    let requests = recorder
        .stop()
        .await
        .expect("Failed to stop recording in ecu-sim");

    // Fault memory must be read with 0x02, 0x04, 0x06 only.
    assert_eq!(
        read_dtc_info_subfunctions(&requests),
        ["02", "04", "06"],
        "unexpected ReadDTCInformation requests for Standard DTC 01E240, all requests: \
         {requests:?}"
    );

    // Clean up - delete the ECU lock
    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// User-memory fault status must come from `statusOfDTC`, not the DTC's low byte.
#[tokio::test]
async fn test_user_memory_fault_status_uses_status_byte() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let user_fault_memory = "UserMem";
    let dtc_code = "01E245";
    let status_mask = "29";

    // Different DTC and status bytes expose a shifted user-memory status lookup.
    ecusim::add_dtc(
        &test_env.ecu_sim,
        ecu_name,
        user_fault_memory,
        &DtcMinimal {
            id: dtc_code.into(),
            status_mask: status_mask.into(),
            emissions_related: false,
        },
    )
    .await
    .expect("Failed to add UserMem DTC in simulator");

    let faults = get_faults(&test_env, ecu_endpoint)
        .await
        .expect("Failed to get faults");
    let fault_by_id = get_fault(&test_env, ecu_endpoint, dtc_code)
        .await
        .expect("Failed to get UserMem fault by ID");

    let listed_fault = faults
        .into_iter()
        .find(|fault| fault.code == dtc_code)
        .expect("UserMem fault should be present in the fault collection");
    for (endpoint, fault) in [
        ("Fault collection", listed_fault),
        ("Fault by ID", fault_by_id),
    ] {
        let status = fault
            .status
            .expect("UserMem fault status should be present");
        assert_eq!(
            status.mask.as_deref(),
            Some(status_mask),
            "{endpoint}: UserMem DTC {dtc_code} must report status {status_mask}, not its low \
             byte 45"
        );
    }
}

#[tokio::test]
async fn test_grouped_snapshots_for_each_configured_dtc() {
    let env = TestEnv::builder().await.unwrap();
    for (code, status) in [("01E240", "29"), ("01E241", "08")] {
        ecusim::add_dtc(
            &env.ecu_sim,
            sovd::ECU_FSNR2000,
            "Standard",
            &DtcMinimal {
                id: code.to_owned(),
                status_mask: status.to_owned(),
                emissions_related: false,
            },
        )
        .await
        .unwrap();
    }
    let expected = serde_json::json!({
        "01": {
            "DTCSnapshotRecordNumberOfIdentifiers": 2,
            "DTCSnapshotRecord": [{
                "First": {"value": 10, "nested": {"left": 20, "right": 30}},
                "Second": {"second_value": 40}
            }]
        },
        "02": {
            "DTCSnapshotRecordNumberOfIdentifiers": 2,
            "DTCSnapshotRecord": [{
                "First": {"value": 11, "nested": {"left": 21, "right": 31}},
                "Second": {"second_value": 41}
            }]
        }
    });
    for code in ["01E240", "01E241"] {
        for encoding in ["base64", "hex"] {
            let path = format!(
                "{}/faults/{code}?include-snapshot-data=true&include-extended-data=false&\
                 include-schema=true&x-sovd2uds-binary-encoding={encoding}",
                sovd::COMPONENTS_FSNR2000_BASE
            );
            let response = send_authenticated_cda_request(
                &env,
                &path,
                StatusCode::OK,
                Method::GET,
                None,
                None,
            )
            .await
            .unwrap();
            let json = response_to_json(&response).unwrap();
            assert_eq!(json.pointer("/item/code"), Some(&serde_json::json!(code)));
            assert_eq!(
                json.pointer("/environment_data/snapshots/data"),
                Some(&expected)
            );
            assert!(
                json.get("errors")
                    .is_none_or(|errors| errors.as_array().is_some_and(Vec::is_empty)),
                "Unexpected fault errors: {json:#}"
            );
            assert!(
                json.pointer("/environment_data/extended_data_records")
                    .is_none_or(serde_json::Value::is_null)
            );
            let schema = json
                .get("schema")
                .expect("Snapshot schema should be present");
            let item_schema = schema
                .pointer(
                    "/environment_data/snapshots/data/additionalProperties/properties/\
                     DTCSnapshotRecord/items",
                )
                .expect("Snapshot item schema should be present");
            let groups = item_schema
                .pointer("/allOf/0/anyOf/0/properties")
                .expect("ENV-DATA groups should apply directly to the snapshot item");
            assert!(
                item_schema
                    .pointer("/properties/DTCSnapshotRecordData")
                    .is_none(),
                "{item_schema:#}"
            );
            assert!(groups.pointer("/First/properties/First").is_none());
            assert!(groups.pointer("/Second/properties/Second").is_none());
            assert_eq!(
                groups.pointer("/First/properties/nested/properties/left/type"),
                Some(&serde_json::json!("integer"))
            );
            assert_eq!(
                groups.pointer("/Second/properties/second_value/type"),
                Some(&serde_json::json!("integer"))
            );
        }
    }
}

/// Test that GET /faults returns ECU-reported DTCs with and without ODX references.
#[tokio::test]
async fn test_get_faults_with_and_without_odx_reference() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;
    let ecu_name = ECU_FLXC1000;
    let fault_memory = "Standard";

    // Scenario 1: Add a DTC that has a matching ODX reference.
    // Status mask 0x29 (binary 0010_1001):
    // - Bit 0: testFailed = true
    // - Bit 3: confirmedDTC = true
    // - Bit 5: testFailedSinceLastClear = true
    let dtc1 = DtcMinimal {
        id: "01E241".into(),
        status_mask: "29".into(),
        emissions_related: false,
    };

    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc1)
        .await
        .expect("Failed to add ODX-referenced DTC 0x01E241");

    // Scenario 2: Add an ECU-reported DTC without a matching ODX reference.
    // Use the same status mask (0x29) to verify that its status is preserved.
    let dtc2 = DtcMinimal {
        id: "01E246".into(),
        status_mask: "29".into(),
        emissions_related: false,
    };

    ecusim::add_dtc(&test_env.ecu_sim, ecu_name, fault_memory, &dtc2)
        .await
        .expect("Failed to add DTC 0x01E246 without an ODX reference");

    // Test GET /faults - both DTCs should be returned, including the one without an ODX reference.
    let faults = get_faults(&test_env, ecu_endpoint)
        .await
        .expect("Failed to get faults via SOVD");

    // Verify that the DTC with an ODX reference is returned with status mask 0x29.
    let fault1 = faults
        .iter()
        .find(|fault| fault.code == "01E241")
        .expect("Expected ODX-referenced DTC 0x01E241 to be present");

    assert_eq!(
        fault1.fault_name, "DTC Code 3",
        "Expected the ODX fault name for DTC 0x01E241"
    );
    assert_eq!(
        fault1.severity,
        Some(3),
        "Expected the ODX severity for DTC 0x01E241"
    );
    assert_eq!(
        fault1.display_code.as_deref(),
        Some("P123457"),
        "Expected the ODX display code for DTC 0x01E241"
    );
    assert_eq!(
        fault1
            .status
            .as_ref()
            .and_then(|status| status.mask.clone()),
        Some("29".to_string()),
        "Expected DTC 0x01E241 to have status mask 0x29"
    );

    // Verify that the ECU-reported DTC without an ODX reference is also returned.
    let fault2 = faults
        .iter()
        .find(|fault| fault.code == "01E246")
        .expect("Expected ECU-reported DTC 0x01E246 without an ODX reference to be present");

    // Verify fallback fault name and severity.
    assert_eq!(
        fault2.fault_name, "DTC description not available",
        "Expected fallback fault name for DTC without ODX reference"
    );

    assert_eq!(
        fault2.severity,
        Some(0),
        "Expected default severity 0 for DTC without ODX reference"
    );

    assert_eq!(
        fault2
            .status
            .as_ref()
            .and_then(|status| status.mask.clone()),
        Some("29".to_string()),
        "Expected DTC 0x01E246 to have status mask 0x29"
    );
}

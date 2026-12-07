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

//! Response bodies checked against the shape of the ISO 17978-3 examples.

use cda_interfaces::HashMap;
use http::{Method, StatusCode};
use serde_json::Value;

use crate::util::{
    ecusim::{self, DtcMinimal},
    endpoints::COMPONENTS_FLXC1000_BASE,
    http::{QueryParams, response_to_json, send_authenticated_cda_request},
    test_env::TestEnv,
};

/// Status keys of a fault (Table 61 Note, ISO 14229-1 Annex D.2.3).
const FAULT_STATUS_KEYS: [&str; 9] = [
    "testFailed",
    "testFailedThisOperationCycle",
    "pendingDTC",
    "confirmedDTC",
    "testNotCompletedSinceLastClear",
    "testFailedSinceLastClear",
    "testNotCompletedThisOperationCycle",
    "warningIndicatorRequested",
    "mask",
];

/// Table 61: DTC status keys follow ISO 14229-1, the filter accepts them with `1` and `true`.
#[tokio::test]
async fn test_fault_status_matches_standard() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_name = "flxc1000";
    let fault_memory = "Standard";

    ecusim::reset_sim(&test_env.ecu_sim)
        .await
        .expect("Failed to clear DTCs in simulator");
    // pendingDTC and confirmedDTC set.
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
    .expect("Failed to add DTC");

    for (key, value) in [("pendingDTC", "1"), ("confirmedDTC", "true")] {
        let query = QueryParams(HashMap::from_iter([(
            format!("status[{key}]"),
            value.to_owned(),
        )]));
        let response = send_authenticated_cda_request(
            &test_env,
            &format!("{COMPONENTS_FLXC1000_BASE}/faults"),
            StatusCode::OK,
            Method::GET,
            None,
            Some(&query),
        )
        .await
        .unwrap();
        let json = response_to_json(&response).unwrap();
        let items = json
            .get("items")
            .and_then(Value::as_array)
            .expect("Missing 'items'");
        let fault = items
            .iter()
            .find(|f| f.get("code") == Some(&Value::from("039447")))
            .unwrap_or_else(|| panic!("Filter status[{key}]={value} did not return the DTC"));
        let status = fault
            .get("status")
            .and_then(Value::as_object)
            .expect("Missing fault status");
        for status_key in status.keys() {
            assert!(
                FAULT_STATUS_KEYS.contains(&status_key.as_str()),
                "Unexpected status key '{status_key}'"
            );
        }
        assert_eq!(status.get("pendingDTC"), Some(&Value::Bool(true)));
        assert_eq!(status.get("confirmedDTC"), Some(&Value::Bool(true)));
        assert_eq!(status.get("testFailed"), Some(&Value::Bool(false)));
    }

    ecusim::reset_sim(&test_env.ecu_sim)
        .await
        .expect("Failed to clear DTCs in simulator");
}

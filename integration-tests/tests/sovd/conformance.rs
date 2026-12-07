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

use std::time::Duration;

use cda_interfaces::HashMap;
use http::{Method, StatusCode};
use opensovd_cda_lib::cda_version;
use serde_json::Value;

use crate::{
    sovd,
    util::{
        ecusim::{self, DtcMinimal},
        endpoints::COMPONENTS_FLXC1000_BASE,
        http::{
            QueryParams, Response, extract_field_from_json, response_to_json,
            send_authenticated_cda_request, send_request,
        },
        locks,
        test_env::TestEnv,
    },
};

/// Attributes of Table 53 the CDA may report for a component, plus its extensions.
const CAPABILITY_ATTRIBUTES: [&str; 18] = [
    "id",
    "name",
    "translation_id",
    "variant",
    "configurations",
    "bulk-data",
    "data",
    "data-lists",
    "faults",
    "operations",
    "updates",
    "modes",
    "subcomponents",
    "locks",
    "logs",
    "belongs-to",
    "communication-logs",
    "cyclic-subscriptions",
];
const CAPABILITY_EXTENSIONS: [&str; 6] = [
    "x-single-ecu-jobs",
    "sdgs",
    "last_seen",
    "genericservice",
    "x-sovd2uds-bulk-data",
    "x-sovd2uds-download",
];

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

async fn get_url(test_env: &TestEnv, path: &str) -> Value {
    let url = reqwest::Url::parse(&test_env.server_url(path.trim_start_matches('/')))
        .expect("Invalid URL");
    let response = send_request(StatusCode::OK, Method::GET, None, None, url)
        .await
        .unwrap_or_else(|e| panic!("GET {path} failed: {e:?}"));
    response_to_json(&response).expect("Failed to parse response")
}

async fn put_restart(
    test_env: &TestEnv,
    endpoint: &str,
    reset_type: &str,
    expected: StatusCode,
) -> Response {
    let body = serde_json::json!({ "parameters": { "ResetType": reset_type } });
    send_authenticated_cda_request(
        test_env,
        endpoint,
        expected,
        Method::PUT,
        Some(&body.to_string()),
        None,
    )
    .await
    .expect("Failed to send restart request")
}
#[tokio::test]
async fn test_version_info_matches_standard() {
    let test_env = TestEnv::builder().await.unwrap();

    for path in ["/version-info", "/sovd/version-info"] {
        let json = get_url(&test_env, path).await;
        let sovd_info = json
            .get("sovd_info")
            .and_then(Value::as_array)
            .expect("Missing 'sovd_info' array");
        let base_uris: Vec<&str> = sovd_info
            .iter()
            .map(|info| {
                assert_eq!(info.get("version"), Some(&Value::from("1.1.0")));
                let vendor_info = info.get("vendor_info").expect("Missing 'vendor_info'");
                assert_eq!(
                    vendor_info.get("name"),
                    Some(&Value::from("Eclipse OpenSOVD Classic Diagnostic Adapter"))
                );
                assert_eq!(
                    vendor_info.get("version"),
                    Some(&Value::from(cda_version()))
                );
                info.get("base_uri")
                    .and_then(Value::as_str)
                    .expect("Missing 'base_uri'")
            })
            .collect();
        assert_eq!(base_uris, ["/sovd/v1"], "{path}");
    }
}

/// The default base path serves the API without the former version alias.
#[tokio::test]
async fn test_only_configured_base_path_is_served() {
    let test_env = TestEnv::builder().await.unwrap();

    let v1 = get_url(&test_env, "/sovd/v1/components").await;
    assert!(v1.get("items").is_some());
    let url =
        reqwest::Url::parse(&test_env.server_url("vehicle/v15/components")).expect("Invalid URL");
    send_request(StatusCode::NOT_FOUND, Method::GET, None, None, url)
        .await
        .expect("Former base path must not be served");
}

#[tokio::test]
async fn test_custom_base_path_is_used_for_discovery_and_links() {
    let mut test_env = TestEnv::builder().await.unwrap();
    let mut config = test_env.default_config().clone();
    config.sovd_api.base_path = "/diagnostics/v2".to_owned();
    test_env.replace_cda(&config).await.unwrap();

    let info = get_url(&test_env, "/diagnostics/version-info").await;
    assert_eq!(
        info.pointer("/sovd_info/0/base_uri"),
        Some(&Value::from("/diagnostics/v2"))
    );
    assert_eq!(
        info.get("sovd_info")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    let root = get_url(&test_env, "/diagnostics/v2").await;
    for key in ["components", "apps", "functions", "locks", "data"] {
        assert!(
            root.get(key)
                .and_then(Value::as_str)
                .is_some_and(|link| link.contains("/diagnostics/v2/")),
            "{key}: {root}"
        );
    }
    let app = get_url(&test_env, "/diagnostics/v2/apps/sovd2uds").await;
    assert!(
        app.get("data")
            .and_then(Value::as_str)
            .is_some_and(|link| link.contains("/diagnostics/v2/"))
    );

    let url = reqwest::Url::parse(&test_env.server_url("sovd/v1/components")).expect("Invalid URL");
    send_request(StatusCode::NOT_FOUND, Method::GET, None, None, url)
        .await
        .expect("Default base path must not be served after an override");
}

#[tokio::test]
async fn test_legacy_base_path_can_be_configured() {
    let mut test_env = TestEnv::builder().await.unwrap();
    let mut config = test_env.default_config().clone();
    config.sovd_api.base_path = "/vehicle/v15".to_owned();
    test_env.replace_cda(&config).await.unwrap();

    let info = get_url(&test_env, "/vehicle/version-info").await;
    assert_eq!(
        info.pointer("/sovd_info/0/base_uri"),
        Some(&Value::from("/vehicle/v15"))
    );
    let components = get_url(&test_env, "/vehicle/v15/components").await;
    assert!(components.get("items").is_some());

    let url = reqwest::Url::parse(&test_env.server_url("sovd/v1/components")).expect("Invalid URL");
    send_request(StatusCode::NOT_FOUND, Method::GET, None, None, url)
        .await
        .expect("Default base path must not be served after an override");
}

/// Table 53: only standard attributes (and the documented extensions) are reported,
/// collection links are strings, and `variant` is a map of strings.
#[tokio::test]
async fn test_capability_document_matches_standard() {
    let test_env = TestEnv::builder().await.unwrap();

    let ecu = sovd::get_ecu_component(
        test_env.default_config(),
        COMPONENTS_FLXC1000_BASE,
        StatusCode::OK,
        None,
    )
    .await
    .unwrap();
    let ecu = ecu
        .as_object()
        .expect("Capability document is not an object");

    for (key, value) in ecu {
        assert!(
            CAPABILITY_ATTRIBUTES.contains(&key.as_str())
                || CAPABILITY_EXTENSIONS.contains(&key.as_str()),
            "Unexpected attribute '{key}' in capability document"
        );
        if !matches!(key.as_str(), "variant" | "sdgs") {
            assert!(
                value.is_string(),
                "Attribute '{key}' is not a string: {value}"
            );
        }
    }
    for collection in ["locks", "operations", "faults", "modes", "data"] {
        assert!(
            ecu.get(collection).is_some(),
            "Missing '{collection}' link in capability document"
        );
    }

    let variant = ecu
        .get("variant")
        .and_then(Value::as_object)
        .expect("Missing 'variant' map");
    assert!(variant.values().all(Value::is_string), "{variant:?}");
    assert_eq!(variant.get("logical_address"), Some(&Value::from("0x1000")));
    assert!(variant.contains_key("name"));
    assert!(
        !variant.contains_key("state"),
        "Entity state belongs to the status resource"
    );
}

/// Section 7.19.2 status and section 7.19.4 restart, mapped to `ECUReset` (section 8.7).
#[tokio::test]
async fn test_entity_status_and_restart() {
    let test_env = TestEnv::builder().await.unwrap();
    let status_endpoint = format!("{COMPONENTS_FLXC1000_BASE}/status");
    let restart_endpoint = format!("{status_endpoint}/restart");

    let status = response_to_json(
        &send_authenticated_cda_request(
            &test_env,
            &status_endpoint,
            StatusCode::OK,
            Method::GET,
            None,
            None,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(status.get("status"), Some(&Value::from("ready")));
    assert_eq!(status.get("x-sovd2uds-state"), Some(&Value::from("Online")));
    assert!(
        status
            .get("restart")
            .and_then(Value::as_str)
            .is_some_and(|href| href.ends_with("/components/flxc1000/status/restart")),
        "Missing restart link: {status}"
    );

    // Restarting needs write access, i.e. a lock.
    put_restart(
        &test_env,
        &restart_endpoint,
        "hardreset",
        StatusCode::CONFLICT,
    )
    .await;

    let ecu_lock = locks::create_lock(
        Duration::from_secs(60),
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    let response = put_restart(
        &test_env,
        &restart_endpoint,
        "hardreset",
        StatusCode::ACCEPTED,
    )
    .await;
    assert!(
        response
            .header(http::header::LOCATION)
            .and_then(|location| location.to_str().ok())
            .is_some_and(|location| location.ends_with("/components/flxc1000/status")),
        "Missing Location header pointing at the status resource"
    );

    put_restart(
        &test_env,
        &restart_endpoint,
        "notareset",
        StatusCode::BAD_REQUEST,
    )
    .await;

    locks::lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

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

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
use std::{collections::HashMap, time::Duration};

use http::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::json;
use sovd_interfaces::{
    apps::sovd2uds::data::network_structure::get::Response as NetworkStructureResponse,
    components::ecu::modes::{self, dtcsetting, security_and_session::put::RequestSeedResponse},
};

use crate::{
    sovd::{
        self, ECU_FLXC1000, ECU_FSNR2000, ECU_HOVR4000, ECU_JGWT5000, ECU_TMCC3000,
        compute_security_key, ecu_entity_status, ecu_status, force_variant_detection,
        get_ecu_component, put_mode, variant_name,
    },
    util::{
        TestingError,
        ecusim::{self},
        endpoints::APPS_SOVD2UDS_DATA_NETWORKSTRUCTURE,
        http::{
            QueryParams, extract_field_from_json, response_to_json, response_to_t,
            send_authenticated_cda_request, send_cda_request, vehicle_url,
        },
        locks::{self, create_lock, lock_operation},
        test_env::{TestEnv, Transport, skip_unless},
    },
};

/// Reads the Identification DID from the ECU over its transport. Unlike the
/// component listing (served from the loaded MDD even when the ECU is dead),
/// this request only succeeds if the ECU actually answers on the bus, so it
/// proves end-to-end liveness.
async fn assert_ecu_answers_on_bus(test_env: &TestEnv, ecu_endpoint: &str) {
    let response = send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/data/identification"),
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await
    .expect("live Identification read over the bus should succeed");
    let json = response_to_json(&response).expect("data response should be JSON");
    assert!(
        json.to_string().contains("Identification"),
        "data response should contain the Identification parameter: {json}"
    );
}

/// This ECU is missing comm parameters and thus must be configured via the configuration file.
/// The test verifies that the ECU is reachable and reports the correct name and state.
#[tokio::test]
async fn test_tmcc3000_ecu_online() {
    let test_env = TestEnv::builder().await.unwrap();

    let json = get_ecu_component(
        &test_env.config,
        sovd::COMPONENTS_TMCC3000_BASE,
        StatusCode::OK,
        None,
    )
    .await
    .expect("TMCC3000 component should be reachable via SOVD API");

    let name = json
        .get("name")
        .and_then(|v| v.as_str())
        .expect("Response should contain 'name' field");
    assert_eq!(
        name.to_lowercase(),
        ECU_TMCC3000,
        "Component name should be tmcc3000"
    );

    assert_ecu_answers_on_bus(&test_env, sovd::COMPONENTS_TMCC3000_BASE).await;
}

/// The `bulk-data` collection of a component is an alias of `x-sovd2uds-bulk-data`:
/// both list the same categories and the same embedded files. The deprecated alias is
/// always linked, `bulk-data` only if the MDD embeds files.
#[tokio::test]
async fn test_component_bulk_data_alias() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu = sovd::COMPONENTS_FLXC1000_BASE;

    let component = get_ecu_component(&test_env.config, ecu, StatusCode::OK, None)
        .await
        .expect("FLXC1000 component should be reachable");
    let deprecated_href: String = extract_field_from_json(&component, "x-sovd2uds-bulk-data")
        .unwrap_or_else(|e| panic!("capability document should link x-sovd2uds-bulk-data: {e:?}"));
    assert!(
        deprecated_href.ends_with(&format!("{ecu}/x-sovd2uds-bulk-data")),
        "x-sovd2uds-bulk-data link: {deprecated_href}"
    );

    let mut listings = Vec::new();
    for collection in ["bulk-data", "x-sovd2uds-bulk-data"] {
        let mut ids = Vec::new();
        for path in [
            collection.to_owned(),
            format!("{collection}/mdd-embedded-files"),
        ] {
            let response = send_authenticated_cda_request(
                &test_env,
                &format!("{ecu}/{path}"),
                StatusCode::OK,
                Method::GET,
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("GET {path} should succeed: {e:?}"));
            let items: Vec<serde_json::Value> =
                extract_field_from_json(&response_to_json(&response).unwrap(), "items").unwrap();
            ids.push(
                items
                    .iter()
                    .map(|item| item.get("id").cloned())
                    .collect::<Vec<_>>(),
            );
        }
        listings.push(ids);
    }
    assert_eq!(
        listings.first(),
        listings.get(1),
        "bulk-data and x-sovd2uds-bulk-data should list the same resources"
    );

    // `bulk-data` is only linked if the MDD embeds files (ISO 17978-3 Table 53 C1).
    let has_embedded_files = listings
        .get(1)
        .and_then(|ids| ids.get(1))
        .is_some_and(|files| !files.is_empty());
    assert_eq!(
        component.get("bulk-data").is_some(),
        has_embedded_files,
        "bulk-data link must be present exactly if the MDD embeds files"
    );
    if let Ok(href) = extract_field_from_json::<String>(&component, "bulk-data") {
        assert!(
            href.ends_with(&format!("{ecu}/bulk-data")),
            "bulk-data link: {href}"
        );
    }
}

/// [[ itest~sovd-api-ecu-status-restart, ECU status and restart over HTTP, itest ]]
#[tokio::test]
async fn test_status_restart_end_to_end() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu = sovd::COMPONENTS_FLXC1000_BASE;
    let status_path = format!("{ecu}/status");
    let restart_path = format!("{status_path}/restart");
    let body = r#"{"parameters":{"ResetType":"hardreset"}}"#;

    send_authenticated_cda_request(
        &test_env,
        &restart_path,
        StatusCode::CONFLICT,
        Method::PUT,
        Some(body),
        None,
    )
    .await
    .expect("restart without a write lock must be rejected");

    let lock = locks::Lock::acquire(
        &test_env,
        locks::COMPONENTS_FLXC1000_LOCKS,
        locks::default_timeout(),
    )
    .await;
    force_variant_detection(&test_env, ecu).await.unwrap();

    let response = send_authenticated_cda_request(
        &test_env,
        &status_path,
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await
    .expect("status request should succeed");
    let status = response_to_json(&response).unwrap();
    assert_eq!(status.get("status"), Some(&json!("ready")));
    assert_eq!(
        status.get("restart"),
        Some(&json!(vehicle_url(&test_env.config, &restart_path)))
    );

    for invalid_body in [r"{}", r#"{"parameters":{"ResetType":"invalid"}}"#] {
        send_authenticated_cda_request(
            &test_env,
            &restart_path,
            StatusCode::BAD_REQUEST,
            Method::PUT,
            Some(invalid_body),
            None,
        )
        .await
        .expect("invalid restart request must be rejected");
    }

    switch_session("extended", &test_env, ecu, StatusCode::OK)
        .await
        .unwrap();
    let response = send_authenticated_cda_request(
        &test_env,
        &restart_path,
        StatusCode::ACCEPTED,
        Method::PUT,
        Some(body),
        None,
    )
    .await
    .expect("restart should be accepted");
    assert_eq!(
        response
            .header(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        vehicle_url(&test_env.config, &status_path)
    );
    assert_eq!(
        session(&test_env, ecu).await.unwrap().value.to_lowercase(),
        "default"
    );
    lock.release(&test_env).await;
}

/// [[ itest~sovd-api-ecu-restart-nrc, ECU restart negative response over HTTP, itest ]]
#[tokio::test]
async fn test_status_restart_nrc_end_to_end() {
    const INTERCEPTOR: &str = "restart_nrc";
    let test_env = TestEnv::builder().await.unwrap();
    let ecu = sovd::COMPONENTS_FLXC1000_BASE;
    let lock = locks::Lock::acquire(
        &test_env,
        locks::COMPONENTS_FLXC1000_LOCKS,
        locks::default_timeout(),
    )
    .await;
    force_variant_detection(&test_env, ecu).await.unwrap();
    ecusim::set_interceptor(&test_env.ecu_sim, "FLXC1000", INTERCEPTOR, "1101", "7f1122")
        .await
        .expect("failed to install reset interceptor");

    let response = send_authenticated_cda_request(
        &test_env,
        &format!("{ecu}/status/restart"),
        StatusCode::BAD_GATEWAY,
        Method::PUT,
        Some(r#"{"parameters":{"ResetType":"hardreset"}}"#),
        None,
    )
    .await;
    ecusim::clear_interceptor(&test_env.ecu_sim, "FLXC1000", INTERCEPTOR)
        .await
        .expect("failed to remove reset interceptor");
    let error = response_to_json(&response.expect("negative reset response should return 502"))
        .expect("negative reset response should be JSON");
    assert_eq!(error.get("error_code"), Some(&json!("error-response")));
    assert_eq!(error.pointer("/parameters/NRC"), Some(&json!(0x22)));
    assert_eq!(error.pointer("/parameters/SID"), Some(&json!(0x11)));
    lock.release(&test_env).await;
}

/// HOVR4000 uses a non-default protocol (`DMC_DoIP`) in its MDD. The global
/// protocol is `UDS_Ethernet_DoIP_DOBT`, so without a per-ECU protocol override
/// the CDA would fail to load this ECU.  The test verifies that the per-ECU
/// `protocol` config override works correctly.
#[tokio::test]
async fn test_hovr4000_per_ecu_protocol_override() {
    let test_env = TestEnv::builder().await.unwrap();

    let json = get_ecu_component(
        &test_env.config,
        sovd::COMPONENTS_HOVR4000_BASE,
        StatusCode::OK,
        None,
    )
    .await
    .expect("HOVR4000 component should be reachable when per-ECU protocol override is set");

    let name = json
        .get("name")
        .and_then(|v| v.as_str())
        .expect("Response should contain 'name' field");
    assert_eq!(
        name.to_lowercase(),
        ECU_HOVR4000,
        "Component name should be hovr4000"
    );

    assert_ecu_answers_on_bus(&test_env, sovd::COMPONENTS_HOVR4000_BASE).await;
}

/// JGWT5000 has a non-default protocol (`DMC_DoIP`) in its MDD but no per-ECU
/// protocol override.  With `ignore_protocol` enabled, `into_db_protocol` falls
/// back to the single DB protocol and com-param lookup matches by name alone.
#[tokio::test]
async fn test_jgwt5000_ignore_protocol_with_db_protocol() {
    let test_env = TestEnv::builder().await.unwrap();

    let json = get_ecu_component(
        &test_env.config,
        sovd::COMPONENTS_JGWT5000_BASE,
        StatusCode::OK,
        None,
    )
    .await
    .expect("JGWT5000 component should be reachable with ignore_protocol and no protocol override");

    let name = json
        .get("name")
        .and_then(|v| v.as_str())
        .expect("Response should contain 'name' field");
    assert_eq!(
        name.to_lowercase(),
        ECU_JGWT5000,
        "Component name should be jgwt5000"
    );

    assert_ecu_answers_on_bus(&test_env, sovd::COMPONENTS_JGWT5000_BASE).await;
}

/// A CAN-only ECU must be usable purely from configuration: TMCC3000's MDD
/// carries no `DoIP` addressing and its CAN request/response IDs come
/// exclusively from `[[can.ecu_mappings]]` plus the per-ECU protocol
/// handling in the test config (in mixed mode additionally a transport
/// override pins it to CAN). The test asserts the ECU is actually served
/// over a CAN network address and answers a live read on the bus.
#[tokio::test]
async fn test_can_only_ecu_from_configuration() {
    if skip_unless(
        Transport::uses_can,
        "needs the CAN transport (pure-CAN or mixed mode)",
    ) {
        return;
    }
    let test_env = TestEnv::builder().await.unwrap();

    // Live read proves the ECU answers on the bus at all.
    assert_ecu_answers_on_bus(&test_env, sovd::COMPONENTS_TMCC3000_BASE).await;

    // The network structure must serve TMCC3000 behind a CAN network address
    // (can:// scheme) carrying the configured request/response CAN IDs.
    let response = send_cda_request(
        &test_env.config,
        APPS_SOVD2UDS_DATA_NETWORKSTRUCTURE,
        StatusCode::OK,
        Method::GET,
        None,
        None,
        None,
    )
    .await
    .expect("network structure should be readable");
    let json = response_to_json(&response).expect("network structure should be JSON");
    let gateways: Vec<&serde_json::Value> = json
        .get("data")
        .and_then(|d| d.as_array())
        .map(|structures| {
            structures
                .iter()
                .filter_map(|ns| ns.get("Gateways").and_then(|g| g.as_array()))
                .flatten()
                .collect()
        })
        .unwrap_or_default();
    let tmcc3000_gateway = gateways
        .iter()
        .find(|gw| {
            gw.get("Ecus")
                .and_then(|ecus| ecus.as_array())
                .is_some_and(|ecus| {
                    ecus.iter().any(|ecu| {
                        ecu.get("Qualifier")
                            .and_then(|q| q.as_str())
                            .is_some_and(|q| q.eq_ignore_ascii_case(ECU_TMCC3000))
                    })
                })
        })
        .unwrap_or_else(|| panic!("TMCC3000 missing from network structure: {json}"));
    let network_address = tmcc3000_gateway
        .get("NetworkAddress")
        .and_then(|a| a.as_str())
        .expect("gateway should have a network address");
    assert!(
        network_address.starts_with("can://"),
        "TMCC3000 should be served over CAN, got network address {network_address}"
    );
    assert!(
        network_address.contains("0x730") && network_address.contains("0x738"),
        "CAN address should carry the configured request/response IDs: {network_address}"
    );
}

#[allow(clippy::too_many_lines, reason = "Makes sense to keep test together")]
#[tokio::test]
async fn test_ecu_session_switching() {
    // TODO(can): SecurityAccess seed/key/lock sequencing is not yet reliable
    // over the CAN transport. Re-enable once the CAN session/security path
    // is hardened, see #444
    if skip_unless(
        Transport::uses_doip,
        "SecurityAccess sequencing not yet supported over CAN",
    ) {
        return;
    }
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // We have no lock yet, thus the CDA should reject the request to send the key.
    send_key(
        "Level_5".to_owned(),
        "0x42".to_owned(),
        &test_env,
        ecu_endpoint,
        StatusCode::CONFLICT,
    )
    .await
    .unwrap();

    let expiration_timeout = Duration::from_secs(60);
    let ecu_lock = create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Lock the ECU
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::OK,
        Method::GET,
    )
    .await;

    force_variant_detection(&test_env, ecu_endpoint)
        .await
        .unwrap();

    let ecu = ecu_status(&test_env, ecu_endpoint).await.unwrap();
    assert!(ecu.name.eq_ignore_ascii_case(ECU_FLXC1000));
    assert_eq!(variant_name(&ecu), "FLXC1000_App_0101");

    switch_session(
        "this status does not exist",
        &test_env,
        ecu_endpoint,
        StatusCode::NOT_FOUND,
    )
    .await
    .unwrap();

    // Get the active diagnostic session using the Configuration GET method.
    let get_config_result = get_configurations(
        &test_env,
        ecu_endpoint,
        "activediagnosticsessiondataidentifier",
    )
    .await
    .unwrap();

    assert_eq!(
        get_config_result.id,
        "activediagnosticsessiondataidentifier"
    );
    let session_type = get_config_result
        .data
        .get("EcuSessionType")
        .and_then(|v| v.as_str())
        .expect("Missing or invalid EcuSessionType");
    assert_eq!(session_type, "Default");

    let switch_session_result = switch_session("extended", &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(switch_session_result.value.to_lowercase(), "extended");
    let session_result = session(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(session_result.value.to_lowercase(), "extended");
    assert_eq!(session_result.name, Some("Diagnostic session".to_owned()));

    // After switching to extended session, fetch again using configuraion GET and verify.
    let get_config_result = get_configurations(
        &test_env,
        ecu_endpoint,
        "activediagnosticsessiondataidentifier",
    )
    .await
    .unwrap();

    assert_eq!(
        get_config_result.id,
        "activediagnosticsessiondataidentifier"
    );
    let session_type = get_config_result
        .data
        .get("EcuSessionType")
        .and_then(|v| v.as_str())
        .expect("Missing or invalid EcuSessionType");
    assert_eq!(session_type, "Extended");

    // Reset the ECU using the reset service and verify the session goes back to default
    reset_ecu("hardreset", &test_env, ecu_endpoint, StatusCode::NO_CONTENT)
        .await
        .unwrap();

    let session_result_after_reset = session(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(
        session_result_after_reset.value.to_lowercase(),
        "default",
        "Session should be back to default after hard reset"
    );

    // Switch back to extended session so the remaining test steps work
    let switch_back_result = switch_session("extended", &test_env, ecu_endpoint, StatusCode::OK)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(switch_back_result.value.to_lowercase(), "extended");

    // switch ECU sim state to BOOT
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "BOOT")
        .await
        .unwrap();
    force_variant_detection(&test_env, ecu_endpoint)
        .await
        .unwrap();
    let ecu = ecu_status(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(variant_name(&ecu), "FLXC1000_Boot_Variant");

    let seed_response = request_seed("Level_5_RequestSeed".to_owned(), &test_env, ecu_endpoint)
        .await
        .unwrap()
        .unwrap();

    // Key is too short
    send_key(
        "Level_5".to_owned(),
        "0x42".to_owned(),
        &test_env,
        ecu_endpoint,
        StatusCode::BAD_GATEWAY,
    )
    .await
    .unwrap();

    send_key(
        "Level_5".to_owned(),
        seed_response.seed.request_seed.clone(),
        &test_env,
        ecu_endpoint,
        StatusCode::BAD_GATEWAY,
    )
    .await
    .unwrap();

    let key = compute_security_key(&seed_response.seed.request_seed);

    send_key(
        "Level_5".to_owned(),
        key,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap();
    let security_result = security(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(security_result.value, "Level_5");
    assert_eq!(security_result.name, Some("Security access".to_owned()));

    // Delete the ECU lock
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// A `RequestSeed` parameter must be encoded into the UDS request; FSNR2000's
/// simulator rejects the seed request unless it receives the configured byte.
#[tokio::test]
async fn request_seed_forwards_parameters_to_fsnr2000() {
    if skip_unless(
        Transport::uses_doip,
        "SecurityAccess sequencing not yet supported over CAN",
    ) {
        return;
    }

    let test_env = TestEnv::builder()
        .await
        .expect("test environment should start");
    let ecu_endpoint = sovd::COMPONENTS_FSNR2000_BASE;
    let lock_endpoint = format!("{ecu_endpoint}/locks");

    let ecu_lock = create_lock(
        Duration::from_secs(60),
        &lock_endpoint,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id = extract_field_from_json::<String>(
        &response_to_json(&ecu_lock).expect("lock response should be JSON"),
        "id",
    )
    .expect("lock response should contain an id");
    lock_operation(
        &lock_endpoint,
        Some(&lock_id),
        &test_env,
        StatusCode::OK,
        Method::GET,
    )
    .await;

    ecusim::switch_variant(&test_env.ecu_sim, "FSNR2000", "BOOT")
        .await
        .expect("FSNR2000 should switch to the boot variant");
    force_variant_detection(&test_env, ecu_endpoint)
        .await
        .expect("FSNR2000 boot variant should be detected");

    assert_request_seed_rejected(&test_env, ecu_endpoint, None, StatusCode::BAD_REQUEST).await;

    let mut parameters = HashMap::new();
    parameters.insert("Invalid".to_owned(), json!(0x5A));
    assert_request_seed_rejected(
        &test_env,
        ecu_endpoint,
        Some(parameters),
        StatusCode::BAD_REQUEST,
    )
    .await;

    let mut parameters = HashMap::new();
    parameters.insert("SeedRequestParameter".to_owned(), json!(0x5B));
    assert_request_seed_rejected(
        &test_env,
        ecu_endpoint,
        Some(parameters),
        StatusCode::BAD_GATEWAY,
    )
    .await;

    let recorder = test_env
        .record(ECU_FSNR2000)
        .await
        .expect("FSNR2000 recording should start");

    let mut parameters = HashMap::new();
    parameters.insert("SeedRequestParameter".to_owned(), json!(0x5A));
    let response: Option<RequestSeedResponse> = put_mode(
        &test_env,
        ecu_endpoint,
        "security",
        sovd_interfaces::components::ecu::modes::security_and_session::put::Request {
            value: "Level_5_RequestSeed".to_owned(),
            mode_expiration: None,
            key: None,
            parameters: Some(parameters),
        },
        StatusCode::OK,
    )
    .await
    .expect("RequestSeed with parameters should succeed");
    assert!(response.is_some(), "RequestSeed should return a seed");

    let frames = recorder
        .stop()
        .await
        .expect("FSNR2000 recording should stop");
    assert!(
        frames.contains(&"27055A".to_owned()),
        "expected RequestSeed parameter frame 27055A, got: {frames:?}"
    );
}

#[tokio::test]
async fn send_key_rejects_request_seed_parameters() {
    if skip_unless(
        Transport::uses_doip,
        "SecurityAccess sequencing not yet supported over CAN",
    ) {
        return;
    }
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    let ecu_lock = create_lock(
        Duration::from_secs(60),
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id = extract_field_from_json::<String>(
        &response_to_json(&ecu_lock).expect("lock response should be JSON"),
        "id",
    )
    .expect("lock response should contain an id");
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::OK,
        Method::GET,
    )
    .await;

    let mut parameters = HashMap::new();
    parameters.insert("Foo".to_owned(), json!(90));
    let response: Option<modes::security_and_session::put::Response<String>> = put_mode(
        &test_env,
        ecu_endpoint,
        "security",
        modes::security_and_session::put::SecurityRequest {
            value: "Level_5".to_owned(),
            mode_expiration: None,
            key: Some(modes::security_and_session::put::ModeKey {
                send_key: "0x12 0x34".to_owned(),
            }),
            parameters: Some(parameters),
        },
        StatusCode::BAD_REQUEST,
    )
    .await
    .expect("SendKey with RequestSeed parameters should be rejected");
    assert!(
        response.is_none(),
        "a rejected SendKey should not return a body"
    );

    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// Triggers variant detection on `ecu_endpoint` while holding the vehicle lock,
/// expecting `status`.
async fn variant_detection_with_vehicle_lock(
    test_env: &TestEnv,
    ecu_endpoint: &str,
    status: StatusCode,
) {
    let vehicle_lock = create_lock(
        Duration::from_secs(60),
        locks::LOCKS,
        StatusCode::CREATED,
        test_env,
    )
    .await;
    let vehicle_lock_json =
        response_to_json(&vehicle_lock).expect("vehicle lock response is not JSON");
    let vehicle_lock_id = extract_field_from_json::<String>(&vehicle_lock_json, "id")
        .expect("vehicle lock response has no id");
    send_authenticated_cda_request(test_env, ecu_endpoint, status, Method::PUT, None, None)
        .await
        .expect("variant detection returned an unexpected status");
    lock_operation(
        locks::LOCKS,
        Some(&vehicle_lock_id),
        test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

#[tokio::test]
async fn test_variant_detection_requires_token_and_lock() {
    let test_env = TestEnv::builder().await.unwrap();

    for method in [Method::PUT, Method::POST] {
        send_cda_request(
            &test_env.config,
            sovd::COMPONENTS_FLXC1000_BASE,
            StatusCode::UNAUTHORIZED,
            method.clone(),
            None,
            None,
            None,
        )
        .await
        .expect("variant detection without a token must be rejected");

        send_authenticated_cda_request(
            &test_env,
            sovd::COMPONENTS_FLXC1000_BASE,
            StatusCode::CONFLICT,
            method,
            None,
            None,
        )
        .await
        .expect("variant detection without a lock must be rejected");
    }

    let ecu_lock = create_lock(
        Duration::from_secs(60),
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    for method in [Method::PUT, Method::POST] {
        send_authenticated_cda_request(
            &test_env,
            sovd::COMPONENTS_FLXC1000_BASE,
            StatusCode::OK,
            method,
            None,
            None,
        )
        .await
        .expect("variant detection with an ECU lock must succeed");
    }

    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

#[tokio::test]
async fn test_variant_detection_duplicates() {
    // DoIP-only: relies on spontaneous VAM announcements and restarts the sim's
    // DoIP entities (which has no CAN-hub equivalent), so it cannot run over the
    // CAN transport.
    if skip_unless(
        Transport::uses_doip,
        "depends on DoIP VAM announcements and sim restart",
    ) {
        return;
    }
    let mut test_env = TestEnv::builder().await.unwrap();

    // Switch variant, and check if the NG variant is now online.
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "APPLICATION")
        .await
        .unwrap();
    force_variant_detection(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();
    let ecu = ecu_status(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();
    let entity_status = ecu_entity_status(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();
    assert_eq!(
        entity_status.state,
        sovd_interfaces::components::ecu::State::Online
    );
    assert_eq!(
        ecu.variant
            .get(sovd_interfaces::components::ecu::variant::LOGICAL_ADDRESS)
            .map(String::as_str),
        Some("0x1000")
    );

    // Switch variant, and check if the NG variant is now online.
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "APPLICATION2")
        .await
        .unwrap();
    force_variant_detection(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::Duplicate,
    )
    .await;

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Online,
    )
    .await;

    // No variant associated with APPLICATION3, check if both ECUs are marked as NoVariantDetected
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "APPLICATION3")
        .await
        .unwrap();
    force_variant_detection(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::NoVariantDetected,
    )
    .await;
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::NoVariantDetected,
    )
    .await;

    // Stop sim and check if ECUs are marked as disconnected after variant detection
    test_env.stop_ecu_sim().await.unwrap();
    // The ECU is unreachable, so an ECU lock cannot be acquired; the vehicle
    // lock grants the write access variant detection needs.
    variant_detection_with_vehicle_lock(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        StatusCode::GATEWAY_TIMEOUT,
    )
    .await;

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::Disconnected,
    )
    .await;
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Disconnected,
    )
    .await;

    // restart CDA while sim is offline and check if ECUs are marked as offline
    let config = test_env.default_config().clone();
    test_env.replace_cda(&config).await.unwrap();
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::Offline,
    )
    .await;
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Offline,
    )
    .await;

    // restart sim and wait for ECUs to come online,
    // status should be detected without manual variant detection
    test_env.start_ecu_sim().await.unwrap();

    // wait in loop, to check if the CDA receives the spontaneous VAM when is online
    for attempt in 0..=5 {
        let status = ecu_entity_status(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
            .await
            .expect("failed to get ecu status");

        if status.state == sovd_interfaces::components::ecu::State::Online {
            break;
        }

        assert!(
            attempt < 5,
            "ECU did not come online in time, status {status:?}"
        );
        cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(1)).await;
    }

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Duplicate,
    )
    .await;
}

#[tokio::test]
async fn test_network_structure_uses_detected_ecu_as_gateway() {
    // Duplicate ECU descriptions are detected through DoIP VAMs, so this
    // regression test is not applicable to the CAN transport.
    if skip_unless(
        Transport::uses_doip,
        "test_network_structure_uses_detected_ecu_as_gateway depends on DoIP VAM announcements",
    ) {
        return;
    }

    let test_env = TestEnv::builder().await.unwrap();
    let auth = test_env.auth_header().await.unwrap();

    // Switch variant and check that the network structure updates accordingly.
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "APPLICATION2")
        .await
        .unwrap();
    force_variant_detection(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::Duplicate,
    )
    .await;
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Online,
    )
    .await;

    let response = send_cda_request(
        &test_env.config,
        "apps/sovd2uds/data/networkstructure",
        StatusCode::OK,
        Method::GET,
        None,
        Some(&auth),
        None,
    )
    .await
    .unwrap();
    let network: NetworkStructureResponse = response_to_t(&response).unwrap();
    let gateway = network
        .data
        .iter()
        .flat_map(|structure| &structure.gateways)
        .find(|gateway| gateway.logical_address == "0x1000")
        .expect("expected gateway at logical address 0x1000");

    assert_eq!(gateway.name, "FLXCNG1000");
    assert!(
        gateway
            .ecus
            .iter()
            .any(|ecu| { ecu.qualifier == "FLXCNG1000" && ecu.state == "Online" })
    );
    assert!(
        gateway
            .ecus
            .iter()
            .any(|ecu| { ecu.qualifier == "FLXC1000" && ecu.state == "Duplicate" })
    );

    // Switch back to the original variant and verify that the network structure updates accordingly.
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "APPLICATION")
        .await
        .unwrap();
    force_variant_detection(&test_env, sovd::COMPONENTS_FLXC1000_BASE)
        .await
        .unwrap();

    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXC1000_BASE,
        sovd_interfaces::components::ecu::State::Online,
    )
    .await;
    validate_ecu_state(
        &test_env,
        sovd::COMPONENTS_FLXCNG1000_BASE,
        sovd_interfaces::components::ecu::State::Duplicate,
    )
    .await;

    let response = send_cda_request(
        &test_env.config,
        "apps/sovd2uds/data/networkstructure",
        StatusCode::OK,
        Method::GET,
        None,
        Some(&auth),
        None,
    )
    .await
    .unwrap();
    let network: NetworkStructureResponse = response_to_t(&response).unwrap();
    let gateway = network
        .data
        .iter()
        .flat_map(|structure| &structure.gateways)
        .find(|gateway| gateway.logical_address == "0x1000")
        .expect("expected gateway at logical address 0x1000");

    assert_eq!(gateway.name, "FLXC1000");
    assert!(
        gateway
            .ecus
            .iter()
            .any(|ecu| { ecu.qualifier == "FLXCNG1000" && ecu.state == "Duplicate" })
    );
    assert!(
        gateway
            .ecus
            .iter()
            .any(|ecu| { ecu.qualifier == "FLXC1000" && ecu.state == "Online" })
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Keep the test together")]
async fn test_communication_control() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Without lock, the CDA should reject the request
    set_comm_control(
        "EnableRxAndEnableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::CONFLICT,
    )
    .await
    .unwrap();

    // Create and acquire lock
    let expiration_timeout = Duration::from_secs(60);
    let ecu_lock = create_lock(
        expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Sending an invalid value should return BAD_REQUEST with possible values
    sovd::validate_invalid_parameter_error(
        &test_env,
        ecu_endpoint,
        "commctrl",
        modes::commctrl::put::Request {
            value: "invalid-value".to_owned(),
            parameters: None,
        },
        &[
            "enablerxandenabletx",
            "enablerxanddisabletx",
            "disablerxandenabletx",
            "disablerxanddisabletx",
            "enablerxanddisabletxwithenhancedaddressinformation",
            "enablerxandtxwithenhancedaddressinformation",
            "temporalsync",
        ],
    )
    .await
    .unwrap();

    let enable_rx_and_enable_tx = "enablerxandenabletx";
    let result = set_comm_control(
        "EnableRxAndEnableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "EnableRxAndEnableTx");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_state.value.to_lowercase(), enable_rx_and_enable_tx);

    let enable_rx_and_disable_tx = "enablerxanddisabletx";
    let result = set_comm_control(
        "EnableRxAndDisableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "EnableRxAndDisableTx");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_state.value.to_lowercase(), enable_rx_and_disable_tx);

    let disable_rx_and_enable_tx = "disablerxandenabletx";
    let result = set_comm_control(
        "DisableRxAndEnableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "DisableRxAndEnableTx");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_state.value.to_lowercase(), disable_rx_and_enable_tx);

    let disable_rx_and_disable_tx = "disablerxanddisabletx";
    let result = set_comm_control(
        "DisableRxAndDisableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "DisableRxAndDisableTx");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(
        current_state.value.to_lowercase(),
        disable_rx_and_disable_tx
    );

    let enable_rx_and_disable_tx_with_enhanced =
        "enablerxanddisabletxwithenhancedaddressinformation";
    let result = set_comm_control(
        "EnableRxAndDisableTxWithEnhancedAddressInformation",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        result.value,
        "EnableRxAndDisableTxWithEnhancedAddressInformation"
    );

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(
        current_state.value.to_lowercase(),
        enable_rx_and_disable_tx_with_enhanced
    );

    let enable_rx_and_tx_with_enhanced = "enablerxandtxwithenhancedaddressinformation";
    let result = set_comm_control(
        "EnableRxAndTxWithEnhancedAddressInformation",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "EnableRxAndTxWithEnhancedAddressInformation");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(
        current_state.value.to_lowercase(),
        enable_rx_and_tx_with_enhanced
    );

    // VendorSpecific (custom TemporalSync 0x88)
    let temporal_era_id: i32 = -1_373_112_000;
    let mut parameters = cda_interfaces::HashMap::default();
    parameters.insert(
        "temporalEraId".to_string(),
        serde_json::json!(temporal_era_id),
    );

    let temporal_sync = "temporalsync";
    let result = set_comm_control(
        "TemporalSync",
        Some(parameters),
        &test_env,
        ecu_endpoint,
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.value, "TemporalSync");

    let current_state = get_comm_control(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(current_state.value.to_lowercase(), temporal_sync);

    // Validate that ECU sim received and stored the temporalEraId
    let ecu_state = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state");
    assert_eq!(
        ecu_state.temporal_era_id,
        Some(temporal_era_id),
        "ECU sim did not store the correct temporalEraId, state={ecu_state:#?}",
    );
    assert_eq!(
        ecu_state.communication_control_type,
        Some(ecusim::CommunicationControlType::TemporalSync)
    );

    // Delete the ECU lock
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;

    // After deleting lock, we should not be able to set comm control
    set_comm_control(
        "EnableRxAndEnableTx",
        None,
        &test_env,
        ecu_endpoint,
        StatusCode::CONFLICT,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn test_boot_variant_service_inheritance() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Switch ECU sim to BOOT variant
    ecusim::switch_variant(&test_env.ecu_sim, "FLXC1000", "BOOT")
        .await
        .unwrap();
    force_variant_detection(&test_env, ecu_endpoint)
        .await
        .unwrap();

    let ecu = ecu_status(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(variant_name(&ecu), "FLXC1000_Boot_Variant");

    let data_services = get_data_services(&test_env, ecu_endpoint).await.unwrap();
    let service_ids: Vec<_> = data_services
        .items
        .iter()
        .map(|item| item.id.to_lowercase())
        .collect();

    // Vindataidentifier is inherited and should be present in boot.
    assert!(
        service_ids.contains(&"vindataidentifier".to_owned()),
        "VIN service should be inherited from base variant, service ids {}",
        service_ids.join(", ")
    );

    // As long as test_ecu_session_switching also works we know that services
    // specific to the boot variant are still looked up correct, otherwise we cannot find
    // RequestSeed and SendKey services, no need to test this again here.
}

#[tokio::test]
async fn test_ecu_session_reset_on_lock_reacquire() {
    // TODO(can): session expiry depends on TesterPresent keepalive cadence,
    // which is not yet reliable over the CAN transport (per-transaction
    // sockets + busy-poll dispatcher are too slow), see #444
    if skip_unless(
        Transport::uses_doip,
        "session-expiry keepalive timing not yet reliable over CAN",
    ) {
        return;
    }
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Create and acquire lock with 30s timeout
    let lock_expiration_timeout = Duration::from_secs(30);
    let ecu_lock = create_lock(
        lock_expiration_timeout,
        locks::COMPONENTS_FLXC1000_LOCKS,
        StatusCode::CREATED,
        &test_env,
    )
    .await;
    let lock_id =
        extract_field_from_json::<String>(&response_to_json(&ecu_lock).unwrap(), "id").unwrap();

    // Set session with 2s expiry
    let session_expiration = 2u64;
    let switch_session_result: modes::security_and_session::put::Response<String> = put_mode(
        &test_env,
        ecu_endpoint,
        "session",
        modes::security_and_session::put::SessionRequest {
            value: "extended".to_owned(),
            mode_expiration: Some(session_expiration),
        },
        StatusCode::OK,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(switch_session_result.value.to_lowercase(), "extended");

    // Verify ECU sim is in extended session
    let ecu_state = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state");
    assert_eq!(
        ecu_state.session_state,
        Some(ecusim::SessionState::Extended),
        "ECU sim should be in Extended session"
    );

    // Wait for the session to expire
    cda_interfaces::util::tokio_ext::sleep_for(Duration::from_secs(session_expiration + 1)).await;

    // Check if the sim is back to default
    let ecu_state_after_expiry = ecusim::get_ecu_state(&test_env.ecu_sim, ECU_FLXC1000)
        .await
        .expect("Failed to get ECU sim state after session expiry");

    assert_eq!(
        ecu_state_after_expiry.session_state,
        Some(ecusim::SessionState::Default),
        "ECU sim should be back to Default session after session expiry"
    );

    // Also verify through CDA API
    let session_result_after = session(&test_env, ecu_endpoint).await.unwrap();
    assert_eq!(session_result_after.value.to_lowercase(), "default");

    // Delete the lock
    lock_operation(
        locks::COMPONENTS_FLXC1000_LOCKS,
        Some(&lock_id),
        &test_env,
        StatusCode::NO_CONTENT,
        Method::DELETE,
    )
    .await;
}

/// [[ itest~sovd-api-component-sdgsd, ECU-level SDG retrieval, itest ]]
#[tokio::test]
async fn test_ecu_sdg_retrieval() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Retrieve sdgs and verify contents
    let params = QueryParams(HashMap::from_iter([(
        "x-sovd2uds-includesdgs".to_string(),
        "true".to_string(),
    )]));
    let data = get_ecu_component(
        &test_env.config,
        ecu_endpoint,
        StatusCode::OK,
        Some(&params),
    )
    .await
    .unwrap();

    let base = vehicle_url(&test_env.config, ecu_endpoint);
    let d = data
        .get("data")
        .unwrap()
        .as_str()
        .expect("should contain data");
    assert_eq!(d, format!("{base}/data"));

    let operations = data
        .get("operations")
        .unwrap()
        .as_str()
        .expect("should contain operations");
    assert_eq!(operations, format!("{base}/operations"));

    let configurations = data
        .get("configurations")
        .unwrap()
        .as_str()
        .expect("should contain configurations");
    assert_eq!(configurations, format!("{base}/configurations"));

    let modes = data
        .get("modes")
        .unwrap()
        .as_str()
        .expect("should contain modes");
    assert_eq!(modes, format!("{base}/modes"));

    let locks = data
        .get("locks")
        .unwrap()
        .as_str()
        .expect("should contain locks");
    assert_eq!(locks, format!("{base}/locks"));

    let faults = data
        .get("faults")
        .unwrap()
        .as_str()
        .expect("should contain faults");
    assert_eq!(faults, format!("{base}/faults"));

    let sdgs = data
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("sdgs should be an array");
    assert_eq!(sdgs.len(), 1);

    let sdg = &sdgs.first().unwrap();
    assert_eq!(sdg.get("caption").unwrap().as_str(), Some("default_sdg"));
    assert_eq!(sdg.get("si").unwrap().as_str(), Some("default"));

    let inner = sdg
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("nested sdgs should be an array");
    assert_eq!(inner.len(), 1);

    let sd = &inner.first().unwrap();
    assert_eq!(
        sd.get("si").unwrap().as_str(),
        Some("power_requirement_max")
    );
    assert_eq!(sd.get("value").unwrap().as_str(), Some("1.21GW"));
}

/// [[ itest~sovd-api-component-alias-sdgsd, ECU-level SDG retrieval (alias param), itest ]]
#[tokio::test]
async fn test_ecu_sdg_retrieval_alias() {
    let test_env = TestEnv::builder().await.unwrap();
    let ecu_endpoint = sovd::COMPONENTS_FLXC1000_BASE;

    // Retrieve sdgs and verify contents
    let params = QueryParams(HashMap::from_iter([(
        "x-include-sdgs".to_string(),
        "true".to_string(),
    )]));
    let data = get_ecu_component(
        &test_env.config,
        ecu_endpoint,
        StatusCode::OK,
        Some(&params),
    )
    .await
    .unwrap();

    let sdgs = data
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("sdgs should be an array");
    assert_eq!(sdgs.len(), 1);

    let sdg = &sdgs.first().unwrap();
    assert_eq!(sdg.get("caption").unwrap().as_str(), Some("default_sdg"));
    assert_eq!(sdg.get("si").unwrap().as_str(), Some("default"));

    let inner = sdg
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("nested sdgs should be an array");
    assert_eq!(inner.len(), 1);

    let sd = &inner.first().unwrap();
    assert_eq!(
        sd.get("si").unwrap().as_str(),
        Some("power_requirement_max")
    );
    assert_eq!(sd.get("value").unwrap().as_str(), Some("1.21GW"));
}

/// [[ itest~sovd-api-component-data-sdgsd, Data-level SDG retrieval, itest ]]
#[tokio::test]
async fn test_data_sdg_retrieval() {
    let test_env = TestEnv::builder().await.unwrap();

    let params = QueryParams(HashMap::from_iter([(
        "x-sovd2uds-includesdgs".to_string(),
        "true".to_string(),
    )]));
    let response = send_authenticated_cda_request(
        &test_env,
        &format!(
            "{}/data/FluxCapacitorPowerConsumption",
            sovd::COMPONENTS_FLXC1000_BASE
        ),
        StatusCode::OK,
        Method::GET,
        None,
        Some(&params),
    )
    .await
    .expect("Failed to get data SDGs");

    let data = response_to_json(&response).unwrap();

    // The response should be a ServicesSdgs with an "items" map
    let items = data
        .get("items")
        .expect("response should contain 'items'")
        .as_object()
        .expect("items should be an object");

    assert!(
        !items.is_empty(),
        "items map should contain at least one entry"
    );

    // Find the entry - key format is "{service_name}_{action:?}" lowercased
    let entry = items
        .values()
        .next()
        .expect("should have at least one service SDG entry");

    let sdgs = entry
        .get("sdgs")
        .expect("entry should have 'sdgs'")
        .as_array()
        .expect("sdgs should be an array");

    assert!(!sdgs.is_empty(), "sdgs array should not be empty");

    let sdg = sdgs
        .first()
        .expect("sdgs array should have at least one element");
    assert_eq!(
        sdg.get("caption").unwrap().as_str(),
        Some("flux_capacitor_sdg")
    );
    assert_eq!(sdg.get("si").unwrap().as_str(), Some("sensor_metadata"));

    let inner = sdg
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("nested sdgs should be an array");
    assert_eq!(inner.len(), 1);

    let sd = inner
        .first()
        .expect("inner sdgs should have at least one element");
    assert_eq!(sd.get("si").unwrap().as_str(), Some("measurement_unit"));
    assert_eq!(sd.get("value").unwrap().as_str(), Some("gigawatts"));
}

/// [[ itest~sovd-api-component-operations-sdgsd, Operation-level SDG retrieval, itest ]]
#[tokio::test]
async fn test_operation_sdg_retrieval() {
    let test_env = TestEnv::builder().await.unwrap();

    let params = QueryParams(HashMap::from_iter([(
        "x-sovd2uds-includesdgs".to_string(),
        "true".to_string(),
    )]));
    let response = send_authenticated_cda_request(
        &test_env,
        &format!("{}/operations/SelfTest", sovd::COMPONENTS_FLXC1000_BASE),
        StatusCode::OK,
        Method::GET,
        None,
        Some(&params),
    )
    .await
    .expect("Failed to get operation SDGs");

    let data = response_to_json(&response).unwrap();

    // The response should be a ServicesSdgs with an "items" map
    let items = data
        .get("items")
        .expect("response should contain 'items'")
        .as_object()
        .expect("items should be an object");

    assert!(
        !items.is_empty(),
        "items map should contain at least one entry"
    );

    // Find the entry
    let entry = items
        .values()
        .next()
        .expect("should have at least one service SDG entry");

    let sdgs = entry
        .get("sdgs")
        .expect("entry should have 'sdgs'")
        .as_array()
        .expect("sdgs should be an array");

    assert!(!sdgs.is_empty(), "sdgs array should not be empty");

    let sdg = sdgs
        .first()
        .expect("sdgs array should have at least one element");
    assert_eq!(sdg.get("caption").unwrap().as_str(), Some("self_test_sdg"));
    assert_eq!(sdg.get("si").unwrap().as_str(), Some("routine_metadata"));

    let inner = sdg
        .get("sdgs")
        .unwrap()
        .as_array()
        .expect("nested sdgs should be an array");
    assert_eq!(inner.len(), 1);

    let sd = inner
        .first()
        .expect("inner sdgs should have at least one element");
    assert_eq!(sd.get("si").unwrap().as_str(), Some("expected_duration_ms"));
    assert_eq!(sd.get("value").unwrap().as_str(), Some("5000"));
}

/// Polls until the ECU reaches the expected state, then asserts.
///
/// ECU states are updated asynchronously (variant detection tasks probe each
/// ECU on its transport, with per-probe timeouts), so a one-shot check races
/// the startup/detection loop - especially in mixed mode where undetected
/// CAN-mapped ECUs cost a probe timeout each before the loop moves on.
async fn validate_ecu_state(
    test_env: &TestEnv,
    ecu: &str,
    expected_state: sovd_interfaces::components::ecu::State,
) {
    let started = std::time::Instant::now();
    let mut status = ecu_entity_status(test_env, ecu)
        .await
        .expect("failed to get ecu status");
    while status.state != expected_state && started.elapsed() < Duration::from_secs(10) {
        cda_interfaces::util::tokio_ext::sleep_for(Duration::from_millis(200)).await;
        status = ecu_entity_status(test_env, ecu)
            .await
            .expect("failed to get ecu status");
    }
    assert_eq!(
        status.state, expected_state,
        "ECU {ecu} state does not match {status:?}"
    );
}

async fn session(
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<
    sovd_interfaces::components::ecu::modes::security_and_session::get::Response,
    TestingError,
> {
    get_mode(test_env, ecu_endpoint, "session").await
}

async fn security(
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<
    sovd_interfaces::components::ecu::modes::security_and_session::get::Response,
    TestingError,
> {
    get_mode(test_env, ecu_endpoint, "security").await
}

pub(crate) async fn switch_session(
    name: &str,
    test_env: &TestEnv,
    ecu_endpoint: &str,
    expected_status: StatusCode,
) -> Result<
    Option<sovd_interfaces::components::ecu::modes::security_and_session::put::Response<String>>,
    TestingError,
> {
    put_mode(
        test_env,
        ecu_endpoint,
        "session",
        sovd_interfaces::components::ecu::modes::security_and_session::put::SessionRequest {
            value: name.to_owned(),
            mode_expiration: None,
        },
        expected_status,
    )
    .await
}

async fn request_seed(
    name: String,
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<
    Option<sovd_interfaces::components::ecu::modes::security_and_session::put::RequestSeedResponse>,
    TestingError,
> {
    put_mode(
        test_env,
        ecu_endpoint,
        "security",
        sovd_interfaces::components::ecu::modes::security_and_session::put::Request {
            value: name,
            mode_expiration: None,
            key: None,
            parameters: None,
        },
        StatusCode::OK,
    )
    .await
}

async fn assert_request_seed_rejected(
    test_env: &TestEnv,
    ecu_endpoint: &str,
    parameters: Option<HashMap<String, serde_json::Value>>,
    expected_status: StatusCode,
) {
    let response: Option<RequestSeedResponse> = put_mode(
        test_env,
        ecu_endpoint,
        "security",
        sovd_interfaces::components::ecu::modes::security_and_session::put::Request {
            value: "Level_5_RequestSeed".to_owned(),
            mode_expiration: None,
            key: None,
            parameters,
        },
        expected_status,
    )
    .await
    .expect("RequestSeed should be rejected");
    assert!(
        response.is_none(),
        "a rejected RequestSeed should not return a body"
    );
}

async fn send_key(
    name: String,
    key: String,
    test_env: &TestEnv,
    ecu_endpoint: &str,
    excepted_status: StatusCode,
) -> Result<
    Option<sovd_interfaces::components::ecu::modes::security_and_session::put::Response<String>>,
    TestingError,
> {
    put_mode(
        test_env,
        ecu_endpoint,
        "security",
        sovd_interfaces::components::ecu::modes::security_and_session::put::Request {
            value: name,
            mode_expiration: None,
            key: Some(
                sovd_interfaces::components::ecu::modes::security_and_session::put::ModeKey {
                    send_key: key,
                },
            ),
            parameters: None,
        },
        excepted_status,
    )
    .await
}

async fn get_mode<T: DeserializeOwned>(
    test_env: &TestEnv,
    ecu_endpoint: &str,
    sub_path: &str,
) -> Result<T, TestingError> {
    let http_response = send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/modes/{sub_path}"),
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await?;
    response_to_t(&http_response)
}

async fn get_comm_control(
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<modes::commctrl::get::Response, TestingError> {
    get_mode(test_env, ecu_endpoint, "commctrl").await
}

async fn set_comm_control(
    value: &str,
    parameters: Option<cda_interfaces::HashMap<String, serde_json::Value>>,
    test_env: &TestEnv,
    ecu_endpoint: &str,
    expected_status: StatusCode,
) -> Result<Option<sovd_interfaces::components::ecu::modes::commctrl::put::Response>, TestingError>
{
    put_mode(
        test_env,
        ecu_endpoint,
        "commctrl",
        modes::commctrl::put::Request {
            value: value.to_owned(),
            parameters,
        },
        expected_status,
    )
    .await
}

pub(crate) async fn get_dtc_setting(
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<dtcsetting::get::Response, TestingError> {
    get_mode(test_env, ecu_endpoint, "dtcsetting").await
}

async fn get_configurations(
    test_env: &TestEnv,
    ecu_endpoint: &str,
    service: &str,
) -> Result<sovd_interfaces::components::ecu::configurations::ServiceResponse, TestingError> {
    let http_response = send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/configurations/{service}"),
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await?;
    response_to_t(&http_response)
}

async fn reset_ecu(
    value: &str,
    test_env: &TestEnv,
    ecu_endpoint: &str,
    expected_status: StatusCode,
) -> Result<(), TestingError> {
    let body = serde_json::json!({
        "parameters": {"value": value}
    })
    .to_string();
    send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/operations/reset/executions"),
        expected_status,
        Method::POST,
        Some(&body),
        None,
    )
    .await?;
    Ok(())
}

async fn get_data_services(
    test_env: &TestEnv,
    ecu_endpoint: &str,
) -> Result<sovd_interfaces::components::ecu::data::get::Response, TestingError> {
    let http_response = send_authenticated_cda_request(
        test_env,
        &format!("{ecu_endpoint}/data"),
        StatusCode::OK,
        Method::GET,
        None,
        None,
    )
    .await?;
    response_to_t(&http_response)
}

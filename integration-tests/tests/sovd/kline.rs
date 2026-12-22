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

use http::{Method, StatusCode};
use sovd_interfaces::components::ecu::{State, variant};

use crate::{
    sovd::{ecu_entity_status, ecu_status},
    util::{
        config::kline_test_config,
        endpoints::COMPONENTS_FSNR2000_BASE,
        http::send_authenticated_cda_request,
        locks::{LOCKS, Lock, default_timeout},
        test_env::TestEnv,
    },
};

/// The CDA starts with FSNR2000 configured for K-Line and serves the ECU with
/// the addressing of that protocol, which has no `DoIP` logical address. No
/// transport reaches a K-Line ECU yet, so a forced detection reports the ECU
/// as not responding and leaves it offline. The detection needs a write lock;
/// the offline ECU cannot be locked, so the vehicle lock covers it.
#[tokio::test]
async fn cda_serves_an_ecu_configured_for_kline() {
    let mut test_env = TestEnv::builder().await.unwrap();
    let config = kline_test_config(test_env.default_config().clone());

    test_env
        .replace_cda(&config)
        .await
        .expect("The CDA did not start with FSNR2000 configured for K-Line");

    let lock = Lock::acquire(&test_env, LOCKS, default_timeout()).await;
    send_authenticated_cda_request(
        &test_env,
        COMPONENTS_FSNR2000_BASE,
        StatusCode::GATEWAY_TIMEOUT,
        Method::PUT,
        None,
        None,
    )
    .await
    .expect("The detection of FSNR2000 did not report it as not responding");
    lock.release(&test_env).await;

    let ecu = ecu_status(&test_env, COMPONENTS_FSNR2000_BASE)
        .await
        .expect("FSNR2000 is not served");
    assert_eq!(
        ecu.variant
            .get(variant::LOGICAL_ADDRESS)
            .map(String::as_str),
        Some("0x00")
    );
    let status = ecu_entity_status(&test_env, COMPONENTS_FSNR2000_BASE)
        .await
        .expect("FSNR2000 has no status");
    assert_eq!(status.state, State::Offline);
}

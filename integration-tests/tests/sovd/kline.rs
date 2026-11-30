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

use sovd_interfaces::components::ecu::State;

use crate::{
    sovd::ecu_status,
    util::{
        config::kline_test_config, endpoints::COMPONENTS_FSNR2000_BASE, http::poll_until,
        test_env::TestEnv,
    },
};

/// The CDA starts with FSNR2000 configured for K-Line, whose addressing then
/// comes from its K-Line com-params, and serves the ECU. No transport reaches
/// a K-Line ECU yet, so its detection ends with the ECU offline.
#[tokio::test]
async fn cda_serves_an_ecu_configured_for_kline() {
    let mut test_env = TestEnv::builder().await.unwrap();
    let config = kline_test_config(test_env.default_config().clone());

    test_env
        .replace_cda(&config)
        .await
        .expect("The CDA did not start with FSNR2000 configured for K-Line");

    let test_env = &test_env;
    poll_until(
        Duration::from_secs(10),
        Duration::from_millis(200),
        || async move {
            let status = ecu_status(test_env, COMPONENTS_FSNR2000_BASE).await?;
            Ok(match status.variant.state {
                State::Offline => Ok(()),
                state => Err(format!("FSNR2000 is {state:?}")),
            })
        },
    )
    .await
    .expect("FSNR2000 did not end its detection offline");
}

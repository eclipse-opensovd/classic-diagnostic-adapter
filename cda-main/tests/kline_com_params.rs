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

//! Loads the MDD of FSNR2000, which carries K-Line com-params for its
//! `KWP2000_KLine` protocol, the way the CDA does at startup, and checks what
//! the ECU manager reads from them once the config selects that protocol,
//! while the default protocol keeps its `DoIP` addressing.

use std::time::Duration;

use cda_interfaces::{
    EcuAddresses as _, KLineAddressing, KLineComParamProvider as _, UdsComParams as _,
    util::test_utils::test_mdd_path,
};
use cda_plugin_security::DefaultSecurityPluginData;
use opensovd_cda_lib::{
    config::configfile::{Configuration, EcuConfig},
    mdd::load_databases,
};

/// `CP_P6Max` of FSNR2000 under `KWP2000_KLine`, which differs from the
/// config default.
const KLINE_P6_MAX: Duration = Duration::from_secs(2);

fn kline_config(ecu_name: &str) -> Configuration {
    let mut config = Configuration::default();
    config.ecu.insert(
        ecu_name.to_owned(),
        EcuConfig {
            protocol: Some("KWP2000_KLine".to_owned()),
            ..EcuConfig::default()
        },
    );
    config
}

#[tokio::test]
async fn the_kline_protocol_reads_the_kline_addressing_and_timing_from_the_mdd() {
    let (databases, _file_managers) = load_databases::<DefaultSecurityPluginData>(
        &kline_config("FSNR2000"),
        &[test_mdd_path("FSNR2000.mdd")],
        None,
    )
    .await
    .expect("failed to load the FSNR2000 database");
    let ecu = databases
        .get("fsnr2000")
        .expect("FSNR2000 was not loaded")
        .read()
        .await;

    assert_eq!(
        ecu.kline_addressing(),
        Some(KLineAddressing {
            target: 0x20,
            functional: Some(0x33),
            tester: 0xF1,
        })
    );
    assert_eq!(ecu.timeout_default(), KLINE_P6_MAX);
}

#[tokio::test]
async fn the_default_protocol_keeps_the_doip_addressing_and_the_config_timing() {
    let config = Configuration::default();
    let (databases, _file_managers) = load_databases::<DefaultSecurityPluginData>(
        &config,
        &[test_mdd_path("FSNR2000.mdd")],
        None,
    )
    .await
    .expect("failed to load the FSNR2000 database");
    let ecu = databases
        .get("fsnr2000")
        .expect("FSNR2000 was not loaded")
        .read()
        .await;

    assert_eq!(ecu.logical_address(), 0x2000);
    assert_eq!(ecu.logical_gateway_address(), 0x2000);
    assert_eq!(ecu.kline_addressing(), None);
    assert_eq!(
        ecu.timeout_default(),
        config.com_params.uds.timeout_default.value
    );
    assert_ne!(ecu.timeout_default(), KLINE_P6_MAX);
}

/// FLXC1000 has no `KWP2000_KLine` protocol, so selecting it does not run the
/// ECU with the com-params of another protocol: its MDD is skipped as invalid,
/// or fails the load when invalid MDDs are not ignored.
#[tokio::test]
async fn a_kline_protocol_the_mdd_lacks_rejects_the_mdd() {
    let mdd_paths = [test_mdd_path("FLXC1000.mdd"), test_mdd_path("FSNR2000.mdd")];
    let mut config = kline_config("FLXC1000");

    let (databases, _file_managers) =
        load_databases::<DefaultSecurityPluginData>(&config, &mdd_paths, None)
            .await
            .expect("failed to load the ECU databases");
    assert!(!databases.contains_key("flxc1000"));
    assert!(databases.contains_key("fsnr2000"));

    config.database.ignore_invalid_mdd = false;
    let error = load_databases::<DefaultSecurityPluginData>(&config, &mdd_paths, None)
        .await
        .err()
        .expect("FLXC1000 loaded without its KWP2000_KLine protocol");
    assert!(
        error
            .to_string()
            .contains("Protocol KWP2000_KLine not found in database"),
        "{error}"
    );
}

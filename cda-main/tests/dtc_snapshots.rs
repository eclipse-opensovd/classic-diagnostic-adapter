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

use cda_interfaces::{
    BinaryEncoding, Dtc, PayloadDecoder, ServicePayload, VariantDetection,
    datatypes::DtcReadInformationFunction::{
        FaultMemorySnapshotRecordByDtcNumber, UserMemoryDtcSnapshotRecordByDtcNumber,
    },
    diagservices::DiagServiceResponse,
    util::test_utils::test_mdd_path,
};
use cda_plugin_security::DefaultSecurityPluginData;
use opensovd_cda_lib::{config::configfile::Configuration, mdd::load_databases};
use serde_json::json;

#[tokio::test]
async fn snapshot_layout_matches_the_converted_mdd_and_decoded_records() {
    let databases = load_databases::<DefaultSecurityPluginData>(
        &Configuration::default(),
        &[test_mdd_path("FSNR2000.mdd"), test_mdd_path("FLXC1000.mdd")],
        None,
    )
    .await
    .unwrap();
    for (name, record, number, entries) in [
        (
            "fsnr2000",
            vec![1, 2, 0xF1, 1, 10, 20, 30, 0xF1, 2, 40],
            "Record_Numbers",
            None,
        ),
        (
            "flxc1000",
            vec![1, 1, 0x10, 1, 0, 0, 0, 42],
            "DTCSnapshotRecordNumber",
            Some("DTCSnapshotRecordEntries"),
        ),
    ] {
        let mut ecu = databases.get(name).unwrap().write().await;
        ecu.set_base_variant_online().await.unwrap();
        for scope in [
            FaultMemorySnapshotRecordByDtcNumber,
            UserMemoryDtcSnapshotRecordByDtcNumber,
        ] {
            let services = ecu.lookup_dtc_services(&[scope]).unwrap();
            let service = &services.get(&scope).unwrap().service;
            let mut data = vec![0x59, scope as u8];
            if scope.is_user_scope() {
                data.push(1);
            }
            data.extend([0x01, 0xE2, 0x40, 0x29]);
            data.extend_from_slice(&record);
            let payload = ServicePayload {
                data,
                source_address: 0,
                target_address: 0,
                new_session: None,
                new_security: None,
            };
            let response = ecu
                .convert_from_uds(service, &payload, true, None)
                .await
                .unwrap();
            let layout = response.snapshot_layout().unwrap();
            assert_eq!(layout.records, "DTCSnapshotRecords");
            assert_eq!(layout.record_number, number);
            assert_eq!(
                layout.number_of_identifiers,
                "DTCSnapshotRecordNumberOfIdentifiers"
            );
            assert_eq!(layout.entries.as_deref(), entries);
            let json = response.into_json(BinaryEncoding::Hex).unwrap();
            assert!(json.errors.is_empty(), "{:?}", json.errors);
            let item = json.data.pointer("/DTCSnapshotRecords/0").unwrap();
            assert_eq!(item.get(number), Some(&json!("01")));
            if let Some(entries) = entries {
                assert_eq!(
                    item.get(entries),
                    Some(&json!([{"DTCSnapshotRecordDid": 0x1001, "DTCSnapshotRecordDidData":42}]))
                );
            } else {
                assert_eq!(
                    item.get("First"),
                    Some(&json!({"value":10,"nested":{"left":20,"right":30}}))
                );
                assert_eq!(item.get("Second"), Some(&json!({"second_value":40})));
            }
        }
    }
}

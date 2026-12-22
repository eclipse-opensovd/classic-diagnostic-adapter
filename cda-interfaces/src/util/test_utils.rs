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

use std::{path::PathBuf, time::Duration};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Implements [`DoipComParams`](crate::DoipComParams) for `$ty` with the fixed
/// values used by the test ECUs.
#[macro_export]
macro_rules! impl_test_doip_com_params {
    ($ty:ty) => {
        impl $crate::DoipComParams for $ty {
            fn nack_number_of_retries(&self) -> &$crate::HashMap<u8, u32> {
                static EMPTY: ::std::sync::OnceLock<$crate::HashMap<u8, u32>> =
                    ::std::sync::OnceLock::new();
                EMPTY.get_or_init(<$crate::HashMap<u8, u32> as $crate::HashMapExtensions>::new)
            }

            fn diagnostic_ack_timeout(&self) -> ::std::time::Duration {
                ::std::time::Duration::from_secs(2)
            }

            fn retry_period(&self) -> ::std::time::Duration {
                ::std::time::Duration::from_millis(100)
            }

            fn routing_activation_timeout(&self) -> ::std::time::Duration {
                ::std::time::Duration::from_secs(5)
            }

            fn repeat_request_count_transmission(&self) -> u32 {
                3
            }

            fn connection_timeout(&self) -> ::std::time::Duration {
                ::std::time::Duration::from_secs(5)
            }

            fn connection_retry_delay(&self) -> ::std::time::Duration {
                ::std::time::Duration::from_secs(1)
            }

            fn connection_retry_attempts(&self) -> u32 {
                3
            }
        }
    };
}

/// Path of the test ECU database `file_name` in `testcontainer/odx`, e.g.
/// `FSNR2000.mdd`, for a test that Cargo runs in a crate of this workspace.
///
/// # Panics
///
/// Panics if `CARGO_MANIFEST_DIR` is not set, i.e. outside Cargo.
#[must_use]
pub fn test_mdd_path(file_name: &str) -> PathBuf {
    let manifest_dir =
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo");
    PathBuf::from(manifest_dir)
        .join("../testcontainer/odx")
        .join(file_name)
}

/// Polls `condition` until it holds, panicking if it does not hold before the timeout.
///
/// # Panics
///
/// Panics if `condition` does not return `true` within 10 seconds, or if
/// `condition` itself panics.
pub async fn wait_until<F, Fut>(description: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let poll = async {
        while !condition().await {
            crate::util::tokio_ext::sleep_for(POLL_INTERVAL).await;
        }
    };
    assert!(
        tokio::time::timeout(WAIT_TIMEOUT, poll).await.is_ok(),
        "Timed out waiting until {description}"
    );
}

/// Connectivity handler that records the ECUs reported as replied.
#[derive(Default)]
pub struct RecordingConnectivityHandler {
    replied: std::sync::Mutex<Vec<String>>,
}

impl RecordingConnectivityHandler {
    /// The ECU names reported through `on_ecu_replied`, in order.
    ///
    /// # Panics
    ///
    /// Panics if the internal lock is poisoned.
    pub fn replied(&self) -> Vec<String> {
        // A poisoned lock means a test already panicked while recording,
        // so panicking here as well makes that failure visible instead of
        // silently continuing with possibly inconsistent results.
        self.replied.lock().expect("lock replied").clone()
    }
}

#[async_trait::async_trait]
impl crate::EcuConnectivityHandler for RecordingConnectivityHandler {
    async fn on_gateway_connected(&self, ecu_names: &[String]) -> crate::GatewayConnectReport {
        crate::GatewayConnectReport {
            brought_online: ecu_names.to_vec(),
            needs_detection: ecu_names.to_vec(),
        }
    }

    async fn on_gateway_disconnected(&self, _ecu_names: &[String]) {}

    async fn on_ecu_replied(&self, ecu_name: &str) {
        self.replied
            .lock()
            .expect("lock replied")
            .push(ecu_name.to_owned());
    }
}

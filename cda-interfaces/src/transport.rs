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

//! Transport type selection for multi-transport routing.

use serde::{Deserialize, Serialize};

/// Identifies which physical transport is used to reach an ECU.
///
/// Used in per-ECU transport overrides (see `cda-comm-can`'s `TransportOverride`)
/// and in [`DiagnosticTransportRouter`](cda_transport_router::DiagnosticTransportRouter)
/// for the ECU-binding map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TransportType {
    /// Diagnostics over IP (Ethernet)
    #[serde(alias = "DoIP", alias = "DOIP")]
    DoIP,
    /// CAN bus with ISO-TP
    #[serde(alias = "CAN", alias = "Can")]
    Can,
    /// K-Line serial bus (KWP2000 over ISO 14230 / ISO 9141-2)
    #[serde(alias = "KLine", alias = "KLINE", alias = "K-Line", alias = "k-line")]
    KLine,
}

impl std::fmt::Display for TransportType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DoIP => "DoIP",
            Self::Can => "CAN",
            Self::KLine => "K-Line",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::TransportType;

    #[test]
    fn display_names_the_transport() {
        assert_eq!(TransportType::DoIP.to_string(), "DoIP");
        assert_eq!(TransportType::Can.to_string(), "CAN");
        assert_eq!(TransportType::KLine.to_string(), "K-Line");
    }
}

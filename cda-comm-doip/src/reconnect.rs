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

//! Reconnecting to persisted gateways without a full VIR discovery.

use std::sync::Arc;

use cda_interfaces::{
    DiagServiceError, EcuAddresses, HashMap, HashSet,
    topology::{KnownGateway, logical_address_hex},
};
use doip_definitions::header::ProtocolVersion;
use tokio::sync::RwLock;

use crate::{
    DiscoveredGateway, DoipTransportConfig, bind_vir_socket, discovery_target,
    error::DoipGatewaySetupError, vir_vam,
};

/// Gateways to connect to directly, and gateways that need a VIR search.
#[derive(Debug, Default)]
pub(crate) struct ReconnectPlan {
    /// Persisted gateways with a usable network address.
    pub(crate) unicast: Vec<DiscoveredGateway>,
    /// Logical addresses of database gateways that must be searched by a
    /// VIR: not persisted, or persisted with an unusable address.
    pub(crate) vir_for: HashSet<u16>,
    /// The persisted gateways in `vir_for`: without a VIR they are
    /// reported unreachable instead.
    pub(crate) unusable: HashSet<u16>,
}

/// Splits the persisted gateways into direct reconnects and VIR fallbacks.
///
/// `db_gateways` maps the logical address of every gateway in the databases to
/// its names (several for duplicate ECUs sharing a logical address). A persisted
/// gateway without network address was not found by the last full VIR discovery and
/// is skipped (a later announcement still connects it).
/// `search` lists database gateways that are not persisted at all; they are
/// searched by a VIR.
pub(crate) fn plan_reconnect(
    known: &[KnownGateway],
    search: &[u16],
    db_gateways: &HashMap<u16, Vec<String>>,
    ipv6: bool,
) -> ReconnectPlan {
    let mut plan = ReconnectPlan::default();
    for gateway in known {
        let Some(db_names) = db_gateways.get(&gateway.logical_address) else {
            tracing::warn!(
                gateway = %logical_address_hex(gateway.logical_address),
                "Persisted gateway is not in the databases, ignoring it"
            );
            continue;
        };
        let Some(address) = gateway.network_address.as_deref() else {
            tracing::warn!(
                gateway = %logical_address_hex(gateway.logical_address),
                "Persisted gateway was not found by the last VIR search, skipping it"
            );
            continue;
        };
        let usable_address = address.parse::<std::net::IpAddr>().ok().filter(|ip| {
            ip.is_ipv6() == ipv6
                && match ip {
                    std::net::IpAddr::V6(ip) => {
                        crate::address::validate_ipv6_endpoint(*ip, "persisted gateway").is_ok()
                    }
                    std::net::IpAddr::V4(_) => true,
                }
        });
        let protocol_version = gateway
            .doip_protocol_version
            .and_then(|version| ProtocolVersion::try_from(&version).ok());
        let db_name = db_names
            .iter()
            .find(|name| name.eq_ignore_ascii_case(&gateway.name));
        if let (Some(ip), Some(doip_protocol_version), Some(db_name)) =
            (usable_address, protocol_version, db_name)
        {
            plan.unicast.push(DiscoveredGateway {
                ip: ip.to_string(),
                ecu_name: db_name.clone(),
                logical_address: gateway.logical_address,
                doip_protocol_version,
            });
        } else {
            tracing::info!(
                gateway = %logical_address_hex(gateway.logical_address),
                address,
                "Persisted gateway entry is not usable, it can only be found by a VIR search or announcement"
            );
            plan.vir_for.insert(gateway.logical_address);
            plan.unusable.insert(gateway.logical_address);
        }
    }
    plan.vir_for.extend(search.iter().copied());
    plan
}

/// Broadcasts a VIR from a new socket bound as configured by
/// `doip.vir_source_port` and returns the announced gateways whose logical
/// address is in `wanted`.
///
/// A separate socket is used because the VAM listener owns the socket bound to the
/// `DoIP` port; vehicle announcements answering a VIR are sent to its source port.
/// Only if `vir_source_port` is the `DoIP` port (legacy behavior) the socket shares
/// that port with the VAM listener.
pub(crate) async fn fallback_identification<T, F>(
    transport_config: &DoipTransportConfig,
    netmask: Option<u32>,
    ecus: &Arc<HashMap<String, RwLock<T>>>,
    wanted: &HashSet<u16>,
    shutdown: futures::future::Shared<F>,
) -> Result<Vec<DiscoveredGateway>, DiagServiceError>
where
    T: EcuAddresses,
    F: Future<Output = ()> + Send + 'static,
{
    let target = discovery_target(transport_config)
        .map_err(|error| DiagServiceError::ResourceError(error.to_string()))?;
    let (mut socket, _) = bind_vir_socket(transport_config)
        .await
        .map_err(|error| match error {
            DoipGatewaySetupError::InvalidAddress(message) => {
                DiagServiceError::InvalidAddress(message)
            }
            other => DiagServiceError::ResourceError(other.to_string()),
        })?;
    let gateways =
        vir_vam::get_vehicle_identification(&mut socket, netmask, target, ecus, shutdown).await?;
    Ok(gateways
        .into_iter()
        .filter(|gateway| wanted.contains(&gateway.logical_address))
        .collect())
}

#[cfg(test)]
mod tests {
    use cda_interfaces::HashMapExtensions as _;

    use super::*;

    fn known(logical_address: u16, address: Option<&str>, version: Option<u8>) -> KnownGateway {
        KnownGateway {
            name: format!("GW{logical_address:X}"),
            logical_address,
            network_address: address.map(str::to_owned),
            doip_protocol_version: version,
        }
    }

    fn db_gateways(addresses: &[u16]) -> HashMap<u16, Vec<String>> {
        let mut map = HashMap::new();
        for address in addresses {
            map.insert(*address, vec![format!("GW{address:X}")]);
        }
        map
    }

    /// [[ test~doip-plan-reconnect, Persisted gateways are reconnected directly or searched by VIR, test ]]
    #[test]
    fn plan_reconnect_selects_unicast_and_vir_gateways() {
        let plan = plan_reconnect(
            &[
                known(0x1000, Some("10.2.1.10"), Some(3)),
                // Unknown protocol version.
                known(0x3000, Some("10.2.1.30"), Some(0x42)),
                // Not found by the last VIR search.
                known(0x4000, None, None),
                // No longer in the databases.
                known(0x9000, Some("10.2.1.90"), Some(3)),
            ],
            &[0x5000],
            &db_gateways(&[0x1000, 0x2000, 0x3000, 0x4000, 0x5000]),
            false,
        );

        let unicast: Vec<_> = plan
            .unicast
            .iter()
            .map(|g| (g.logical_address, g.ip.as_str()))
            .collect();
        assert_eq!(unicast, vec![(0x1000, "10.2.1.10")]);

        let mut vir: Vec<_> = plan.vir_for.into_iter().collect();
        vir.sort_unstable();
        // 0x5000 was never persisted.
        assert_eq!(vir, vec![0x3000, 0x5000]);
        let mut unusable: Vec<_> = plan.unusable.into_iter().collect();
        unusable.sort_unstable();
        assert_eq!(unusable, vec![0x3000]);
    }

    /// [[ test~doip-reconnect-plan-reconnect-rejects-renamed-gateway, A persisted gateway whose name differs from the database is searched by VIR, test ]]
    #[test]
    fn plan_reconnect_rejects_renamed_gateway() {
        let mut gateway = known(0x1000, Some("10.2.1.10"), Some(3));
        gateway.name = "OTHER".to_owned();
        let plan = plan_reconnect(&[gateway], &[], &db_gateways(&[0x1000]), false);
        assert!(plan.unicast.is_empty());
        assert!(plan.vir_for.contains(&0x1000));
    }
    #[test]
    fn persisted_ipv6_addresses_are_reused_only_in_the_matching_family() {
        for address in ["fe80::2", "fd00::2", "2001:db8::2", "::1"] {
            let gateways = [known(0x1000, Some(address), Some(3))];
            let plan = plan_reconnect(&gateways, &[], &db_gateways(&[0x1000]), true);
            assert_eq!(plan.unicast.len(), 1);
            assert_eq!(plan.unicast.first().expect("gateway").ip, address);
            let plan = plan_reconnect(&gateways, &[], &db_gateways(&[0x1000]), false);
            assert!(plan.unicast.is_empty());
            assert!(plan.vir_for.contains(&0x1000));
        }
        for address in ["192.0.2.1", "::", "ff02::1", "invalid"] {
            let plan = plan_reconnect(
                &[known(0x1000, Some(address), Some(3))],
                &[],
                &db_gateways(&[0x1000]),
                true,
            );
            assert!(plan.unicast.is_empty());
            assert!(plan.vir_for.contains(&0x1000));
        }
    }
}

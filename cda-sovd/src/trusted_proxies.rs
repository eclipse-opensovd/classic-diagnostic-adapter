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

//! The peers whose forwarding headers (`Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Proto`)
//! are believed when the CDA builds links.

use std::{net::IpAddr, sync::Arc};

/// Error for an entry that is neither an IP address nor a CIDR range.
#[derive(Debug, thiserror::Error)]
#[error("'{entry}' is neither an IP address nor a CIDR range: {reason}")]
pub struct InvalidTrustedProxy {
    entry: String,
    reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    network: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    fn parse(entry: &str) -> Result<Self, InvalidTrustedProxy> {
        let invalid = |reason| InvalidTrustedProxy {
            entry: entry.to_owned(),
            reason,
        };
        let (address, prefix_len) = match entry.trim().split_once('/') {
            Some((address, prefix_len)) => (address, Some(prefix_len)),
            None => (entry.trim(), None),
        };
        let network: IpAddr = address.parse().map_err(|_| invalid("invalid IP address"))?;
        let max_len: u8 = if network.is_ipv4() { 32 } else { 128 };
        let prefix_len = match prefix_len {
            None => max_len,
            Some(len) => len
                .parse::<u8>()
                .ok()
                .filter(|len| *len <= max_len)
                .ok_or_else(|| invalid("invalid prefix length"))?,
        };
        Ok(Self {
            network: network.to_canonical(),
            prefix_len,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 peer on a dual-stack listener shows up as an IPv4-mapped IPv6 address.
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => prefix_matches(
                u32::from(network).into(),
                u32::from(ip).into(),
                32,
                self.prefix_len,
            ),
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                prefix_matches(network.into(), ip.into(), 128, self.prefix_len)
            }
            _ => false,
        }
    }
}

fn prefix_matches(network: u128, ip: u128, bits: u32, prefix_len: u8) -> bool {
    let host_bits = bits.saturating_sub(u32::from(prefix_len));
    network.checked_shr(host_bits).unwrap_or(0) == ip.checked_shr(host_bits).unwrap_or(0)
}

/// [[ dimpl~sovd-api-reverse-proxy-trusted, Addresses and CIDR ranges of trusted reverse proxies ]]
///
/// Addresses and CIDR ranges of the reverse proxies the CDA trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxies(Arc<[Cidr]>);

impl TrustedProxies {
    /// Parses entries like `10.0.0.1`, `192.168.0.0/16` or `fd00::/8`.
    ///
    /// # Errors
    /// Returns an error naming the first entry that is not an IP address or CIDR range.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, InvalidTrustedProxy> {
        entries
            .iter()
            .map(|entry| Cidr::parse(entry.as_ref()))
            .collect::<Result<Vec<_>, _>>()
            .map(|ranges| Self(ranges.into()))
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|range| range.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn matches_single_addresses_and_ranges() {
        let trusted = TrustedProxies::parse(&["10.0.0.1", "192.168.0.0/16", "fd00::/8"]).unwrap();
        assert!(trusted.contains(ip("10.0.0.1")));
        assert!(!trusted.contains(ip("10.0.0.2")));
        assert!(trusted.contains(ip("192.168.200.7")));
        assert!(!trusted.contains(ip("192.169.0.1")));
        assert!(trusted.contains(ip("fd12::1")));
        assert!(!trusted.contains(ip("fe80::1")));
    }

    #[test]
    fn zero_prefix_matches_every_address_of_the_family() {
        let trusted = TrustedProxies::parse(&["0.0.0.0/0"]).unwrap();
        assert!(trusted.contains(ip("203.0.113.9")));
        assert!(!trusted.contains(ip("2001:db8::1")));
    }

    #[test]
    fn ipv4_mapped_peers_match_ipv4_ranges() {
        let trusted = TrustedProxies::parse(&["127.0.0.0/8"]).unwrap();
        assert!(trusted.contains(ip("::ffff:127.0.0.1")));
        assert!(!trusted.contains(ip("::ffff:128.0.0.1")));
    }

    #[test]
    fn empty_list_trusts_nobody() {
        let trusted = TrustedProxies::parse::<&str>(&[]).unwrap();
        assert!(!trusted.contains(ip("127.0.0.1")));
    }

    #[test]
    fn rejects_invalid_entries() {
        for entry in [
            "",
            "proxy.example",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/x",
            "10.0.0.0/",
        ] {
            assert!(TrustedProxies::parse(&[entry]).is_err(), "{entry:?}");
        }
    }
}

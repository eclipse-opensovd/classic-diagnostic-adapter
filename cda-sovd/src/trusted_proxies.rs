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

use opensovd_server::forwarded::{self, ParseTrustedProxyError, TrustedProxy};

/// Error for an entry that is neither an IP address nor a CIDR range.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct InvalidTrustedProxy(#[from] ParseTrustedProxyError);

/// [[ dimpl~sovd-api-reverse-proxy-trusted, Addresses and CIDR ranges of trusted reverse proxies ]]
///
/// Addresses and CIDR ranges of the reverse proxies the CDA trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxies(Arc<[TrustedProxy]>);

impl TrustedProxies {
    /// Parses entries like `10.0.0.1`, `192.168.0.0/16` or `fd00::/8`.
    ///
    /// # Errors
    /// Returns an error naming the first entry that is not an IP address or CIDR range.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, InvalidTrustedProxy> {
        entries
            .iter()
            .map(|entry| entry.as_ref().trim().parse::<TrustedProxy>())
            .collect::<Result<Vec<_>, _>>()
            .map(|ranges| Self(ranges.into()))
            .map_err(InvalidTrustedProxy)
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        forwarded::is_trusted(&self.0, Some(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trimmed_entries_and_rejects_invalid_ones() {
        let trusted = TrustedProxies::parse(&[" 10.0.0.1 ", "192.168.0.0/16"]).unwrap();
        assert!(trusted.contains("10.0.0.1".parse().unwrap()));
        assert!(trusted.contains("192.168.200.7".parse().unwrap()));
        assert!(!trusted.contains("10.0.0.2".parse().unwrap()));
        assert!(TrustedProxies::parse(&["10.0.0.1", "proxy.example"]).is_err());
    }
}

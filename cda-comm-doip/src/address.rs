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

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroU32,
};

use cda_interfaces::config::ConfigSanityError;

/// Address settings resolved once per communication session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DoipAddress {
    Ipv4(Ipv4Addr),
    Ipv6 {
        tester_ip: Ipv6Addr,
        interface_index: NonZeroU32,
        multicast_group: Ipv6Addr,
    },
}

impl DoipAddress {
    pub(crate) fn tester_ip(self) -> IpAddr {
        match self {
            Self::Ipv4(ip) => ip.into(),
            Self::Ipv6 { tester_ip, .. } => tester_ip.into(),
        }
    }

    pub(crate) fn local_address(self) -> SocketAddr {
        match self {
            Self::Ipv4(ip) => SocketAddr::from((ip, 0)),
            Self::Ipv6 {
                tester_ip,
                interface_index,
                ..
            } => socket_address(tester_ip.into(), 0, interface_index.get()),
        }
    }

    pub(crate) fn discovery_target(self, port: u16) -> SocketAddr {
        match self {
            Self::Ipv4(_) => SocketAddr::from((Ipv4Addr::BROADCAST, port)),
            Self::Ipv6 {
                multicast_group,
                interface_index,
                ..
            } => SocketAddrV6::new(multicast_group, port, 0, interface_index.get()).into(),
        }
    }
}

pub(crate) fn socket_address(ip: IpAddr, port: u16, interface_index: u32) -> std::net::SocketAddr {
    match ip {
        IpAddr::V4(ip) => std::net::SocketAddr::from((ip, port)),
        IpAddr::V6(ip) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            port,
            0,
            if ip.is_unicast_link_local() {
                interface_index
            } else {
                0
            },
        )),
    }
}

pub(crate) fn validate_ipv6_endpoint(ip: Ipv6Addr, field: &str) -> Result<(), ConfigSanityError> {
    if ip.is_unspecified() || ip.is_multicast() || ip.to_ipv4_mapped().is_some() {
        return Err(ConfigSanityError::InvalidValue {
            field: field.to_owned(),
            reason: format!("{ip} must be a native IPv6 unicast address assigned to an endpoint"),
        });
    }
    Ok(())
}

pub(crate) fn resolve_interface(ip: Ipv6Addr) -> Result<NonZeroU32, ConfigSanityError> {
    #[cfg(any(target_os = "nto", target_os = "qnx"))]
    let indices = posix_interface_indices(ip);
    #[cfg(not(any(target_os = "nto", target_os = "qnx")))]
    let indices = if_addrs::get_if_addrs().map(|interfaces| {
        interfaces
            .into_iter()
            .filter(|interface| interface.ip() == ip)
            .map(|interface| interface.index)
            .collect::<Vec<_>>()
    });
    let indices = indices.map_err(|error| ConfigSanityError::InvalidValue {
        field: "tester_address".to_owned(),
        reason: format!("Failed to enumerate local interfaces: {error}"),
    })?;
    select_interface(ip, indices.into_iter())
}

// QNX has getifaddrs but lacks the Linux netlink API used by if-addrs.
#[cfg(any(target_os = "nto", target_os = "qnx", all(test, target_os = "linux")))]
fn posix_interface_indices(ip: Ipv6Addr) -> std::io::Result<Vec<Option<u32>>> {
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            // SAFETY: This guard owns the list returned by getifaddrs.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable and the list is used only after a successful call.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut indices = Vec::new();
    if head.is_null() {
        return Ok(indices);
    }
    let interfaces = Interfaces(head);
    let mut cursor = interfaces.0;
    // SAFETY: The guard keeps each entry and its fields alive through the traversal.
    while let Some(entry) = unsafe { cursor.as_ref() } {
        cursor = entry.ifa_next;
        let addr = entry.ifa_addr;
        // SAFETY: A non-null ifa_addr points to a socket address with a family field.
        if addr.is_null() || i32::from(unsafe { (*addr).sa_family }) != libc::AF_INET6 {
            continue;
        }
        // SAFETY: AF_INET6 selects sockaddr_in6. Read only the IPv6 address
        // bytes, since the list may pack socket addresses without padding.
        let address = unsafe {
            addr.byte_add(std::mem::offset_of!(libc::sockaddr_in6, sin6_addr))
                .cast::<libc::in6_addr>()
                .read_unaligned()
        };
        if address.s6_addr == ip.octets() {
            indices.push((!entry.ifa_name.is_null()).then(|| {
                // SAFETY: A non-null ifa_name is a NUL-terminated interface name.
                unsafe { libc::if_nametoindex(entry.ifa_name) }
            }));
        }
    }
    Ok(indices)
}

fn select_interface(
    ip: Ipv6Addr,
    indices: impl Iterator<Item = Option<u32>>,
) -> Result<NonZeroU32, ConfigSanityError> {
    let mut selected = None;
    for index in indices {
        match (selected, index.and_then(NonZeroU32::new)) {
            (_, None) => {
                return Err(interface_error(ip, "its interface index is unavailable"));
            }
            (Some(previous), Some(index)) if previous != index => {
                return Err(interface_error(ip, "it is assigned to multiple interfaces"));
            }
            (_, Some(index)) => selected = Some(index),
        }
    }
    selected.ok_or_else(|| interface_error(ip, "it is not assigned to a local interface"))
}

fn interface_error(ip: Ipv6Addr, reason: &str) -> ConfigSanityError {
    ConfigSanityError::InvalidValue {
        field: "tester_address".to_owned(),
        reason: format!(
            "Cannot select the IPv6 interface for {ip}: {reason}. Set doip.tester_address to an \
             address unique to the intended local interface"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_selection_requires_one_distinct_nonzero_index() {
        let ip = "fe80::1".parse().expect("IPv6 address");
        for indices in [vec![], vec![None], vec![Some(0)], vec![Some(2), Some(3)]] {
            assert!(select_interface(ip, indices.into_iter()).is_err());
        }
        assert_eq!(
            select_interface(ip, [Some(2), Some(2)].into_iter())
                .expect("one interface")
                .get(),
            2
        );
    }

    #[test]
    fn ipv6_endpoint_types() {
        for ip in ["fe80::1", "fd00::1", "2001:db8::1", "::1"] {
            assert!(
                validate_ipv6_endpoint(ip.parse().expect("IPv6 address"), "tester_address").is_ok()
            );
        }
        for ip in ["::", "ff02::1", "::ffff:192.0.2.1"] {
            assert!(
                validate_ipv6_endpoint(ip.parse().expect("IPv6 address"), "tester_address")
                    .is_err()
            );
        }
    }

    #[test]
    fn resolves_local_ipv6_loopback() {
        if !crate::test_helpers::ipv6_loopback_available() {
            return;
        }
        let index = resolve_interface(Ipv6Addr::LOCALHOST).expect("local loopback");
        assert_ne!(index.get(), 0);
        #[cfg(target_os = "linux")]
        {
            let indices = posix_interface_indices(Ipv6Addr::LOCALHOST).expect("getifaddrs");
            assert_eq!(
                select_interface(Ipv6Addr::LOCALHOST, indices.into_iter()).expect("loopback index"),
                index
            );
        }
    }
}

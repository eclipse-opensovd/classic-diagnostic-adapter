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

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ByteSize, PagerError, replacement::EvictionKind};

/// Default speculative read-ahead per fault (e.g. 32 pages at 4 KiB).
const DEFAULT_PREFETCH_SIZE: ByteSize = ByteSize::kib(128);

const DEFAULT_PAGE_SIZE: usize = 4096;

/// Tunables for the global pager. All values are process-wide: a single hub
/// serves every opened MDD file and `pool_size` caps the number of
/// resident pages across all of them combined.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Configuration struct legitimately has multiple independent boolean fields"
)]
pub struct PagerConfig {
    /// Load MDD files through the userfaultfd based pager instead of plain
    /// `mmap`. Linux only; enabling it on other platforms is an error.
    /// Defaults to `true` on Linux and `false` elsewhere (plain `mmap`).
    pub enabled: bool,
    /// Global budget for resident pages across all open MDD files. Accepts
    /// bytes or a size with a binary unit, e.g. `"100M"`.
    pub pool_size: ByteSize,
    /// Pager page size. Must be a power of two and at least 4096 bytes.
    /// Accepts bytes or a size with a binary unit, e.g. `"4K"`.
    pub page_size: ByteSize,
    /// Amount of contiguous data speculatively loaded per fault, rounded down
    /// to whole pages. Must be at least one page and is capped at the pool
    /// size. Accepts bytes or a size with a binary unit, e.g. `"128K"`.
    pub prefetch_size: ByteSize,
    /// Load the prefetch batch preceding the faulting page instead of the
    /// pages following it.
    pub prefetch_backward: bool,
    /// Page replacement strategy used to pick eviction victims: `fifo`,
    /// `random` or `prefetch-first`.
    pub eviction: EvictionKind,
    /// Minimum fraction (0.0..=1.0) of the pool to evict whenever eviction
    /// is triggered. Batching amortizes the eviction overhead.
    pub eviction_batch_fraction: f64,
    /// Read file data with `O_DIRECT`, bypassing the kernel page cache.
    /// Falls back to buffered reads if the filesystem rejects it.
    pub direct_io: bool,
}

impl PagerConfig {
    /// Number of pages loaded per fault, derived from `prefetch_size`.
    #[must_use]
    pub fn prefetch_pages(&self) -> usize {
        self.prefetch_size
            .bytes()
            .checked_div(self.page_size.bytes())
            .unwrap_or(0)
    }

    /// Checks the configuration for values the pager cannot work with.
    ///
    /// # Errors
    /// Returns [`PagerError::InvalidConfig`] if the page size is not a power
    /// of two of at least 4096, the prefetch size is smaller than a page or
    /// does not fit into the address space, or the eviction batch fraction is
    /// outside `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), PagerError> {
        // Power-of-two is required, not just a multiple of 4096: addresses are
        // floored to page boundaries with `addr & !(page_size - 1)`, which is
        // only a correct floor for powers of two.
        let page_size = self.page_size.bytes();
        if page_size < DEFAULT_PAGE_SIZE || !page_size.is_power_of_two() {
            return Err(PagerError::InvalidConfig(format!(
                "page size must be a power of two of at least {DEFAULT_PAGE_SIZE}, got {}",
                self.page_size
            )));
        }
        if self.prefetch_size < self.page_size {
            return Err(PagerError::InvalidConfig(format!(
                "prefetch size {} must be at least one page ({})",
                self.prefetch_size, self.page_size
            )));
        }
        if isize::try_from(self.prefetch_size.bytes()).is_err() {
            return Err(PagerError::InvalidConfig(format!(
                "prefetch size {} is too large",
                self.prefetch_size
            )));
        }
        if !(0.0..=1.0).contains(&self.eviction_batch_fraction) {
            return Err(PagerError::InvalidConfig(format!(
                "eviction batch fraction must be between 0 and 1, got {}",
                self.eviction_batch_fraction
            )));
        }
        Ok(())
    }
}

impl Default for PagerConfig {
    fn default() -> Self {
        Self {
            enabled: cfg!(target_os = "linux"),
            pool_size: ByteSize::mib(100),
            page_size: ByteSize(DEFAULT_PAGE_SIZE),
            prefetch_size: DEFAULT_PREFETCH_SIZE,
            prefetch_backward: false,
            eviction: EvictionKind::default(),
            eviction_batch_fraction: 0.0,
            direct_io: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(PagerConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_bad_page_sizes() {
        for page_size in [0, 1, 2048, 4095, 6144, 4096 + 1] {
            let config = PagerConfig {
                page_size: ByteSize(page_size),
                ..PagerConfig::default()
            };
            assert!(config.validate().is_err(), "page size {page_size}");
        }
        let config = PagerConfig {
            page_size: ByteSize::kib(16),
            prefetch_size: ByteSize::kib(128),
            ..PagerConfig::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_prefetch_smaller_than_page() {
        for prefetch_size in [0, 1, 4095] {
            let config = PagerConfig {
                prefetch_size: ByteSize(prefetch_size),
                ..PagerConfig::default()
            };
            assert!(config.validate().is_err(), "prefetch {prefetch_size}");
        }
    }

    #[test]
    fn rejects_overflowing_prefetch() {
        let config = PagerConfig {
            prefetch_size: ByteSize(usize::MAX),
            ..PagerConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn prefetch_pages_from_size() {
        let config = PagerConfig::default();
        assert_eq!(config.prefetch_pages(), 32);
        let config = PagerConfig {
            prefetch_size: ByteSize(5 * 4096 + 100),
            ..PagerConfig::default()
        };
        assert_eq!(config.prefetch_pages(), 5);
    }

    #[test]
    fn rejects_unknown_fields() {
        for key in ["pool_size_bytes = 4096", "prefetch_pages = 32", "typo = 1"] {
            let err = toml::from_str::<PagerConfig>(key).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{key}: {err}");
        }
    }

    #[test]
    fn parses_units_from_toml() {
        let config: PagerConfig = toml::from_str(
            r#"
pool_size = "5M"
page_size = "4K"
prefetch_size = "64K"
"#,
        )
        .unwrap();
        assert_eq!(config.pool_size, ByteSize::mib(5));
        assert_eq!(config.page_size, ByteSize::kib(4));
        assert_eq!(config.prefetch_pages(), 16);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_bad_eviction_fraction() {
        for fraction in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            let config = PagerConfig {
                eviction_batch_fraction: fraction,
                ..PagerConfig::default()
            };
            assert!(config.validate().is_err(), "fraction {fraction}");
        }
    }
}

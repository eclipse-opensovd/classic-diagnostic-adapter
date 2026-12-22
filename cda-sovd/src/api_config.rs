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

//! Configuration of the SOVD API surface.

use cda_interfaces::config::{ConfigSanity, ConfigSanityError};
use serde::{Deserialize, Serialize};

/// Default base path for the SOVD API.
pub const DEFAULT_BASE_PATH: &str = "/sovd/v1";

/// SOVD API surface settings.
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema, PartialEq, Eq)]
pub struct SovdApiConfig {
    /// Base path under which the SOVD API is served.
    #[serde(default = "default_base_path")]
    pub base_path: String,
}

fn default_base_path() -> String {
    DEFAULT_BASE_PATH.to_owned()
}

impl Default for SovdApiConfig {
    fn default() -> Self {
        Self {
            base_path: default_base_path(),
        }
    }
}

impl SovdApiConfig {
    /// Builds a path below the configured API base.
    #[must_use]
    pub fn path(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.base_path)
    }

    /// Returns the parent of the API base path, if it is not the root.
    #[must_use]
    pub fn parent_path(&self) -> Option<&str> {
        self.base_path
            .rsplit_once('/')
            .and_then(|(parent, _)| (!parent.is_empty()).then_some(parent))
    }
}

impl ConfigSanity for SovdApiConfig {
    fn validate_sanity(&self) -> Result<(), ConfigSanityError> {
        let valid = self.base_path.starts_with('/')
            && self.base_path.len() > 1
            && self.base_path.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'-' | b'_' | b'.' | b'~')
                    })
                    && segment != "."
                    && segment != ".."
            });
        if !valid {
            return Err(ConfigSanityError::InvalidValue {
                field: "sovd_api.base_path".to_owned(),
                reason: "Expected a lowercase absolute path without empty or trailing segments"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_base_path_matches_gateway() {
        assert_eq!(SovdApiConfig::default().base_path, "/sovd/v1");
    }

    #[test]
    fn paths_use_the_configured_base() {
        let config = SovdApiConfig {
            base_path: "/custom/v2".to_owned(),
        };
        assert_eq!(config.path("/components"), "/custom/v2/components");
    }

    #[test]
    fn parent_path_omits_the_root() {
        for (base_path, expected) in [
            ("/sovd/v1", Some("/sovd")),
            ("/vehicle/v1", Some("/vehicle")),
            ("/custom/nested/v2", Some("/custom/nested")),
            ("/diag", None),
        ] {
            let config = SovdApiConfig {
                base_path: base_path.to_owned(),
            };
            assert_eq!(config.parent_path(), expected, "{base_path}");
        }
    }

    #[test]
    fn update_exemptions_do_not_duplicate_root_version_info() {
        let config = SovdApiConfig {
            base_path: "/diag".to_owned(),
        };
        let routes = crate::routes_accessible_during_update(&config);
        assert_eq!(
            routes
                .iter()
                .filter(|route| route.prefix == "/version-info")
                .count(),
            1
        );
    }

    #[test]
    fn update_exemptions_follow_the_configured_base() {
        use cda_interfaces::http_protection::registry::HttpMethod;

        let config = SovdApiConfig {
            base_path: "/custom/v2".to_owned(),
        };
        let routes = crate::routes_accessible_during_update(&config);
        for path in [
            "/custom/version-info",
            "/custom/v2/data/version",
            "/custom/v2/locks",
            "/custom/v2/apps/sovd2uds/operations/runtimefilesupdate/executions/123",
        ] {
            assert!(
                routes
                    .iter()
                    .any(|route| route.matches(path, &HttpMethod::GET)),
                "{path}"
            );
        }
        assert!(
            !routes
                .iter()
                .any(|route| route.matches("/vehicle/v1/locks", &HttpMethod::GET))
        );
    }

    #[test]
    fn sanity_rejects_malformed_paths() {
        assert!(SovdApiConfig::default().validate_sanity().is_ok());
        assert!(
            SovdApiConfig {
                base_path: "/vehicle/v15".to_owned(),
            }
            .validate_sanity()
            .is_ok()
        );
        for bad in [
            "",
            "/",
            "vehicle/v1",
            "/vehicle/",
            "/vehicle//v1",
            "/Vehicle/v1",
            "/../v1",
            "/vehicle/v1?x",
        ] {
            let config = SovdApiConfig {
                base_path: bad.to_owned(),
            };
            assert!(config.validate_sanity().is_err(), "{bad}");
        }
    }
}

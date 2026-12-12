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

//! The one place that builds absolute URLs the CDA hands out to clients
//! (`href` fields, `Location` headers, the `servers` entry of the documentation).
//!
//! Handlers pass the internal path they mount (for example
//! `api_config.path("/components")`) to [`ExternalBase::url`]. They never derive a link from
//! the request line, so how a client reaches the CDA is resolved here and nowhere else.

use aide::OperationInput;
use axum::{RequestPartsExt, extract::FromRequestParts};
use http::request::Parts;
use opensovd_axum_extra::{ExtractHostRejection, ExtractSchemeAndHost};

use crate::api_config::SovdApiConfig;

/// Scheme used when the request does not carry a valid forwarded one, the CDA listener does
/// not terminate TLS itself.
const DEFAULT_SCHEME: &str = "http";

/// The scheme and authority under which the client reached the CDA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalBase {
    scheme: String,
    authority: String,
}

impl ExternalBase {
    /// Scheme and authority without trailing slash, e.g. `http://cda.example:20002`.
    pub(crate) fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority)
    }

    /// Absolute URL of an internal absolute path (starting with `/`).
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    /// Absolute URL of the SOVD API base path.
    pub(crate) fn base_uri(&self, api_config: &SovdApiConfig) -> String {
        self.url(&api_config.base_path)
    }

    pub(crate) fn new(scheme: &str, authority: &str) -> Self {
        Self {
            scheme: scheme.to_owned(),
            authority: authority.to_owned(),
        }
    }
}

impl OperationInput for ExternalBase {}

impl<S: Send + Sync> FromRequestParts<S> for ExternalBase {
    type Rejection = ExtractHostRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ExtractSchemeAndHost { scheme, host } = parts.extract::<ExtractSchemeAndHost>().await?;
        Ok(Self::new(
            scheme
                .as_ref()
                .map_or(DEFAULT_SCHEME, |scheme| scheme.as_str()),
            &host,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_origin_and_urls() {
        let base = ExternalBase::new("https", "gw.example:8443");
        assert_eq!(base.origin(), "https://gw.example:8443");
        assert_eq!(
            base.url("/sovd/v1/components/ecu"),
            "https://gw.example:8443/sovd/v1/components/ecu"
        );
    }

    #[test]
    fn base_uri_uses_the_configured_base_path() {
        let config = SovdApiConfig {
            base_path: "/custom/v2".to_owned(),
        };
        assert_eq!(
            ExternalBase::new("http", "localhost").base_uri(&config),
            "http://localhost/custom/v2"
        );
    }

    #[tokio::test]
    async fn resolves_http_and_host_header() {
        let mut parts = http::Request::new(()).into_parts().0;
        parts
            .headers
            .insert(http::header::HOST, "cda.example:20002".parse().unwrap());
        let base = parts.extract::<ExternalBase>().await.unwrap();
        assert_eq!(base.origin(), "http://cda.example:20002");
    }

    #[tokio::test]
    async fn forwarded_host_wins_over_host_header() {
        let mut parts = http::Request::new(()).into_parts().0;
        parts
            .headers
            .insert(http::header::HOST, "internal:20002".parse().unwrap());
        parts
            .headers
            .insert(http::header::FORWARDED, "host=gw.example".parse().unwrap());
        let base = parts.extract::<ExternalBase>().await.unwrap();
        assert_eq!(base.origin(), "http://gw.example");
    }

    async fn resolve(headers: &[(&str, &str)]) -> ExternalBase {
        let mut parts = http::Request::new(()).into_parts().0;
        for (name, value) in headers {
            parts.headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        parts.extract::<ExternalBase>().await.unwrap()
    }

    #[tokio::test]
    async fn forwarded_proto_selects_the_scheme() {
        let base = resolve(&[
            ("host", "internal:20002"),
            ("forwarded", "host=gw.example;proto=https"),
        ])
        .await;
        assert_eq!(base.origin(), "https://gw.example");
    }

    #[tokio::test]
    async fn x_forwarded_proto_selects_the_scheme() {
        let base = resolve(&[("host", "cda.example"), ("x-forwarded-proto", "https")]).await;
        assert_eq!(base.origin(), "https://cda.example");
    }

    #[tokio::test]
    async fn forwarded_wins_over_x_forwarded() {
        let base = resolve(&[
            ("forwarded", "host=gw.example;proto=http"),
            ("x-forwarded-host", "xf.example"),
            ("x-forwarded-proto", "https"),
        ])
        .await;
        assert_eq!(base.origin(), "http://gw.example");
    }

    #[tokio::test]
    async fn first_forwarded_element_is_client_facing() {
        let base = resolve(&[(
            "forwarded",
            "host=client.example;proto=https, host=hop.example;proto=http",
        )])
        .await;
        assert_eq!(base.origin(), "https://client.example");
    }

    #[tokio::test]
    async fn invalid_proto_falls_back_to_http() {
        let base = resolve(&[("host", "cda.example"), ("x-forwarded-proto", "ftp")]).await;
        assert_eq!(base.origin(), "http://cda.example");
        let base = resolve(&[("host", "cda.example"), ("forwarded", "proto=javascript")]).await;
        assert_eq!(base.origin(), "http://cda.example");
    }

    #[tokio::test]
    async fn rejects_requests_without_host() {
        let mut parts = http::Request::new(()).into_parts().0;
        assert!(parts.extract::<ExternalBase>().await.is_err());
    }

    fn rust_files(dir: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }

    /// Lines of `source` (1-based numbers) outside of `#[cfg(test)]` module blocks and comments.
    fn production_lines(source: &str) -> Vec<(usize, &str)> {
        let mut result = Vec::new();
        let mut test_cfg_pending = false;
        let mut skip_until: Option<String> = None;
        for (index, line) in source.lines().enumerate() {
            let trimmed = line.trim_start();
            if let Some(end) = &skip_until {
                if line == end {
                    skip_until = None;
                }
            } else if test_cfg_pending
                && (trimmed.starts_with("mod ") || trimmed.starts_with("pub(crate) mod "))
            {
                test_cfg_pending = false;
                if !trimmed.ends_with(';') {
                    let indent = line.strip_suffix(trimmed).unwrap_or_default();
                    skip_until = Some(format!("{indent}}}"));
                }
            } else if trimmed.starts_with("#[cfg(") && trimmed.contains("test") {
                test_cfg_pending = true;
            } else if !trimmed.starts_with("#[") {
                test_cfg_pending = false;
                if !trimmed.starts_with("//") {
                    result.push((index.saturating_add(1), line));
                }
            }
        }
        result
    }

    #[test]
    fn links_are_only_built_by_external_base() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        assert!(files.len() > 10, "source files not found in {src:?}");

        let mut offenders = Vec::new();
        for file in files {
            let relative = file
                .strip_prefix(&src)
                .unwrap()
                .to_str()
                .unwrap()
                // Windows paths use backslashes; the checks below use '/'.
                .replace('\\', "/");
            let is_test_file = relative == "external_base.rs"
                || relative.ends_with("tests.rs")
                || relative.contains("/tests/");
            if is_test_file {
                continue;
            }
            let source = std::fs::read_to_string(&file).unwrap();
            for (number, line) in production_lines(&source) {
                if line.contains("\"http://") {
                    offenders.push(format!("{relative}:{number}: {}", line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "Build links with ExternalBase::url instead of formatting them by hand:\n{}",
            offenders.join("\n")
        );
    }
}

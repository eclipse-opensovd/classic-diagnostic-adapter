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

use std::convert::Infallible;

use aide::OperationInput;
use axum::{
    RequestPartsExt,
    extract::{FromRequestParts, OptionalFromRequestParts},
    response::{IntoResponse, Response},
};
#[cfg(feature = "forwarded")]
use http::header::FORWARDED;
#[cfg(feature = "uri-authority")]
use http::uri::Authority;
use http::{header::HeaderMap, request::Parts, uri::Scheme};

#[cfg(feature = "x-forwarded-host")]
const X_FORWARDED_HOST_HEADER_KEY: &str = "x-forwarded-host";
#[cfg(feature = "x-forwarded-proto")]
const X_FORWARDED_PROTO_HEADER_KEY: &str = "x-forwarded-proto";

/// Extractor that resolves the host of the request.
///
/// Host is resolved through the following, in order:
/// - `Forwarded` header
/// - `X-Forwarded-Host` header
/// - `Host` header
/// - Authority of the request URI
///
/// See <https://www.rfc-editor.org/rfc/rfc9110.html#name-host-and-authority> for the definition of
/// host.
///
/// Note that user agents can set `X-Forwarded-Host` and `Host` headers to arbitrary values so make
/// sure to validate them to avoid security issues.
#[derive(Debug, Clone)]
pub struct ExtractHost(pub String);

impl OperationInput for ExtractHost {}

impl<S> FromRequestParts<S> for ExtractHost
where
    S: Send + Sync,
{
    type Rejection = ExtractHostRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Option<ExtractHost>>()
            .await
            .ok()
            .flatten()
            .ok_or(ExtractHostRejection::FailedToResolveHost(
                FailedToResolveHost,
            ))
    }
}

impl<S> OptionalFromRequestParts<S> for ExtractHost
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Option<Self>, Self::Rejection>> + Send {
        // suppress unused-parameter warning when all host resolution features are disabled
        #[cfg(not(any(
            feature = "forwarded",
            feature = "x-forwarded-host",
            feature = "host-header",
            feature = "uri-authority"
        )))]
        let _ = parts;

        let result = (|| {
            #[cfg(feature = "forwarded")]
            if let Some(host) = parse_forwarded(&parts.headers) {
                return Ok(Some(ExtractHost(host.to_owned())));
            }

            #[cfg(feature = "x-forwarded-host")]
            if let Some(host) = parts
                .headers
                .get(X_FORWARDED_HOST_HEADER_KEY)
                .and_then(|host| host.to_str().ok())
                .and_then(first_list_item)
            {
                return Ok(Some(ExtractHost(host.to_owned())));
            }

            #[cfg(feature = "host-header")]
            if let Some(host) = parts
                .headers
                .get(http::header::HOST)
                .and_then(|host| host.to_str().ok())
            {
                return Ok(Some(ExtractHost(host.to_owned())));
            }

            #[cfg(feature = "uri-authority")]
            if let Some(authority) = parts.uri.authority() {
                return Ok(Some(ExtractHost(parse_authority(authority).to_owned())));
            }

            Ok(None)
        })();
        std::future::ready(result)
    }
}

/// Extractor that resolves the scheme and the host under which the client reached the server.
///
/// The host is resolved exactly like [`ExtractHost`]. The scheme is taken from the same source:
/// - if the first `Forwarded` element carries a `host`, the scheme is the `proto` of that element
///   (`None` if it has none or an invalid one), `X-Forwarded-*` headers are not consulted
/// - otherwise the `proto` of the first `Forwarded` element, then the `X-Forwarded-Proto` header
///
/// Of comma-separated values (one per proxy hop) only the first, client-facing one is used. Only
/// `http` and `https` are accepted as scheme, any other value is ignored.
///
/// `scheme` is `None` if the request does not tell, the caller then applies its own default.
///
/// Like [`ExtractHost`], this trusts the headers of whoever sent the request, so the caller has to
/// remove them from requests that do not come from a trusted proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractSchemeAndHost {
    pub scheme: Option<Scheme>,
    pub host: String,
}

impl OperationInput for ExtractSchemeAndHost {}

impl<S> FromRequestParts<S> for ExtractSchemeAndHost
where
    S: Send + Sync,
{
    type Rejection = ExtractHostRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ExtractHost(host) = parts.extract::<ExtractHost>().await?;
        Ok(Self {
            scheme: resolve_scheme(&parts.headers),
            host,
        })
    }
}

/// Rejection type used if the `ExtractHost` extractor is unable to resolve a host.
#[derive(Debug, Clone, Copy)]
pub struct FailedToResolveHost;

impl IntoResponse for FailedToResolveHost {
    fn into_response(self) -> Response {
        (http::StatusCode::BAD_REQUEST, "No host found in request").into_response()
    }
}

/// Rejection used for `ExtractHost`.
#[derive(Debug, Clone, Copy)]
pub enum ExtractHostRejection {
    FailedToResolveHost(FailedToResolveHost),
}

impl IntoResponse for ExtractHostRejection {
    fn into_response(self) -> Response {
        match self {
            Self::FailedToResolveHost(rejection) => rejection.into_response(),
        }
    }
}

#[cfg(feature = "forwarded")]
fn parse_forwarded(headers: &HeaderMap) -> Option<&str> {
    forwarded_param(headers, "host")
}

/// Value of the parameter `name` in the first element of the `Forwarded` header, which is the
/// one added by the proxy closest to the client.
#[cfg(feature = "forwarded")]
fn forwarded_param<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    // if there are multiple `Forwarded` `HeaderMap::get` will return the first one
    let forwarded_values = headers.get(FORWARDED)?.to_str().ok()?;

    // get the first set of values
    let first_value = forwarded_values.split(',').next()?;

    first_value.split(';').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().trim_matches('"'))
    })
}

#[cfg(any(feature = "x-forwarded-host", feature = "x-forwarded-proto"))]
fn first_list_item(value: &str) -> Option<&str> {
    value
        .split(',')
        .next()
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn parse_scheme(value: &str) -> Option<Scheme> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("https") {
        Some(Scheme::HTTPS)
    } else if value.eq_ignore_ascii_case("http") {
        Some(Scheme::HTTP)
    } else {
        None
    }
}

fn resolve_scheme(headers: &HeaderMap) -> Option<Scheme> {
    #[cfg(feature = "forwarded")]
    {
        let scheme = forwarded_param(headers, "proto").and_then(parse_scheme);
        // host and scheme of one request must not come from different headers
        if scheme.is_some() || forwarded_param(headers, "host").is_some() {
            return scheme;
        }
    }

    #[cfg(feature = "x-forwarded-proto")]
    if let Some(scheme) = headers
        .get(X_FORWARDED_PROTO_HEADER_KEY)
        .and_then(|value| value.to_str().ok())
        .and_then(first_list_item)
        .and_then(parse_scheme)
    {
        return Some(scheme);
    }

    #[cfg(not(any(feature = "forwarded", feature = "x-forwarded-proto")))]
    let _ = headers;
    None
}

#[cfg(feature = "uri-authority")]
fn parse_authority(auth: &Authority) -> &str {
    auth.as_str()
        .rsplit('@')
        .next()
        .expect("split always has at least 1 item")
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    #[cfg(any(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto"
    ))]
    use axum::http::header::HeaderName;

    use super::*;

    #[tokio::test]
    #[cfg(feature = "host-header")]
    async fn host_header() {
        let original_host = "some-domain:123";
        let mut parts = Request::new(()).into_parts().0;
        parts
            .headers
            .insert(http::header::HOST, original_host.parse().unwrap());

        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, original_host);
    }

    #[tokio::test]
    #[cfg(feature = "x-forwarded-host")]
    async fn x_forwarded_host_header() {
        let original_host = "some-domain:456";
        let mut parts = Request::new(()).into_parts().0;
        parts.headers.insert(
            HeaderName::from_static("x-forwarded-host"),
            original_host.parse().unwrap(),
        );

        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, original_host);
    }

    #[tokio::test]
    #[cfg(all(feature = "x-forwarded-host", feature = "host-header"))]
    async fn x_forwarded_host_precedence_over_host_header() {
        let x_forwarded_host_header = "some-domain:456";
        let host_header = "some-domain:123";
        let mut parts = Request::new(()).into_parts().0;
        parts.headers.insert(
            HeaderName::from_static("x-forwarded-host"),
            x_forwarded_host_header.parse().unwrap(),
        );
        parts
            .headers
            .insert(http::header::HOST, host_header.parse().unwrap());

        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, x_forwarded_host_header);
    }

    #[tokio::test]
    #[cfg(feature = "uri-authority")]
    async fn ip4_uri_host() {
        let mut parts = Request::new(()).into_parts().0;
        parts.uri = "https://127.0.0.1:1234/image.jpg".parse().unwrap();
        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, "127.0.0.1:1234");
    }

    #[tokio::test]
    #[cfg(feature = "uri-authority")]
    async fn ip6_uri_host() {
        let mut parts = Request::new(()).into_parts().0;
        parts.uri = "http://cool:user@[::1]:456/file.txt".parse().unwrap();
        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, "[::1]:456");
    }

    #[tokio::test]
    async fn missing_host() {
        let mut parts = Request::new(()).into_parts().0;
        let host = parts.extract::<ExtractHost>().await.unwrap_err();
        assert!(matches!(host, ExtractHostRejection::FailedToResolveHost(_)));
    }

    #[tokio::test]
    #[cfg(feature = "uri-authority")]
    async fn optional_extractor() {
        let mut parts = Request::new(()).into_parts().0;
        parts.uri = "https://127.0.0.1:1234/image.jpg".parse().unwrap();
        let host = parts.extract::<Option<ExtractHost>>().await.unwrap();
        assert!(host.is_some());
    }

    #[tokio::test]
    async fn optional_extractor_none() {
        let mut parts = Request::new(()).into_parts().0;
        let host = parts.extract::<Option<ExtractHost>>().await.unwrap();
        assert!(host.is_none());
    }

    #[tokio::test]
    #[cfg(all(feature = "forwarded", feature = "host-header"))]
    async fn prefers_forwarded_host() {
        let mut parts = Request::new(()).into_parts().0;
        parts.headers.insert(
            FORWARDED,
            "host=forwarded.example;proto=https".parse().unwrap(),
        );
        parts
            .headers
            .insert(http::header::HOST, "host.example".parse().unwrap());

        let host = parts.extract::<ExtractHost>().await.unwrap();
        assert_eq!(host.0, "forwarded.example");
    }

    #[test]
    #[cfg(feature = "forwarded")]
    fn forwarded_parsing() {
        // the basic case
        let headers = header_map(&[(FORWARDED, "host=192.0.2.60;proto=http;by=203.0.113.43")]);
        let value = parse_forwarded(&headers).unwrap();
        assert_eq!(value, "192.0.2.60");

        // is case insensitive
        let headers = header_map(&[(FORWARDED, "host=192.0.2.60;proto=http;by=203.0.113.43")]);
        let value = parse_forwarded(&headers).unwrap();
        assert_eq!(value, "192.0.2.60");

        // ipv6
        let headers = header_map(&[(FORWARDED, "host=\"[2001:db8:cafe::17]:4711\"")]);
        let value = parse_forwarded(&headers).unwrap();
        assert_eq!(value, "[2001:db8:cafe::17]:4711");

        // multiple values in one header
        let headers = header_map(&[(FORWARDED, "host=192.0.2.60, host=127.0.0.1")]);
        let value = parse_forwarded(&headers).unwrap();
        assert_eq!(value, "192.0.2.60");

        // multiple header values
        let headers = header_map(&[
            (FORWARDED, "host=192.0.2.60"),
            (FORWARDED, "host=127.0.0.1"),
        ]);
        let value = parse_forwarded(&headers).unwrap();
        assert_eq!(value, "192.0.2.60");
    }

    #[cfg(feature = "forwarded")]
    fn header_map(values: &[(HeaderName, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (key, value) in values {
            headers.append(key, value.parse().unwrap());
        }
        headers
    }

    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn scheme_and_host(headers: &[(HeaderName, &str)]) -> ExtractSchemeAndHost {
        let mut parts = Request::new(()).into_parts().0;
        parts.headers = header_map(headers);
        parts.extract::<ExtractSchemeAndHost>().await.unwrap()
    }

    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    fn xf(name: &'static str) -> HeaderName {
        HeaderName::from_static(name)
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn scheme_from_forwarded_proto() {
        let resolved = scheme_and_host(&[
            (http::header::HOST, "internal:1"),
            (FORWARDED, "host=gw.example;proto=https"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
        assert_eq!(resolved.host, "gw.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn scheme_from_x_forwarded_proto() {
        let resolved = scheme_and_host(&[
            (http::header::HOST, "cda.example"),
            (xf("x-forwarded-proto"), "HTTPS"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
        assert_eq!(resolved.host, "cda.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn forwarded_wins_over_x_forwarded() {
        let resolved = scheme_and_host(&[
            (FORWARDED, "host=fwd.example;proto=http"),
            (xf("x-forwarded-host"), "xf.example"),
            (xf("x-forwarded-proto"), "https"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTP));
        assert_eq!(resolved.host, "fwd.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn forwarded_host_without_proto_ignores_x_forwarded_proto() {
        let resolved = scheme_and_host(&[
            (FORWARDED, "host=fwd.example"),
            (xf("x-forwarded-proto"), "https"),
        ])
        .await;
        assert_eq!(resolved.scheme, None);
        assert_eq!(resolved.host, "fwd.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn first_forwarded_element_is_used() {
        let resolved = scheme_and_host(&[(
            FORWARDED,
            "host=client.example;proto=https, host=hop.example;proto=http",
        )])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
        assert_eq!(resolved.host, "client.example");

        let resolved = scheme_and_host(&[
            (FORWARDED, "proto=https;host=a.example"),
            (FORWARDED, "proto=http;host=b.example"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
        assert_eq!(resolved.host, "a.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn first_comma_separated_x_forwarded_value_is_used() {
        let resolved = scheme_and_host(&[
            (xf("x-forwarded-host"), "client.example, hop.example"),
            (xf("x-forwarded-proto"), "https, http"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
        assert_eq!(resolved.host, "client.example");
    }

    #[tokio::test]
    #[cfg(all(
        feature = "forwarded",
        feature = "x-forwarded-host",
        feature = "x-forwarded-proto",
        feature = "host-header"
    ))]
    async fn invalid_scheme_is_ignored() {
        for value in ["ftp", "javascript", "", "https://evil"] {
            let resolved = scheme_and_host(&[
                (http::header::HOST, "cda.example"),
                (xf("x-forwarded-proto"), value),
            ])
            .await;
            assert_eq!(resolved.scheme, None, "x-forwarded-proto={value:?}");
        }

        let resolved = scheme_and_host(&[
            (http::header::HOST, "cda.example"),
            (FORWARDED, "proto=gopher"),
        ])
        .await;
        assert_eq!(resolved.scheme, None);

        // an invalid Forwarded proto without host does not hide a valid X-Forwarded-Proto
        let resolved = scheme_and_host(&[
            (http::header::HOST, "cda.example"),
            (FORWARDED, "proto=gopher"),
            (xf("x-forwarded-proto"), "https"),
        ])
        .await;
        assert_eq!(resolved.scheme, Some(Scheme::HTTPS));
    }
}

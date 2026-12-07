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

//! Request ids, the request span and the summary line logged for every HTTP request,
//! see ADR-009.

use std::{
    fmt::{self, Write as _},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes, HttpBody as _},
    extract::{MatchedPath, Request},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use cda_interfaces::{
    HashMap, dlt_ctx,
    util::tracing::{Hex, log_sensitive_data},
};
use http::{HeaderName, HeaderValue, StatusCode};
use serde::Deserialize;
use tracing::{Instrument as _, Level};

/// Header carrying the request id, taken from the client if valid, generated otherwise
/// and always returned in the response.
pub(crate) const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
/// Longer client provided request ids are replaced, so that they cannot flood the log.
const MAX_REQUEST_ID_LEN: usize = 64;
/// Bodies up to this size are read to report errors in the request summary and to log
/// them if sensitive data is logged.
const MAX_READ_BODY_LEN: u64 = 64 * 1024;
/// Logged bodies are truncated to this number of characters.
const MAX_LOGGED_BODY_CHARS: usize = 1024;
/// Requests on these paths are logged at TRACE only, as they are polled continuously.
const HEALTH_PATH_PREFIX: &str = "/health";
/// Bodies of requests on paths ending with these carry secrets (security access keys,
/// authentication data, client credentials and tokens, or raw UDS messages that may be
/// either), so they are never logged, see ADR-009.
const SECRET_BODY_PATH_SUFFIXES: [&str; 4] = [
    "/modes/security",
    "/modes/authentication",
    "/genericservice",
    "/authorize",
];
/// Time a client has to send a request body that is read for logging. Reading it
/// precedes the request timeout of the router, so it needs its own.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

static NEXT_REQUEST_ID: AtomicU32 = AtomicU32::new(1);

/// The error a failed request reported to the client.
#[derive(Debug, Default, PartialEq)]
struct ErrorSummary {
    message: Option<String>,
    nrc: Option<u8>,
    sid: Option<u8>,
}

#[derive(Deserialize)]
struct ErrorBody {
    message: Option<String>,
    parameters: Option<HashMap<String, serde_json::Value>>,
}

impl ErrorSummary {
    fn from_body(body: &[u8]) -> Option<Self> {
        let body: ErrorBody = serde_json::from_slice(body).ok()?;
        let parameter = |name: &str| {
            body.parameters
                .as_ref()
                .and_then(|parameters| parameters.get(name))
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u8::try_from(value).ok())
        };
        Some(Self {
            nrc: parameter("NRC"),
            sid: parameter("SID"),
            message: body.message,
        })
    }
}

macro_rules! request_span {
    ($level:expr, $request_id:expr) => {
        tracing::span!(
            $level,
            "request",
            req = $request_id.to_str().unwrap_or_default(),
            otel.kind = "server",
            otel.status_code = tracing::field::Empty,
            http.request.method = tracing::field::Empty,
            http.route = tracing::field::Empty,
            url.path = tracing::field::Empty,
            http.response.status_code = tracing::field::Empty,
            dlt_context = dlt_ctx!("SOVD"),
        )
    };
}

/// Wraps `route` in the request logging, see [`log_request`].
pub(crate) fn layer<S>(route: axum::Router<S>) -> axum::Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    route.layer(axum::middleware::from_fn(log_request))
}

/// Runs the request in a `request` span carrying its request id and logs one summary
/// line when it is finished. The request id is taken from [`REQUEST_ID_HEADER`] if the
/// client sent a valid one, generated otherwise, and returned in the response. If the
/// client sent a W3C `traceparent` header, the span continues the trace of the client.
async fn log_request(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .filter(|id| is_valid_request_id(id))
        .cloned()
        .unwrap_or_else(generate_request_id);
    request
        .headers_mut()
        .insert(REQUEST_ID_HEADER, request_id.clone());

    let path = request.uri().path().to_owned();
    let health_check = is_health_check(&path);
    let log_bodies = !health_check && !has_secret_body(&path) && log_sensitive_data();
    let span = if health_check {
        request_span!(Level::TRACE, request_id)
    } else {
        request_span!(Level::INFO, request_id)
    };
    cda_tracing::set_remote_parent(&span, request.headers());
    let method = request.method().clone();
    // Routes nested as services (e.g. the ECU routes) have no route template here.
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|route| route.as_str().to_owned());

    async move {
        if health_check {
            tracing::trace!(%method, %path, "Request received");
        } else {
            tracing::debug!(%method, %path, "Request received");
        }
        let start = Instant::now();
        let response = if log_bodies {
            match log_request_body(request, BODY_READ_TIMEOUT).await {
                Some(request) => next.run(request).await,
                None => StatusCode::REQUEST_TIMEOUT.into_response(),
            }
        } else {
            next.run(request).await
        };
        let latency = start.elapsed();
        let (mut response, error) = capture_body(response, log_bodies).await;
        let status = response.status();

        log_summary(
            summary_level(health_check, status),
            &format!("{method} {path}"),
            status,
            latency,
            error.as_ref(),
        );
        let span = tracing::Span::current();
        span.record("http.request.method", method.as_str());
        span.record("url.path", path.as_str());
        if let Some(route) = &route {
            span.record("http.route", route.as_str());
        }
        span.record("http.response.status_code", status.as_u16());
        if status.is_server_error() {
            span.record("otel.status_code", "error");
        }

        response.headers_mut().insert(REQUEST_ID_HEADER, request_id);
        response
    }
    .instrument(span)
    .await
}

/// Logs the body of `request` at DEBUG, see [`read_small_body`]. Returns `None` if the
/// client does not send the body within `timeout`.
async fn log_request_body(request: Request, timeout: Duration) -> Option<Request> {
    let (parts, body) = request.into_parts();
    let (body, bytes) = tokio::time::timeout(timeout, read_small_body(body))
        .await
        .ok()?;
    if let Some(bytes) = bytes.filter(|bytes| !bytes.is_empty()) {
        tracing::debug!(body = %BodyText(&bytes), "Request body");
    }
    Some(Request::from_parts(parts, body))
}

fn is_valid_request_id(id: &HeaderValue) -> bool {
    !id.is_empty()
        && id.len() <= MAX_REQUEST_ID_LEN
        && id.as_bytes().iter().all(u8::is_ascii_graphic)
}

/// A counter, readable when following one CDA log, with a random suffix, so that ids do
/// not repeat after a restart or collide with ids sent by clients.
fn generate_request_id() -> HeaderValue {
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let [a, b, c, d, ..] = *uuid::Uuid::new_v4().as_bytes();
    let suffix = u32::from_be_bytes([a, b, c, d]);
    HeaderValue::from_str(&format!("{id:04x}-{suffix:08x}"))
        .unwrap_or_else(|_| HeaderValue::from(id))
}

fn is_health_check(path: &str) -> bool {
    path.starts_with(HEALTH_PATH_PREFIX)
}

fn has_secret_body(path: &str) -> bool {
    SECRET_BODY_PATH_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

/// Reads the error of a failed request from its JSON body and, if `log_body` is set,
/// logs the body at DEBUG. See [`read_small_body`] for which bodies are read.
async fn capture_body(response: Response, log_body: bool) -> (Response, Option<ErrorSummary>) {
    let status = response.status();
    let failed = status.is_client_error() || status.is_server_error();
    if !failed && !log_body {
        return (response, None);
    }
    let (parts, body) = response.into_parts();
    let (body, bytes) = read_small_body(body).await;
    let response = Response::from_parts(parts, body);
    let Some(bytes) = bytes else {
        return (response, None);
    };
    if log_body && !bytes.is_empty() {
        tracing::debug!(body = %BodyText(&bytes), "Response body");
    }
    let error = if failed {
        ErrorSummary::from_body(&bytes)
    } else {
        None
    };
    (response, error)
}

/// Reads `body` if its size is known and small, so streamed bodies are passed through
/// untouched.
async fn read_small_body(body: Body) -> (Body, Option<Bytes>) {
    if body
        .size_hint()
        .exact()
        .is_none_or(|len| len > MAX_READ_BODY_LEN)
    {
        return (body, None);
    }
    match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => (Body::from(bytes.clone()), Some(bytes)),
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read body");
            (Body::empty(), None)
        }
    }
}

/// A body for logs on one line: text with control characters replaced, binary data as
/// [`Hex`], both truncated.
struct BodyText<'a>(&'a [u8]);

impl fmt::Display for BodyText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Ok(text) = std::str::from_utf8(self.0) else {
            return fmt::Display::fmt(&Hex::new(self.0), f);
        };
        let mut chars = text.chars();
        for c in chars.by_ref().take(MAX_LOGGED_BODY_CHARS) {
            f.write_char(if c.is_control() { ' ' } else { c })?;
        }
        if chars.next().is_some() {
            write!(f, "..({} bytes)", self.0.len())?;
        }
        Ok(())
    }
}

fn summary_level(health_check: bool, status: StatusCode) -> Level {
    match status {
        _ if health_check => Level::TRACE,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            Level::WARN
        }
        _ if status.is_server_error() => Level::ERROR,
        _ => Level::INFO,
    }
}

/// Logs the one-line summary of a finished request at `level`.
fn log_summary(
    level: Level,
    request: &str,
    status: StatusCode,
    latency: Duration,
    error: Option<&ErrorSummary>,
) {
    let err = error.and_then(|e| e.message.as_deref());
    let nrc = error
        .and_then(|e| e.nrc)
        .map(|nrc| tracing::field::display(format!("{nrc:#04x}")));
    let sid = error
        .and_then(|e| e.sid)
        .map(|sid| tracing::field::display(format!("{sid:#04x}")));
    let status = status.as_u16();
    macro_rules! summary {
        ($level:expr) => {
            tracing::event!($level, err, nrc, sid, "{request} {status} {latency:.1?}")
        };
    }
    match level {
        Level::ERROR => summary!(Level::ERROR),
        Level::WARN => summary!(Level::WARN),
        Level::INFO => summary!(Level::INFO),
        Level::DEBUG => summary!(Level::DEBUG),
        Level::TRACE => summary!(Level::TRACE),
    }
}

#[cfg(test)]
mod tests {
    use axum::{Json, routing::get};
    use tower::ServiceExt as _;

    use super::*;

    fn router() -> axum::Router {
        layer(
            axum::Router::new()
                .route("/ok", get(|| async { "ok" }))
                .route(
                    "/nrc",
                    get(|| async {
                        (
                            StatusCode::BAD_GATEWAY,
                            Json(serde_json::json!({
                                "message": "A negative Response was received (Request Out Of Range)",
                                "parameters": {"NRC": 0x31, "SID": 0x22}
                            })),
                        )
                    }),
                ),
        )
    }

    async fn send(request_id: Option<&str>, path: &str) -> Response {
        let mut request = Request::builder().uri(path);
        if let Some(id) = request_id {
            request = request.header(REQUEST_ID_HEADER, id);
        }
        router()
            .oneshot(request.body(Body::empty()).expect("Invalid request"))
            .await
            .expect("Infallible")
    }

    fn response_request_id(response: &Response) -> &str {
        response
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|id| id.to_str().ok())
            .expect("Missing request id")
    }

    #[tokio::test]
    async fn request_id_of_the_client_is_returned() {
        let response = send(Some("client-1"), "/ok").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_request_id(&response), "client-1");
    }

    #[tokio::test]
    async fn invalid_request_id_is_replaced() {
        let too_long = "x".repeat(MAX_REQUEST_ID_LEN.saturating_add(1));
        for id in [None, Some(""), Some("with space"), Some(too_long.as_str())] {
            let response = send(id, "/ok").await;
            let returned = response_request_id(&response);
            assert!(
                returned.len() >= 13 && returned.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
                "Expected a generated id for {id:?}, got {returned}"
            );
        }
    }

    #[test]
    fn generated_request_ids_differ() {
        let first = generate_request_id();
        let second = generate_request_id();
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn error_body_is_passed_through() {
        let response = send(None, "/nrc").await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("Failed to read body");
        let summary = ErrorSummary::from_body(&body).expect("Body is not an error");
        assert_eq!(
            summary,
            ErrorSummary {
                message: Some("A negative Response was received (Request Out Of Range)".to_owned()),
                nrc: Some(0x31),
                sid: Some(0x22),
            }
        );
    }

    #[test]
    fn body_text_is_one_truncated_line() {
        assert_eq!(BodyText(b"{\n  \"a\": 1\n}").to_string(), "{   \"a\": 1 }");
        assert_eq!(BodyText(&[0xFF, 0x00]).to_string(), "FF00");
        let long = "x".repeat(MAX_LOGGED_BODY_CHARS.saturating_add(1));
        assert_eq!(
            BodyText(long.as_bytes()).to_string(),
            format!(
                "{}..({} bytes)",
                "x".repeat(MAX_LOGGED_BODY_CHARS),
                long.len()
            )
        );
    }

    #[tokio::test]
    async fn slow_request_body_times_out() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // A real connection, as only bodies with a known length are read and the
        // length is known for bodies received with a `Content-Length` header.
        let router = axum::Router::new().route(
            "/",
            axum::routing::post(|request: Request| async move {
                match log_request_body(request, Duration::from_millis(100)).await {
                    Some(_) => StatusCode::OK,
                    None => StatusCode::REQUEST_TIMEOUT,
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind");
        let addr = listener.local_addr().expect("No local address");
        let server = tokio::spawn(async move { axum::serve(listener, router).await });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("Failed to connect");
        // Announces a body of two bytes, but never sends it.
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: cda\r\nContent-Length: 2\r\n\r\n")
            .await
            .expect("Failed to send request");
        let mut response = [0; 12];
        stream
            .read_exact(&mut response)
            .await
            .expect("Failed to read response");
        server.abort();
        assert_eq!(&response, b"HTTP/1.1 408");
    }

    #[test]
    fn bodies_of_secret_paths_are_detected() {
        for path in [
            "/vehicle/v15/components/flxc1000/modes/security",
            "/vehicle/v15/components/flxc1000/modes/authentication",
            "/vehicle/v15/functions/functionalgroups/fg/modes/security",
            "/vehicle/v15/components/flxc1000/genericservice",
            "/vehicle/v15/authorize",
        ] {
            assert!(has_secret_body(path), "{path}");
        }
        for path in [
            "/vehicle/v15/components/flxc1000/modes/session",
            "/vehicle/v15/components/flxc1000/data/vindataidentifier",
        ] {
            assert!(!has_secret_body(path), "{path}");
        }
    }

    #[test]
    fn summary_level_follows_status() {
        for (health_check, status, level) in [
            (false, StatusCode::OK, Level::INFO),
            (false, StatusCode::NOT_FOUND, Level::INFO),
            (false, StatusCode::BAD_GATEWAY, Level::WARN),
            (false, StatusCode::SERVICE_UNAVAILABLE, Level::WARN),
            (false, StatusCode::GATEWAY_TIMEOUT, Level::WARN),
            (false, StatusCode::INTERNAL_SERVER_ERROR, Level::ERROR),
            (true, StatusCode::SERVICE_UNAVAILABLE, Level::TRACE),
        ] {
            assert_eq!(summary_level(health_check, status), level, "{status}");
        }
    }
}

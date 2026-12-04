/*
 * SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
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
use std::{io::IsTerminal as _, ops::Deref};

use opentelemetry::trace::TracerProvider;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{
    EnvFilter, Layer, Registry, registry::LookupSpan, util::SubscriberInitExt,
};

mod otel;
pub use otel::{OtelConfig, OtelGuard};
mod otel_filter;
pub use otel_filter::LEAF_SPAN_FIELD;
pub mod subscriber;
mod trace_context;
pub use trace_context::set_remote_parent;

const DEFAULT_LOG_FILE_NAME: &str = "opensovd-cda.log";
const DEFAULT_LOG_FILE_PATH: &str = "/var/log/opensovd-cda";

/// Filter of the terminal, log file and DLT output if `RUST_LOG` is not set.
const DEFAULT_LOG_FILTER: &str = "info";
/// Applied before `RUST_LOG`, so that e.g. `RUST_LOG=debug` enables the debug output of
/// the CDA only. `RUST_LOG` can still enable a crate explicitly, e.g. `h2=debug`.
const DEPENDENCY_LOG_FILTER: &str = "aide=warn,h2=warn,hyper=warn,opentelemetry=warn,reqwest=warn,\
                                     rustls=warn,tonic=warn,tower=warn";
/// Applied before `logging.otel.filter`. The exporter must not export its own gRPC
/// traffic, and the API documentation generation at startup creates thousands of spans.
const DEPENDENCY_OTEL_FILTER: &str =
    "aide=off,h2=off,hyper=off,opentelemetry=off,reqwest=off,rustls=off,tonic=off,tower=off";

#[derive(Error, Debug)]
pub enum TracingSetupError {
    #[error("Failed to create tracing resource: `{0}`")]
    ResourceCreationFailed(String),
    #[error("Failed to initialize tracing subscriber: `{0}`")]
    SubscriberInitializationFailed(String),
}

/// Top-level logging and tracing configuration.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct LoggingConfig {
    /// strftime-compatible format string for log timestamps.
    pub timestamp_format: String,
    /// Whether data that may contain customer data is logged, like the payload of UDS
    /// messages (e.g. the VIN) and the bodies of HTTP requests and responses at DEBUG.
    /// For development only. Seeds, keys and tokens are never logged.
    pub log_sensitive_data: bool,
    /// File-based logging configuration.
    pub log_file_config: LogFileConfig,
    /// OpenTelemetry tracing and metrics export configuration.
    pub otel: OtelConfig,
    /// tokio-console runtime tracing configuration.
    #[cfg(feature = "tokio-tracing")]
    pub tokio_tracing: TokioTracingConfig,
    /// AUTOSAR DLT (Diagnostic Log and Trace) output configuration.
    #[cfg(feature = "dlt-tracing")]
    pub dlt_tracing: DltTracingConfig,
}

/// Configuration for file-based log output.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct LogFileConfig {
    /// Whether file logging is enabled.
    pub enabled: bool,
    /// Log file name.
    pub name: String,
    /// Directory path for log files.
    pub path: String,
    /// strftime-compatible date format used in log file entries.
    pub date_format: String,
    /// Whether to append to existing log files instead of rotating.
    pub append_enabled: bool,
}

/// tokio-console runtime debugging configuration.
#[cfg(feature = "tokio-tracing")]
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct TokioTracingConfig {
    /// How long to retain runtime tracing data.
    pub retention: std::time::Duration,
    /// Socket address for the tokio-console gRPC server (e.g. "127.0.0.1:6669").
    pub server: String,
    /// Optional file path to record trace data to disk.
    pub recording_path: Option<String>,
}

/// AUTOSAR DLT (Diagnostic Log and Trace) output configuration.
#[cfg(feature = "dlt-tracing")]
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct DltTracingConfig {
    /// DLT application ID, max 4 characters
    pub app_id: String,
    /// DLT application description string, max 256 characters.
    pub app_description: String,
    /// Whether DLT tracing output is enabled.
    pub enabled: bool,
}

type BoxedLayer<T> = Box<dyn Layer<T> + Send + Sync + 'static>;

pub struct TracingWorkerGuard(WorkerGuard);

impl Deref for TracingWorkerGuard {
    type Target = WorkerGuard;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Creates the subscriber the layers of the outputs are added to. Every output filters
/// on its own, so that e.g. OpenTelemetry can be more detailed than the terminal.
#[must_use]
pub fn new() -> Registry {
    tracing_subscriber::registry()
}

/// Creates the filter of the terminal, log file and DLT output from `RUST_LOG`
/// (default `info`). Invalid directives are ignored.
#[must_use]
pub fn log_filter() -> EnvFilter {
    let user_filter = std::env::var(EnvFilter::DEFAULT_ENV)
        .ok()
        .filter(|filter| !filter.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_LOG_FILTER.to_owned());
    EnvFilter::builder().parse_lossy(format!("{DEPENDENCY_LOG_FILTER},{user_filter}"))
}

/// Creates the filter of the OpenTelemetry output from `logging.otel.filter`.
/// # Errors
/// Returns an error if the filter is not a valid `EnvFilter` directive list.
pub fn otel_filter(config: &OtelConfig) -> Result<EnvFilter, TracingSetupError> {
    EnvFilter::builder()
        .parse(format!("{DEPENDENCY_OTEL_FILTER},{}", config.filter))
        .map_err(|e| {
            TracingSetupError::ResourceCreationFailed(format!(
                "Invalid OpenTelemetry filter `{}`: {e}",
                config.filter
            ))
        })
}

/// Adds `filter` to `layer`. With the `tokio-tracing` feature, the runtime
/// instrumentation of tokio is excluded, it is meant for tokio-console only.
fn filtered<S, L, F>(layer: L, filter: F) -> BoxedLayer<S>
where
    S: tracing_core::Subscriber + for<'a> LookupSpan<'a>,
    L: Layer<S> + Send + Sync + 'static,
    F: tracing_subscriber::layer::Filter<S> + Send + Sync + 'static,
{
    #[cfg(feature = "tokio-tracing")]
    let filter = tracing_subscriber::filter::FilterExt::and(
        filter,
        tracing_subscriber::filter::FilterFn::new(
            console_filter as for<'r, 's> fn(&'r tracing_core::Metadata<'s>) -> bool,
        ),
    );
    layer.with_filter(filter).boxed()
}

/// Creates a new terminal subscriber layer, filtered by [`log_filter`].
/// # Errors
/// Returns an error if the configured timestamp format is invalid.
pub fn new_term_subscriber<S: tracing_core::Subscriber + for<'a> LookupSpan<'a>>(
    config: &LoggingConfig,
) -> Result<BoxedLayer<S>, TracingSetupError> {
    let term_subscriber = tracing_subscriber::fmt::layer::<S>()
        // Color codes only help on a terminal. Elsewhere (journald, docker logs, pipes) they
        // clutter the output, and formatting them for every span field costs CPU.
        // `with_ansi` overrides the `NO_COLOR` check of the default, so repeat it here.
        .with_ansi(
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
        )
        .fmt_fields(subscriber::SpanFields)
        .event_format(
            subscriber::CdaFormatter::new(subscriber::UtcTime::new(
                config.timestamp_format.clone(),
            )?)
            .with_span_id(false),
        )
        .with_writer(std::io::stdout);

    Ok(filtered(term_subscriber, log_filter()))
}

/// Creates a new file subscriber layer, filtered by [`log_filter`].
/// # Errors
/// Returns a string error if the file subscriber cannot be created.
pub fn new_file_subscriber<S: tracing_core::Subscriber + for<'a> LookupSpan<'a>>(
    config: &LogFileConfig,
) -> Result<(TracingWorkerGuard, BoxedLayer<S>), TracingSetupError> {
    let timer = subscriber::UtcTime::new(config.date_format.clone())?;
    let appender = subscriber::file_log_writer(
        config.path.clone(),
        config.name.clone(),
        config.append_enabled,
    )
    .map_err(|e| {
        TracingSetupError::ResourceCreationFailed(format!("failed to setup log file {e}"))
    })?;
    let (non_blocking_appender, guard) = tracing_appender::non_blocking(appender);

    let file_subscriber = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_span_events(
            tracing_subscriber::fmt::format::FmtSpan::NEW
                | tracing_subscriber::fmt::format::FmtSpan::CLOSE,
        )
        .fmt_fields(subscriber::SpanFields)
        .event_format(subscriber::CdaFormatter::new(timer).with_color(false))
        .with_writer(non_blocking_appender);

    Ok((
        TracingWorkerGuard(guard),
        filtered(file_subscriber, log_filter()),
    ))
}

/// Creates the OpenTelemetry metrics and tracing layers, filtered by [`otel_filter`].
/// Spans marked with [`LEAF_SPAN_FIELD`] are exported without child spans.
/// `service_name` and `service_version` identify the CDA in the exported telemetry.
/// # Errors
/// Returns a string error if the OpenTelemetry subscriber cannot be created.
pub fn new_otel_subscriber<
    S: tracing_core::Subscriber + for<'a> LookupSpan<'a> + Send + Sync + 'static,
>(
    config: &OtelConfig,
    service_name: &str,
    service_version: &str,
) -> Result<(OtelGuard, BoxedLayer<S>, BoxedLayer<S>), TracingSetupError> {
    let metrics_filter = otel_filter(config)?;
    let tracing_filter = otel_filter(config)?;
    let guard = otel::init_tracing_subscriber(config, service_name, service_version)?;
    let tracer = guard.tracer_provider.tracer("CDA");

    let metrics_layer = tracing_opentelemetry::MetricsLayer::new(guard.meter_provider.clone());
    let otel_layer = tracing_opentelemetry::OpenTelemetryLayer::new(tracer);
    Ok((
        guard,
        filtered(metrics_layer, metrics_filter),
        filtered(otel_layer, otel_filter::LeafSpanFilter::new(tracing_filter)),
    ))
}

/// Creates a new Tokio Tracing subscriber layer.
/// # Errors
/// Returns an error if the socket address cannot be parsed.
#[cfg(feature = "tokio-tracing")]
pub fn new_tokio_tracing<S: tracing_core::Subscriber + for<'a> LookupSpan<'a>>(
    config: &TokioTracingConfig,
) -> Result<BoxedLayer<S>, TracingSetupError> {
    use std::net::SocketAddr;

    let server_addr: SocketAddr = config.server.parse().map_err(|e| {
        TracingSetupError::ResourceCreationFailed(format!("Invalid server address: {e}"))
    })?;

    println!("Starting tokio tracing server at {server_addr}");
    let mut builder = console_subscriber::ConsoleLayer::builder()
        .retention(config.retention)
        .server_addr(server_addr);
    if let Some(recording_path) = &config.recording_path {
        builder = builder.recording_path(recording_path);
    }
    // tokio-console needs the runtime instrumentation of tokio only.
    Ok(builder
        .spawn()
        .with_filter(EnvFilter::new("tokio=trace,runtime=trace"))
        .boxed())
}

/// Creates a new DLT Tracing subscriber layer, filtered by [`log_filter`].
/// # Errors
/// Returns an error if the DLT layer cannot be created, for example due to an invalid app ID.
/// The app id is limited by DLT to 4 characters.
#[cfg(feature = "dlt-tracing")]
pub fn new_dlt_tracing<S: tracing_core::Subscriber + for<'a> LookupSpan<'a>>(
    config: &DltTracingConfig,
) -> Result<BoxedLayer<S>, TracingSetupError> {
    let app_id = tracing_dlt::DltId::try_from(config.app_id.as_str()).map_err(|e| {
        TracingSetupError::ResourceCreationFailed(format!("Invalid DLT app ID: {e}"))
    })?;

    tracing_dlt::DltLayer::new(&app_id, &config.app_description)
        .map(|layer| filtered(layer, log_filter()))
        .map_err(|e| {
            TracingSetupError::ResourceCreationFailed(format!("Failed to create DLT layer: {e}"))
        })
}

#[cfg(feature = "tokio-tracing")]
fn console_filter(meta: &tracing_core::Metadata<'_>) -> bool {
    // events will have *targets* beginning with "runtime"
    if meta.is_event() {
        return !(meta.target().starts_with("runtime") || meta.target().starts_with("tokio"));
    }

    // spans will have *names* beginning with "runtime". for backwards
    // compatibility with older Tokio versions, enable anything with the `tokio`
    // target as well.
    !(meta.name().starts_with("runtime.") || meta.target().starts_with("tokio"))
}

/// Initializes the logging system for the application.
/// # Errors
/// Returns a string error if initialization fails.
pub fn init_tracing<T: SubscriberInitExt>(subscriber: T) -> Result<(), TracingSetupError> {
    subscriber.try_init().map_err(|e| {
        TracingSetupError::SubscriberInitializationFailed(format!(
            "Failed to initialize tracing subscriber: {e}"
        ))
    })
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            timestamp_format: "%T%.3f".to_owned(),
            log_sensitive_data: false,
            log_file_config: LogFileConfig::default(),
            otel: OtelConfig::default(),
            #[cfg(feature = "tokio-tracing")]
            tokio_tracing: TokioTracingConfig::default(),
            #[cfg(feature = "dlt-tracing")]
            dlt_tracing: DltTracingConfig::default(),
        }
    }
}

impl Default for LogFileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: DEFAULT_LOG_FILE_NAME.to_owned(),
            path: DEFAULT_LOG_FILE_PATH.to_owned(),
            date_format: "%F %T%.3f".to_owned(),
            append_enabled: false,
        }
    }
}

#[cfg(feature = "tokio-tracing")]
impl Default for TokioTracingConfig {
    fn default() -> Self {
        Self {
            retention: std::time::Duration::from_secs(60 * 60), // 1h
            server: "127.0.0.1:6669".to_owned(),
            recording_path: None,
        }
    }
}

#[cfg(feature = "dlt-tracing")]
impl Default for DltTracingConfig {
    fn default() -> Self {
        Self {
            app_id: "CDA".to_string(),
            app_description: "Bridges SOVD to UDS for ECU communication.".to_string(),
            enabled: true,
        }
    }
}

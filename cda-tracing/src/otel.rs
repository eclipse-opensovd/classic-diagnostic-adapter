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

use opentelemetry::{KeyValue, global};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::{
    Resource,
    metrics::{MeterProviderBuilder, PeriodicReader, SdkMeterProvider},
    trace::{RandomIdGenerator, Sampler, SdkTracerProvider},
};
use opentelemetry_semantic_conventions::{
    SCHEMA_URL,
    resource::{DEPLOYMENT_ENVIRONMENT_NAME, SERVICE_VERSION},
};
use serde::{Deserialize, Serialize};

use crate::TracingSetupError;

/// OpenTelemetry exporter configuration.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct OtelConfig {
    /// Whether OpenTelemetry tracing and metrics export is enabled.
    pub enabled: bool,
    /// OTLP collector endpoint URL (e.g. `http://localhost:4317`).
    pub endpoint: String,
    /// Which spans and events are exported, in `RUST_LOG` syntax (e.g.
    /// `debug,cda_comm_doip=info`). Independent of the terminal, log file and DLT
    /// output, which use `RUST_LOG`.
    pub filter: String,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://localhost:4317".to_owned(),
            filter: "debug".to_owned(),
        }
    }
}

// Create a Resource that captures information about the entity for which telemetry is recorded.
fn resource(service_name: &str, service_version: &str) -> Resource {
    Resource::builder()
        .with_service_name(service_name.to_owned())
        .with_schema_url(
            [
                KeyValue::new(SERVICE_VERSION, service_version.to_owned()),
                KeyValue::new(
                    DEPLOYMENT_ENVIRONMENT_NAME,
                    option_env!("DEPLOYMENT_ENV").unwrap_or_else(|| "develop"),
                ),
            ],
            SCHEMA_URL,
        )
        .build()
}

// Construct MeterProvider for MetricsLayer
fn init_meter_provider(
    config: &OtelConfig,
    resource: Resource,
) -> Result<SdkMeterProvider, TracingSetupError> {
    let exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_tonic()
        .with_temporality(opentelemetry_sdk::metrics::Temporality::default())
        .with_endpoint(&config.endpoint)
        .build()
        .map_err(|e| {
            TracingSetupError::ResourceCreationFailed(format!(
                "Failed to create OTLP metric exporter: {e}"
            ))
        })?;

    let reader = PeriodicReader::builder(exporter)
        .with_interval(std::time::Duration::from_secs(30))
        .build();

    let meter_provider = MeterProviderBuilder::default()
        .with_resource(resource)
        .with_reader(reader)
        .build();

    global::set_meter_provider(meter_provider.clone());

    Ok(meter_provider)
}

// Construct TracerProvider for OpenTelemetryLayer
fn init_tracer_provider(
    config: &OtelConfig,
    resource: Resource,
) -> Result<SdkTracerProvider, TracingSetupError> {
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(&config.endpoint)
        .build()
        .map_err(|e| {
            TracingSetupError::ResourceCreationFailed(format!(
                "Failed to create OTLP span exporter: {e}"
            ))
        })?;

    Ok(SdkTracerProvider::builder()
        // Customize sampling strategy
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            1.0,
        ))))
        .with_id_generator(RandomIdGenerator::default())
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build())
}

// Initialize tracing-subscriber and return OtelGuard
// for opentelemetry-related termination processing
pub(crate) fn init_tracing_subscriber(
    config: &OtelConfig,
    service_name: &str,
    service_version: &str,
) -> Result<OtelGuard, TracingSetupError> {
    let resource = resource(service_name, service_version);
    let tracer_provider = init_tracer_provider(config, resource.clone())?;
    let meter_provider = init_meter_provider(config, resource)?;

    Ok(OtelGuard {
        tracer_provider,
        meter_provider,
    })
}

pub struct OtelGuard {
    pub(crate) tracer_provider: SdkTracerProvider,
    pub(crate) meter_provider: SdkMeterProvider,
}

impl Drop for OtelGuard {
    fn drop(&mut self) {
        if let Err(err) = self.tracer_provider.shutdown() {
            eprintln!("{err:?}");
        }
        if let Err(err) = self.meter_provider.shutdown() {
            eprintln!("{err:?}");
        }
    }
}

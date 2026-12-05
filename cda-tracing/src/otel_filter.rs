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

//! Filter of the OpenTelemetry output for leaf spans, see [`LeafSpanFilter`].

use tracing_core::{Interest, Level, Metadata, Subscriber, span};
use tracing_subscriber::{
    filter::LevelFilter,
    layer::{Context, Filter},
    registry::LookupSpan,
};

/// Field marking a span as leaf span of the OpenTelemetry output, e.g.
/// `tracing::info_span!("flash_transfer", otel.leaf = true)`.
pub const LEAF_SPAN_FIELD: &str = "otel.leaf";

/// Within spans marked with [`LEAF_SPAN_FIELD`], passes only events at `INFO` and above
/// and no spans; elsewhere it filters like `inner`.
///
/// Long running tasks repeating the same request, like the blocks of a flash transfer,
/// would otherwise create thousands of spans per trace. Their events at `INFO` and above
/// are attached to the leaf span, their details remain in the terminal and DLT output.
pub(crate) struct LeafSpanFilter<F> {
    inner: F,
}

impl<F> LeafSpanFilter<F> {
    pub(crate) fn new(inner: F) -> Self {
        Self { inner }
    }
}

fn in_leaf_span<S>(cx: &Context<'_, S>) -> bool
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    cx.lookup_current().is_some_and(|current| {
        current
            .scope()
            .any(|span| span.metadata().fields().field(LEAF_SPAN_FIELD).is_some())
    })
}

/// Whether `meta` passes in a leaf span.
fn passes_in_leaf_span(meta: &Metadata<'_>) -> bool {
    meta.is_event() && *meta.level() <= Level::INFO
}

impl<S, F> Filter<S> for LeafSpanFilter<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    F: Filter<S>,
{
    fn enabled(&self, meta: &Metadata<'_>, cx: &Context<'_, S>) -> bool {
        self.inner.enabled(meta, cx) && (passes_in_leaf_span(meta) || !in_leaf_span(cx))
    }

    fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> Interest {
        let interest = self.inner.callsite_enabled(meta);
        if interest.is_never() || passes_in_leaf_span(meta) {
            interest
        } else {
            // Depends on the spans the callsite is in.
            Interest::sometimes()
        }
    }

    fn event_enabled(&self, event: &tracing_core::Event<'_>, cx: &Context<'_, S>) -> bool {
        self.inner.event_enabled(event, cx)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        self.inner.max_level_hint()
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, cx: Context<'_, S>) {
        self.inner.on_new_span(attrs, id, cx);
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, cx: Context<'_, S>) {
        self.inner.on_record(id, values, cx);
    }

    fn on_enter(&self, id: &span::Id, cx: Context<'_, S>) {
        self.inner.on_enter(id, cx);
    }

    fn on_exit(&self, id: &span::Id, cx: Context<'_, S>) {
        self.inner.on_exit(id, cx);
    }

    fn on_close(&self, id: span::Id, cx: Context<'_, S>) {
        self.inner.on_close(id, cx);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt as _};

    use super::*;

    /// Records the names of the spans and the messages of the events it sees.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<String>>>);

    struct MessageVisitor<'a>(&'a mut String);

    impl tracing_core::field::Visit for MessageVisitor<'_> {
        fn record_debug(&mut self, field: &tracing_core::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                *self.0 = format!("{value:?}");
            }
        }
    }

    impl<S: Subscriber> Layer<S> for Recorder {
        fn on_new_span(&self, attrs: &span::Attributes<'_>, _: &span::Id, _: Context<'_, S>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("span {}", attrs.metadata().name()));
        }

        fn on_event(&self, event: &tracing_core::Event<'_>, _: Context<'_, S>) {
            let mut message = String::new();
            event.record(&mut MessageVisitor(&mut message));
            self.0.lock().unwrap().push(format!("event {message}"));
        }
    }

    #[test]
    fn leaf_spans_have_no_child_spans_and_no_detail_events() {
        let recorder = Recorder::default();
        let subscriber = tracing_subscriber::registry().with(
            recorder
                .clone()
                .with_filter(LeafSpanFilter::new(EnvFilter::new("debug"))),
        );
        tracing::subscriber::with_default(subscriber, || {
            let request = tracing::info_span!("request");
            let _request = request.enter();
            tracing::debug_span!("exchange").in_scope(|| tracing::debug!("request exchange"));

            let transfer = tracing::info_span!("transfer", otel.leaf = true);
            let _transfer = transfer.enter();
            tracing::info!("started");
            tracing::info_span!("block").in_scope(|| {
                tracing::debug!("block exchange");
                tracing::warn!("block failed");
            });
            tracing::trace!("not enabled at all");
        });
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [
                "span request",
                "span exchange",
                "event request exchange",
                "span transfer",
                "event started",
                "event block failed",
            ]
        );
    }
}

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

use std::sync::atomic::{AtomicUsize, Ordering};

use tracing_core::{Event, Interest, Level, Metadata, Subscriber, field::Visit, span};
use tracing_subscriber::{
    filter::LevelFilter,
    layer::{Context, Filter},
    registry::{LookupSpan, SpanRef},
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
    /// Leaf spans currently open, so that events and spans below `INFO` only look up
    /// their parent span while a leaf span exists.
    open_leaf_spans: AtomicUsize,
}

/// Extension of the spans marked as leaf spans.
struct LeafSpan;

impl<F> LeafSpanFilter<F> {
    pub(crate) fn new(inner: F) -> Self {
        Self {
            inner,
            open_leaf_spans: AtomicUsize::new(0),
        }
    }

    fn has_open_leaf_spans(&self) -> bool {
        self.open_leaf_spans.load(Ordering::Relaxed) > 0
    }
}

/// Whether `span` is a leaf span or within one. Spans in a leaf span are disabled for
/// this filter, so the closest enabled span is the leaf span itself.
fn is_in_leaf_span<S>(span: Option<SpanRef<'_, S>>) -> bool
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    span.is_some_and(|span| span.extensions().get::<LeafSpan>().is_some())
}

/// Finds `otel.leaf = true`.
#[derive(Default)]
struct LeafFieldVisitor(bool);

impl Visit for LeafFieldVisitor {
    fn record_bool(&mut self, field: &tracing_core::Field, value: bool) {
        if field.name() == LEAF_SPAN_FIELD {
            self.0 = value;
        }
    }

    fn record_debug(&mut self, _: &tracing_core::Field, _: &dyn std::fmt::Debug) {}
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
        // Events are checked in `event_enabled`, which knows their explicit parent.
        // `enabled` is not told the explicit parent of a span, so new spans are checked
        // against the current span only.
        self.inner.enabled(meta, cx)
            && (meta.is_event()
                || passes_in_leaf_span(meta)
                || !self.has_open_leaf_spans()
                || !is_in_leaf_span(cx.lookup_current()))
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

    fn event_enabled(&self, event: &Event<'_>, cx: &Context<'_, S>) -> bool {
        if !self.inner.event_enabled(event, cx) {
            return false;
        }
        if passes_in_leaf_span(event.metadata()) || !self.has_open_leaf_spans() {
            return true;
        }
        let parent = if event.is_contextual() {
            cx.lookup_current()
        } else {
            event.parent().and_then(|id| cx.span(id))
        };
        !is_in_leaf_span(parent)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        self.inner.max_level_hint()
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, cx: Context<'_, S>) {
        if attrs.metadata().fields().field(LEAF_SPAN_FIELD).is_some() {
            let mut visitor = LeafFieldVisitor::default();
            attrs.record(&mut visitor);
            if visitor.0
                && let Some(span) = cx.span(id)
            {
                span.extensions_mut().insert(LeafSpan);
                self.open_leaf_spans.fetch_add(1, Ordering::Relaxed);
            }
        }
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
        if is_in_leaf_span(cx.span(&id)) {
            self.open_leaf_spans.fetch_sub(1, Ordering::Relaxed);
        }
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
            let entered = transfer.enter();
            tracing::info!("started");
            tracing::info_span!("block").in_scope(|| {
                tracing::debug!("block exchange");
                tracing::warn!("block failed");
            });
            tracing::trace!("not enabled at all");
            tracing::debug!(parent: &request, "explicit parent outside");
            drop(entered);
            drop(transfer);

            tracing::info_span!("no leaf", otel.leaf = false).in_scope(|| {
                tracing::debug!("not in a leaf span");
            });
            tracing::debug!("after the leaf span");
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
                "event explicit parent outside",
                "span no leaf",
                "event not in a leaf span",
                "event after the leaf span",
            ]
        );
    }
}

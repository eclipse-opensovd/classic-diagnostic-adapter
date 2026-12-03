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

use std::{fmt, path::Path};

use jiff::fmt::{StdFmtWrite, strtime::BrokenDownTime};
use nu_ansi_term::{Color, Style};
use tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
    span,
};
use tracing_subscriber::{
    field::RecordFields,
    fmt::{
        FmtContext, FormattedFields,
        format::{FormatEvent, FormatFields, Writer},
        time::FormatTime,
    },
    registry::LookupSpan,
};

use crate::TracingSetupError;

/// Terminates every field [`SpanFields`] records, so that [`CdaFormatter`] can split
/// the recorded fields of a span again.
const FIELD_SEPARATOR: char = '\u{1f}';
/// Selects the DLT context of a span; only the DLT layer uses it.
const DLT_CONTEXT_FIELD: &str = "dlt_context";

macro_rules! write_colored {
    ($writer:expr, $color_support:expr, $style:expr, $($arg:tt)*) => {
        if $color_support {
            write!($writer, "{}", $style.prefix())?;
        }
        write!($writer, "{}", format_args!($($arg)*))?;
        if $color_support {
            write!($writer, "{}", $style.suffix())?;
        }
    };
}
macro_rules! write_colored_fn {
    ($writer:expr, $color_support:expr, $style:expr, $writer_fn:expr) => {
        if $color_support {
            write!($writer, "{}", $style.prefix())?;
        }
        $writer_fn?;
        if $color_support {
            write!($writer, "{}", $style.suffix())?;
        }
    };
}

/// Formats an event as a single line:
/// `<time> <level> <target>: <message> <event fields> <span fields>`.
///
/// The fields of all spans the event is in are appended, each field once; the
/// innermost span wins if several spans record the same field, and a field of the
/// event itself replaces a span field of the same name.
pub struct CdaFormatter {
    timer: UtcTime,
    colored: bool,
    span_id: bool,
}

/// Formats log timestamps in UTC with a strftime format string.
pub struct UtcTime {
    format: String,
}

impl UtcTime {
    /// # Errors
    /// Returns [`TracingSetupError::ResourceCreationFailed`] if `format` is not a valid
    /// strftime format string.
    pub fn new(format: String) -> Result<Self, TracingSetupError> {
        jiff::fmt::strtime::format(&format, jiff::Timestamp::UNIX_EPOCH).map_err(|e| {
            TracingSetupError::ResourceCreationFailed(format!(
                "Invalid timestamp format `{format}`: {e}"
            ))
        })?;
        Ok(Self { format })
    }
}

impl FormatTime for UtcTime {
    fn format_time(&self, writer: &mut Writer<'_>) -> fmt::Result {
        BrokenDownTime::from(jiff::Timestamp::now())
            .format(&self.format, StdFmtWrite(writer))
            .map_err(|_| fmt::Error)
    }
}

/// Records span fields for [`CdaFormatter`], see [`FIELD_SEPARATOR`].
///
/// Each output uses its own `OUTPUT`, as the recorded fields are stored in the span per
/// type: with a shared type, every output would append the values recorded later again.
#[derive(Default)]
pub struct SpanFields<const OUTPUT: u8>;

/// [`SpanFields`] of the terminal output.
pub type TermSpanFields = SpanFields<0>;
/// [`SpanFields`] of the log file output.
pub type FileSpanFields = SpanFields<1>;

impl<'writer, const OUTPUT: u8> FormatFields<'writer> for SpanFields<OUTPUT> {
    fn format_fields<R: RecordFields>(
        &self,
        mut writer: Writer<'writer>,
        fields: R,
    ) -> fmt::Result {
        let mut visitor = FieldCollector::default();
        fields.record(&mut visitor);
        for (name, value) in visitor.fields {
            write!(writer, "{name}={value}{FIELD_SEPARATOR}")?;
        }
        Ok(())
    }

    fn add_fields(
        &self,
        current: &'writer mut FormattedFields<Self>,
        fields: &span::Record<'_>,
    ) -> fmt::Result {
        self.format_fields(current.as_writer(), fields)
    }
}

impl<S, const OUTPUT: u8> FormatEvent<S, SpanFields<OUTPUT>> for CdaFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, SpanFields<OUTPUT>>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let colored = self.colored && writer.has_ansi_escapes();
        let meta = event.metadata();
        let dimmed_style = Style::new().dimmed();
        let bold_style = Style::new().bold();

        write_colored_fn!(writer, colored, dimmed_style, self.write_time(&mut writer));
        writer.write_char(' ')?;

        let current_span = event
            .parent()
            .and_then(|id| ctx.span(id))
            .or_else(|| ctx.lookup_current());

        if self.span_id
            && let Some(span) = &current_span
        {
            write!(writer, "[span_id={}] ", span.id().into_u64())?;
        }

        write_colored!(
            writer,
            colored,
            CdaFormatter::style_for(*meta.level()),
            "{:<5}",
            meta.level()
        );
        writer.write_char(' ')?;

        // Span lifecycle events (`FmtSpan`) carry the metadata of the span.
        if meta.is_span() {
            write_colored!(
                writer,
                colored,
                bold_style,
                "{}::{}:",
                meta.target(),
                meta.name()
            );
        } else {
            write_colored!(writer, colored, bold_style, "{}:", meta.target());
        }

        let mut visitor = FieldCollector::default();
        event.record(&mut visitor);
        if let Some(message) = &visitor.message {
            write!(writer, " {message}")?;
        }
        for (name, value) in &visitor.fields {
            write!(writer, " {name}={value}")?;
        }

        let mut span_fields: Vec<(String, String)> = Vec::new();
        for span in current_span
            .iter()
            .flat_map(|span| span.scope().from_root())
        {
            let extensions = span.extensions();
            let Some(fields) = extensions.get::<FormattedFields<SpanFields<OUTPUT>>>() else {
                continue;
            };
            for field in fields.fields.split(FIELD_SEPARATOR) {
                let Some((name, value)) = field.split_once('=') else {
                    continue;
                };
                if visitor.fields.iter().any(|(n, _)| *n == name) {
                    continue;
                }
                match span_fields.iter_mut().find(|(n, _)| n == name) {
                    Some(existing) => value.clone_into(&mut existing.1),
                    None => span_fields.push((name.to_owned(), value.to_owned())),
                }
            }
        }
        for (name, value) in &span_fields {
            write_colored!(writer, colored, dimmed_style, " {name}={value}");
        }

        writer.write_char('\n')
    }
}

impl CdaFormatter {
    #[must_use]
    pub fn new(timer: UtcTime) -> Self {
        CdaFormatter {
            timer,
            colored: true,
            span_id: true,
        }
    }

    #[must_use]
    pub fn with_color(mut self, colored: bool) -> Self {
        self.colored = colored;
        self
    }

    #[must_use]
    pub fn with_span_id(mut self, span_id: bool) -> Self {
        self.span_id = span_id;
        self
    }

    fn style_for(level: Level) -> Style {
        match level {
            Level::TRACE => Style::new().fg(Color::Purple),
            Level::DEBUG => Style::new().fg(Color::Blue),
            Level::INFO => Style::new().fg(Color::Green),
            Level::WARN => Style::new().fg(Color::Yellow),
            Level::ERROR => Style::new().fg(Color::Red),
        }
    }

    fn write_time(&self, writer: &mut Writer<'_>) -> fmt::Result {
        if self.timer.format_time(writer).is_err() {
            writer.write_str("<time unknown>")?;
        }
        Ok(())
    }
}

/// Collects the message and the fields of an event or span as text.
///
/// Strings are quoted only if they would otherwise be ambiguous (empty, or containing
/// whitespace, `=` or `"`), to keep the common case of identifiers readable.
#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: Vec<(&'static str, String)>,
}

impl FieldCollector {
    /// Fields only meant for other outputs: the DLT context, the `log` crate metadata
    /// and the `OpenTelemetry` span settings (`otel.kind`, `otel.status_code`, ...).
    fn skip(field: &Field) -> bool {
        let name = field.name();
        name == DLT_CONTEXT_FIELD || name.starts_with("log.") || name.starts_with("otel.")
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        if Self::skip(field) {
            return;
        }
        if field.name() == "message" {
            self.message = Some(one_line(value));
            return;
        }
        let needs_quotes = value.is_empty()
            || value
                .chars()
                .any(|c| c.is_whitespace() || c == '=' || c == '"');
        let value = if needs_quotes {
            format!("{value:?}")
        } else {
            value.to_owned()
        };
        self.fields.push((field.name(), value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if Self::skip(field) {
            return;
        }
        let value = one_line(&format!("{value:?}"));
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.push((field.name(), value));
        }
    }
}

/// Escapes line breaks and replaces other control characters, so that a value cannot
/// break the single line of an event.
fn one_line(value: &str) -> String {
    if !value.chars().any(char::is_control) {
        return value.to_owned();
    }
    value
        .chars()
        .fold(String::with_capacity(value.len()), |mut line, c| {
            match c {
                '\n' => line.push_str("\\n"),
                '\r' => line.push_str("\\r"),
                '\t' => line.push(' '),
                _ if c.is_control() => line.push(' '),
                _ => line.push(c),
            }
            line
        })
}

/// Creates a file log writer that writes to the specified directory and file name.
/// If `append` is true, it appends to the file; otherwise, it truncates the file.
///
/// # Errors
/// Returns `Err` if the directory cannot be created or the file cannot be opened.
pub fn file_log_writer(
    dir: impl AsRef<Path>,
    file_name: impl AsRef<Path>,
    append: bool,
) -> Result<impl std::io::Write, String> {
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create log file dir: {e:?}"))?;

    let file_path = dir.as_ref().join(file_name);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(file_path)
        .map_err(|e| format!("Failed to open log file: {e:?}"))?;

    Ok(strip_ansi_escapes::Writer::new(file))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::{fmt::MakeWriter, layer::SubscriberExt as _};

    use super::*;

    fn format_time(timer: &UtcTime) -> String {
        let mut out = String::new();
        timer
            .format_time(&mut Writer::new(&mut out))
            .expect("Failed to format time");
        out
    }

    #[test]
    fn utc_time_formats_with_strftime_format() {
        let out = format_time(&UtcTime::new("%F %T%.3f".to_owned()).expect("Valid format"));
        let (date, time) = out.split_once(' ').expect("Missing date/time separator");
        assert_eq!(date.len(), "2026-01-02".len(), "unexpected date: {out}");
        assert_eq!(time.len(), "03:04:05.678".len(), "unexpected time: {out}");
        assert_eq!(time.chars().nth(8), Some('.'), "unexpected time: {out}");
    }

    #[test]
    fn utc_time_rejects_invalid_format() {
        assert!(matches!(
            UtcTime::new("%T%".to_owned()),
            Err(TracingSetupError::ResourceCreationFailed(_))
        ));
    }

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("Poisoned buffer"))?
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = Buffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Buffer {
        fn lines(&self) -> Vec<String> {
            let bytes = self.0.lock().expect("Poisoned buffer").clone();
            String::from_utf8(bytes)
                .expect("Log output is not UTF-8")
                .lines()
                .map(|line| {
                    // strip the timestamp
                    line.split_once(' ')
                        .map(|(_, rest)| rest.to_owned())
                        .unwrap_or_default()
                })
                .collect()
        }
    }

    fn capture(f: impl FnOnce()) -> Vec<String> {
        let buffer = Buffer::default();
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .fmt_fields(TermSpanFields::default())
            .event_format(
                CdaFormatter::new(UtcTime::new("%T".to_owned()).expect("Valid format"))
                    .with_span_id(false),
            )
            .with_writer(buffer.clone());
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), f);
        buffer.lines()
    }

    #[test]
    fn event_is_formatted_as_single_line_with_span_fields() {
        let lines = capture(|| {
            let outer = tracing::info_span!(
                "request",
                method = "GET",
                status = tracing::field::Empty,
                otel.kind = "server",
                dlt_context = "SOVD"
            );
            let _outer = outer.enter();
            let inner = tracing::info_span!("send", ecu = "flxc1000", method = "inner");
            let _inner = inner.enter();
            outer.record("status", 200);
            tracing::warn!(
                nrc = 0x31,
                ecu = "other",
                text = "two words",
                "Negative response"
            );
        });
        assert_eq!(
            lines,
            [concat!(
                "WARN  cda_tracing::subscriber::tests: Negative response nrc=49 ecu=other ",
                "text=\"two words\" method=inner status=200"
            )]
        );
    }

    #[test]
    fn line_breaks_are_escaped() {
        let error = "first\nsecond";
        let lines = capture(|| {
            tracing::info!(err = %error, debug = ?error, text = error, "Failed: {error}");
        });
        assert_eq!(
            lines,
            [concat!(
                "INFO  cda_tracing::subscriber::tests: Failed: first\\nsecond ",
                "err=first\\nsecond debug=\"first\\nsecond\" text=\"first\\nsecond\""
            )]
        );
    }

    #[test]
    fn event_without_span_has_no_span_fields() {
        let lines = capture(|| tracing::info!(empty = "", "Started"));
        assert_eq!(
            lines,
            ["INFO  cda_tracing::subscriber::tests: Started empty=\"\""]
        );
    }
}

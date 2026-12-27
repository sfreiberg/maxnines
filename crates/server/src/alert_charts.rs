//! A picture of what an alert is about, for the channels that show images: the last
//! hour of the metric or calculation it watches, with the rule's thresholds and the
//! moment it started. It's drawn in the Carbon theme, from the colours in
//! `themes.css`, and turned into a PNG inside the server.
//!
//! Agents choose host and series names, so every bit of text is escaped before it
//! goes into the SVG.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result};
use chrono::TimeDelta;
use chrono_tz::Tz;
use resvg::{tiny_skia, usvg};

use crate::alerting::{Alert, AlertRule, Severity, clean};
use crate::calculations::{self, Grouping, Sources};
use crate::metric_charts::{self, Frame, MAX_SERIES, Marked};
use crate::metrics::{Metric, Metrics, SeriesResult, TimeRange, Unit};
use crate::models::Database;
use crate::registration::Registry;
use crate::times::Timestamp;

/// How far back the picture goes.
const LOOKS_BACK: TimeDelta = TimeDelta::hours(1);

/// The picture's size before it's doubled for sharp screens.
const WIDTH: f64 = 720.0;
const HEIGHT: f64 = 340.0;
const PADDING: f64 = 16.0;
/// Room above the chart for the title.
const HEADER: f64 = 58.0;
const SCALE: f32 = 2.0;

const FONT: &str = "Inter";
static FONTS: LazyLock<usvg::FontdbResolver> =
    LazyLock::new(|| usvg::FontdbResolver::new(font_database));

fn font_database() -> usvg::fontdb::Database {
    let mut fonts = usvg::fontdb::Database::new();
    fonts.load_font_data(include_bytes!("../assets/fonts/inter-regular.ttf").to_vec());
    fonts.load_font_data(include_bytes!("../assets/fonts/inter-semibold.ttf").to_vec());
    fonts
}

/// The Carbon theme's colours, by name without the leading `--`.
static CARBON: LazyLock<BTreeMap<String, String>> =
    LazyLock::new(|| theme_colours(include_str!("../assets/static/css/themes.css"), "carbon"));

/// The custom properties in a theme's block of `themes.css`.
fn theme_colours(css: &str, theme: &str) -> BTreeMap<String, String> {
    let selector = format!("[data-theme=\"{theme}\"]");
    let Some(block) = css
        .find(&selector)
        .and_then(|start| css[start..].split_once('{'))
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(block, _)| block)
    else {
        return BTreeMap::new();
    };
    block
        .split(';')
        .filter_map(|declaration| declaration.trim().strip_prefix("--")?.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect()
}

fn colour(name: &str) -> &'static str {
    CARBON.get(name).map_or("#888888", String::as_str)
}

/// What a chart needs to be read.
pub struct ChartSources {
    pub database: Database,
    pub registry: Arc<Registry>,
    pub metrics: Metrics,
}

impl ChartSources {
    /// The alert's picture as a PNG, or nothing for an alert that has no metric to
    /// show, such as an agent going offline, or whose rule is gone.
    pub async fn draw(&self, alert: &Alert, now: Timestamp) -> Result<Option<Vec<u8>>> {
        let Some(range) = TimeRange::ending(now, LOOKS_BACK) else {
            return Ok(None);
        };
        let sources = Sources {
            database: &self.database,
            registry: &self.registry,
            metrics: &self.metrics,
        };
        let Some(watched) = watched(&sources, alert, range).await? else {
            return Ok(None);
        };
        if watched.result.series.is_empty() {
            return Ok(None);
        }

        let svg = svg(alert, &watched, range);
        let png = tokio::task::spawn_blocking(move || png(&svg))
            .await
            .context("drawing a chart")??;
        Ok(Some(png))
    }
}

/// What an alert is about over a time: the rule it fired by, the metric that rule
/// watches, and the readings of just the alert's series.
pub struct Watched {
    pub rule: AlertRule,
    pub metric: Arc<Metric>,
    pub unit: Unit,
    pub result: SeriesResult,
}

/// Enough to hold every series a host has of one metric, so the alert's own is
/// never one of those a chart leaves out.
const EVERY_SERIES: usize = 10_000;

/// What `alert` watched over `range`, or nothing for an alert with no metric to
/// show, such as an agent going offline, or whose rule is gone. Its readings can be
/// empty when nothing was recorded in the range.
pub async fn watched(
    sources: &Sources<'_>,
    alert: &Alert,
    range: TimeRange,
) -> Result<Option<Watched>> {
    let Some(rule) = sources.database.get_alert_rule(alert.rule_id).await? else {
        return Ok(None);
    };
    let (metric, unit, mut result, only) = if rule.rule.is_calculation() {
        let Ok(question) = rule.rule.question(&sources.database.catalog()) else {
            return Ok(None);
        };
        let mut result = calculations::answer(sources, &question, range, EVERY_SERIES).await?;
        // One line for everything is named after the metric in the alert.
        if question.grouping == Grouping::Nothing {
            for series in &mut result.series {
                // A chart's line has a name, which is empty for the host as a whole.
                series.name = alert.series.clone().unwrap_or_default();
            }
        }
        (
            question.metric.clone(),
            question.unit(),
            result,
            alert.series.clone(),
        )
    } else {
        // A rule about a host being there, with no metric, has nothing to chart.
        let Some((metric, picked)) = rule.watched(&sources.database.catalog()) else {
            return Ok(None);
        };
        let result = sources
            .metrics
            .series(&alert.host_id, &metric, range, EVERY_SERIES)
            .await?;
        // The alert's own series, where its series are this metric's, or the one
        // the rule picks out of it.
        let fanned = rule.conditions.as_ref().is_some_and(|conditions| {
            conditions
                .fanned_out()
                .iter()
                .any(|used| used.metric.name == metric.name)
        });
        let only = match fanned {
            true => alert.series.clone(),
            false => picked,
        };
        let unit = metric.unit;
        (metric, unit, result, only)
    };
    result.series.retain(|series| {
        only.as_ref()
            .is_none_or(|only| clean(&series.name) == *only)
    });
    result.series.truncate(MAX_SERIES);
    result.hidden = 0;
    Ok(Some(Watched {
        rule,
        metric,
        unit,
        result,
    }))
}

/// Escapes text for SVG.
fn xml(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// What the alert watches, in a few words.
fn heading(alert: &Alert, metric: &Metric) -> String {
    let watched = match &alert.series {
        Some(series) if !metric.named_by_title() => format!("{} ({series})", metric.title),
        _ => metric.title.to_string(),
    };
    format!("{watched} on {}", alert.hostname)
}

fn severity_colour(severity: Severity) -> &'static str {
    match severity {
        Severity::Warning => colour("warn"),
        Severity::Critical => colour("bad"),
    }
}

fn svg(alert: &Alert, watched: &Watched, range: TimeRange) -> String {
    let Watched {
        rule,
        metric,
        unit,
        result,
    } = watched;
    let unit = *unit;
    let frame = Frame {
        width: WIDTH - 2.0 * PADDING,
        height: HEIGHT - HEADER - PADDING,
    };
    let levels = rule.thresholds();
    let thresholds: Vec<f64> = levels.iter().map(|(_, threshold)| *threshold).collect();
    let Marked { chart, marks } = metric_charts::build_marked(
        metric,
        unit,
        &metric.title,
        frame,
        result,
        range,
        Tz::UTC,
        &thresholds,
    );

    let mut svg = String::new();
    let _ = write!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" font-family="{FONT}">"#
    );
    let _ = write!(
        svg,
        r#"<rect width="{WIDTH}" height="{HEIGHT}" rx="10" fill="{}"/>"#,
        colour("surface")
    );
    let _ = write!(
        svg,
        r#"<text x="{PADDING}" y="30" font-size="16" font-weight="600" fill="{}">{}</text>"#,
        colour("text"),
        xml(&heading(alert, metric))
    );
    let _ = write!(
        svg,
        r#"<text x="{PADDING}" y="48" font-size="12" fill="{}">The last hour, in UTC · {}</text>"#,
        colour("muted"),
        xml(&rule.rule.name)
    );

    let _ = write!(svg, r#"<g transform="translate({PADDING} {HEADER})">"#);
    for tick in &chart.y_ticks {
        let _ = write!(
            svg,
            r#"<line x1="{}" x2="{}" y1="{y}" y2="{y}" stroke="{}" stroke-width="1"/>"#,
            chart.left,
            chart.right,
            colour("border-strong"),
            y = tick.position
        );
        let _ = write!(
            svg,
            r#"<text x="{}" y="{}" font-size="11" text-anchor="end" fill="{}">{}</text>"#,
            chart.left - 6.0,
            tick.position + 4.0,
            colour("muted"),
            xml(&tick.label)
        );
    }
    for tick in &chart.x_ticks {
        let _ = write!(
            svg,
            r#"<text x="{}" y="{}" font-size="11" text-anchor="middle" fill="{}">{}</text>"#,
            tick.position,
            chart.bottom + 18.0,
            colour("muted"),
            xml(&tick.label)
        );
    }

    // When the alert started and ended, if within the hour, each label on its own
    // row so the two never cover each other.
    let moments = [
        (Some(alert.started_at), "Started", colour("muted"), 6.0),
        (alert.resolved_at, "Resolved", colour("good"), 18.0),
    ];
    for (time, label, paint, above) in moments {
        let Some(time) = time.filter(|time| (range.from..=range.to).contains(time)) else {
            continue;
        };
        let x = metric_charts::x_of(time, range, frame);
        let _ = write!(
            svg,
            r#"<line x1="{x}" x2="{x}" y1="{}" y2="{}" stroke="{paint}" stroke-width="1" stroke-dasharray="2 3"/>"#,
            chart.top, chart.bottom,
        );
        // Beside the line, on whichever side has room for it.
        let (label_x, anchor) = if x + 4.0 + label_width(label) <= chart.right {
            (x + 4.0, "start")
        } else {
            (x - 4.0, "end")
        };
        let _ = write!(
            svg,
            r#"<text x="{label_x}" y="{}" font-size="10" text-anchor="{anchor}" fill="{paint}">{label}</text>"#,
            chart.bottom - above,
        );
    }

    for ((severity, threshold), y) in levels.iter().zip(&marks) {
        let paint = severity_colour(*severity);
        let _ = write!(
            svg,
            r#"<line x1="{}" x2="{}" y1="{y}" y2="{y}" stroke="{paint}" stroke-width="1.5" stroke-dasharray="6 4"/>"#,
            chart.left, chart.right
        );
        let _ = write!(
            svg,
            r#"<text x="{}" y="{}" font-size="11" text-anchor="end" fill="{paint}">{} {}</text>"#,
            chart.right,
            y - 5.0,
            xml(&metric_charts::format_value(unit, *threshold)),
            severity.as_str()
        );
    }

    // Each moment's lowest to highest value, behind every line, as on the pages.
    for line in &chart.lines {
        let paint = colour(&format!("series-{}", line.slot));
        for band in &line.bands {
            let _ = write!(
                svg,
                r#"<polygon points="{band}" fill="{paint}" fill-opacity="0.18"/>"#
            );
        }
        for whisker in &line.whiskers {
            let _ = write!(
                svg,
                r#"<line x1="{x}" x2="{x}" y1="{}" y2="{}" stroke="{paint}" stroke-opacity="0.35" stroke-width="2.5" stroke-linecap="round"/>"#,
                whisker.top,
                whisker.bottom,
                x = whisker.x,
            );
        }
    }
    for line in &chart.lines {
        let paint = colour(&format!("series-{}", line.slot));
        for segment in &line.segments {
            let _ = write!(
                svg,
                r#"<polyline points="{segment}" fill="none" stroke="{paint}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>"#
            );
        }
        for dot in &line.dots {
            let _ = write!(
                svg,
                r#"<circle cx="{}" cy="{}" r="3" fill="{paint}"/>"#,
                dot.x, dot.y
            );
        }
    }
    svg.push_str("</g></svg>");
    svg
}

/// About how wide a label is in the 10px font, wide enough never to run off the
/// edge.
fn label_width(label: &str) -> f64 {
    label.chars().count() as f64 * 6.5
}

fn png(svg: &str) -> Result<Vec<u8>> {
    png_with(svg, &*FONTS)
}

fn png_with(svg: &str, fonts: &dyn usvg::FontResolver) -> Result<Vec<u8>> {
    let options = usvg::Options {
        font_family: FONT.to_string(),
        ..usvg::Options::default()
    };
    let resolvers = usvg::Resolvers {
        font: fonts,
        ..usvg::Resolvers::default()
    };
    let tree = usvg::Tree::from_str(svg, &options, &resolvers).context("reading the chart")?;
    let size = tree
        .size()
        .to_int_size()
        .scale_by(SCALE)
        .context("sizing the chart")?;
    let mut pixmap =
        tiny_skia::Pixmap::new(size.width(), size.height()).context("making the chart's image")?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(SCALE, SCALE),
        &mut pixmap.as_mut(),
    );
    pixmap.encode_png().context("encoding the chart")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerting::AlertRuleInput;
    use crate::metrics::{self, Point, Series};

    fn alert() -> Alert {
        Alert {
            id: 1,
            rule_id: 1,
            rule_name: "Disk filling up".to_string(),
            severity: Severity::Warning,
            host_id: "abc".to_string(),
            hostname: "web-<1>".to_string(),
            series: Some("/".to_string()),
            value: Some(85.0),
            summary: String::new(),
            started_at: crate::times::from_ms(1_700_000_000_000 - 600_000),
            breached_at: crate::times::from_ms(1_700_000_000_000 - 600_000),
            resolved_at: None,
            resolve_reason: None,
            resolved_summary: None,
            acknowledged_by: None,
            acknowledged_at: None,
        }
    }

    fn rule() -> AlertRuleInput {
        AlertRuleInput {
            hold: TimeDelta::minutes(5),
            all_channels: true,
            ..AlertRuleInput::with_conditions(
                "Disk & more",
                Some("disk.usage > 80"),
                Some("disk.usage > 90"),
            )
        }
    }

    fn hour() -> (TimeRange, SeriesResult) {
        let now = crate::times::from_ms(1_700_000_000_000);
        let range = TimeRange::ending(now, LOOKS_BACK).unwrap();
        let points = (0..60)
            .map(|minute| Point {
                time: range.from + TimeDelta::minutes(minute),
                avg: 70.0 + minute as f64 / 3.0,
                min: 70.0,
                max: 90.0,
            })
            .collect();
        let result = SeriesResult {
            series: vec![Series {
                name: "/".to_string(),
                points,
            }],
            hidden: 0,
        };
        (range, result)
    }

    /// Disk usage, watched by the test rule.
    fn disk(result: SeriesResult) -> Watched {
        let metric = metrics::find("disk.usage").unwrap();
        Watched {
            rule: AlertRule::new(1, rule(), None, &crate::catalog::Catalog::built_in()),
            unit: metric.unit,
            metric,
            result,
        }
    }

    #[test]
    fn the_colours_come_from_the_carbon_theme() {
        let css = include_str!("../assets/static/css/themes.css");
        let carbon = theme_colours(css, "carbon");
        for name in [
            "surface",
            "text",
            "muted",
            "warn",
            "bad",
            "good",
            "series-1",
            "border-strong",
        ] {
            assert!(
                carbon.get(name).is_some_and(|value| value.starts_with('#')),
                "{name}"
            );
        }
        assert_eq!(colour("bad"), carbon["bad"]);
    }

    #[test]
    fn a_chart_shows_both_thresholds_and_escapes_what_agents_chose() {
        let (range, result) = hour();
        let svg = svg(&alert(), &disk(result), range);

        assert!(svg.contains("Disk usage (/) on web-&lt;1&gt;"), "{svg}");
        assert!(svg.contains("Disk &amp; more"));
        assert!(svg.contains(">80% warning</text>"), "{svg}");
        assert!(svg.contains(">90% critical</text>"));
        assert!(svg.contains("<polyline"));
        assert!(!svg.contains("web-<1>"));
        assert!(svg.contains(r#"text-anchor="start" fill="#), "{svg}");
        assert!(!svg.contains(">Resolved</text>"), "{svg}");
    }

    #[test]
    fn a_resolved_chart_marks_both_ends_inside_the_frame() {
        let (range, result) = hour();
        // Started a moment ago and ended now, both at the right edge.
        let alert = Alert {
            started_at: range.to - TimeDelta::seconds(1),
            resolved_at: Some(range.to),
            ..alert()
        };
        let svg = svg(&alert, &disk(result), range);

        let started = svg.find(">Started</text>").expect("started");
        let resolved = svg.find(">Resolved</text>").expect("resolved");
        for end in [started, resolved] {
            let tag = &svg[svg[..end].rfind("<text").unwrap()..end];
            assert!(tag.contains(r#"text-anchor="end""#), "{tag}");
        }
        assert!(svg.contains(&format!(r#"fill="{}">Resolved"#, colour("good"))));
    }

    #[test]
    fn a_chart_becomes_a_png_twice_its_size() {
        let (range, result) = hour();
        let png = png(&svg(&alert(), &disk(result), range)).unwrap();

        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let width = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!((width, height), (1440, 680));
    }

    #[test]
    fn the_fonts_load() {
        let fonts = font_database();
        assert_eq!(fonts.len(), 2);
        assert!(fonts.faces().all(|face| face.families[0].0 == FONT));
    }

    #[test]
    fn the_charts_words_are_drawn() {
        let (range, result) = hour();
        let chart = svg(&alert(), &disk(result), range);
        let no_fonts = usvg::FontdbResolver::default();
        assert_ne!(png(&chart).unwrap(), png_with(&chart, &no_fonts).unwrap());
    }
}

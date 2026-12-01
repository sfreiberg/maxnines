//! What can be asked of stored metrics. The web pages, the API and alerting all
//! read through here.
//!
//! What's queried never comes from a request or an agent: it's a metric a collector
//! describes, or one of a template's, whose names are checked as the template is
//! saved. [`crate::catalog::Catalog`] has both. Only agent IDs and times come from
//! requests, and those are bound as parameters.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeDelta};
use maxnines_protocol::descriptions::{Chart, Description, States, Unit as Said};
use maxnines_protocol::entries::split_metric;
use serde::Serialize;
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::sync::OnceCell;

use crate::calculations::CalculationQuery;
use crate::catalog::Catalog;
use crate::facts::unflatten;
use crate::models::{Database, MetricError};
use crate::reporting::{Items, Reporting};
use crate::store::worked_out::{HostFacts, WorkedOutReader};
use crate::store::{Current, CurrentValue, MetricsReader, StoreStats, StoredMetric, latest_sample};
use crate::times::Timestamp;

/// The most points a series is split into. Charts can't show more than this
/// anyway, so asking for more only costs time.
const MAX_POINTS: i32 = 240;

/// Bucket sizes. The smallest matches the default sample interval.
const STEPS: [TimeDelta; 14] = [
    TimeDelta::seconds(15),
    TimeDelta::seconds(30),
    TimeDelta::minutes(1),
    TimeDelta::minutes(2),
    TimeDelta::minutes(5),
    TimeDelta::minutes(10),
    TimeDelta::minutes(15),
    TimeDelta::minutes(30),
    TimeDelta::hours(1),
    TimeDelta::hours(2),
    TimeDelta::hours(3),
    TimeDelta::hours(6),
    TimeDelta::hours(12),
    TimeDelta::days(1),
];

/// The longest range one query can cover.
const MAX_RANGE: TimeDelta = TimeDelta::days(366);

/// An agent's clock can run a little fast, but a sample dated far in the future
/// would otherwise stay "current" until that date.
const CLOCK_SKEW: TimeDelta = TimeDelta::minutes(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Percent,
    Number,
    BytesPerSecond,
    PerSecond,
    Bytes,
    Seconds,
    Celsius,
    /// True or false.
    YesOrNo,
    Text,
    /// A moment, which is kept as text.
    Time,
}

impl Unit {
    /// Whether a metric in this unit has numbers, so it can be charted, combined
    /// across hosts and compared in a condition. Text has none.
    pub fn has_numbers(self) -> bool {
        !matches!(self, Self::Text | Self::Time)
    }

    /// What it is, as a chart's title says it: `seconds`.
    pub fn words(self) -> &'static str {
        match self {
            Self::Percent => "percent",
            Self::Number => "numbers",
            Self::BytesPerSecond => "bytes a second",
            Self::PerSecond => "a second",
            Self::Bytes => "bytes",
            Self::Seconds => "seconds",
            Self::Celsius => "degrees Celsius",
            Self::YesOrNo => "yes or no",
            Self::Text => "text",
            Self::Time => "time",
        }
    }
}

/// The label a template's series has for what the template ran for, such as the
/// name of a database.
pub const INSTANCE_LABEL: &str = "instance";

/// What comes between the labels' values in a series' name.
const SERIES_SEPARATOR: &str = ", ";

/// The name of a series with these values for its labels: `main, slot_a`. A comma
/// or backslash in a value has a backslash before it, so the values can be told
/// apart again. The stores name series the same way.
pub fn series_name<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let escaped: Vec<String> = values
        .into_iter()
        .map(|value| value.replace('\\', "\\\\").replace(',', "\\,"))
        .collect();
    escaped.join(SERIES_SEPARATOR)
}

/// The values a series' name gives for its labels, in order.
pub fn series_values(series: &str) -> Vec<String> {
    if series.is_empty() {
        return Vec::new();
    }
    let mut values = vec![String::new()];
    let mut chars = series.chars().peekable();
    while let Some(c) = chars.next() {
        let current = values.last_mut().expect("there's always one");
        match c {
            '\\' => current.extend(chars.next()),
            ',' if chars.peek() == Some(&' ') => {
                chars.next();
                values.push(String::new());
            }
            other => current.push(other),
        }
    }
    values
}

/// What a metric's values are to a condition. A template's query can have columns
/// whose type only the database knows, so theirs isn't known until a condition says
/// how it uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Number,
    /// A length of time, compared with `duration('5m')`.
    Seconds,
    /// True or false.
    Flag,
    Unknown,
}

/// A metric that can be read: one a collector describes, one of a template's, or
/// one nothing describes, read as it was said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metric {
    pub name: String,
    pub title: String,
    pub unit: Unit,
    pub collector: String,
    /// What a template says about it.
    pub description: Option<String>,
    /// The key of the template it's from, for one of a template's.
    pub template: Option<String>,
    #[serde(skip)]
    pub kind: Kind,
    /// Whether a host's page charts it.
    #[serde(skip)]
    pub chart: Chart,
    /// Its series, in the order they're shown, for a metric with a fixed set of
    /// several, and none for any other.
    #[serde(skip)]
    pub series: &'static [&'static str],
    /// For a metric that says whether each of its series works, what they are
    /// and where the word for each one's state is.
    #[serde(skip)]
    pub states: Option<States>,
    /// How it's stored, and so read.
    #[serde(skip)]
    pub stored: Stored,
}

/// What a store has to know of a metric to read it, which is what the metric's
/// description says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// What each part of a series is, in the order a series has them.
    pub labels: Vec<String>,
    /// A running total, which is stored as the total and read as how fast it's
    /// changing each second.
    pub total: bool,
    /// What its values are, or nothing where only the store knows, which keeps
    /// what kind each metric's first value was: a template's column whose type
    /// only the database knows, and a metric nothing describes.
    pub kind: Option<StoredKind>,
    /// Whether it's read an item at a time, the item being the first part of its
    /// series, so that a reading of one says nothing of the others.
    pub per_item: bool,
    /// How it's worked out when it's read, for one that isn't read as it's
    /// stored. The rest then says what it's worked out to be: `kind` is a yes or
    /// no for one whose values are, which is no more averaged than a stored one.
    pub worked_out: Option<WorkedOut>,
}

/// How a metric is worked out each time it's read, from the readings of other
/// stored metrics, as a template's `value` has it. Nothing is stored for the metric
/// itself, but for a counters block's, whose own reading is stored under its name
/// and is one of the inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkedOut {
    /// The CEL that works it out.
    pub expr: String,
    /// The stored metrics the CEL names. They have the series the metric has, and
    /// a value is worked out from readings of them that share a host, a series and
    /// the time they were read.
    pub inputs: Vec<Input>,
}

/// A stored metric that another is worked out from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// What the CEL calls it.
    pub name: String,
    /// The whole name it's stored under, which is all a store has to know to read
    /// it, so nothing has to describe a column that's only there for this.
    pub metric: String,
    /// Whether it's a running total, which the CEL is given the change of.
    pub total: bool,
}

/// What a metric's values are where they're stored as they were said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredKind {
    Number,
    /// Yes or no, which is never averaged: a span of time was always yes, always
    /// no, or both.
    Flag,
    Text,
}

/// A service manager's word for a state is a word or two.
const MAX_STATE_CHARS: usize = 60;

/// Each collector that describes metrics, by its name, with what it says of them:
/// those in the crates the server shares with agents, and the server's own, which
/// are described beside what reads them here. A template describes its own.
pub fn by_collector() -> impl Iterator<Item = (&'static str, &'static [Description])> {
    let own: [(&str, &[Description]); 3] = [
        (
            crate::server_stats::COLLECTOR,
            &crate::server_stats::DESCRIPTIONS,
        ),
        (crate::unifi::COLLECTOR, &crate::unifi::DESCRIPTIONS),
        (crate::clock::COLLECTOR, &crate::clock::DESCRIPTIONS),
    ];
    maxnines_collectors::descriptions::by_collector()
        .chain(maxnines_checks::descriptions::by_collector())
        .chain(own)
}

/// What a store has to know of a metric, as its description says it, among the
/// others of its collector, `table`, which one worked out when it's read is worked
/// out from.
fn stored_as(description: &Description, table: &[Description]) -> Stored {
    let labels = description.labels.iter();
    Stored {
        labels: labels.map(|label| (*label).to_string()).collect(),
        total: description.total,
        kind: Some(match description.unit {
            Said::YesOrNo => StoredKind::Flag,
            Said::Text | Said::Time => StoredKind::Text,
            _ => StoredKind::Number,
        }),
        per_item: description.per_item,
        worked_out: description
            .value
            .map(|value| worked_out(description.name, value, table)),
    }
}

/// How a built-in metric is worked out each time it's read, by its CEL, `value`.
/// Each name the CEL uses is the metric of that name under the same prefix, which
/// its collector describes beside it, as each in a template's is one of the
/// template's columns. A name nothing describes is an input all the same, one
/// that's never read, so the metric isn't worked out.
fn worked_out(name: &str, value: &str, table: &[Description]) -> WorkedOut {
    let prefix = split_metric(name).map_or("", |(prefix, _)| prefix);
    let names = crate::templates::values::inputs_named(value).unwrap_or_default();
    let inputs = names.into_iter().map(|name| {
        let metric = format!("{prefix}.{name}");
        let input = maxnines_protocol::descriptions::find(table, &metric);
        Input {
            total: input.is_some_and(|input| input.total),
            metric,
            name,
        }
    });
    WorkedOut {
        expr: value.to_string(),
        inputs: inputs.collect(),
    }
}

/// How a value in `said` is shown: a running total as how fast it's changing.
pub fn shown_as(said: Said, total: bool) -> Unit {
    match (said, total) {
        (Said::Bytes, true) => Unit::BytesPerSecond,
        (Said::Number, true) => Unit::PerSecond,
        (Said::Percent, _) => Unit::Percent,
        (Said::Number, _) => Unit::Number,
        (Said::Bytes, _) => Unit::Bytes,
        (Said::BytesPerSecond, _) => Unit::BytesPerSecond,
        (Said::PerSecond, _) => Unit::PerSecond,
        (Said::Seconds, _) => Unit::Seconds,
        (Said::Celsius, _) => Unit::Celsius,
        (Said::YesOrNo, _) => Unit::YesOrNo,
        (Said::Text, _) => Unit::Text,
        (Said::Time, _) => Unit::Time,
    }
}

/// A metric as its collector describes it, among the others it describes.
fn described(collector: &str, table: &[Description], description: &Description) -> Metric {
    let unit = shown_as(description.unit, description.total);
    Metric {
        name: description.name.to_string(),
        title: description.title.to_string(),
        unit,
        collector: collector.to_string(),
        description: description.description.map(str::to_string),
        template: None,
        kind: match unit {
            Unit::Seconds => Kind::Seconds,
            Unit::YesOrNo => Kind::Flag,
            Unit::Text | Unit::Time => Kind::Unknown,
            _ => Kind::Number,
        },
        chart: description.chart,
        series: description.series,
        states: description.states,
        stored: stored_as(description, table),
    }
}

/// A metric nothing describes, to read as it was said: called by its name, with
/// its numbers as they are, and whatever series it was said with. `kind` is what a
/// store says its values are, if it's had one. Nothing for what isn't a metric's
/// name.
pub fn raw(name: &str, kind: Option<StoredKind>) -> Option<Metric> {
    let (prefix, _) = split_metric(name)?;
    let unit = match kind {
        Some(StoredKind::Flag) => Unit::YesOrNo,
        Some(StoredKind::Text) => Unit::Text,
        Some(StoredKind::Number) | None => Unit::Number,
    };
    Some(Metric {
        name: name.to_string(),
        title: name.to_string(),
        unit,
        collector: prefix.to_string(),
        description: None,
        template: None,
        kind: Kind::Unknown,
        chart: Chart::WithData,
        series: &[],
        states: None,
        stored: Stored {
            // Nothing says what the parts of its series are, so a series is
            // named by its values alone, and the one with none by the metric.
            labels: Vec::new(),
            total: false,
            kind,
            per_item: false,
            worked_out: None,
        },
    })
}

/// Every metric a collector describes, as it's read: those charted even before
/// anything is read first, as they're what every agent reads, and then each
/// collector's in the order it describes them. Those only there for others to be
/// worked out from are among them, as they're stored too, though they're
/// [hidden](Metric::is_hidden), so nothing lists them.
pub fn built_in() -> &'static [Arc<Metric>] {
    static BUILT_IN: LazyLock<Vec<Arc<Metric>>> = LazyLock::new(|| {
        let all = by_collector().flat_map(|(collector, table)| {
            table
                .iter()
                .map(move |description| described(collector, table, description))
        });
        let (first, rest): (Vec<Metric>, Vec<Metric>) =
            all.partition(|metric| metric.chart == Chart::Always);
        first.into_iter().chain(rest).map(Arc::new).collect()
    });
    &BUILT_IN
}

/// What the metrics collectors describe start with, `cpu` for `cpu.usage`. No
/// template with metrics of its own can have one as its key, as its metrics would
/// be named among them.
pub fn prefixes() -> &'static BTreeSet<&'static str> {
    static PREFIXES: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
        by_collector()
            .flat_map(|(_, table)| table)
            .filter_map(|description| split_metric(description.name))
            .map(|(prefix, _)| prefix)
            .collect()
    });
    &PREFIXES
}

/// What no template with metrics of its own can have as its key: what built-in
/// metrics start with, as its metrics would be named among them, and the names of
/// the collectors that read them, as a metric's collector says which one read it.
pub fn taken() -> &'static BTreeSet<&'static str> {
    static TAKEN: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
        let collectors = by_collector().map(|(collector, _)| collector);
        prefixes().iter().copied().chain(collectors).collect()
    });
    &TAKEN
}

/// One of the metrics collectors describe, which is all this finds: what a
/// template adds is only in a [`crate::catalog::Catalog`].
pub fn find(name: &str) -> Option<Arc<Metric>> {
    static BY_NAME: LazyLock<HashMap<&'static str, Arc<Metric>>> = LazyLock::new(|| {
        let metrics = built_in().iter();
        metrics
            .map(|metric| (metric.name.as_str(), metric.clone()))
            .collect()
    });
    BY_NAME.get(name).cloned()
}

impl Metric {
    /// Where a series sits among the fixed series, for a metric with them.
    pub fn position(&self, series: &str) -> Option<usize> {
        self.series.iter().position(|name| *name == series)
    }

    /// Whether it has numbers, so it can be charted, combined across hosts and
    /// compared in a condition, which text can't.
    pub fn has_numbers(&self) -> bool {
        self.unit.has_numbers() && self.stored.kind != Some(StoredKind::Text)
    }

    /// Whether it's only there for other metrics of a template or collector to be
    /// worked out from, as one whose name's last part starts with `_` is. It's
    /// stored, and nothing lists it.
    pub fn is_hidden(&self) -> bool {
        let last = self.name.rsplit('.').next();
        last.is_some_and(|last| last.starts_with('_'))
    }

    /// Whether it has one value for a host whatever series is looked at, rather
    /// than a series for each disk, database or such. One with a fixed set of
    /// series, such as memory and swap, is one thing measured several ways.
    pub fn is_single(&self) -> bool {
        self.labels().is_empty()
    }

    /// What each part of a series is, for a metric with a series for each disk,
    /// database or such, and none for any other.
    pub fn labels(&self) -> &[String] {
        match self.series.is_empty() {
            true => &self.stored.labels,
            false => &[],
        }
    }

    /// The names of its series, in the order they're shown, for a metric with a
    /// fixed set of several, or none for any other.
    pub fn fixed_series(&self) -> Vec<&'static str> {
        self.series.to_vec()
    }

    /// Whether it only ever has one series for a host, which is stored without a
    /// name, and so is called what the metric is wherever it's shown.
    pub fn named_by_title(&self) -> bool {
        self.stored.labels.is_empty()
    }

    /// Whether it's shown as how fast a count changes each second.
    pub fn is_rate(&self) -> bool {
        self.stored.total
    }

    /// The state of the series called `series`, in what a host last said of the
    /// metric and of the one that holds its state, unless it's working by now, for
    /// a metric that says what state its series are in. A host chooses the word,
    /// so it loses what could forge a line.
    pub fn state_said(&self, said: &[Current], series: &str) -> Option<String> {
        let states = self.states?;
        let last = |metric: &str| {
            let of_series = |reading: &&Current| {
                let name = series_name(reading.series.iter().map(String::as_str));
                reading.metric == metric && crate::alerting::clean(&name) == series
            };
            said.iter().find(of_series).map(|reading| &reading.value)
        };
        if last(&self.name) == Some(&CurrentValue::Flag(true)) {
            return None;
        }
        let Some(CurrentValue::Text(state)) = last(states.metric) else {
            return None;
        };
        let state = crate::alerting::clean(state);
        (!state.trim().is_empty()).then(|| state.chars().take(MAX_STATE_CHARS).collect())
    }

    /// A value as people read it, in its unit, with yes or no for a flag.
    pub fn format(&self, value: f64) -> String {
        match self.kind {
            Kind::Flag => match value != 0.0 {
                true => "yes".to_string(),
                false => "no".to_string(),
            },
            Kind::Seconds => crate::metric_charts::format_value(Unit::Seconds, value),
            Kind::Number | Kind::Unknown => crate::metric_charts::format_value(self.unit, value),
        }
    }
}

/// A span of time, split into buckets of `step`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeRange {
    pub from: Timestamp,
    pub to: Timestamp,
    pub step: TimeDelta,
}

impl TimeRange {
    /// Returns nothing for a range that's backwards, empty, too long, or outside what
    /// the stores can hold.
    pub fn new(from: Timestamp, to: Timestamp) -> Option<Self> {
        let valid = DateTime::UNIX_EPOCH <= from
            && from < to
            && to <= latest_sample()
            && to - from <= MAX_RANGE;
        valid.then(|| Self {
            from,
            to,
            step: step_for(to - from),
        })
    }

    /// The range of this length that ends now.
    pub fn ending(now: Timestamp, length: TimeDelta) -> Option<Self> {
        Self::new(now.checked_sub_signed(length)?, now)
    }
}

/// The smallest step that splits `range` into no more than [`MAX_POINTS`], or whole
/// days for ranges longer than the steps offered.
fn step_for(range: TimeDelta) -> TimeDelta {
    let wanted = range / MAX_POINTS;
    STEPS
        .into_iter()
        .find(|step| *step >= wanted)
        .unwrap_or_else(|| TimeDelta::days((wanted.num_seconds() + 86_399) / 86_400))
}

#[derive(Debug, Clone, Copy)]
pub struct SeriesQuery<'a> {
    pub host_id: &'a str,
    pub metric: &'a Metric,
    pub range: TimeRange,
    /// Keep this many series, starting with the highest.
    pub max_series: usize,
    /// Only the series called this, when given, so one series is never picked out
    /// of all the others after reading them.
    pub only: Option<&'a str>,
}

/// One bucket of a series, at the moment it starts.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Point {
    pub time: Timestamp,
    pub avg: f64,
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Series {
    pub name: String,
    pub points: Vec<Point>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SeriesResult {
    pub series: Vec<Series>,
    /// Series left out by `max_series`.
    pub hidden: usize,
}

/// When an agent last sent anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastSample {
    pub host_id: String,
    pub time: Timestamp,
}

/// An agent's headline numbers, from the sample it sent last.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CurrentValues {
    pub last_sample_at: Timestamp,
    pub cpu_percent: Option<f64>,
    pub memory_percent: Option<f64>,
    /// The fullest disk.
    pub disk_percent: Option<f64>,
    pub disk_mount_point: Option<String>,
}

impl CurrentValues {
    fn at(last_sample_at: Timestamp) -> Self {
        Self {
            last_sample_at,
            cpu_percent: None,
            memory_percent: None,
            disk_percent: None,
            disk_mount_point: None,
        }
    }
}

/// A series' newest value.
#[derive(Debug, Clone, PartialEq)]
pub struct NewestReading {
    pub host_id: String,
    pub series: String,
    pub time: Timestamp,
    pub value: f64,
}

/// Which way a series has been heading: its newest value, and the slope of the
/// straight line that fits its readings best.
#[derive(Debug, Clone, PartialEq)]
pub struct Trend {
    pub host_id: String,
    pub series: String,
    /// The newest reading.
    pub time: Timestamp,
    pub value: f64,
    /// The oldest reading, so a line through a few minutes isn't trusted for days.
    pub first_time: Timestamp,
    pub samples: u64,
    /// How much the value changes each second.
    pub slope_per_sec: f64,
}

/// What the headline numbers come from.
const CPU_USAGE: &str = "cpu.usage";
const MEMORY_USAGE: &str = "memory.usage";
const DISK_USAGE: &str = "disk.usage";
const MEMORY_SERIES: &str = "Memory";

/// Only agents that have sent something have values.
fn current_values(
    last_samples: Vec<LastSample>,
    cpu: Vec<NewestReading>,
    memory: Vec<NewestReading>,
    disks: Vec<NewestReading>,
) -> BTreeMap<String, CurrentValues> {
    let mut hosts: BTreeMap<String, CurrentValues> = last_samples
        .into_iter()
        .map(|sample| (sample.host_id, CurrentValues::at(sample.time)))
        .collect();

    for reading in cpu {
        if let Some(values) = hosts.get_mut(&reading.host_id) {
            values.cpu_percent = Some(reading.value);
        }
    }
    for reading in memory
        .into_iter()
        .filter(|memory| memory.series == MEMORY_SERIES)
    {
        if let Some(values) = hosts.get_mut(&reading.host_id) {
            values.memory_percent = Some(reading.value);
        }
    }
    for disk in disks {
        if let Some(values) = hosts.get_mut(&disk.host_id)
            && values
                .disk_percent
                .is_none_or(|fullest| disk.value > fullest)
        {
            values.disk_percent = Some(disk.value);
            values.disk_mount_point = Some(disk.series);
        }
    }
    hosts
}

/// Hosts' facts as they are now in the main database, for the metrics whose
/// `value` reads them.
///
/// A store's reader isn't async, and everything read through [`Metrics`] is read
/// on a thread that's allowed to wait, never on one that runs connections. So the
/// facts are waited for right there, on that thread, and only when a metric's CEL
/// names `facts`, for the hosts whose readings it's being worked out from.
struct DatabaseFacts {
    database: Database,
    runtime: Handle,
}

impl HostFacts for DatabaseFacts {
    fn current(&self, host_ids: &[&str]) -> Result<HashMap<String, Value>> {
        let flat = self.runtime.block_on(self.database.facts_of(host_ids))?;
        let facts = flat.into_iter();
        Ok(facts.map(|(id, flat)| (id, unflatten(&flat))).collect())
    }
}

/// Reads stored metrics. Queries run off the async threads, and a panic in one
/// only fails that request.
#[derive(Clone)]
pub struct Metrics {
    reader: Arc<dyn MetricsReader>,
    reporting: Reporting,
}

impl Metrics {
    /// Reads through a store's reader, working out the metrics that are worked
    /// out when they're read, with hosts' facts from the main database. It's
    /// made on the runtime that the main database's work runs on.
    pub fn new(reader: Arc<dyn MetricsReader>, database: Database, reporting: Reporting) -> Self {
        let facts = DatabaseFacts {
            database,
            runtime: Handle::current(),
        };
        Self {
            reader: Arc::new(WorkedOutReader::new(reader, Arc::new(facts))),
            reporting,
        }
    }

    pub async fn series(
        &self,
        host_id: &str,
        metric: &Arc<Metric>,
        range: TimeRange,
        max_series: usize,
    ) -> Result<SeriesResult> {
        self.read_series(host_id, metric, range, max_series, None)
            .await
    }

    /// One series of a metric, by the name it's shown with, or none if the host has
    /// no such series in the range.
    pub async fn one_series(
        &self,
        host_id: &str,
        metric: &Arc<Metric>,
        range: TimeRange,
        name: &str,
    ) -> Result<SeriesResult> {
        // A metric's one series for the whole host is stored without a name, and
        // shown with the metric's.
        let stored = if metric.named_by_title() && name == metric.title {
            ""
        } else {
            name
        };
        self.read_series(host_id, metric, range, 1, Some(stored.to_string()))
            .await
    }

    async fn read_series(
        &self,
        host_id: &str,
        metric: &Arc<Metric>,
        range: TimeRange,
        max_series: usize,
        only: Option<String>,
    ) -> Result<SeriesResult> {
        let reader = self.reader.clone();
        let host_id = host_id.to_string();
        let metric = metric.clone();
        let read = metric.clone();

        let mut result = tokio::task::spawn_blocking(move || {
            reader.series(&SeriesQuery {
                host_id: &host_id,
                metric: &read,
                range,
                max_series,
                only: only.as_deref(),
            })
        })
        .await
        .context("reading metrics")??;

        result
            .series
            .sort_by_key(|series| metric.position(&series.name));
        // A metric with one series for the whole host has nothing to name it by,
        // so it's called what the metric is.
        if metric.named_by_title() {
            for series in &mut result.series {
                if series.name.is_empty() {
                    series.name = metric.title.clone();
                }
            }
        }
        Ok(result)
    }

    /// What says whether hosts are reporting, and what each is told to read.
    pub fn reporting(&self) -> &Reporting {
        &self.reporting
    }

    /// What's current as of `now`, to read metrics' newest values with.
    pub fn as_of(&self, now: Timestamp) -> Currency {
        Currency {
            now,
            reported: OnceCell::new(),
            items: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// When each host last said anything, and which of them are reporting.
    async fn reported<'a>(&self, currency: &'a Currency) -> Result<&'a Reported> {
        let find = || async {
            let reader = self.reader.clone();
            let until = currency.now + CLOCK_SKEW;
            let last = tokio::task::spawn_blocking(move || reader.last_reports(until))
                .await
                .context("reading metrics")??;
            let last: HashMap<String, Timestamp> = last
                .into_iter()
                .map(|last| (last.host_id, last.time))
                .collect();
            let reporting = self.reporting.hosts(&last, currency.now).await;
            anyhow::Ok(Reported { last, reporting })
        };
        currency.reported.get_or_try_init(find).await
    }

    /// What a host is told to read now.
    async fn items(&self, currency: &Currency, host_id: &str) -> Result<Arc<Items>> {
        let mut known = currency.items.lock().await;
        if let Some(items) = known.get(host_id) {
            return Ok(items.clone());
        }
        let items = Arc::new(self.reporting.items(host_id).await?);
        known.insert(host_id.to_string(), items.clone());
        Ok(items)
    }

    /// The newest value of each series, across every host.
    ///
    /// A reading is current however long ago it was read: a
    /// collector that reads once an hour has said how things are until it reads
    /// again. So what makes a reading stale isn't its age. A host that isn't
    /// reporting has none, and nor has a check, command, file or page that its
    /// host is no longer told to read.
    pub async fn newest(&self, metric: &Arc<Metric>, now: Timestamp) -> Result<Vec<NewestReading>> {
        self.newest_as_of(metric, &self.as_of(now)).await
    }

    /// As [`Self::newest`], going by what's already known to be current as of a
    /// moment, for reading many metrics as of it.
    pub async fn newest_as_of(
        &self,
        metric: &Arc<Metric>,
        currency: &Currency,
    ) -> Result<Vec<NewestReading>> {
        let now = currency.now;
        let reader = self.reader.clone();
        let read = metric.clone();
        let mut newest =
            tokio::task::spawn_blocking(move || reader.newest(&read, now + CLOCK_SKEW))
                .await
                .context("reading metrics")??;
        let reported = self.reported(currency).await?;
        newest.retain(|reading| reported.reporting.contains(&reading.host_id));
        let collector = configured(metric);
        if collector.is_none() && metric.template.is_none() {
            return Ok(newest);
        }
        let mut current = Vec::with_capacity(newest.len());
        for reading in newest {
            let items = self.items(currency, &reading.host_id).await?;
            if items.reads(metric, &series_values(&reading.series)) {
                current.push(reading);
            }
        }
        Ok(current)
    }

    /// Of what hosts say is going wrong reading their metrics, by host, what's
    /// current as of a moment: for each host that's reporting, what it still
    /// reads, as nothing that runs says what's become of the rest. A metric
    /// `catalog` doesn't list isn't one anything asks after.
    pub async fn current_errors(
        &self,
        currency: &Currency,
        mut errors: BTreeMap<String, Vec<MetricError>>,
        catalog: &Catalog,
    ) -> Result<HashMap<String, Vec<MetricError>>> {
        let reported = self.reported(currency).await?;
        let mut current = HashMap::new();
        for host_id in &reported.reporting {
            let mut said = errors.remove(host_id).unwrap_or_default();
            if !said.is_empty() {
                let told = self.items(currency, host_id).await?;
                said.retain(|error| {
                    let metric = catalog.find(&error.metric);
                    metric.is_some_and(|metric| told.reads_error_of(metric, &error.series))
                });
            }
            current.insert(host_id.clone(), said);
        }
        Ok(current)
    }

    /// When each host last said anything, by the host's clock, however long ago.
    pub async fn last_samples(&self, now: Timestamp) -> Result<Vec<LastSample>> {
        let reader = self.reader.clone();
        tokio::task::spawn_blocking(move || reader.last_reports(now + CLOCK_SKEW))
            .await
            .context("reading metrics")?
    }

    /// Which way each series of a metric has been heading between two times,
    /// across every agent.
    pub async fn trends(
        &self,
        metric: &Arc<Metric>,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<Trend>> {
        let reader = self.reader.clone();
        let metric = metric.clone();
        tokio::task::spawn_blocking(move || reader.trends(&metric, since, until))
            .await
            .context("reading metrics")?
    }

    pub async fn stats(&self, hour_ago: Timestamp) -> Result<StoreStats> {
        let reader = self.reader.clone();
        tokio::task::spawn_blocking(move || reader.stats(hour_ago))
            .await
            .context("reading metrics")?
    }

    pub async fn calculate(&self, query: CalculationQuery) -> Result<SeriesResult> {
        let reader = self.reader.clone();
        tokio::task::spawn_blocking(move || reader.calculate(&query)).await?
    }

    pub async fn series_count(&self) -> Result<u64> {
        let reader = self.reader.clone();
        tokio::task::spawn_blocking(move || reader.series_count()).await?
    }

    /// The metrics a host has sent, in order of name.
    pub async fn stored_metrics(&self, host_id: &str) -> Result<Vec<StoredMetric>> {
        let reader = self.reader.clone();
        let host_id = host_id.to_string();
        tokio::task::spawn_blocking(move || reader.stored_metrics(&host_id))
            .await
            .context("reading metrics")?
    }

    /// What each series of these metrics was last read as on one host, by the
    /// metrics' names and as whatever kind of value each holds. It's what's
    /// current, however long ago it was read, so a host that isn't reporting has
    /// none. Nor has a check, command, file or page the host is no longer told to
    /// read.
    pub async fn current_of(
        &self,
        host_id: &str,
        metrics: &[Arc<Metric>],
        currency: &Currency,
    ) -> Result<Option<HostCurrent>> {
        let reported = self.reported(currency).await?;
        if !reported.reporting.contains(host_id) {
            return Ok(None);
        }
        let reader = self.reader.clone();
        let (id, read) = (host_id.to_string(), metrics.to_vec());
        let mut readings = tokio::task::spawn_blocking(move || {
            let read: Vec<&Metric> = read.iter().map(Arc::as_ref).collect();
            reader.current(&id, &read)
        })
        .await
        .context("reading metrics")??;
        let told = self.items(currency, host_id).await?;
        readings.retain(|reading| {
            let metric = metrics.iter().find(|metric| metric.name == reading.metric);
            metric.is_none_or(|metric| told.reads(metric, &reading.series))
        });
        Ok(Some(HostCurrent { readings, told }))
    }

    /// What each of a metric's series on a host is in, by its name, for one whose
    /// description can't say, as only what read it could: a check command's or
    /// custom metric's values, from the suffix each was written with. A series
    /// whose latest reading said nothing of it isn't here.
    pub async fn units_of(
        &self,
        host_id: &str,
        metric: &Arc<Metric>,
    ) -> Result<std::collections::HashMap<String, Unit>> {
        let reader = self.reader.clone();
        let (id, read) = (host_id.to_string(), metric.clone());
        let readings = tokio::task::spawn_blocking(move || reader.current(&id, &[read.as_ref()]))
            .await
            .context("reading metrics")??;
        Ok(readings
            .into_iter()
            .filter_map(|reading| {
                let unit = shown_as(reading.unit?, false);
                Some((series_name(reading.series.iter().map(String::as_str)), unit))
            })
            .collect())
    }

    /// Each host's headline numbers, for the hosts that have any that are
    /// current.
    pub async fn current(&self, now: Timestamp) -> Result<BTreeMap<String, CurrentValues>> {
        let currency = self.as_of(now);
        // A host has values while it's reporting.
        let reported = self.reported(&currency).await?;
        let mut last = Vec::new();
        for host_id in &reported.reporting {
            if let Some(time) = reported.last.get(host_id) {
                last.push(LastSample {
                    host_id: host_id.clone(),
                    time: *time,
                });
            }
        }
        let mut newest = Vec::new();
        for name in [CPU_USAGE, MEMORY_USAGE, DISK_USAGE] {
            let metric = find(name).context("unknown metric")?;
            newest.push(self.newest_as_of(&metric, &currency).await?);
        }
        let [cpu, memory, disks] = newest.try_into().unwrap_or_default();
        Ok(current_values(last, cpu, memory, disks))
    }
}

/// What a host that's reporting last read of some metrics.
pub struct HostCurrent {
    /// Each series' newest reading, in order of metric and then series.
    pub readings: Vec<Current>,
    /// What the host is told to read now.
    pub told: Arc<Items>,
}

/// What's current as of one moment: which hosts are reporting, and what each is
/// told to read. It's found out the first time it's needed and kept, so reading
/// many metrics as of one moment asks once.
pub struct Currency {
    now: Timestamp,
    reported: OnceCell<Reported>,
    items: tokio::sync::Mutex<HashMap<String, Arc<Items>>>,
}

/// The hosts that have said anything.
struct Reported {
    /// When each last said anything.
    last: HashMap<String, Timestamp>,
    /// Those that are reporting.
    reporting: HashSet<String>,
}

/// The collector whose items the server knows that reads a metric, for a metric
/// read an item at a time, the item being the first part of its series. A
/// template's is read a database at a time, which isn't something a host is told
/// to read by name.
pub fn configured(metric: &Metric) -> Option<&'static str> {
    match metric.stored.per_item && metric.template.is_none() {
        true => Items::known_for(&metric.collector),
        false => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::times::from_ms;

    const HOUR: TimeDelta = TimeDelta::hours(1);
    const DAY: TimeDelta = TimeDelta::days(1);

    #[test]
    fn the_state_a_host_said_as_text_is_the_word_for_what_is_not_working() {
        let services = find("service.running").unwrap();
        let states = services.states.unwrap();
        assert_eq!(states.noun, "Service");
        assert_eq!(states.metric, "service.state");
        assert!(find(states.metric).is_some());
        let read = |metric: &str, service: &str, value: CurrentValue| Current {
            metric: metric.to_string(),
            series: vec![service.to_string()],
            time: from_ms(1000),
            value,
            unit: None,
        };
        let running = |service, yes| read("service.running", service, CurrentValue::Flag(yes));
        let word = |service, word: &str| {
            read(
                "service.state",
                service,
                CurrentValue::Text(word.to_string()),
            )
        };
        let said = [
            running("nginx.service", false),
            word("nginx.service", "failed"),
            running("sshd.service", true),
            word("sshd.service", "active"),
            running("bad.service", false),
            word("bad.service", "fail\ned\u{7}"),
            running("quiet.service", false),
            read("service.state", "quiet.service", CurrentValue::Nothing),
            running("long.service", false),
            word("long.service", &"x".repeat(500)),
            // A word that isn't text isn't one, and nor is a state with no word.
            running("odd.service", false),
            read("service.state", "odd.service", CurrentValue::Number(3.0)),
            word("a, b", "stopped"),
        ];
        let state = |series: &str| services.state_said(&said, series);
        assert_eq!(state("nginx.service").as_deref(), Some("failed"));
        // One that's working by now has nothing to say, and nor has one unheard of.
        assert_eq!(state("sshd.service"), None);
        assert_eq!(state("other.service"), None);
        assert_eq!(state("quiet.service"), None);
        assert_eq!(state("odd.service"), None);
        // A host chooses the word, so it loses what could forge a line.
        assert_eq!(state("bad.service").as_deref(), Some("failed"));
        assert_eq!(state("long.service").map(|state| state.len()), Some(60));
        // A series is called what an alert about it is.
        assert_eq!(state("a\\, b").as_deref(), Some("stopped"));
        assert_eq!(services.state_said(&[], "x"), None);

        let containers = find("container.up").unwrap().states.unwrap();
        assert_eq!(containers.noun, "Container");
        assert_eq!(containers.metric, "container.state");
        assert!(find("container.state").is_some());
        let usage = find("cpu.usage").unwrap();
        assert!(usage.states.is_none());
        assert_eq!(usage.state_said(&said, "nginx.service"), None);
    }

    #[test]
    fn every_metric_has_a_unique_name_and_can_be_found() {
        let listed: Vec<&str> = built_in().iter().map(|m| m.name.as_str()).collect();
        let once: BTreeSet<&str> = listed.iter().copied().collect();
        assert_eq!(once.len(), listed.len());
        for metric in built_in() {
            assert_eq!(find(&metric.name).as_ref(), Some(metric));
        }
        assert_eq!(find("cpu.nonsense"), None);
    }

    /// What the server describes itself is as well described as what the
    /// collectors do: each metric once, under its collector's name.
    #[test]
    fn the_servers_own_descriptions_are_ones_it_can_show() {
        let mut seen = BTreeSet::new();
        for (collector, table) in by_collector() {
            for description in table {
                let name = description.name;
                assert!(seen.insert(name), "{name} is described twice");
                assert!(split_metric(name).is_some(), "{name}");
                assert!(!description.title.is_empty(), "{name}");
            }
            let own = [
                crate::server_stats::COLLECTOR,
                crate::unifi::COLLECTOR,
                crate::clock::COLLECTOR,
            ];
            if own.contains(&collector) {
                for description in table {
                    let prefix = split_metric(description.name).map(|(prefix, _)| prefix);
                    assert_eq!(prefix, Some(collector), "{}", description.name);
                }
            }
        }
    }

    /// Every metric is as its collector describes it, and those charted even
    /// before anything is read come first, then each collector's in its order.
    #[test]
    fn every_metric_is_listed_once_as_its_description_says() {
        let mut order = Vec::new();
        for (collector, table) in by_collector() {
            for description in table {
                let metric = find(description.name).unwrap();
                assert_eq!(metric.collector, collector, "{}", metric.name);
                assert_eq!(metric.title, description.title, "{}", metric.name);
                assert_eq!(metric.chart, description.chart, "{}", metric.name);
                assert_eq!(metric.series, description.series, "{}", metric.name);
                let stored = &metric.stored;
                assert_eq!(stored.labels, description.labels, "{}", metric.name);
                assert_eq!(stored.total, description.total, "{}", metric.name);
                assert_eq!(stored.per_item, description.per_item, "{}", metric.name);
                assert!(stored.kind.is_some(), "{}", metric.name);
                let worked_out = stored.worked_out.as_ref();
                let expr = worked_out.map(|worked_out| worked_out.expr.as_str());
                assert_eq!(expr, description.value, "{}", metric.name);
                order.push(metric.name.clone());
            }
        }
        let (first, rest): (Vec<&String>, Vec<&String>) = order
            .iter()
            .partition(|name| find(name).unwrap().chart == Chart::Always);
        let listed: Vec<&String> = built_in().iter().map(|metric| &metric.name).collect();
        assert_eq!(listed, [first, rest].concat());
        let headline = &listed[..5];
        assert_eq!(
            headline,
            [
                "cpu.usage",
                "memory.usage",
                "disk.usage",
                "network.received",
                "network.transmitted"
            ]
        );
    }

    /// A collector's metric that's worked out when it's read is CEL over others
    /// its collector sends, each stored under its own name beside it, so none can
    /// be named that's never there to read.
    #[test]
    fn a_built_in_metric_worked_out_when_read_names_only_what_its_collector_sends() {
        let worked_out: Vec<&Arc<Metric>> = built_in()
            .iter()
            .filter(|metric| metric.stored.worked_out.is_some())
            .collect();
        assert!(!worked_out.is_empty());
        for metric in worked_out {
            let described = metric.stored.worked_out.as_ref().unwrap();
            assert!(
                crate::templates::values::ReadValue::of(described).is_some(),
                "{}'s value isn't CEL",
                metric.name
            );
            assert!(!described.inputs.is_empty(), "{}", metric.name);
            assert!(
                !metric.stored.total && !metric.is_hidden(),
                "{}",
                metric.name
            );
            for input in &described.inputs {
                let read = find(&input.metric);
                let read = read.unwrap_or_else(|| panic!("{} isn't described", input.metric));
                assert_eq!(read.collector, metric.collector, "{}", input.metric);
                assert!(read.stored.worked_out.is_none(), "{}", input.metric);
                assert_eq!(input.total, read.stored.total, "{}", input.metric);
            }
        }

        let busy = find("disk.busy").unwrap();
        let inputs = &busy.stored.worked_out.as_ref().unwrap().inputs;
        assert_eq!(
            inputs,
            &[Input {
                name: "_busy_secs".to_string(),
                metric: "disk._busy_secs".to_string(),
                total: true,
            }]
        );
        assert_eq!((busy.unit, busy.kind), (Unit::Percent, Kind::Number));
        let latency = find("disk.read_latency").unwrap();
        assert_eq!((latency.unit, latency.kind), (Unit::Seconds, Kind::Seconds));
        // What it's worked out from is stored and described, and nothing lists it.
        let catalog = Catalog::built_in();
        assert!(catalog.find("disk.busy").is_some());
        assert!(catalog.describes("disk._busy_secs"));
        assert!(catalog.find("disk._busy_secs").is_none());
        assert!(catalog.all().iter().all(|metric| !metric.is_hidden()));
    }

    #[test]
    fn a_metric_is_read_as_its_description_says() {
        // Text has no numbers, so it's listed but never charted or compared.
        let model = find("smart.model").unwrap();
        assert_eq!(model.title, "Drive model");
        assert_eq!((model.unit, model.kind), (Unit::Text, Kind::Unknown));
        assert_eq!(model.chart, Chart::Never);
        assert_eq!(model.labels(), ["drive"]);
        assert!(!model.has_numbers() && !model.is_single() && !model.named_by_title());
        assert_eq!(model.stored.kind, Some(StoredKind::Text));
        let booted = find("host.booted_at").unwrap();
        assert_eq!(booted.unit, Unit::Time);
        assert!(!booted.has_numbers());

        // A yes or no, which is charted only where its description says so.
        let valid = find("check.cert_valid").unwrap();
        assert_eq!((valid.unit, valid.kind), (Unit::YesOrNo, Kind::Flag));
        assert_eq!(valid.stored.kind, Some(StoredKind::Flag));
        assert!(valid.stored.per_item);
        assert!(valid.has_numbers());
        assert_eq!(valid.format(1.0), "yes");
        assert_eq!(valid.chart, Chart::Never);
        let up = find("check.up").unwrap();
        assert_eq!((up.unit, up.chart), (Unit::YesOrNo, Chart::WithData));

        // A number, with one series, which goes by the metric's title.
        let total = find("memory.total").unwrap();
        assert_eq!((total.unit, total.kind), (Unit::Bytes, Kind::Number));
        assert_eq!(total.chart, Chart::WithData);
        assert!(total.is_single() && total.named_by_title() && total.has_numbers());
        assert!(total.fixed_series().is_empty() && !total.is_rate());

        // A running total is shown as how fast it changes, and what every agent
        // reads is charted even before anything is.
        let received = find("network.received").unwrap();
        assert!(received.stored.total && received.is_rate());
        assert_eq!(
            (received.unit, received.chart),
            (Unit::BytesPerSecond, Chart::Always)
        );
        assert_eq!(received.labels(), ["interface"]);
        assert!(!received.is_single());

        // One measured several fixed ways is one thing, not one for each way.
        let usage = find("memory.usage").unwrap();
        assert_eq!(usage.fixed_series(), ["Memory", "Swap"]);
        assert!(usage.is_single() && !usage.named_by_title() && usage.labels().is_empty());
        assert_eq!(usage.stored.labels, ["kind"]);
    }

    #[test]
    fn a_metric_nothing_describes_is_read_as_it_was_said() {
        let depth = raw("myapp.queue_depth", Some(StoredKind::Number)).unwrap();
        assert_eq!(
            (depth.title.as_str(), depth.unit),
            ("myapp.queue_depth", Unit::Number)
        );
        assert_eq!(depth.collector, "myapp");
        assert!(depth.has_numbers() && depth.named_by_title() && !depth.is_rate());
        let stored = &depth.stored;
        assert!(!stored.total && !stored.per_item && stored.worked_out.is_none());

        let mode = raw("myapp.mode", Some(StoredKind::Text)).unwrap();
        assert_eq!(mode.unit, Unit::Text);
        assert!(!mode.has_numbers());
        assert_eq!(
            raw("myapp.on", Some(StoredKind::Flag)).unwrap().unit,
            Unit::YesOrNo
        );
        // One with no value yet.
        assert_eq!(raw("myapp.idle", None).unwrap().unit, Unit::Number);
        assert_eq!(raw("nodots", None), None);
    }

    #[test]
    fn what_built_in_metrics_start_with_covers_what_is_only_described() {
        for prefix in ["cpu", "smart", "server", "unifi", "clock", "check", "file"] {
            assert!(prefixes().contains(prefix), "{prefix}");
        }
        assert!(!prefixes().contains("postgres"));
    }

    #[test]
    fn the_step_keeps_a_range_within_the_point_limit() {
        for (range, step) in [
            (HOUR, TimeDelta::seconds(15)),
            (HOUR * 6, TimeDelta::minutes(2)),
            (HOUR * 24, TimeDelta::minutes(10)),
            (DAY * 7, HOUR),
            (DAY * 30, HOUR * 3),
            (MAX_RANGE, DAY * 2),
        ] {
            assert_eq!(step_for(range), step, "{range}");
            assert!(
                range.num_milliseconds() / step.num_milliseconds() <= i64::from(MAX_POINTS),
                "{range}"
            );
        }
    }

    #[test]
    fn a_tiny_range_still_gets_the_smallest_step() {
        assert_eq!(step_for(TimeDelta::milliseconds(1)), TimeDelta::seconds(15));
    }

    #[test]
    fn ranges_that_make_no_sense_are_refused() {
        let start = DateTime::UNIX_EPOCH;
        let millisecond = TimeDelta::milliseconds(1);
        assert!(TimeRange::new(start, start + HOUR).is_some());
        assert!(
            TimeRange::new(start + HOUR, start + HOUR).is_none(),
            "empty"
        );
        assert!(TimeRange::new(start + HOUR, start).is_none(), "backwards");
        assert!(
            TimeRange::new(start - millisecond, start + HOUR).is_none(),
            "before 1970"
        );
        assert!(
            TimeRange::new(start, start + MAX_RANGE + millisecond).is_none(),
            "too long"
        );
        let latest = latest_sample();
        assert!(TimeRange::new(latest - HOUR, latest).is_some());
        assert!(TimeRange::new(latest - HOUR, latest + millisecond).is_none());
        assert!(TimeRange::new(Timestamp::MIN_UTC, Timestamp::MAX_UTC).is_none());
    }

    #[test]
    fn fixed_series_have_a_catalog_position_and_others_do_not() {
        let load = find("cpu.load").unwrap();
        assert_eq!(load.position("15 minutes"), Some(2));
        assert_eq!(find("disk.usage").unwrap().position("/"), None);
    }

    fn reading(host_id: &str, series: &str, value: f64) -> NewestReading {
        NewestReading {
            host_id: host_id.to_string(),
            series: series.to_string(),
            time: from_ms(1),
            value,
        }
    }

    fn last(host_id: &str, time_ms: i64) -> LastSample {
        LastSample {
            host_id: host_id.to_string(),
            time: from_ms(time_ms),
        }
    }

    #[test]
    fn current_values_combine_an_agents_headline_numbers() {
        let values = current_values(
            vec![last("a", 40)],
            vec![reading("a", "", 12.5)],
            vec![reading("a", "Memory", 25.0), reading("a", "Swap", 80.0)],
            vec![reading("a", "/", 10.0), reading("a", "/data", 90.0)],
        );

        assert_eq!(
            values["a"],
            CurrentValues {
                last_sample_at: from_ms(40),
                cpu_percent: Some(12.5),
                memory_percent: Some(25.0),
                disk_percent: Some(90.0),
                disk_mount_point: Some("/data".to_string()),
            }
        );
    }

    #[test]
    fn an_agent_with_nothing_to_show_still_has_a_time() {
        let values = current_values(vec![last("a", 1)], Vec::new(), Vec::new(), Vec::new());

        assert_eq!(values["a"], CurrentValues::at(from_ms(1)));
    }

    #[test]
    fn readings_for_hosts_that_are_not_reporting_are_left_out() {
        let cpu = vec![reading("gone", "", 5.0)];
        let values = current_values(Vec::new(), cpu, Vec::new(), Vec::new());

        assert!(values.is_empty());
    }

    #[test]
    fn only_a_metric_with_one_series_is_named_by_its_title() {
        let usage = find("cpu.usage").unwrap();
        assert!(usage.named_by_title());
        assert!(usage.fixed_series().is_empty());

        let load = find("cpu.load").unwrap();
        assert!(!load.named_by_title());
        assert_eq!(load.fixed_series(), ["1 minute", "5 minutes", "15 minutes"]);

        let disks = find("disk.usage").unwrap();
        assert!(!disks.named_by_title());
        assert!(disks.fixed_series().is_empty());
    }
}

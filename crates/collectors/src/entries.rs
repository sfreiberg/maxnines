//! Putting what a collector read into entries: one for each metric and series,
//! under the metric's own name.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use maxnines_protocol::descriptions::{Description, Unit};
use maxnines_protocol::entries::{Entry, EntryValue, Reading};
use serde_json::{Number, Value};

/// What's said of something that failed and gave no reason, as an error has to say
/// something.
pub const NO_REASON: &str = "it failed without saying why";

/// The entries of one reading, all read at one time. A metric and series has one
/// entry: the first said of it is kept, so two items that share a name are one
/// series rather than two entries nothing could tell apart.
pub struct Entries {
    time: DateTime<Utc>,
    entries: Vec<Entry>,
    /// The series each metric has an entry for, by the metric's name.
    said: HashMap<String, HashSet<Vec<String>>>,
    /// The metrics that are a yes or a no, as the collector whose reading this is
    /// describes them. They're found once, here, as every number read is looked
    /// up in them.
    yes_or_no: HashSet<&'static str>,
}

impl Entries {
    /// The entries of a reading at `time`, by a collector that says `described`
    /// of its metrics, which is how a yes or a no is known from a number. Today's
    /// message carries most of them as 1 or 0, and an entry for one says true or
    /// false.
    pub fn at(time: DateTime<Utc>, described: &'static [Description]) -> Self {
        let yes_or_no = described
            .iter()
            .filter(|description| description.unit == Unit::YesOrNo)
            .map(|description| description.name)
            .collect();
        Self {
            time,
            entries: Vec::new(),
            said: HashMap::new(),
            yes_or_no,
        }
    }

    /// The entries of a reading at `time` whose metrics no table here describes,
    /// as a template's aren't: they're named by what the template reads, and the
    /// template says what they are. Nothing says which are a yes or a no, so each
    /// value is said as it was read.
    pub fn undescribed(time: DateTime<Utc>) -> Self {
        Self::at(time, &[])
    }

    /// What was read for a metric and series: a number, a yes or no, or text. Nothing
    /// there, empty text, or anything else, says the reading worked and had nothing
    /// for it. A metric that's a yes or a no says true or false, whether it was read
    /// as that or as 1 or 0.
    pub fn read(&mut self, metric: &str, series: &[&str], value: &Value) {
        let reading = self.reading_of(metric, value);
        self.put(metric, series, reading);
    }

    /// As [`Self::read`], for a series that's a row's labels rather than an item's
    /// name: a label with no value is still one of the row's labels, so the row
    /// is kept, as the series it is. A query's row with a NULL for its one label
    /// is `["main", ""]`, which isn't the database's own `["main"]`.
    pub fn read_row(&mut self, metric: &str, series: &[&str], value: &Value) {
        let reading = self.reading_of(metric, value);
        self.put_row(metric, series, reading);
    }

    /// What a value that was read says, for a metric.
    fn reading_of(&self, metric: &str, value: &Value) -> Reading {
        match value {
            Value::Number(number) if self.is_yes_or_no(metric) => {
                Reading::Value(EntryValue::Bool(number.as_f64() != Some(0.0)))
            }
            Value::Number(number) => Reading::Value(EntryValue::Number(number.clone())),
            Value::Bool(yes) => Reading::Value(EntryValue::Bool(*yes)),
            Value::String(text) if !text.trim().is_empty() => {
                Reading::Value(EntryValue::Text(text.clone()))
            }
            Value::String(_) | Value::Null | Value::Array(_) | Value::Object(_) => Reading::Nothing,
        }
    }

    /// Whether a metric is a yes or a no, as its collector says.
    fn is_yes_or_no(&self, metric: &str) -> bool {
        self.yes_or_no.contains(metric)
    }

    /// A number worked out from what was read, or nothing for one that can't be,
    /// such as a share of nothing.
    pub fn number(&mut self, metric: &str, series: &[&str], value: Option<f64>) {
        self.put(metric, series, number_read(value));
    }

    /// A count, or anything else read as a whole number, or nothing where the
    /// system has none.
    pub fn count<Whole: Into<Number>>(
        &mut self,
        metric: &str,
        series: &[&str],
        value: Option<Whole>,
    ) {
        self.value(metric, series, values::count(value));
    }

    /// A yes or a no, or nothing where the system doesn't say.
    pub fn flag(&mut self, metric: &str, series: &[&str], value: Option<bool>) {
        self.value(metric, series, values::flag(value));
    }

    /// Text that was read. Text with nothing in it says nothing, as there's
    /// nothing there.
    pub fn text(&mut self, metric: &str, series: &[&str], value: Option<&str>) {
        self.value(metric, series, values::text(value));
    }

    /// A moment, said as text: `2026-11-28T09:00:00Z`.
    pub fn moment(&mut self, metric: &str, series: &[&str], value: Option<DateTime<Utc>>) {
        self.value(metric, series, values::moment(value));
    }

    /// A value that was read, or nothing where there's none.
    pub fn value(&mut self, metric: &str, series: &[&str], value: Option<EntryValue>) {
        self.value_or(metric, series, value, None);
    }

    /// A value that was read, or `why` it couldn't be where there's none: the
    /// error of each metric an item that couldn't be read has no value for.
    pub fn value_or(
        &mut self,
        metric: &str,
        series: &[&str],
        value: Option<EntryValue>,
        why: Option<&str>,
    ) {
        match (value, why) {
            (Some(value), _) => self.put(metric, series, Reading::Value(value)),
            (None, Some(why)) => self.error(metric, series, why),
            (None, None) => self.put(metric, series, Reading::Nothing),
        }
    }

    /// What a reading says that's already worked out: a value, an error, or
    /// nothing.
    pub fn said(&mut self, metric: &str, series: &[&str], reading: Reading) {
        self.put(metric, series, reading);
    }

    /// As [`Self::number`], for a series that's a row's labels, which is kept
    /// though a label has no value, as [`Self::read_row`] keeps one.
    pub fn number_row(&mut self, metric: &str, series: &[&str], value: Option<f64>) {
        self.put_row(metric, series, number_read(value));
    }

    /// The reading worked and had nothing for this metric.
    pub fn nothing(&mut self, metric: &str, series: &[&str]) {
        self.put(metric, series, Reading::Nothing);
    }

    /// Why there's nothing for this metric. An error that says nothing still is one.
    pub fn error(&mut self, metric: &str, series: &[&str], error: &str) {
        let error = match error.trim() {
            "" => NO_REASON,
            _ => error,
        };
        self.put(metric, series, Reading::Error(error.to_string()));
    }

    /// What was read, or `why` it couldn't be where there's nothing: the error of
    /// each metric an item that couldn't be read has no value for.
    pub fn read_or(&mut self, metric: &str, series: &[&str], value: &Value, why: Option<&str>) {
        match why {
            Some(why) if filled(value).is_null() => self.error(metric, series, why),
            _ => self.read(metric, series, value),
        }
    }

    /// Each item of a list as a series under what its `name` field says: every
    /// metric, read from its field of the item. An item with no name isn't a
    /// series, so it's left out.
    pub fn items(&mut self, items: &Value, name: &str, fields: &[(&str, &str)]) {
        let items = items.as_array().map(Vec::as_slice).unwrap_or_default();
        for item in items {
            let Some(series) = item.get(name).and_then(Value::as_str) else {
                continue;
            };
            for (metric, field) in fields {
                self.read(metric, &[series], at(item, field));
            }
        }
    }

    /// An entry for a series named by an item's name, or by nothing. An item with
    /// an empty name can't be told from the others, so it has no entry.
    fn put(&mut self, metric: &str, series: &[&str], reading: Reading) {
        if series.iter().any(|value| value.trim().is_empty()) {
            return;
        }
        self.put_row(metric, series, reading);
    }

    /// An entry for a series as it's given, empty values and all.
    fn put_row(&mut self, metric: &str, series: &[&str], reading: Reading) {
        debug_assert!(
            maxnines_protocol::entries::is_metric_name(metric),
            "{metric}"
        );
        let series: Vec<String> = series.iter().map(|value| value.to_string()).collect();
        // Looked up by the name as it's given, which is only kept the first time
        // the metric is said.
        match self.said.get_mut(metric) {
            Some(said) if said.contains(&series) => {
                tracing::debug!(
                    metric,
                    ?series,
                    "a second entry for a metric and series is left out, as the first is kept"
                );
                return;
            }
            Some(said) => {
                said.insert(series.clone());
            }
            None => {
                let said = HashSet::from([series.clone()]);
                self.said.insert(metric.to_string(), said);
            }
        }
        self.entries.push(Entry {
            metric: metric.to_string(),
            series,
            time: self.time,
            reading,
        });
    }

    /// Says each of these metrics has nothing, unless it has an entry already: what
    /// a reading that looked at everything and found no items, or none of the kind
    /// a metric is read from, says of them. Not for a reading of one item among
    /// others, as an entry with no series speaks for every series.
    pub fn fill<Metric: AsRef<str>>(&mut self, metrics: &[Metric]) {
        self.fill_under(&[], metrics);
    }

    /// As [`Self::fill`], for a reading of one item among others: says each of
    /// these metrics has nothing under `series`, the item's own, unless the metric
    /// has an entry already, so it speaks for none of the other items' series.
    pub fn fill_under<Metric: AsRef<str>>(&mut self, series: &[&str], metrics: &[Metric]) {
        for metric in metrics {
            if !self.said.contains_key(metric.as_ref()) {
                self.nothing(metric.as_ref(), series);
            }
        }
    }

    pub fn done(self) -> Vec<Entry> {
        self.entries
    }
}

/// A number worked out from what was read, as an entry says it: nothing for one
/// that can't be a number, such as a share of nothing.
fn number_read(value: Option<f64>) -> Reading {
    match values::number(value) {
        Some(number) => Reading::Value(number),
        None => Reading::Nothing,
    }
}

/// Values as entries say them, from what was read, or none where there's nothing
/// to say.
pub mod values {
    use chrono::{DateTime, SecondsFormat, Utc};
    use maxnines_protocol::entries::EntryValue;
    use serde_json::Number;

    /// A number, or none for one that can't be, such as a share of nothing.
    pub fn number(value: Option<f64>) -> Option<EntryValue> {
        value.and_then(Number::from_f64).map(EntryValue::Number)
    }

    /// A whole number.
    pub fn count<Whole: Into<Number>>(value: Option<Whole>) -> Option<EntryValue> {
        value.map(|value| EntryValue::Number(value.into()))
    }

    pub fn flag(value: Option<bool>) -> Option<EntryValue> {
        value.map(EntryValue::Bool)
    }

    /// Text, or none for text with nothing in it.
    pub fn text(value: Option<&str>) -> Option<EntryValue> {
        value
            .filter(|text| !text.trim().is_empty())
            .map(|text| EntryValue::Text(text.to_string()))
    }

    /// A moment, as text: `2026-11-28T09:00:00Z`.
    pub fn moment(value: Option<DateTime<Utc>>) -> Option<EntryValue> {
        let text = value.map(|moment| moment.to_rfc3339_opts(SecondsFormat::AutoSi, true));
        self::text(text.as_deref())
    }
}

/// Every metric of a table of metrics and the fields they're read from, after the
/// ones said or worked out apart from it. `METRICS` has to be how many that is.
pub const fn metrics_of<const METRICS: usize>(
    first: &[&'static str],
    fields: &[(&'static str, &'static str)],
) -> [&'static str; METRICS] {
    assert!(first.len() + fields.len() == METRICS);
    let mut metrics = [""; METRICS];
    let mut at = 0;
    while at < METRICS {
        metrics[at] = if at < first.len() {
            first[at]
        } else {
            fields[at - first.len()].0
        };
        at += 1;
    }
    metrics
}

/// A template's metric for one of the columns or counters it reads,
/// `<its key>.<name>`, or nothing for a name that can't be a metric's, which has
/// no entries.
pub fn template_metric(template: &str, name: &str) -> Option<String> {
    let metric = format!("{template}.{name}");
    if maxnines_protocol::entries::is_metric_name(&metric) {
        return Some(metric);
    }
    tracing::debug!(
        template,
        name,
        "what a template reads can't be a metric's name, so it has no entry"
    );
    None
}

/// Metric names as a collector says them.
pub fn names(metrics: &[&str]) -> Vec<String> {
    metrics.iter().map(|metric| metric.to_string()).collect()
}

/// What's at a path of names joined by dots in a collector's output, or null where
/// there's nothing.
pub fn at<'a>(output: &'a Value, path: &str) -> &'a Value {
    path.split('.')
        .try_fold(output, |value, name| value.get(name))
        .unwrap_or(&Value::Null)
}

/// The rows of a list that say what they're called, each with its name: the text
/// under `key`, which is what a row's series is named by. A row without one can't
/// be told from the others, so it's left out.
pub fn named<'a>(rows: &'a [Value], key: &'a str) -> impl Iterator<Item = (&'a str, &'a Value)> {
    rows.iter()
        .filter_map(move |row| Some((row.get(key)?.as_str()?, row)))
}

/// What a name adds to the one it's under, `jobs` for `app.jobs` under `app` where
/// a dot joins them, or nothing for a name that isn't under it. The name it's under
/// is taken off whole rather than the name split where the two join, as either part
/// can hold what joins them. A name that adds only spaces adds nothing, as that
/// couldn't name a series.
pub fn under<'a>(name: &'a str, owner: &str, joint: char) -> Option<&'a str> {
    name.strip_prefix(owner)?
        .strip_prefix(joint)
        .filter(|added| !added.trim().is_empty())
}

/// An item of a list that the items after it come under, such as a plugin's own
/// item, which its values follow.
#[derive(Debug, PartialEq)]
pub struct Owner<'a> {
    /// What its `name` field says.
    pub name: &'a str,
    pub item: &'a Value,
    /// Each item under it, in order, with what the item's name adds to its own,
    /// which is what the item's series is named by under the owner's.
    pub under: Vec<(&'a str, &'a Value)>,
}

/// Each owner in a list, with the items under it. An owner's item is one with
/// the field `owns`, and the items under it are those between it and the next
/// owner's whose `name` is its own, then `joint`, then more, as [`under`] says.
/// Any other item there is nobody's. An owner without a name can't be told from
/// the others, and nor can what follows it, so both are left out, as is whatever
/// comes before the first owner.
pub fn owners<'a>(items: &'a [Value], owns: &str, joint: char) -> Vec<Owner<'a>> {
    let mut owners: Vec<Owner<'a>> = Vec::new();
    // Whether the newest owner's item said what it's called, so it's the last
    // of these.
    let mut named = false;
    for item in items {
        let name = item.get("name").and_then(Value::as_str);
        if item.get(owns).is_some() {
            named = name.is_some();
            owners.extend(name.map(|name| Owner {
                name,
                item,
                under: Vec::new(),
            }));
            continue;
        }
        let Some(owner) = owners.last_mut().filter(|_| named) else {
            continue;
        };
        if let Some(added) = name.and_then(|name| under(name, owner.name, joint)) {
            owner.under.push((added, item));
        }
    }
    owners
}

/// What's there, or null for text that's empty, which is how output whose texts are
/// always there says it has none.
pub fn filled(value: &Value) -> &Value {
    match value.as_str() {
        Some(text) if text.trim().is_empty() => &Value::Null,
        _ => value,
    }
}

/// `part` as a percentage of `whole`, or nothing when either isn't a number or
/// there's no whole to be a share of.
pub fn percent(part: &Value, whole: &Value) -> Option<f64> {
    let (part, whole) = (part.as_f64()?, whole.as_f64()?);
    (whole > 0.0).then(|| part / whole * 100.0)
}

/// `part` as a percentage of `whole`, or nothing when there's no whole to be a
/// share of.
pub fn share(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| part as f64 / whole as f64 * 100.0)
}

/// The error every one of a collector's metrics has when collecting failed, for a
/// collector that says `described` of them.
pub fn failed<Metric: AsRef<str>>(
    described: &'static [Description],
    metrics: &[Metric],
    time: DateTime<Utc>,
    error: &str,
) -> Vec<Entry> {
    let mut entries = Entries::at(time, described);
    for metric in metrics {
        entries.error(metric.as_ref(), &[], error);
    }
    entries.done()
}

/// What the tests of collectors' entries share.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use maxnines_protocol::descriptions::find;
    use serde_json::json;

    use super::*;

    pub fn time() -> DateTime<Utc> {
        "2026-11-28T09:00:00Z".parse().unwrap()
    }

    /// Entries as `metric[series, ...]` and what they say, to compare whole.
    pub fn said(entries: &[Entry]) -> Vec<(String, Value)> {
        entries
            .iter()
            .map(|entry| {
                assert_eq!(entry.time, time());
                let name = match entry.series.as_slice() {
                    [] => entry.metric.clone(),
                    series => format!("{}[{}]", entry.metric, series.join(", ")),
                };
                let reading = match &entry.reading {
                    Reading::Value(value) => serde_json::to_value(value).unwrap(),
                    Reading::Error(error) => json!({ "error": error }),
                    Reading::Nothing => Value::Null,
                };
                (name, reading)
            })
            .collect()
    }

    fn read(entries: &[Entry]) -> Vec<String> {
        let mut read: Vec<String> = entries.iter().map(|entry| entry.metric.clone()).collect();
        read.sort_unstable();
        read.dedup();
        read
    }

    /// Every metric a collector says it reads has an entry, and it has entries for
    /// no others, so a failed collection's errors are on the same metrics. Each is
    /// one the collector describes, with no more to its series than that says.
    pub fn every_metric_has_an_entry(collector: &dyn crate::Collector, entries: &[Entry]) {
        let mut metrics = collector.metrics();
        metrics.sort_unstable();
        assert_eq!(read(entries), metrics, "{}", collector.name());
        every_entry_is_as_described(collector, entries);
    }

    /// A collector that describes its metrics describes every one it reads here,
    /// and no entry's series has more parts than its metric's description names.
    /// It can have fewer, as an error or a nothing that speaks for every series
    /// under its own does. A value is of the kind its metric's unit says: true or
    /// false for a yes or a no, text for text or a time, and a number otherwise.
    pub fn every_entry_is_as_described(collector: &dyn crate::Collector, entries: &[Entry]) {
        let described = collector.descriptions();
        if described.is_empty() {
            return;
        }
        for metric in collector.metrics() {
            assert!(
                find(described, &metric).is_some(),
                "{}: {metric} isn't described",
                collector.name()
            );
        }
        for entry in entries {
            // One for a metric that isn't the collector's is for its own test to find.
            let Some(description) = find(described, &entry.metric) else {
                continue;
            };
            assert!(
                entry.series.len() <= description.labels.len(),
                "{}{:?} has more to its series than {:?}",
                entry.metric,
                entry.series,
                description.labels
            );
            let Reading::Value(value) = &entry.reading else {
                continue;
            };
            assert!(
                is_of(value, description.unit),
                "{}{:?} is {value:?}, which isn't {:?}",
                entry.metric,
                entry.series,
                description.unit
            );
        }
    }

    /// Whether a value is of the kind a unit's values are.
    pub(super) fn is_of(value: &EntryValue, unit: Unit) -> bool {
        match unit {
            Unit::YesOrNo => matches!(value, EntryValue::Bool(_)),
            Unit::Text | Unit::Time => matches!(value, EntryValue::Text(_)),
            Unit::Percent
            | Unit::Number
            | Unit::Bytes
            | Unit::BytesPerSecond
            | Unit::PerSecond
            | Unit::Seconds
            | Unit::Celsius => matches!(value, EntryValue::Number(_)),
        }
    }

    /// Descriptions a server can show: every name is a metric's, none is there
    /// twice, each has a title, no label is empty or named twice, only a number
    /// is a running total, and one read an item at a time has a label for the item.
    pub fn well_described<'a>(descriptions: impl IntoIterator<Item = &'a Description>) {
        let mut names = HashSet::new();
        for description in descriptions {
            let name = description.name;
            assert!(
                maxnines_protocol::entries::is_metric_name(name),
                "{name} isn't a metric's name"
            );
            assert!(names.insert(name), "{name} is described twice");
            assert!(!description.title.trim().is_empty(), "{name} has no title");
            let said = description.description;
            assert!(said.is_none_or(|said| !said.trim().is_empty()), "{name}");
            for (at, label) in description.labels.iter().enumerate() {
                assert!(
                    maxnines_protocol::templates::is_key(label),
                    "{name}: {label}"
                );
                assert!(!description.labels[..at].contains(label), "{name}: {label}");
            }
            let counted = matches!(description.unit, Unit::Number | Unit::Bytes | Unit::Seconds);
            assert!(counted || !description.total, "{name}");
            // The item one is read by is the first part of its series.
            assert!(
                !description.per_item || !description.labels.is_empty(),
                "{name}"
            );
        }
        assert!(!names.is_empty());
    }

    /// Every entry is for a metric the collector says it reads: what holds of one
    /// item's reading, which has only the metrics its kind of item is read for.
    pub fn every_entry_is_for_its_metrics(collector: &dyn crate::Collector, entries: &[Entry]) {
        let metrics = collector.metrics();
        for metric in read(entries) {
            assert!(metrics.contains(&metric), "{}: {metric}", collector.name());
        }
        every_entry_is_as_described(collector, entries);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::*;
    use super::*;

    /// An item with no name has no entry, and a row keeps its place though one of
    /// its labels has no value: it's a series of its own, not the one above it.
    #[test]
    fn a_rows_series_keeps_a_label_with_no_value_and_an_items_does_not() {
        let mut entries = Entries::undescribed(time());
        entries.read("pg.size", &["main", ""], &json!(1));
        entries.number("pg.size", &["main", " "], Some(2.0));
        assert_eq!(entries.done(), []);

        let mut entries = Entries::undescribed(time());
        entries.read_row("pg.size", &["main", ""], &json!(1));
        entries.number_row("pg.rate", &["main", ""], Some(2.0));
        entries.read_row("pg.size", &["main"], &json!(3));
        // Still one entry for a metric and series.
        entries.read_row("pg.size", &["main", ""], &json!(4));
        let entries = entries.done();
        let series: Vec<&[String]> = entries.iter().map(|entry| &entry.series[..]).collect();
        assert_eq!(series, [&["main", ""][..], &["main", ""], &["main"]]);
        assert_eq!(
            said(&entries),
            [
                ("pg.size[main, ]".to_string(), json!(1)),
                ("pg.rate[main, ]".to_string(), json!(2.0)),
                ("pg.size[main]".to_string(), json!(3)),
            ]
        );
    }

    #[test]
    fn a_yes_or_no_says_true_or_false_however_it_was_read() {
        const DESCRIBED: [Description; 2] = [
            Description::new("service.running", "Services running", Unit::YesOrNo),
            Description::new("raid.devices", "RAID devices", Unit::Number),
        ];
        let mut entries = Entries::at(time(), &DESCRIBED);
        entries.read("service.running", &["a"], &json!(1));
        entries.read("service.running", &["b"], &json!(0));
        entries.read("service.running", &["c"], &json!(true));
        entries.read("service.running", &["d"], &Value::Null);
        // Why it couldn't be read is still an error, and what was read still a yes
        // or a no.
        entries.read_or("service.running", &["e"], &json!(0), Some("refused"));
        entries.read_or("service.running", &["f"], &Value::Null, Some("refused"));
        // A count that happens to be 1 or 0 stays a number.
        entries.read("raid.devices", &["a"], &json!(1));

        assert_eq!(
            said(&entries.done()),
            [
                ("service.running[a]".to_string(), json!(true)),
                ("service.running[b]".to_string(), json!(false)),
                ("service.running[c]".to_string(), json!(true)),
                ("service.running[d]".to_string(), Value::Null),
                ("service.running[e]".to_string(), json!(false)),
                (
                    "service.running[f]".to_string(),
                    json!({ "error": "refused" })
                ),
                ("raid.devices[a]".to_string(), json!(1)),
            ]
        );
    }

    /// Says what it's told to of metrics it describes, as a collector whose
    /// entries may not be what its table says.
    struct Described(Vec<Entry>);

    const DESCRIBED: [Description; 4] = [
        Description::new("a.up", "Up", Unit::YesOrNo),
        Description::new("a.state", "State", Unit::Text),
        Description::new("a.since", "Since", Unit::Time),
        Description::new("a.size", "Size", Unit::Bytes),
    ];

    impl crate::Collector for Described {
        fn name(&self) -> &'static str {
            "described"
        }

        fn collect(&mut self) -> anyhow::Result<Value> {
            Ok(Value::Null)
        }

        fn descriptions(&self) -> &'static [Description] {
            &DESCRIBED
        }

        fn entries(&self, _: &Value, _: DateTime<Utc>) -> Vec<Entry> {
            self.0.clone()
        }
    }

    fn entry(metric: &str, reading: Reading) -> Entry {
        Entry {
            metric: metric.to_string(),
            series: Vec::new(),
            time: time(),
            reading,
        }
    }

    #[test]
    fn a_value_of_the_kind_its_metrics_unit_says_is_as_described() {
        let mut entries = Entries::at(time(), &DESCRIBED);
        entries.read("a.up", &[], &json!(1));
        entries.read("a.state", &[], &json!("running"));
        entries.read("a.since", &[], &json!("2026-11-28T09:00:00Z"));
        entries.read("a.size", &[], &json!(4096));
        let entries = entries.done();
        every_metric_has_an_entry(&Described(entries.clone()), &entries);
        // Nothing, and why there's nothing, are of no kind.
        let none = [
            entry("a.up", Reading::Nothing),
            entry("a.size", Reading::Error("no".to_string())),
        ];
        every_entry_is_for_its_metrics(&Described(none.to_vec()), &none);
    }

    /// What a builder that wasn't told of the collector's table would say.
    #[test]
    #[should_panic(expected = "which isn't YesOrNo")]
    fn a_yes_or_no_said_as_a_number_is_not_as_described() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.up", &[], &json!(1));
        let entries = entries.done();
        every_entry_is_for_its_metrics(&Described(entries.clone()), &entries);
    }

    #[test]
    fn a_value_is_only_of_the_kind_its_unit_says() {
        let values = [
            EntryValue::Bool(true),
            EntryValue::Text("1".to_string()),
            EntryValue::Number(1.into()),
        ];
        // Which of those each unit's values are.
        for (unit, kind) in [
            (Unit::YesOrNo, 0),
            (Unit::Text, 1),
            (Unit::Time, 1),
            (Unit::Percent, 2),
            (Unit::Number, 2),
            (Unit::Bytes, 2),
            (Unit::BytesPerSecond, 2),
            (Unit::PerSecond, 2),
            (Unit::Seconds, 2),
            (Unit::Celsius, 2),
        ] {
            for (at, value) in values.iter().enumerate() {
                assert_eq!(is_of(value, unit), at == kind, "{unit:?}: {value:?}");
            }
        }
    }

    /// Only the collector whose reading it is says which metrics are a yes or a
    /// no, so a number is a number unless it's described as one.
    #[test]
    fn a_number_is_a_yes_or_no_only_where_its_collector_says() {
        const OTHERS: [Description; 2] = [
            Description::new("service.state", "Service state", Unit::Text),
            Description::new("service.restarts", "Service restarts", Unit::YesOrNo),
        ];
        for mut entries in [Entries::undescribed(time()), Entries::at(time(), &OTHERS)] {
            entries.read("service.running", &["a"], &json!(1));
            entries.read("service.up", &["a"], &json!(true));
            assert_eq!(
                said(&entries.done()),
                [
                    ("service.running[a]".to_string(), json!(1)),
                    ("service.up[a]".to_string(), json!(true)),
                ]
            );
        }
    }

    #[test]
    fn what_was_read_keeps_its_kind_and_anything_else_is_nothing() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.count", &[], &json!(3));
        entries.read("a.share", &["x"], &json!(12.5));
        entries.read("a.up", &["x", "y"], &json!(true));
        entries.read("a.model", &[], &json!("Samsung"));
        entries.read("a.missing", &[], &Value::Null);
        entries.read("a.list", &[], &json!([1]));
        entries.read("a.map", &[], &json!({ "b": 1 }));
        entries.number("a.worked", &[], Some(50.0));
        entries.number("a.unknown", &[], None);
        entries.number("a.endless", &[], Some(f64::INFINITY));
        entries.number("a.not", &[], Some(f64::NAN));
        entries.nothing("a.none", &["x"]);
        entries.error("a.failed", &[], "no");
        assert_eq!(
            said(&entries.done()),
            [
                ("a.count".to_string(), json!(3)),
                ("a.share[x]".to_string(), json!(12.5)),
                ("a.up[x, y]".to_string(), json!(true)),
                ("a.model".to_string(), json!("Samsung")),
                ("a.missing".to_string(), Value::Null),
                ("a.list".to_string(), Value::Null),
                ("a.map".to_string(), Value::Null),
                ("a.worked".to_string(), json!(50.0)),
                ("a.unknown".to_string(), Value::Null),
                ("a.endless".to_string(), Value::Null),
                ("a.not".to_string(), Value::Null),
                ("a.none[x]".to_string(), Value::Null),
                ("a.failed".to_string(), json!({ "error": "no" })),
            ]
        );
    }

    #[test]
    fn a_metric_without_an_entry_is_filled_in_with_nothing() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.count", &["x"], &json!(3));
        entries.error("a.failed", &["x"], "no");
        entries.fill(&["a.count", "a.failed", "a.missing"]);
        assert_eq!(
            said(&entries.done()),
            [
                ("a.count[x]".to_string(), json!(3)),
                ("a.failed[x]".to_string(), json!({ "error": "no" })),
                ("a.missing".to_string(), Value::Null),
            ]
        );
    }

    #[test]
    fn a_metric_and_series_has_one_entry_and_the_first_is_kept() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.heat", &["core"], &json!(40));
        entries.read("a.heat", &["core"], &json!(50));
        entries.error("a.heat", &["core"], "no");
        entries.read("a.heat", &["other"], &json!(60));
        entries.read("a.heat", &[], &json!(70));
        entries.read("a.speed", &["core"], &json!(80));
        assert_eq!(
            said(&entries.done()),
            [
                ("a.heat[core]".to_string(), json!(40)),
                ("a.heat[other]".to_string(), json!(60)),
                ("a.heat".to_string(), json!(70)),
                ("a.speed[core]".to_string(), json!(80)),
            ]
        );
    }

    #[test]
    fn a_metric_without_an_entry_is_filled_in_with_nothing_under_a_series() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.count", &["main", "x"], &json!(3));
        entries.error("a.failed", &["other"], "no");
        entries.fill_under(
            &["main"],
            &["a.count", "a.failed", "a.missing", "a.missing"],
        );
        // A series with an empty name isn't one, here as anywhere.
        entries.fill_under(&[""], &["a.unnamed"]);
        assert_eq!(
            said(&entries.done()),
            [
                ("a.count[main, x]".to_string(), json!(3)),
                ("a.failed[other]".to_string(), json!({ "error": "no" })),
                ("a.missing[main]".to_string(), Value::Null),
            ]
        );
    }
    /// An empty name would be read as no series at all, which speaks for every one.
    #[test]
    fn a_series_with_an_empty_name_has_no_entry() {
        let mut entries = Entries::undescribed(time());
        entries.read("a.cpu", &[""], &json!(1));
        entries.read("a.cpu", &["  "], &json!(2));
        entries.error("a.cpu", &["page", ""], "no");
        entries.read("a.cpu", &["init"], &json!(3));
        assert_eq!(
            said(&entries.done()),
            [("a.cpu[init]".to_string(), json!(3))]
        );
    }

    #[test]
    fn an_error_that_says_nothing_still_is_one_and_empty_text_is_nothing() {
        let mut entries = Entries::undescribed(time());
        entries.error("a.one", &[], "");
        entries.error("a.two", &[], " \n");
        entries.read("a.model", &[], &json!(""));
        entries.read("a.serial", &[], &json!("  "));
        assert_eq!(
            said(&entries.done()),
            [
                ("a.one".to_string(), json!({ "error": NO_REASON })),
                ("a.two".to_string(), json!({ "error": NO_REASON })),
                ("a.model".to_string(), Value::Null),
                ("a.serial".to_string(), Value::Null),
            ]
        );
        assert_eq!(
            said(&failed(&[], &["a.one"], time(), "")),
            [("a.one".to_string(), json!({ "error": NO_REASON }))]
        );
    }

    #[test]
    fn why_something_could_not_be_read_is_the_error_of_what_it_has_nothing_for() {
        let mut entries = Entries::undescribed(time());
        entries.read_or("a.up", &["x"], &json!(0), Some("refused"));
        entries.read_or("a.took", &["x"], &Value::Null, Some("refused"));
        entries.read_or("a.version", &["x"], &json!(""), Some("refused"));
        entries.read_or("a.size", &["x"], &Value::Null, None);
        assert_eq!(
            said(&entries.done()),
            [
                ("a.up[x]".to_string(), json!(0)),
                ("a.took[x]".to_string(), json!({ "error": "refused" })),
                ("a.version[x]".to_string(), json!({ "error": "refused" })),
                ("a.size[x]".to_string(), Value::Null),
            ]
        );
    }

    #[test]
    fn each_named_item_of_a_list_is_a_series_of_every_metric() {
        const FIELDS: [(&str, &str); 2] = [("a.heat", "celsius"), ("a.limit", "limit.high")];
        const METRICS: [&str; 3] = metrics_of(&["a.share"], &FIELDS);
        assert_eq!(METRICS, ["a.share", "a.heat", "a.limit"]);
        assert_eq!(names(&METRICS), ["a.share", "a.heat", "a.limit"]);

        let items = json!([
            { "label": "core", "celsius": 40, "limit": { "high": 90 } },
            { "celsius": 50 },
            { "label": "", "celsius": 55 },
            { "label": "core", "celsius": 60 },
            { "label": "board", "celsius": 30 },
        ]);
        let mut entries = Entries::undescribed(time());
        entries.items(&items, "label", &FIELDS);
        entries.fill(&METRICS);
        assert_eq!(
            said(&entries.done()),
            [
                ("a.heat[core]".to_string(), json!(40)),
                ("a.limit[core]".to_string(), json!(90)),
                ("a.heat[board]".to_string(), json!(30)),
                ("a.limit[board]".to_string(), Value::Null),
                ("a.share".to_string(), Value::Null),
            ]
        );

        for none in [json!([]), Value::Null, json!({ "label": "core" })] {
            let mut entries = Entries::undescribed(time());
            entries.items(&none, "label", &FIELDS);
            entries.fill(&METRICS);
            let said = said(&entries.done());
            assert_eq!(said.len(), 3, "{none}");
            assert!(said.iter().all(|(_, value)| value.is_null()), "{none}");
        }
    }

    #[test]
    fn a_path_finds_what_is_there_and_null_where_nothing_is() {
        let output = json!({ "load": { "one": 1.5 }, "cores": [1, 2] });
        assert_eq!(at(&output, "load.one"), &json!(1.5));
        assert_eq!(at(&output, "load"), &json!({ "one": 1.5 }));
        for nothing in ["load.two", "none", "load.one.more", "cores.one"] {
            assert_eq!(at(&output, nothing), &Value::Null, "{nothing}");
        }
    }

    #[test]
    fn rows_are_named_by_the_text_under_their_key() {
        let rows = [
            json!({ "path": "/var/log", "size": 1 }),
            // Without one, or with one that isn't text.
            json!({ "size": 2 }),
            json!({ "path": 3 }),
            json!("/etc"),
            json!({ "path": "/etc", "size": 4 }),
        ];
        let found: Vec<(&str, &Value)> = named(&rows, "path").collect();
        assert_eq!(found, [("/var/log", &rows[0]), ("/etc", &rows[4])]);
        assert_eq!(named(&[], "path").count(), 0);
    }

    #[test]
    fn a_name_under_another_gives_what_it_adds() {
        assert_eq!(under("app.jobs", "app", '.'), Some("jobs"));
        // Either part can hold a dot, so the name isn't split at one.
        assert_eq!(
            under("app.v2.jobs.waiting", "app.v2", '.'),
            Some("jobs.waiting")
        );
        assert_eq!(
            under("node queue{a=\"b c\"}", "node", ' '),
            Some("queue{a=\"b c\"}")
        );
        for (name, owner) in [
            ("app", "app"),
            ("app.", "app"),
            // Only spaces couldn't name a series.
            ("app. ", "app"),
            ("apple.jobs", "app"),
            ("jobs", "app"),
        ] {
            assert_eq!(under(name, owner, '.'), None, "{name}");
        }
    }

    #[test]
    fn each_owner_has_the_items_under_its_name_until_the_next() {
        let items = [
            // Before any owner, so nobody's.
            json!({ "name": "app.early", "value": 0 }),
            json!({ "name": "app", "ok": 1 }),
            json!({ "name": "app.jobs", "value": 1 }),
            // Not under its name, which doesn't end what is.
            json!({ "name": "other.jobs", "value": 2 }),
            json!({ "value": 3 }),
            json!({ "name": "app. ", "value": 4 }),
            json!({ "name": "app.v2.waiting", "value": 5 }),
            // One with nothing under it.
            json!({ "name": "idle", "ok": 0 }),
            // One without a name, and what follows it, which isn't the one
            // before's.
            json!({ "ok": 1 }),
            json!({ "name": "idle.jobs", "value": 6 }),
            json!({ "name": "app.v2", "ok": 1 }),
            json!({ "name": "app.v2.waiting", "value": 7 }),
        ];
        assert_eq!(
            owners(&items, "ok", '.'),
            [
                Owner {
                    name: "app",
                    item: &items[1],
                    under: vec![("jobs", &items[2]), ("v2.waiting", &items[6])],
                },
                Owner {
                    name: "idle",
                    item: &items[7],
                    under: Vec::new(),
                },
                Owner {
                    name: "app.v2",
                    item: &items[10],
                    under: vec![("waiting", &items[11])],
                },
            ]
        );
        assert_eq!(owners(&[], "ok", '.'), []);
        // Whatever joins the names, and whatever only an owner has.
        let rows = [
            json!({ "name": "node", "up": 1 }),
            json!({ "name": "node queue{a=\"b c\"}", "value": 1 }),
        ];
        let pages = owners(&rows, "up", ' ');
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].under, [("queue{a=\"b c\"}", &rows[1])]);
    }

    #[test]
    fn empty_text_is_nothing_and_everything_else_is_itself() {
        for empty in [json!(""), json!("  ")] {
            assert_eq!(filled(&empty), &Value::Null);
        }
        for kept in [json!("ext4"), json!(0), json!(false), Value::Null] {
            assert_eq!(filled(&kept), &kept);
        }
    }

    #[test]
    fn a_percentage_needs_both_numbers_and_a_whole() {
        assert_eq!(percent(&json!(1), &json!(4)), Some(25.0));
        assert_eq!(percent(&json!(0), &json!(4)), Some(0.0));
        assert_eq!(percent(&json!(1), &json!(0)), None);
        assert_eq!(percent(&Value::Null, &json!(4)), None);
        assert_eq!(percent(&json!(1), &Value::Null), None);
        assert_eq!(percent(&json!("1"), &json!(4)), None);
    }

    #[test]
    fn a_share_needs_a_whole() {
        assert_eq!(share(1, 4), Some(25.0));
        assert_eq!(share(0, 4), Some(0.0));
        assert_eq!(share(1, 0), None);
    }

    #[test]
    fn a_failed_collection_is_an_error_on_each_of_its_metrics() {
        const DESCRIBED: [Description; 2] = [
            Description::new("a.one", "One", Unit::YesOrNo),
            Description::new("a.two", "Two", Unit::Number),
        ];
        let entries = failed(
            &DESCRIBED,
            &["a.one", "a.two"],
            time(),
            "couldn't read /proc",
        );
        assert_eq!(
            said(&entries),
            [
                (
                    "a.one".to_string(),
                    json!({ "error": "couldn't read /proc" })
                ),
                (
                    "a.two".to_string(),
                    json!({ "error": "couldn't read /proc" })
                ),
            ]
        );
    }
}

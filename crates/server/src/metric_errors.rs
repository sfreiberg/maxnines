//! Which errors are current on a host, worked out from the runs it says.
//!
//! A run is one reading of a metric: every entry for it read at one time. It's of
//! the whole metric, or, for a metric read an item at a time, of one item, the
//! first part of its series, as each check, page or database is read on its own.
//! Each run says everything there is to say of what it read, so whatever was going
//! wrong there that it doesn't say again is over.
//!
//! - An entry speaks for every series its own starts, so an error on `["main"]` is
//!   every `["main", ...]` series', and a reading with none on `["main"]` ends an
//!   older error on any of them.
//! - A newer reading with no error on a longer series ends an error on what it
//!   starts with: a value for `["web"]` ends an older one said of every item at
//!   `[]`.
//! - An error the newest run of what it covers doesn't repeat is over, which is
//!   how one on a series named for what was asked, such as RAID's
//!   `["/proc/mdstat"]`, ends though nothing is ever read for that series.
//! - A run older than the newest seen of the same metric and item is ignored, as
//!   an agent sends what it kept while it was away after what it reads now.
//!
//! Nothing here waits or is saved: [`Errors`] is what's going wrong on one host,
//! and applying a run gives what started, changed and ended. [`MetricErrors`]
//! keeps one for each host, for everything that takes entries to share, and
//! writes what changed.

mod shared;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use maxnines_checks::descriptions::ACCOUNTS;
use maxnines_protocol::entries::{Entry, Reading, split_metric};
use maxnines_protocol::templates::Target;
use maxnines_protocol::templates::work::MAX_ERROR_LEN;
use serde::Serialize;

use crate::models::{MetricError, MetricErrorChanges};
use crate::templates::hosts::RunningTemplates;
use crate::times::Timestamp;

pub use shared::MetricErrors;

/// The most that's kept as going wrong on one host at once. An agent chooses how
/// many series it says are failing, and each is rows in the database.
pub const MAX_ERRORS_PER_HOST: usize = 1000;

/// The most parts a series something's going wrong for can have, which is far
/// more than any metric has labels, and the longest one can be, in bytes, which
/// is the longest name the metrics stores keep. Whoever sends a series chooses
/// both, and each part is a row in the database.
pub const MAX_SERIES_PARTS: usize = 32;
pub const MAX_SERIES_PART_LEN: usize = 512;

/// Whether a series is one that's kept.
pub fn can_keep(series: &[String]) -> bool {
    series.len() <= MAX_SERIES_PARTS && series.iter().all(|part| part.len() <= MAX_SERIES_PART_LEN)
}

/// The metrics collectors and checks say are read an item at a time.
static PER_ITEM: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    maxnines_collectors::descriptions::all()
        .chain(maxnines_checks::descriptions::all())
        .filter(|description| description.per_item)
        .map(|description| description.name)
        .collect()
});

/// Whether a metric is read an item at a time, the item being the first part of
/// its series, so that a run of it is of that item alone. Collectors' and checks'
/// descriptions say so of theirs. A template for a kind of database is read a
/// database at a time, and the database is the first part of every series of
/// every metric it has, so those are too. Any other template's are read whole.
pub fn per_item(metric: &str, templates: &RunningTemplates) -> bool {
    if PER_ITEM.contains(metric) {
        return true;
    }
    let Some((key, _)) = split_metric(metric) else {
        return false;
    };
    templates.all().iter().any(|assigned| {
        let template = assigned.template();
        template.key == key && matches!(template.target, Some(Target::Database(_)))
    })
}

/// What's going wrong reading one of a host's collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectorErrors {
    /// The collector, by the name a config rule turns it on with.
    pub collector: String,
    pub errors: Vec<CollectorError>,
}

/// Something one collector couldn't read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectorError {
    /// The metrics it couldn't read, in order of name.
    pub metrics: Vec<String>,
    /// The series it's of, which is every series that starts with these parts.
    pub series: Vec<String>,
    pub message: String,
    /// When the first of them first said this.
    pub since: Timestamp,
}

/// The collector that describes each built-in metric, but for the metrics of
/// databases' accounts, which are read with templates and shown where they run.
static READ_BY: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    crate::metrics::by_collector()
        .filter(|(collector, _)| *collector != ACCOUNTS)
        .flat_map(|(collector, table)| table.iter().map(move |one| (one.name, collector)))
        .collect()
});

/// What's going wrong on a host, by the collector that reads each metric, in
/// order of collector. `runs` says whether the host still runs what reads a
/// series of a collector's: nothing ends an error for what's no longer read, as
/// nothing runs to say it's over, so those are left out. A collector that fails
/// outright says so of every metric it has, which is one error here, not one for
/// each. A template's metrics aren't a collector's, and are shown where the
/// template runs.
pub fn by_collector(
    errors: &[MetricError],
    runs: impl Fn(&str, &[String]) -> bool,
) -> Vec<CollectorErrors> {
    type Wrong<'a> = BTreeMap<(&'a [String], &'a str), (Vec<String>, Timestamp)>;
    let mut found: BTreeMap<&str, Wrong> = BTreeMap::new();
    for error in errors {
        let Some(collector) = READ_BY.get(error.metric.as_str()) else {
            continue;
        };
        if !runs(collector, &error.series) {
            continue;
        }
        let wrong = found.entry(collector).or_default();
        let same = (error.series.as_slice(), error.message.as_str());
        let (metrics, since) = wrong.entry(same).or_insert((Vec::new(), error.since));
        metrics.push(error.metric.clone());
        *since = (*since).min(error.since);
    }
    let by_collector = found.into_iter().map(|(collector, wrong)| CollectorErrors {
        collector: collector.to_string(),
        errors: wrong
            .into_iter()
            .map(|((series, message), (mut metrics, since))| {
                metrics.sort();
                CollectorError {
                    metrics,
                    series: series.to_vec(),
                    message: message.to_string(),
                    since,
                }
            })
            .collect(),
    });
    by_collector.collect()
}

/// How many metrics a collector describes, to tell an error of all of them.
pub fn metrics_of(collector: &str) -> usize {
    READ_BY
        .values()
        .filter(|read_by| **read_by == collector)
        .count()
}

/// What it takes to turn what was `kept` as going wrong into what's going wrong
/// `now`: what started, what says something else or since another time, and what
/// ended.
pub fn changes_between(kept: &[MetricError], now: &[MetricError]) -> MetricErrorChanges {
    let key = |error: &'_ MetricError| (error.metric.clone(), error.series.clone());
    let kept: HashMap<(String, Vec<String>), &MetricError> =
        kept.iter().map(|error| (key(error), error)).collect();
    let mut changes = MetricErrorChanges::default();
    let mut still: HashSet<(String, Vec<String>)> = HashSet::new();
    for error in now {
        match kept.get(&key(error)) {
            Some(before) if *before == error => {}
            Some(_) => changes.changed.push(error.clone()),
            None => changes.started.push(error.clone()),
        }
        still.insert(key(error));
    }
    changes.ended = kept
        .into_keys()
        .filter(|key| !still.contains(key))
        .collect();
    changes.ended.sort();
    changes
}

/// One reading of a metric: what was said of it at one time, of everything it
/// reads or of one item.
#[derive(Debug, Clone, PartialEq)]
pub struct Run<'a> {
    pub metric: &'a str,
    /// Whether the metric is read an item at a time.
    pub per_item: bool,
    /// The item this is a run of, for a metric read an item at a time. Without
    /// one, such a metric's run is of no item: what's said of them all at once.
    pub item: Option<&'a str>,
    /// When it was read.
    pub time: Timestamp,
    pub entries: Vec<&'a Entry>,
}

impl Run<'_> {
    /// Whether a series is one this run read, so that it would have said if
    /// anything were still going wrong there.
    fn covers(&self, series: &[String]) -> bool {
        match (self.per_item, self.item) {
            (false, _) => true,
            (true, Some(item)) => series.first().is_some_and(|first| first == item),
            (true, None) => series.is_empty(),
        }
    }

    /// Whether it has a reading with no error that speaks for a series, or for
    /// one this series speaks for.
    fn reads(&self, series: &[String]) -> bool {
        self.entries.iter().any(|entry| {
            !matches!(entry.reading, Reading::Error(_))
                && (entry.series.starts_with(series) || series.starts_with(&entry.series))
        })
    }
}

/// The runs these entries are, oldest first, so that applying them in order
/// leaves what the newest of each said.
pub fn runs<'a>(entries: &'a [Entry], per_item: impl Fn(&str) -> bool) -> Vec<Run<'a>> {
    let mut by_metric: HashMap<&str, bool> = HashMap::new();
    let mut runs: BTreeMap<(Timestamp, &str, Option<&str>), Run<'a>> = BTreeMap::new();
    for entry in entries {
        let metric = entry.metric.as_str();
        let per_item = *by_metric.entry(metric).or_insert_with(|| per_item(metric));
        let item = match per_item {
            true => entry.series.first().map(String::as_str),
            false => None,
        };
        runs.entry((entry.time, metric, item))
            .or_insert_with(|| Run {
                metric,
                per_item,
                item,
                time: entry.time,
                entries: Vec::new(),
            })
            .entries
            .push(entry);
    }
    runs.into_values().collect()
}

/// What's going wrong on one host.
#[derive(Debug, Default)]
pub struct Errors {
    metrics: BTreeMap<String, OfMetric>,
    /// How many errors there are, over every metric.
    count: usize,
    /// How many were left out because there were already as many as are kept.
    left_out: u64,
}

/// What's known of one metric.
#[derive(Debug, Default)]
struct OfMetric {
    /// What's going wrong, by series.
    failing: BTreeMap<Vec<String>, Failing>,
    /// When the newest run seen of no item was read: the whole of a metric that's
    /// read whole.
    newest: Option<Timestamp>,
    /// When the newest run seen of each item was read.
    newest_of: BTreeMap<String, Timestamp>,
}

impl OfMetric {
    /// Notes a run of an item, or of none, read at `time`, and gives whether it's
    /// as new as any seen of the same. One that's older is left unnoted.
    fn is_newest(&mut self, item: Option<&str>, time: Timestamp) -> bool {
        let newest = match item {
            None => self.newest.get_or_insert(time),
            Some(item) => match self.newest_of.get_mut(item) {
                Some(newest) => newest,
                None => self.newest_of.entry(item.to_string()).or_insert(time),
            },
        };
        if time < *newest {
            return false;
        }
        *newest = time;
        true
    }
}

#[derive(Debug)]
struct Failing {
    message: String,
    /// When it first said this.
    since: Timestamp,
    /// When it last said this.
    said_at: Timestamp,
}

/// An error as it's kept: no longer than one is sent.
fn shortened(message: &str) -> String {
    message.chars().take(MAX_ERROR_LEN).collect()
}

impl Errors {
    /// What was going wrong when it was last kept, to carry on from. All that's
    /// known of when each was last said is that it was no earlier than it began,
    /// so nothing read before then counts against it.
    pub fn kept(errors: Vec<MetricError>, per_item: impl Fn(&str) -> bool) -> Self {
        let mut kept = Self::default();
        for error in errors {
            let item = match per_item(&error.metric) {
                true => error.series.first().map(String::as_str),
                false => None,
            };
            let of = kept.metrics.entry(error.metric.clone()).or_default();
            of.is_newest(item, error.since);
            let failing = Failing {
                message: error.message,
                since: error.since,
                said_at: error.since,
            };
            if of.failing.insert(error.series, failing).is_none() {
                kept.count += 1;
            }
        }
        kept
    }

    /// What's going wrong now, in order of metric and then series.
    pub fn current(&self) -> Vec<MetricError> {
        let of_metric = |(metric, of): (&String, &OfMetric)| {
            of.failing
                .iter()
                .map(|(series, failing)| MetricError {
                    metric: metric.clone(),
                    series: series.clone(),
                    message: failing.message.clone(),
                    since: failing.since,
                })
                .collect::<Vec<_>>()
        };
        self.metrics.iter().flat_map(of_metric).collect()
    }

    /// How many errors have been left out since this was made, because there were
    /// already [`MAX_ERRORS_PER_HOST`].
    pub fn left_out(&self) -> u64 {
        self.left_out
    }

    /// Takes one run, and gives what it started, changed and ended. One older
    /// than the newest seen of the same metric and item changes nothing.
    pub fn apply(&mut self, run: &Run<'_>) -> MetricErrorChanges {
        let mut changes = MetricErrorChanges::default();
        if !self.metrics.contains_key(run.metric) {
            self.metrics
                .insert(run.metric.to_string(), OfMetric::default());
        }
        let Some(of) = self.metrics.get_mut(run.metric) else {
            return changes;
        };
        if !of.is_newest(run.item, run.time) {
            return changes;
        }

        // What this run says is going wrong, by series. The last said of a series
        // stands, should one be said twice, and one for a series that isn't kept
        // is as good as unsaid.
        let mut said: BTreeMap<&[String], &str> = BTreeMap::new();
        for entry in &run.entries {
            if let Reading::Error(message) = &entry.reading
                && can_keep(&entry.series)
            {
                said.insert(&entry.series, message);
            }
        }

        // Over: what it read and doesn't say again, and what a reading with no
        // error speaks for that was last said before it.
        of.failing.retain(|series, failing| {
            let over = !said.contains_key(series.as_slice())
                && (run.covers(series) || (failing.said_at < run.time && run.reads(series)));
            if over {
                changes.ended.push((run.metric.to_string(), series.clone()));
            }
            !over
        });
        self.count -= changes.ended.len();

        for (series, message) in said {
            let message = shortened(message);
            let now = || MetricError {
                metric: run.metric.to_string(),
                series: series.to_vec(),
                message: message.clone(),
                since: run.time,
            };
            match of.failing.get_mut(series) {
                Some(failing) if failing.message == message => failing.said_at = run.time,
                Some(failing) => {
                    changes.changed.push(now());
                    *failing = Failing {
                        message,
                        since: run.time,
                        said_at: run.time,
                    };
                }
                None if self.count >= MAX_ERRORS_PER_HOST => self.left_out += 1,
                None => {
                    changes.started.push(now());
                    let failing = Failing {
                        message,
                        since: run.time,
                        said_at: run.time,
                    };
                    of.failing.insert(series.to_vec(), failing);
                    self.count += 1;
                }
            }
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use maxnines_protocol::entries::EntryValue;

    use super::*;
    use crate::templates::hosts::Running;

    fn at(ms: i64) -> Timestamp {
        crate::times::from_ms(ms)
    }

    fn entry(metric: &str, series: &[&str], time: i64, reading: Reading) -> Entry {
        Entry {
            metric: metric.to_string(),
            series: series.iter().map(|part| part.to_string()).collect(),
            time: at(time),
            reading,
            unit: None,
        }
    }

    fn value() -> Reading {
        Reading::Value(EntryValue::Number(1.into()))
    }

    fn error(message: &str) -> Reading {
        Reading::Error(message.to_string())
    }

    fn failing(metric: &str, series: &[&str], message: &str, since: i64) -> MetricError {
        MetricError {
            metric: metric.to_string(),
            series: series.iter().map(|part| part.to_string()).collect(),
            message: message.to_string(),
            since: at(since),
        }
    }

    fn key(metric: &str, series: &[&str]) -> (String, Vec<String>) {
        let series = series.iter().map(|part| part.to_string()).collect();
        (metric.to_string(), series)
    }

    /// Metrics whose names start `check.` or `postgres.` are read an item at a
    /// time here.
    fn by_item(metric: &str) -> bool {
        metric.starts_with("check.") || metric.starts_with("postgres.")
    }

    /// Applies what these entries say, a run at a time, and gives everything that
    /// started, changed and ended.
    fn say(errors: &mut Errors, entries: &[Entry]) -> MetricErrorChanges {
        let mut all = MetricErrorChanges::default();
        for run in runs(entries, by_item) {
            let changes = errors.apply(&run);
            all.started.extend(changes.started);
            all.changed.extend(changes.changed);
            all.ended.extend(changes.ended);
        }
        all
    }

    fn started(errors: &[MetricError]) -> MetricErrorChanges {
        MetricErrorChanges {
            started: errors.to_vec(),
            ..Default::default()
        }
    }

    fn ended(keys: &[(String, Vec<String>)]) -> MetricErrorChanges {
        MetricErrorChanges {
            ended: keys.to_vec(),
            ..Default::default()
        }
    }

    fn nothing() -> MetricErrorChanges {
        MetricErrorChanges::default()
    }

    #[test]
    fn an_error_starts_once_changes_when_it_says_something_else_and_ends() {
        let mut errors = Errors::default();
        let said = |time, reading| vec![entry("updates.pending", &[], time, reading)];

        assert_eq!(
            say(&mut errors, &said(1000, error("apt is locked"))),
            started(&[failing("updates.pending", &[], "apt is locked", 1000)])
        );
        // Said again, it's the same error, since when it first was.
        assert_eq!(
            say(&mut errors, &said(2000, error("apt is locked"))),
            nothing()
        );
        assert_eq!(
            errors.current(),
            [failing("updates.pending", &[], "apt is locked", 1000)]
        );

        // Something else gone wrong is since it first said that.
        let changed = say(&mut errors, &said(3000, error("no network")));
        assert_eq!(
            changed,
            MetricErrorChanges {
                changed: vec![failing("updates.pending", &[], "no network", 3000)],
                ..Default::default()
            }
        );

        assert_eq!(
            say(&mut errors, &said(4000, value())),
            ended(&[key("updates.pending", &[])])
        );
        assert!(errors.current().is_empty());
        assert_eq!(say(&mut errors, &said(5000, value())), nothing());
    }

    #[test]
    fn a_run_with_nothing_to_say_ends_an_error_as_a_value_does() {
        let mut errors = Errors::default();
        say(
            &mut errors,
            &[entry("mysql.slow_queries", &[], 1000, error("gone away"))],
        );
        assert_eq!(
            say(
                &mut errors,
                &[entry("mysql.slow_queries", &[], 2000, Reading::Nothing)]
            ),
            ended(&[key("mysql.slow_queries", &[])])
        );
    }

    /// A failed query knows its database and not the rows it didn't get, so its
    /// error is on the database alone, and is every series' under it.
    #[test]
    fn an_entry_speaks_for_every_series_its_own_starts() {
        let mut errors = Errors::default();
        // Something wrong with one replica, and with another database's.
        say(
            &mut errors,
            &[
                entry(
                    "postgres.lag",
                    &["main", "replica1"],
                    1000,
                    error("timed out"),
                ),
                entry("postgres.lag", &["main", "replica2"], 1000, value()),
                entry(
                    "postgres.lag",
                    &["other", "replica1"],
                    1000,
                    error("timed out"),
                ),
            ],
        );

        // The query giving no rows at all says so of the database, which is
        // every replica of it, and of no other database.
        assert_eq!(
            say(
                &mut errors,
                &[entry("postgres.lag", &["main"], 2000, Reading::Nothing)]
            ),
            ended(&[key("postgres.lag", &["main", "replica1"])])
        );
        assert_eq!(
            errors.current(),
            [failing(
                "postgres.lag",
                &["other", "replica1"],
                "timed out",
                1000
            )]
        );

        // And one said of every item at once ends what's wrong with each, where
        // it's newer.
        say(
            &mut errors,
            &[entry(
                "postgres.lag",
                &["main", "replica1"],
                3000,
                error("timed out"),
            )],
        );
        assert_eq!(
            say(&mut errors, &[entry("postgres.lag", &[], 2500, value())]),
            ended(&[key("postgres.lag", &["other", "replica1"])])
        );
        assert_eq!(
            errors.current(),
            [failing(
                "postgres.lag",
                &["main", "replica1"],
                "timed out",
                3000
            )]
        );
    }

    #[test]
    fn a_newer_value_on_a_longer_series_ends_an_error_on_what_it_starts_with() {
        // A metric read whole: the query failed, then gave a row.
        let mut errors = Errors::default();
        say(
            &mut errors,
            &[entry(
                "iis.requests",
                &["sites"],
                1000,
                error("access denied"),
            )],
        );
        assert_eq!(
            say(
                &mut errors,
                &[entry("iis.requests", &["sites", "Default"], 2000, value())]
            ),
            ended(&[key("iis.requests", &["sites"])])
        );

        // A metric read an item at a time, with an error said of every item at
        // once, as when the collector itself fails.
        let mut errors = Errors::default();
        say(
            &mut errors,
            &[entry("check.up", &[], 1000, error("panicked"))],
        );
        // An item still failing doesn't end it, and nor does anything older.
        assert_eq!(
            say(
                &mut errors,
                &[entry("check.up", &["web"], 2000, error("refused"))]
            ),
            started(&[failing("check.up", &["web"], "refused", 2000)])
        );
        assert_eq!(
            say(&mut errors, &[entry("check.up", &["db"], 500, value())]),
            nothing()
        );
        // One that's read does, as it shows items are being read again.
        assert_eq!(
            say(&mut errors, &[entry("check.up", &["db"], 3000, value())]),
            ended(&[key("check.up", &[])])
        );
        assert_eq!(
            errors.current(),
            [failing("check.up", &["web"], "refused", 2000)]
        );
    }

    /// RAID says a file it couldn't read on a series named for the file, beside
    /// the arrays it could read. Nothing is ever read for that series, so only
    /// the next run not saying it again can end it.
    #[test]
    fn an_error_the_newest_run_does_not_repeat_is_over() {
        let mut errors = Errors::default();
        let read = |time, mdstat: Option<&str>| {
            let mut entries = vec![entry("raid.degraded", &["md0"], time, value())];
            if let Some(why) = mdstat {
                entries.push(entry("raid.degraded", &["/proc/mdstat"], time, error(why)));
            }
            entries
        };

        assert_eq!(
            say(&mut errors, &read(1000, Some("permission denied"))),
            started(&[failing(
                "raid.degraded",
                &["/proc/mdstat"],
                "permission denied",
                1000
            )])
        );
        assert_eq!(
            say(&mut errors, &read(2000, Some("permission denied"))),
            nothing()
        );
        assert_eq!(
            say(&mut errors, &read(3000, None)),
            ended(&[key("raid.degraded", &["/proc/mdstat"])])
        );

        // A run that says nothing at all of a series that was failing ends it too:
        // the disk that failed is gone.
        say(
            &mut errors,
            &[
                entry("smart.healthy", &["disk0"], 1000, value()),
                entry("smart.healthy", &["disk1"], 1000, error("no such device")),
            ],
        );
        assert_eq!(
            say(
                &mut errors,
                &[entry("smart.healthy", &["disk0"], 2000, value())]
            ),
            ended(&[key("smart.healthy", &["disk1"])])
        );
    }

    #[test]
    fn an_error_stays_beside_a_value_under_it_in_the_same_run() {
        let mut errors = Errors::default();
        let run = [
            entry("postgres.size", &["main"], 1000, error("permission denied")),
            entry("postgres.size", &["main", "app"], 1000, value()),
        ];
        assert_eq!(
            say(&mut errors, &run),
            started(&[failing(
                "postgres.size",
                &["main"],
                "permission denied",
                1000
            )])
        );
        let again: Vec<Entry> = run
            .iter()
            .cloned()
            .map(|mut entry| {
                entry.time = at(2000);
                entry
            })
            .collect();
        assert_eq!(say(&mut errors, &again), nothing());
    }

    #[test]
    fn a_run_older_than_the_newest_seen_is_ignored() {
        let mut errors = Errors::default();
        let said = |time, reading| vec![entry("updates.pending", &[], time, reading)];

        // An error from before it was last read fine never starts.
        say(&mut errors, &said(5000, value()));
        assert_eq!(
            say(&mut errors, &said(4000, error("apt is locked"))),
            nothing()
        );
        assert!(errors.current().is_empty());

        // And a value from before it last failed doesn't end that.
        say(&mut errors, &said(6000, error("no network")));
        assert_eq!(say(&mut errors, &said(5500, value())), nothing());
        assert_eq!(
            errors.current(),
            [failing("updates.pending", &[], "no network", 6000)]
        );

        // The same run sent again changes nothing.
        assert_eq!(
            say(&mut errors, &said(6000, error("no network"))),
            nothing()
        );

        // A message's runs are applied oldest first, whatever order it has them in.
        let mut together = said(8000, value());
        together.extend(said(7000, error("apt is locked")));
        assert_eq!(
            say(&mut errors, &together),
            MetricErrorChanges {
                changed: vec![failing("updates.pending", &[], "apt is locked", 7000)],
                ended: vec![key("updates.pending", &[])],
                ..Default::default()
            }
        );
        assert!(errors.current().is_empty());
    }

    /// Each check is read on its own, so a reading of one says nothing of the
    /// others: only the last to run would be left otherwise.
    #[test]
    fn a_run_of_one_item_says_nothing_of_the_others() {
        let mut errors = Errors::default();
        say(
            &mut errors,
            &[
                entry("check.up", &["web"], 1000, error("refused")),
                entry("check.status", &["web"], 1000, error("refused")),
            ],
        );
        assert_eq!(
            say(
                &mut errors,
                &[
                    entry("check.up", &["db"], 2000, value()),
                    entry("check.status", &["db"], 2000, value())
                ]
            ),
            nothing()
        );
        // Nor is one item's run older for another's being newer.
        assert_eq!(
            say(
                &mut errors,
                &[entry("check.up", &["mail"], 1500, error("timed out"))]
            ),
            started(&[failing("check.up", &["mail"], "timed out", 1500)])
        );

        assert_eq!(
            say(&mut errors, &[entry("check.up", &["web"], 3000, value())]),
            ended(&[key("check.up", &["web"])])
        );
        assert_eq!(
            errors.current(),
            [
                failing("check.status", &["web"], "refused", 1000),
                failing("check.up", &["mail"], "timed out", 1500),
            ]
        );
    }

    #[test]
    fn entries_are_runs_by_metric_item_and_time_oldest_first() {
        let entries = [
            entry("check.up", &["web"], 2000, value()),
            entry("cpu.usage", &[], 1000, value()),
            entry("check.up", &["db"], 2000, value()),
            entry("disk.usage", &["/"], 1000, value()),
            entry("check.up", &["web", "x"], 2000, value()),
            entry("disk.usage", &["/data"], 1000, value()),
            entry("disk.usage", &["/"], 500, value()),
            entry("check.up", &[], 2000, error("panicked")),
        ];
        let runs = runs(&entries, by_item);
        let seen: Vec<(i64, &str, bool, Option<&str>, usize)> = runs
            .iter()
            .map(|run| {
                let time = run.time.timestamp_millis();
                (time, run.metric, run.per_item, run.item, run.entries.len())
            })
            .collect();
        assert_eq!(
            seen,
            [
                (500, "disk.usage", false, None, 1),
                (1000, "cpu.usage", false, None, 1),
                (1000, "disk.usage", false, None, 2),
                (2000, "check.up", true, None, 1),
                (2000, "check.up", true, Some("db"), 1),
                (2000, "check.up", true, Some("web"), 2),
            ]
        );
    }

    #[test]
    fn what_was_kept_carries_on_from_when_it_began() {
        let kept = vec![
            failing("updates.pending", &[], "apt is locked", 5000),
            failing("check.up", &["web"], "refused", 6000),
        ];
        let mut errors = Errors::kept(kept.clone(), by_item);
        let mut in_order = kept.clone();
        in_order.reverse();
        assert_eq!(errors.current(), in_order);

        // Still going wrong, since when it was.
        assert_eq!(
            say(
                &mut errors,
                &[
                    entry("updates.pending", &[], 9000, error("apt is locked")),
                    entry("check.up", &["web"], 9000, error("refused")),
                ]
            ),
            nothing()
        );
        assert_eq!(errors.current(), in_order);

        // What was read before it began says nothing of it, for the metric read
        // whole and for the item.
        let mut errors = Errors::kept(kept, by_item);
        assert_eq!(
            say(
                &mut errors,
                &[
                    entry("updates.pending", &[], 4000, value()),
                    entry("check.up", &["web"], 4000, value()),
                    // Another item's run is its own.
                    entry("check.up", &["db"], 4000, error("timed out")),
                ]
            ),
            started(&[failing("check.up", &["db"], "timed out", 4000)])
        );
        assert_eq!(
            say(
                &mut errors,
                &[
                    entry("updates.pending", &[], 7000, value()),
                    entry("check.up", &["web"], 7000, value()),
                ]
            ),
            ended(&[key("check.up", &["web"]), key("updates.pending", &[])])
        );
    }

    /// Discovery that has never worked says why on every metric that waits for
    /// it, under the database alone, each time it's tried. Nothing reads those
    /// metrics meanwhile, so the error lasts until a run of the metric for that
    /// database doesn't say it: a query's, once what was found has it read, or
    /// one with nothing to say for a metric that's still not read.
    #[test]
    fn an_error_on_what_waits_for_discovery_ends_with_the_next_run_that_omits_it() {
        let mut errors = Errors::default();
        let waiting = |time| {
            vec![
                entry("postgres.wal_lag", &["main"], time, error("no such host")),
                entry("postgres.slots", &["main"], time, error("no such host")),
                entry("postgres.wal_lag", &["other"], time, error("no such host")),
            ]
        };
        assert_eq!(say(&mut errors, &waiting(1000)).started.len(), 3);
        assert_eq!(say(&mut errors, &waiting(2000)), nothing());

        assert_eq!(
            say(
                &mut errors,
                &[
                    // Read now, and it has rows.
                    entry("postgres.wal_lag", &["main", "replica1"], 3000, value()),
                    // Not read on what was found, which is said as nothing.
                    entry("postgres.slots", &["main"], 3000, Reading::Nothing),
                ]
            ),
            ended(&[
                key("postgres.slots", &["main"]),
                key("postgres.wal_lag", &["main"])
            ])
        );
        // The other database still waits.
        assert_eq!(
            errors.current(),
            [failing(
                "postgres.wal_lag",
                &["other"],
                "no such host",
                1000
            )]
        );
    }

    #[test]
    fn no_more_errors_are_kept_for_a_host_than_the_most_there_can_be() {
        let mut errors = Errors::default();
        let series: Vec<String> = (0..MAX_ERRORS_PER_HOST + 5)
            .map(|n| format!("disk{n:04}"))
            .collect();
        let all_failing = |time| -> Vec<Entry> {
            series
                .iter()
                .map(|disk| entry("smart.healthy", &[disk], time, error("gone")))
                .collect()
        };

        let changes = say(&mut errors, &all_failing(1000));
        assert_eq!(changes.started.len(), MAX_ERRORS_PER_HOST);
        assert_eq!(errors.current().len(), MAX_ERRORS_PER_HOST);
        assert_eq!(errors.left_out(), 5);
        // Another metric's has no room either.
        assert_eq!(
            say(
                &mut errors,
                &[entry("updates.pending", &[], 1000, error("apt is locked"))]
            ),
            nothing()
        );

        // There's room again once some are over.
        let mut fewer = all_failing(2000);
        fewer.truncate(10);
        assert_eq!(
            say(&mut errors, &fewer).ended.len(),
            MAX_ERRORS_PER_HOST - 10
        );
        assert_eq!(
            say(
                &mut errors,
                &[entry("updates.pending", &[], 2000, error("apt is locked"))]
            )
            .started
            .len(),
            1
        );
    }

    #[test]
    fn an_error_is_kept_no_longer_than_one_is_sent() {
        let mut errors = Errors::default();
        let long = "é".repeat(MAX_ERROR_LEN + 10);
        let said = |time| vec![entry("updates.pending", &[], time, error(&long))];
        let changes = say(&mut errors, &said(1000));
        assert_eq!(changes.started[0].message, "é".repeat(MAX_ERROR_LEN));
        // And it's the same error the next time, cut the same way.
        assert_eq!(say(&mut errors, &said(2000)), nothing());
    }

    #[test]
    fn an_error_for_a_series_that_is_not_kept_is_as_good_as_unsaid() {
        let mut errors = Errors::default();
        let long = "x".repeat(MAX_SERIES_PART_LEN + 1);
        let longest = "x".repeat(MAX_SERIES_PART_LEN);
        let many = vec!["x"; MAX_SERIES_PARTS + 1];
        let most = vec!["x"; MAX_SERIES_PARTS];
        let changes = say(
            &mut errors,
            &[
                entry("disk.usage", &[long.as_str()], 1000, error("gone")),
                entry("disk.usage", &[longest.as_str()], 1000, error("gone")),
                entry("disk.usage", &many, 1000, error("gone")),
                entry("disk.usage", &most, 1000, error("gone")),
            ],
        );
        assert_eq!(
            changes,
            started(&[
                failing("disk.usage", &most, "gone", 1000),
                failing("disk.usage", &[longest.as_str()], "gone", 1000),
            ])
        );
    }

    #[test]
    fn what_changed_is_what_differs_between_what_was_kept_and_what_is_so_now() {
        let kept = [
            failing("check.up", &["db"], "refused", 1000),
            failing("check.up", &["web"], "refused", 1000),
            failing("raid.degraded", &[], "no arrays", 1000),
            failing("updates.pending", &[], "apt is locked", 1000),
        ];
        let now = [
            // The same, saying something else, and saying the same since later.
            failing("check.up", &["db"], "refused", 1000),
            failing("check.up", &["web"], "timed out", 2000),
            failing("raid.degraded", &[], "no arrays", 3000),
            failing("smart.healthy", &["disk0"], "gone", 2000),
        ];
        assert_eq!(
            changes_between(&kept, &now),
            MetricErrorChanges {
                started: vec![now[3].clone()],
                changed: vec![now[1].clone(), now[2].clone()],
                ended: vec![key("updates.pending", &[])],
            }
        );
        assert_eq!(changes_between(&kept, &kept), nothing());
        assert_eq!(changes_between(&[], &[]), nothing());
    }

    fn templates(key: &str, target: Option<Target>) -> RunningTemplates {
        let text = format!("template \"{key}\" {{\n  name = \"Template\"\n}}");
        let mut template = maxnines_protocol::templates::parse(&text).unwrap();
        template.target = target;
        RunningTemplates::new([Running {
            id: 1,
            template,
            host_ids: Default::default(),
        }])
    }

    #[test]
    fn collectors_say_which_metrics_are_read_an_item_at_a_time() {
        let none = RunningTemplates::default();
        for metric in ["check.up", "command.ok", "database_account.superuser"] {
            assert!(per_item(metric, &none), "{metric}");
        }
        for metric in [
            "cpu.usage",
            "disk.usage",
            "raid.degraded",
            "no.such_metric",
            "x",
        ] {
            assert!(!per_item(metric, &none), "{metric}");
        }
    }

    #[test]
    fn a_template_for_databases_is_read_a_database_at_a_time() {
        let database = templates("postgres", Some(Target::Database("postgres".to_string())));
        assert!(per_item("postgres.lag", &database));
        assert!(per_item("postgres.up", &database));
        assert!(per_item("postgres._leader", &database));
        // Another template's aren't its.
        assert!(!per_item("mysql.lag", &database));

        // One that runs once on a host is read whole.
        let service = templates("iis", Some(Target::Service("W3SVC".to_string())));
        assert!(!per_item("iis.requests", &service));
        let os = templates("linux", Some(Target::Os(vec!["linux".to_string()])));
        assert!(!per_item("linux.entropy", &os));
        assert!(!per_item("app.jobs", &templates("app", None)));
    }
}

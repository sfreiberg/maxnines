//! Windows performance counters, chosen by their English paths, like
//! `\Processor(_Total)\% Processor Time`. They're read through Windows' own counter
//! API, which works out rates such as disk reads a second between one sample and the
//! next. English names are looked up whatever language Windows is in, so one config
//! works everywhere. `(*)` in a path reads every instance, each as a series of its own.
//!
//! A path that isn't on a host is reported as failing, with a fixed message, and
//! looked for again each minute, as some only appear once their software runs.
//!
//! A wildcard path reports `_Total` first, then its other instances in order of
//! their names, up to [`MAX_INSTANCES`], so each sample keeps the same ones, and
//! says how many more there were.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use maxnines_protocol::descriptions::{Description, Unit, names_of};
use maxnines_protocol::entries::Entry;

use crate::entries::Entries;
use crate::{Blocking, Collector};

/// The most instances one wildcard path reports, as `\Process(*)` has one for every
/// program running and each is a series on the server.
pub const MAX_INSTANCES: usize = 64;

pub const NOT_FOUND: &str = "not found on this host";
pub const NOT_READ: &str = "couldn't be read";
pub const NOT_WINDOWS: &str = "performance counters are only on Windows";

/// What one configured path gave.
#[derive(Debug, Clone, PartialEq)]
pub enum Reading {
    /// Each instance's path and value, and how many instances there were beyond
    /// the most reported. One with no wildcard has one.
    Values {
        values: Vec<(String, f64)>,
        dropped: usize,
    },
    /// A rate that has nothing to compare with yet.
    Waiting,
    Failed(&'static str),
}

/// The path for one instance of a wildcard path, like `\PhysicalDisk(0 C:)\Disk
/// Reads/sec` for the `0 C:` instance of `\PhysicalDisk(*)\Disk Reads/sec`.
pub fn instance_path(path: &str, instance: &str) -> String {
    path.replacen("(*)", &format!("({instance})"), 1)
}

/// The instance of a wildcard path that a path is, `0 C:` for
/// `\PhysicalDisk(0 C:)\Disk Reads/sec` of `\PhysicalDisk(*)\Disk Reads/sec`, or
/// nothing for a path that isn't one of its instances.
pub fn instance_of<'a>(wildcard: &str, path: &'a str) -> Option<&'a str> {
    let (before, after) = wildcard.split_once("(*)")?;
    path.strip_prefix(before)?
        .strip_prefix('(')?
        .strip_suffix(after)?
        .strip_suffix(')')
        .filter(|instance| !instance.is_empty() && *instance != "*")
}

/// Windows gives every instance of a program the same name, so the second `svchost`
/// becomes `svchost#1`, as Windows' own tools number them.
pub fn numbered(instances: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    instances
        .into_iter()
        .map(|name| {
            let count = seen.entry(name.clone()).or_default();
            let numbered = if *count == 0 {
                name
            } else {
                format!("{name}#{count}")
            };
            *count += 1;
            numbered
        })
        .collect()
}

/// Each instance with a value, numbered as Windows numbers programs that share a
/// name, counting the ones without a value, as Windows does, so `svchost#2` is the
/// same program in every counter read at once, whichever have a value for it.
pub fn numbered_with_values(
    instances: impl IntoIterator<Item = (String, Option<f64>)>,
) -> Vec<(String, f64)> {
    let (names, values): (Vec<String>, Vec<Option<f64>>) = instances.into_iter().unzip();
    numbered(names)
        .into_iter()
        .zip(values)
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
}

/// The instances of a wildcard path to report, already numbered: `_Total` first,
/// then the rest by name, up to the most kept, each with its path, and how many
/// weren't kept.
pub fn kept_instances(
    path: &str,
    mut instances: Vec<(String, f64)>,
) -> (Vec<(String, f64)>, usize) {
    instances.sort_by(|(a, _), (b, _)| (a != "_Total", a).cmp(&(b != "_Total", b)));
    let dropped = instances.len().saturating_sub(MAX_INSTANCES);
    instances.truncate(MAX_INSTANCES);
    let kept = instances
        .into_iter()
        .map(|(instance, value)| (instance_path(path, &instance), value))
        .collect();
    (kept, dropped)
}

/// What a look at the counters found of one name: a configured path, an instance
/// of a wildcard path, or both, as a path can be configured on its own and covered
/// by a wildcard path too.
#[derive(Debug, Default, Clone, PartialEq)]
struct Item {
    /// Whether it works, for a configured path.
    ok: Option<bool>,
    /// How many instances there were beyond the most reported, for a configured
    /// wildcard path that was read.
    dropped: Option<usize>,
    value: Option<f64>,
    /// Why a configured path couldn't be read.
    error: Option<&'static str>,
}

/// What each configured path gave, by name: its own item says whether it works,
/// and one with no wildcard has its value there too. A wildcard path's instances
/// are each an item of their own, by their own paths.
fn items(readings: &[(String, Reading)]) -> Vec<(String, Item)> {
    let mut items: BTreeMap<String, Item> = BTreeMap::new();
    for (path, reading) in readings {
        match reading {
            Reading::Values { values, dropped } => {
                let item = items.entry(path.clone()).or_default();
                item.ok = Some(true);
                if path.contains("(*)") {
                    item.dropped = Some(*dropped);
                }
                for (name, value) in values.iter().filter(|(_, value)| value.is_finite()) {
                    items.entry(name.clone()).or_default().value = Some(*value);
                }
            }
            Reading::Waiting => items.entry(path.clone()).or_default().ok = Some(true),
            Reading::Failed(error) => {
                let item = items.entry(path.clone()).or_default();
                item.ok = Some(false);
                item.error = Some(*error);
            }
        }
    }
    items.into_iter().collect()
}

/// Reads the counters it's given, and only those, on the blocking pool.
pub struct CounterCollector(Blocking<pdh::Counters>);

impl CounterCollector {
    pub fn new(paths: Vec<String>) -> Self {
        Self(Blocking::new(pdh::Counters::new(paths)))
    }
}

impl Collector for CounterCollector {
    fn name(&self) -> &'static str {
        "counters"
    }

    fn descriptions(&self) -> &'static [Description] {
        &COUNTER_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> crate::Reading<'_> {
        Box::pin(async move {
            let read = self.0.run(pdh::Counters::read).await?;
            Ok(counter_entries(&items(&read), time))
        })
    }
}

/// A configured path's own item says whether it works. One with no wildcard has
/// its value there too, and a wildcard path's instances are each an item of their
/// own, which is a series under the path's: the path, then the instance.
fn counter_entries(items: &[(String, Item)], time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &COUNTER_DESCRIPTIONS);
    // The wildcard paths that were read, which are what the other items can be
    // instances of. One that failed has an error for everything under it, which a
    // value read in the same look can't be under.
    let wildcards: Vec<&str> = items
        .iter()
        .filter(|(name, item)| item.ok.is_some() && name.contains("(*)"))
        .filter(|(_, item)| item.error.is_none())
        .map(|(name, _)| name.as_str())
        .collect();
    for (name, item) in items {
        let name = name.as_str();
        // An instance of a wildcard path, which says nothing of whether the path
        // works. A path configured on its own can be one too, when a wildcard path
        // that was read covers it.
        let of = wildcards
            .iter()
            .filter_map(|path| Some((*path, instance_of(path, name)?)));
        for (path, instance) in of.filter(|_| item.value.is_some()) {
            entries.number("counter.value", &[path, instance], item.value);
        }
        if item.ok.is_none() {
            continue;
        }
        // A path that fails is a value of whether it works, and why is the error
        // of what it didn't give, which the path's own series speaks for. One that
        // works says its value, or each of its instances', or that it has none, so
        // the error ends either way.
        entries.flag("counter.ok", &[name], item.ok);
        let wildcard = name.contains("(*)");
        let has_instances = wildcard
            && items
                .iter()
                .any(|(other, item)| instance_of(name, other).is_some() && item.value.is_some());
        match item.error {
            Some(why) if item.value.is_none() => entries.error("counter.value", &[name], why),
            _ if item.value.is_none() && has_instances => {}
            _ => entries.number("counter.value", &[name], item.value),
        }
        // Only a wildcard path has instances to leave out.
        if wildcard {
            match (item.dropped, item.error) {
                (None, Some(why)) => entries.error("counter.dropped", &[name], why),
                (dropped, _) => entries.count("counter.dropped", &[name], dropped),
            }
        }
    }
    // With no paths, or none with a wildcard, the metric has nothing.
    entries.fill(&COUNTER_METRICS);
    entries.done()
}

/// A counter's metrics: whether its path works, each value, and how many instances
/// of a wildcard path were beyond the most reported. A value's series is its path,
/// then its instance for a path with a wildcard.
pub const COUNTER_DESCRIPTIONS: [Description; 3] = [
    Description::new("counter.ok", "Performance counter working", Unit::YesOrNo)
        .labels(&["path"])
        .described("Whether it could be read"),
    Description::new("counter.value", "Performance counters", Unit::Number)
        .labels(&["path", "instance"]),
    Description::new(
        "counter.dropped",
        "Performance counter instances over the limit",
        Unit::Number,
    )
    .not_charted()
    .labels(&["path"])
    .described("Instances past the most that are reported"),
];

const COUNTER_METRICS: [&str; 3] = names_of(&COUNTER_DESCRIPTIONS);

#[cfg(windows)]
pub(crate) mod pdh {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::System::Performance::{
        PDH_CSTATUS_BAD_COUNTERNAME, PDH_CSTATUS_INVALID_DATA, PDH_CSTATUS_NEW_DATA,
        PDH_CSTATUS_NO_COUNTER, PDH_CSTATUS_NO_OBJECT, PDH_CSTATUS_VALID_DATA,
        PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PDH_INVALID_DATA,
        PDH_MORE_DATA, PDH_NO_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
        PdhGetFormattedCounterArrayW, PdhOpenQueryW,
    };

    use std::time::{Duration, Instant};

    use super::{NOT_FOUND, NOT_READ, Reading, kept_instances, numbered_with_values};
    use crate::windows_text::{from_wide, wide};

    /// How often a path a host doesn't have is looked for again. Looking up a name
    /// that isn't there is slow.
    const RETRY_EVERY: Duration = Duration::from_secs(60);

    /// Percentages of processor time can pass 100 on a host with several cores.
    const NO_CAP_AT_100: u32 = 0x8000;
    const FORMAT: u32 = PDH_FMT_DOUBLE | NO_CAP_AT_100;

    /// One query holding every counter, as a collection reads them all at once.
    pub struct Counters {
        query: Option<PDH_HQUERY>,
        counters: Vec<(String, Result<PDH_HCOUNTER, &'static str>)>,
        /// When paths that weren't found were last looked for.
        looked: Instant,
    }

    // SAFETY: a query's handles work from any thread. This only ever uses them from one
    // at a time, as `read` and `drop` take it mutably.
    unsafe impl Send for Counters {}

    /// Adds a counter by its English path to an open query.
    pub(crate) fn added(query: PDH_HQUERY, path: &str) -> Result<PDH_HCOUNTER, &'static str> {
        let mut counter: PDH_HCOUNTER = null_mut();
        let path = wide(path);
        // SAFETY: the query is open, the path ends with a zero, and the handle has
        // somewhere to go.
        let status = unsafe { PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) };
        match status {
            0 => Ok(counter),
            PDH_CSTATUS_NO_OBJECT | PDH_CSTATUS_NO_COUNTER | PDH_CSTATUS_BAD_COUNTERNAME => {
                Err(NOT_FOUND)
            }
            _ => Err(NOT_READ),
        }
    }

    /// What a counter's values were at the last collection, each by its instance's
    /// name, or why there are none.
    pub(crate) enum Formatted {
        Values(Vec<(String, f64)>),
        /// A rate that has nothing to compare with yet.
        Waiting,
        Failed,
    }

    fn values(path: &str, counter: PDH_HCOUNTER) -> Reading {
        let usable = match formatted(counter) {
            Formatted::Values(usable) => usable,
            Formatted::Waiting => return Reading::Waiting,
            Formatted::Failed => return Reading::Failed(NOT_READ),
        };
        if !path.contains("(*)") {
            return Reading::Values {
                values: usable
                    .first()
                    .map(|(_, value)| (path.to_string(), *value))
                    .into_iter()
                    .collect(),
                dropped: 0,
            };
        }
        let (values, dropped) = kept_instances(path, usable);
        Reading::Values { values, dropped }
    }

    /// A counter's values, by instance, in the order Windows gives them, programs
    /// that share a name numbered as Windows numbers them.
    pub(crate) fn formatted(counter: PDH_HCOUNTER) -> Formatted {
        let (mut size, mut count) = (0u32, 0u32);
        // SAFETY: asking how much room the values need, with nowhere to put them yet.
        let status = unsafe {
            PdhGetFormattedCounterArrayW(counter, FORMAT, &mut size, &mut count, null_mut())
        };
        match status {
            PDH_MORE_DATA => {}
            0 => return Formatted::Values(Vec::new()),
            PDH_INVALID_DATA | PDH_CSTATUS_INVALID_DATA | PDH_NO_DATA => return Formatted::Waiting,
            _ => return Formatted::Failed,
        }
        // In eights, as the items hold numbers and pointers that need that alignment.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let items = buffer.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
        // SAFETY: the buffer is at least as big as Windows asked for, and aligned.
        let status =
            unsafe { PdhGetFormattedCounterArrayW(counter, FORMAT, &mut size, &mut count, items) };
        match status {
            0 => {}
            PDH_INVALID_DATA | PDH_CSTATUS_INVALID_DATA | PDH_NO_DATA => return Formatted::Waiting,
            _ => return Formatted::Failed,
        }
        // SAFETY: Windows filled in `count` items at the start of the buffer.
        let items = unsafe { std::slice::from_raw_parts(items, count as usize) };
        let all = items.iter().map(|item| {
            let valid = matches!(
                item.FmtValue.CStatus,
                PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA
            );
            // SAFETY: with PDH_FMT_DOUBLE asked for, the value is a double.
            let value = valid.then_some(unsafe { item.FmtValue.Anonymous.doubleValue });
            // SAFETY: each name ends with a zero.
            (unsafe { from_wide(item.szName) }, value)
        });
        Formatted::Values(numbered_with_values(all))
    }

    impl Counters {
        pub fn new(paths: Vec<String>) -> Self {
            let mut query: PDH_HQUERY = null_mut();
            // SAFETY: no data source means this host, live, and the handle has
            // somewhere to go.
            let opened = unsafe { PdhOpenQueryW(null(), 0, &mut query) } == 0;
            let query = opened.then_some(query);
            let counters = paths
                .into_iter()
                .map(|path| {
                    let counter = query.map_or(Err(NOT_READ), |query| added(query, &path));
                    (path, counter)
                })
                .collect();
            let mut counters = Self {
                query,
                counters,
                looked: Instant::now(),
            };
            // A rate is worked out between two collections, so the first is now.
            counters.collect();
            counters
        }

        fn collect(&mut self) {
            if let Some(query) = self.query {
                // SAFETY: the query is open. A failure shows in each counter's values.
                unsafe { PdhCollectQueryData(query) };
            }
        }

        pub fn read(&mut self) -> Vec<(String, Reading)> {
            // Software installed since may have brought its counters with it.
            if let Some(query) = self.query
                && self.looked.elapsed() >= RETRY_EVERY
            {
                self.looked = Instant::now();
                for (path, counter) in &mut self.counters {
                    if counter.is_err() {
                        *counter = added(query, path);
                    }
                }
            }
            self.collect();
            self.counters
                .iter()
                .map(|(path, counter)| {
                    let reading = match counter {
                        Ok(counter) => values(path, *counter),
                        Err(error) => Reading::Failed(error),
                    };
                    (path.clone(), reading)
                })
                .collect()
        }
    }

    impl Drop for Counters {
        fn drop(&mut self) {
            if let Some(query) = self.query.take() {
                // SAFETY: the query is open, and closing it closes its counters too.
                unsafe { PdhCloseQuery(query) };
            }
        }
    }
}

#[cfg(not(windows))]
pub(crate) mod pdh {
    use super::{NOT_WINDOWS, Reading};

    /// Elsewhere, every path fails the same way, so a rule that turns counters on
    /// everywhere says why nothing comes of it.
    pub struct Counters {
        paths: Vec<String>,
    }

    impl Counters {
        pub fn new(paths: Vec<String>) -> Self {
            Self { paths }
        }

        pub fn read(&mut self) -> Vec<(String, Reading)> {
            self.paths
                .iter()
                .map(|path| (path.clone(), Reading::Failed(NOT_WINDOWS)))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::entries::testing::{every_metric_has_an_entry, read_now, said, time};

    /// Items by name, as a look at the counters finds them.
    fn found(items: &[(&str, Item)]) -> Vec<(String, Item)> {
        items
            .iter()
            .map(|(name, item)| (name.to_string(), item.clone()))
            .collect()
    }

    fn works(value: Option<f64>, dropped: Option<usize>) -> Item {
        Item {
            ok: Some(true),
            dropped,
            value,
            error: None,
        }
    }

    fn fails(error: &'static str) -> Item {
        Item {
            ok: Some(false),
            dropped: None,
            value: None,
            error: Some(error),
        }
    }

    fn instance(value: f64) -> Item {
        Item {
            value: Some(value),
            ..Item::default()
        }
    }

    #[test]
    fn counter_entries_have_a_series_for_each_path_and_each_instance() {
        let collector = CounterCollector::new(Vec::new());
        let items = found(&[
            (r"\Memory\Available MBytes", works(Some(2048.0), None)),
            (r"\PhysicalDisk(*)\Disk Reads/sec", works(None, Some(2))),
            (r"\PhysicalDisk(0 C:)\Disk Reads/sec", instance(3.0)),
            // A rate waiting for its second look.
            (r"\PhysicalDisk(_Total)\Disk Writes/sec", works(None, None)),
            // Paths that fail say why.
            (r"\Nothing\Here", fails(NOT_FOUND)),
            (r"\Nothing(*)\Here", fails(NOT_READ)),
            // A wildcard path that works and has no instances.
            (r"\Idle(*)\Jobs", works(None, Some(0))),
            // A path configured on its own that a wildcard path covers too.
            (r"\Process(*)\Threads", works(None, Some(0))),
            (r"\Process(a.b (1))\Threads", works(Some(4.0), None)),
            // A value that's no configured path's instance is nobody's.
            (r"\Other(x)\Jobs", instance(5.0)),
        ]);
        let entries = counter_entries(&items, time());
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of(r"counter.ok[\Memory\Available MBytes]"), json!(true)),
                (
                    of(r"counter.value[\Memory\Available MBytes]"),
                    json!(2048.0)
                ),
                (
                    of(r"counter.ok[\PhysicalDisk(*)\Disk Reads/sec]"),
                    json!(true)
                ),
                // Its instances are under it, and it says nothing of them itself.
                (
                    of(r"counter.dropped[\PhysicalDisk(*)\Disk Reads/sec]"),
                    json!(2)
                ),
                (
                    of(r"counter.value[\PhysicalDisk(*)\Disk Reads/sec, 0 C:]"),
                    json!(3.0)
                ),
                (
                    of(r"counter.ok[\PhysicalDisk(_Total)\Disk Writes/sec]"),
                    json!(true)
                ),
                (
                    of(r"counter.value[\PhysicalDisk(_Total)\Disk Writes/sec]"),
                    Value::Null
                ),
                // Failing is what was found, and why is the error of what the
                // path didn't give.
                (of(r"counter.ok[\Nothing\Here]"), json!(false)),
                (
                    of(r"counter.value[\Nothing\Here]"),
                    json!({ "error": NOT_FOUND })
                ),
                (of(r"counter.ok[\Nothing(*)\Here]"), json!(false)),
                (
                    of(r"counter.value[\Nothing(*)\Here]"),
                    json!({ "error": NOT_READ })
                ),
                (
                    of(r"counter.dropped[\Nothing(*)\Here]"),
                    json!({ "error": NOT_READ })
                ),
                (of(r"counter.ok[\Idle(*)\Jobs]"), json!(true)),
                (of(r"counter.value[\Idle(*)\Jobs]"), Value::Null),
                (of(r"counter.dropped[\Idle(*)\Jobs]"), json!(0)),
                (of(r"counter.ok[\Process(*)\Threads]"), json!(true)),
                (of(r"counter.dropped[\Process(*)\Threads]"), json!(0)),
                // As the wildcard path's instance, and as the path it is.
                (
                    of(r"counter.value[\Process(*)\Threads, a.b (1)]"),
                    json!(4.0)
                ),
                (of(r"counter.ok[\Process(a.b (1))\Threads]"), json!(true)),
                (of(r"counter.value[\Process(a.b (1))\Threads]"), json!(4.0)),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);

        // With no paths, each metric has nothing.
        let none = counter_entries(&[], time());
        assert_eq!(
            said(&none),
            [
                (of("counter.ok"), Value::Null),
                (of("counter.value"), Value::Null),
                (of("counter.dropped"), Value::Null),
            ]
        );
        every_metric_has_an_entry(&collector, &none);
    }

    /// The wildcard path's error speaks for everything under it, so what was read of
    /// a path configured on its own is said under that path alone.
    #[test]
    fn a_path_under_a_wildcard_that_failed_is_said_under_its_own_path_only() {
        let collector = CounterCollector::new(Vec::new());
        let wildcard = r"\Process(*)\Threads".to_string();
        let own = r"\Process(_Total)\Threads".to_string();
        let read = Reading::Values {
            values: vec![(own.clone(), 4.0)],
            dropped: 0,
        };
        let readings = [
            (wildcard.clone(), Reading::Failed(NOT_READ)),
            (own.clone(), read.clone()),
        ];
        let entries = counter_entries(&items(&readings), time());
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of(r"counter.ok[\Process(*)\Threads]"), json!(false)),
                (
                    of(r"counter.value[\Process(*)\Threads]"),
                    json!({ "error": NOT_READ })
                ),
                (
                    of(r"counter.dropped[\Process(*)\Threads]"),
                    json!({ "error": NOT_READ })
                ),
                (of(r"counter.ok[\Process(_Total)\Threads]"), json!(true)),
                (of(r"counter.value[\Process(_Total)\Threads]"), json!(4.0)),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);

        // One that's waiting for its second look was read, so it's as any other
        // that works.
        let readings = [(wildcard, Reading::Waiting), (own, read)];
        let entries = counter_entries(&items(&readings), time());
        assert!(
            said(&entries).contains(&(
                of(r"counter.value[\Process(*)\Threads, _Total]"),
                json!(4.0)
            )),
            "{entries:?}"
        );
    }

    #[test]
    fn an_instance_is_what_stands_where_the_wildcard_was() {
        let path = r"\PhysicalDisk(*)\Disk Reads/sec";
        for instance in ["0 C:", "_Total", "a(b)", "svchost#1"] {
            let of = instance_path(path, instance);
            assert_eq!(instance_of(path, &of), Some(instance), "{of}");
        }
        for (wildcard, other) in [
            (path, path),
            (path, r"\PhysicalDisk(0 C:)\Disk Writes/sec"),
            (path, r"\LogicalDisk(0 C:)\Disk Reads/sec"),
            (path, r"\PhysicalDisk()\Disk Reads/sec"),
            // Not a wildcard path, so nothing is its instance.
            (r"\Memory\Available MBytes", r"\Memory\Available MBytes"),
        ] {
            assert_eq!(instance_of(wildcard, other), None, "{other}");
        }
    }

    #[test]
    fn what_was_read_of_each_path_becomes_entries() {
        let collector = CounterCollector::new(Vec::new());
        let path = r"\Memory\Available MBytes".to_string();
        let readings = [
            (
                path.clone(),
                Reading::Values {
                    values: vec![(path.clone(), 12.5)],
                    dropped: 0,
                },
            ),
            (r"\Nothing\Here".to_string(), Reading::Failed(NOT_FOUND)),
        ];
        let entries = counter_entries(&items(&readings), time());
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of(r"counter.ok[\Memory\Available MBytes]"), json!(true)),
                (of(r"counter.value[\Memory\Available MBytes]"), json!(12.5)),
                (of(r"counter.ok[\Nothing\Here]"), json!(false)),
                (
                    of(r"counter.value[\Nothing\Here]"),
                    json!({ "error": NOT_FOUND })
                ),
                // Neither path has a wildcard.
                (of("counter.dropped"), Value::Null),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn reading_no_counters_really_reads_nothing_for_each_metric() {
        assert_eq!(items(&pdh::Counters::new(Vec::new()).read()), []);
        let mut collector = CounterCollector::new(Vec::new());
        let entries = read_now(&mut collector, time());
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn each_instance_gets_its_own_path() {
        assert_eq!(
            instance_path(r"\PhysicalDisk(*)\Disk Reads/sec", "0 C:"),
            r"\PhysicalDisk(0 C:)\Disk Reads/sec"
        );
        assert_eq!(
            instance_path(r"\Memory\Available MBytes", "x"),
            r"\Memory\Available MBytes"
        );
    }

    #[test]
    fn instances_sharing_a_name_are_numbered() {
        let names = ["svchost", "lsass", "svchost", "svchost"].map(String::from);
        assert_eq!(
            numbered(names),
            ["svchost", "lsass", "svchost#1", "svchost#2"]
        );
    }

    /// One without a value still takes its number, so the programs after it keep
    /// theirs, and each counter's `svchost#2` is the same program.
    #[test]
    fn an_instance_without_a_value_keeps_the_others_numbers() {
        let read = [
            ("svchost", Some(1.0)),
            ("svchost", None),
            ("lsass", Some(3.0)),
            ("svchost", Some(4.0)),
        ]
        .map(|(name, value)| (name.to_string(), value));
        assert_eq!(
            numbered_with_values(read),
            [
                ("svchost".to_string(), 1.0),
                ("lsass".to_string(), 3.0),
                ("svchost#2".to_string(), 4.0),
            ]
        );
    }

    #[test]
    fn a_path_without_a_wildcard_is_one_item_with_its_value() {
        let path = r"\Processor(_Total)\% Processor Time".to_string();
        let readings = [(
            path.clone(),
            Reading::Values {
                values: vec![(path.clone(), 12.5)],
                dropped: 0,
            },
        )];
        assert_eq!(items(&readings), found(&[(&path, works(Some(12.5), None))]));
    }

    #[test]
    fn a_wildcard_says_it_works_and_gives_each_instance() {
        let path = r"\PhysicalDisk(*)\Disk Reads/sec".to_string();
        let values = vec![
            (instance_path(&path, "0 C:"), 3.0),
            (instance_path(&path, "_Total"), 3.0),
        ];
        let readings = [(path.clone(), Reading::Values { values, dropped: 2 })];
        assert_eq!(
            items(&readings),
            found(&[
                (r"\PhysicalDisk(*)\Disk Reads/sec", works(None, Some(2))),
                (r"\PhysicalDisk(0 C:)\Disk Reads/sec", instance(3.0)),
                (r"\PhysicalDisk(_Total)\Disk Reads/sec", instance(3.0)),
            ])
        );
    }

    #[test]
    fn a_wildcard_keeps_the_total_and_the_same_instances_each_time() {
        let path = r"\Process(*)\% Processor Time";
        let mut instances: Vec<(String, f64)> = (0..MAX_INSTANCES + 5)
            .map(|i| (format!("app{i:03}"), 1.0))
            .collect();
        instances.reverse();
        instances.push(("_Total".to_string(), 50.0));
        instances.push(("app000".to_string(), 2.0));
        let instances = numbered_with_values(instances.into_iter().map(|(n, v)| (n, Some(v))));
        let (kept, dropped) = kept_instances(path, instances);
        assert_eq!(kept.len(), MAX_INSTANCES);
        assert_eq!(dropped, 7);
        assert_eq!(
            kept[0],
            (r"\Process(_Total)\% Processor Time".to_string(), 50.0)
        );
        assert_eq!(kept[1].0, r"\Process(app000)\% Processor Time");
        // The second program with that name, numbered as Windows numbers them.
        assert_eq!(kept[2].0, r"\Process(app000#1)\% Processor Time");
        assert_eq!(kept[3].0, r"\Process(app001)\% Processor Time");
    }

    #[test]
    fn a_failure_says_why_and_a_rate_waiting_for_its_second_look_has_no_value() {
        let readings = [
            (r"\Nothing\Here".to_string(), Reading::Failed(NOT_FOUND)),
            (
                r"\PhysicalDisk(_Total)\Disk Reads/sec".to_string(),
                Reading::Waiting,
            ),
        ];
        assert_eq!(
            items(&readings),
            found(&[
                (r"\Nothing\Here", fails(NOT_FOUND)),
                (r"\PhysicalDisk(_Total)\Disk Reads/sec", works(None, None)),
            ])
        );
    }

    #[test]
    fn values_that_are_not_numbers_are_left_out() {
        let path = r"\X\Y".to_string();
        let readings = [(
            path.clone(),
            Reading::Values {
                values: vec![(path.clone(), f64::NAN)],
                dropped: 0,
            },
        )];
        assert_eq!(items(&readings), found(&[(&path, works(None, None))]));
    }

    #[cfg(not(windows))]
    #[test]
    fn elsewhere_every_path_says_counters_are_only_on_windows() {
        let mut counters = pdh::Counters::new(vec![r"\Memory\Available MBytes".into()]);
        let read = items(&counters.read());
        assert_eq!(read[0].1.error, Some(NOT_WINDOWS));
    }

    #[cfg(windows)]
    #[test]
    fn this_host_reports_its_counters() {
        let mut counters = pdh::Counters::new(vec![
            r"\Memory\Available MBytes".into(),
            r"\Processor(*)\% Processor Time".into(),
            r"\No Such Object\Nothing".into(),
        ]);
        std::thread::sleep(std::time::Duration::from_millis(250));
        let read = items(&counters.read());
        let item = |name: &str| {
            read.iter()
                .find(|(found, _)| found == name)
                .map(|(_, item)| item.clone())
                .unwrap_or_else(|| panic!("no {name} in {read:?}"))
        };

        let memory = item(r"\Memory\Available MBytes");
        assert_eq!(memory.ok, Some(true), "{read:?}");
        assert!(memory.value.unwrap() > 0.0, "{read:?}");
        assert_eq!(item(r"\Processor(*)\% Processor Time").ok, Some(true));
        let total = item(r"\Processor(_Total)\% Processor Time").value.unwrap();
        assert!((0.0..=100.0 * 1024.0).contains(&total), "{read:?}");
        assert_eq!(item(r"\No Such Object\Nothing").error, Some(NOT_FOUND));
    }
}

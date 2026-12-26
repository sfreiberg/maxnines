//! Writing entries to ClickHouse: each reading in a table of its own kind, and the
//! latest of every series in one row. A series is named in full on every row, by
//! its values in order.

use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

use anyhow::{Context, Result};
use clickhouse::serde::chrono::datetime64::millis;
use clickhouse::{Client, Row};
use maxnines_protocol::descriptions::Unit;
use maxnines_protocol::entries::Entry;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::super::can_store;
use super::super::entries::{Arrival, Kept, Kind, Latest, Value, described_kind, kept};
use super::super::shared::MAX_SERIES_PER_HOST;
use super::ClickHouseStore;
use crate::catalog::Catalog;
use crate::times::Timestamp;

#[derive(Row, Serialize, Deserialize)]
struct KindRow {
    metric: String,
    kind: String,
}

#[derive(Row, Serialize)]
struct NumberRow {
    metric: String,
    host_id: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    value: f64,
}

#[derive(Row, Serialize)]
struct FlagRow {
    metric: String,
    host_id: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    value: bool,
}

#[derive(Row, Serialize)]
struct TextRow {
    metric: String,
    host_id: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    value: Option<String>,
}

#[derive(Row, Serialize)]
struct LatestRow {
    host_id: String,
    metric: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    number: Option<f64>,
    flag: Option<bool>,
    text: Option<String>,
    #[serde(with = "millis::option")]
    previous_time: Option<Timestamp>,
    previous_number: Option<f64>,
    /// What its number is in, where only what read it could say.
    unit: Option<String>,
}

/// What the writer has to know of a series' latest reading when it starts.
#[derive(Row, Deserialize)]
struct KnownLatest {
    host_id: String,
    metric: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    number: Option<f64>,
    #[serde(with = "millis::option")]
    previous_time: Option<Timestamp>,
    previous_number: Option<f64>,
    unit: Option<String>,
}

#[derive(Row, Deserialize)]
struct CurrentText {
    host_id: String,
    metric: String,
    series: Vec<String>,
    value: String,
}

impl Rows {
    /// When each number and yes or no in a batch was read.
    pub(super) fn times(&self) -> impl Iterator<Item = Timestamp> + '_ {
        let numbers = self.numbers.iter().map(|row| row.time);
        numbers.chain(self.flags.iter().map(|row| row.time))
    }
}

/// What a batch's entries add, gathered first so it can be written in one go.
#[derive(Default)]
pub(super) struct Rows {
    kinds: Vec<KindRow>,
    numbers: Vec<NumberRow>,
    flags: Vec<FlagRow>,
    texts: Vec<TextRow>,
    /// One for each series whose latest reading changed, however often it did.
    latest: HashMap<u64, LatestRow>,
    /// How to take back what was remembered, if writing these fails.
    undo: Vec<Undo>,
}

/// Something remembered for a batch that may never reach the database, as what
/// was remembered before it.
enum Undo {
    Kind {
        metric: String,
        previous: Option<Kind>,
    },
    Latest {
        host: String,
        print: u64,
        previous: Option<Latest>,
    },
    Text {
        print: u64,
        previous: Option<String>,
    },
}

/// A series, as a number for this server's own bookkeeping. It's never stored.
fn fingerprint(host: &str, metric: &str, series: &[String]) -> u64 {
    let mut hasher = DefaultHasher::new();
    (host, metric, series).hash(&mut hasher);
    hasher.finish()
}

/// What the writer has to remember between entries.
#[derive(Default)]
pub(super) struct Memory {
    /// The kind of each metric that's had a value.
    kinds: HashMap<String, Kind>,
    /// The latest reading of every series, by host, which is also how many series
    /// each host has.
    pub(super) latest: HashMap<String, HashMap<u64, Latest>>,
    /// Text that's current, so that only a change is written.
    texts: HashMap<u64, String>,
    /// What each series' latest number is in, where only what read it could say,
    /// for a late reading to leave as it is.
    units: HashMap<u64, Unit>,
    /// Hosts and metrics already warned about, so a noisy one doesn't fill the log.
    over_limit: HashSet<String>,
    mismatched: HashSet<String>,
    misdescribed: HashSet<String>,
}

impl Memory {
    pub(super) async fn load(client: &Client) -> Result<Self> {
        let mut memory = Self::default();
        // In order, so a metric left with kinds that disagree by a write that
        // stopped partway is the same one every time.
        let kinds: Vec<KindRow> = client
            .query("SELECT metric, kind FROM metrics FINAL ORDER BY metric, kind")
            .fetch_all()
            .await
            .context("loading the kinds of metrics")?;
        for row in kinds {
            let Some(kind) = Kind::parse(&row.kind) else {
                continue;
            };
            let known = memory.kinds.entry(row.metric).or_insert(kind);
            *known = known.with(kind).unwrap_or(*known);
        }

        // A row at a time, as there's one for every series there is.
        let mut latest = client
            .query(
                "SELECT host_id, metric, series, time, number, previous_time, previous_number, unit
                 FROM latest FINAL",
            )
            .fetch::<KnownLatest>()
            .context("loading the latest readings")?;
        while let Some(row) = latest.next().await.context("loading the latest readings")? {
            let print = fingerprint(&row.host_id, &row.metric, &row.series);
            if let Some(unit) = row.unit.as_deref().and_then(Unit::parse) {
                memory.units.insert(print, unit);
            }
            let latest = Latest {
                time: row.time,
                number: row.number,
                previous: row.previous_time.zip(row.previous_number),
            };
            let known = memory.latest.entry(row.host_id).or_default();
            known.insert(print, latest);
        }

        // `argMax` skips nothing-values, and text that stopped is one, so they go
        // in a tuple to count as the newest value.
        let texts: Vec<CurrentText> = client
            .query(
                "SELECT host_id, metric, series, assumeNotNull(newest) AS value FROM (
                     SELECT host_id, metric, series, argMax(tuple(value), time).1 AS newest
                     FROM texts GROUP BY host_id, metric, series
                 ) WHERE newest IS NOT NULL",
            )
            .fetch_all()
            .await
            .context("loading text")?;
        for row in texts {
            let print = fingerprint(&row.host_id, &row.metric, &row.series);
            memory.texts.insert(print, row.value);
        }
        Ok(memory)
    }

    /// Whether a metric can hold a value of this kind, which it can if it's the
    /// kind the metric already is, or the first it's had.
    fn allows(&mut self, metric: &str, kind: Kind, rows: &mut Rows) -> bool {
        let stored = self.kinds.get(metric).copied();
        let now = match stored {
            Some(stored) => stored.with(kind),
            None => Some(kind),
        };
        let Some(now) = now else {
            if let Some(stored) = stored
                && self.mismatched.insert(metric.to_string())
            {
                warn!(
                    metric,
                    stored = stored.as_str(),
                    sent = kind.as_str(),
                    "a value isn't the kind its metric was first stored as, ignoring it"
                );
            }
            return false;
        };
        if stored != Some(now) {
            self.kinds.insert(metric.to_string(), now);
            rows.undo.push(Undo::Kind {
                metric: metric.to_string(),
                previous: stored,
            });
            rows.kinds.push(KindRow {
                metric: metric.to_string(),
                kind: now.as_str().to_string(),
            });
        }
        true
    }

    /// For a host whose rows have been deleted.
    pub(super) fn forget(&mut self, host: &str) {
        for print in self.latest.remove(host).unwrap_or_default().into_keys() {
            self.texts.remove(&print);
        }
        self.over_limit.remove(host);
    }

    /// Turns a host's entries into rows. Each entry has a time of its own, and one
    /// no store can keep is refused outright, as a sample's is.
    pub(super) fn add(
        &mut self,
        host: &str,
        entries: &[Entry],
        rows: &mut Rows,
        catalog: &Catalog,
    ) -> Result<()> {
        for entry in entries {
            let time = entry.time;
            anyhow::ensure!(can_store(time), "an entry's time is out of range");
            let Some(kept) = kept(entry) else {
                continue;
            };
            if let Kept::Value(kind, _) = kept
                && !kind.fits(described_kind(catalog, &entry.metric))
            {
                if self.misdescribed.insert(entry.metric.clone()) {
                    warn!(
                        metric = entry.metric,
                        sent = kind.as_str(),
                        "a value isn't the kind its metric is described as, ignoring it"
                    );
                }
                continue;
            }
            let value = match kept {
                Kept::Value(kind, value) => {
                    if !self.allows(&entry.metric, kind, rows) {
                        continue;
                    }
                    Some(value)
                }
                Kept::Nothing => None,
            };

            let print = fingerprint(host, &entry.metric, &entry.series);
            if !self.latest.contains_key(host) {
                self.latest.insert(host.to_string(), HashMap::new());
            }
            let Some(known) = self.latest.get_mut(host) else {
                continue;
            };
            let series = known.len();
            let number = value.and_then(|value| value.number());
            let (arrival, latest, previous) = match known.entry(print) {
                Slot::Occupied(slot) => {
                    let latest = slot.into_mut();
                    let previous = *latest;
                    (latest.take(time, number), *latest, Some(previous))
                }
                // False once a host has as many series as it's allowed.
                Slot::Vacant(_) if series >= MAX_SERIES_PER_HOST => {
                    if self.over_limit.insert(host.to_string()) {
                        warn!(
                            host,
                            "a host reached the limit on series, ignoring new ones"
                        );
                    }
                    continue;
                }
                Slot::Vacant(slot) => {
                    let latest = *slot.insert(Latest::first(time, number));
                    (Arrival::Newest, latest, None)
                }
            };
            if matches!(arrival, Arrival::Newest | Arrival::Before) {
                rows.undo.push(Undo::Latest {
                    host: host.to_string(),
                    print,
                    previous,
                });
            }
            // A late reading leaves what the latest's number is in as it was.
            let unit = match arrival {
                Arrival::Newest => {
                    match entry.unit {
                        Some(unit) => self.units.insert(print, unit),
                        None => self.units.remove(&print),
                    };
                    entry.unit
                }
                _ => self.units.get(&print).copied(),
            };
            let row = |number, flag, text| LatestRow {
                host_id: host.to_string(),
                metric: entry.metric.clone(),
                series: entry.series.clone(),
                time: latest.time,
                number,
                flag,
                text,
                previous_time: latest.previous.map(|(time, _)| time),
                previous_number: latest.previous.map(|(_, number)| number),
                unit: unit.map(|unit| unit.as_str().to_string()),
            };
            match arrival {
                Arrival::Repeat => continue,
                Arrival::Late => {}
                Arrival::Newest => {
                    let flag = match value {
                        Some(Value::Flag(flag)) => Some(flag),
                        _ => None,
                    };
                    let text = match value {
                        Some(Value::Text(text)) => Some(text.to_string()),
                        _ => None,
                    };
                    rows.latest.insert(print, row(number, flag, text));
                }
                // Only a number is ever the one before, so its series has no flag
                // or text.
                Arrival::Before => {
                    rows.latest.insert(print, row(latest.number, None, None));
                }
            }

            match value {
                Some(Value::Number(value)) => rows.numbers.push(NumberRow {
                    metric: entry.metric.clone(),
                    host_id: host.to_string(),
                    series: entry.series.clone(),
                    time,
                    value,
                }),
                Some(Value::Flag(value)) => rows.flags.push(FlagRow {
                    metric: entry.metric.clone(),
                    host_id: host.to_string(),
                    series: entry.series.clone(),
                    time,
                    value,
                }),
                Some(Value::Text(text)) => {
                    if self.texts.get(&print).is_none_or(|known| known != text) {
                        let previous = self.texts.insert(print, text.to_string());
                        rows.undo.push(Undo::Text { print, previous });
                        rows.texts.push(TextRow {
                            metric: entry.metric.clone(),
                            host_id: host.to_string(),
                            series: entry.series.clone(),
                            time,
                            value: Some(text.to_string()),
                        });
                    }
                }
                // Text its run no longer has anything to say for has stopped, so
                // the same text again is news.
                None => {
                    if arrival == Arrival::Newest
                        && let Some(previous) = self.texts.remove(&print)
                    {
                        rows.undo.push(Undo::Text {
                            print,
                            previous: Some(previous),
                        });
                        rows.texts.push(TextRow {
                            metric: entry.metric.clone(),
                            host_id: host.to_string(),
                            series: entry.series.clone(),
                            time,
                            value: None,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Forgets what a batch taught it, latest first, so that things end up as
    /// they started.
    pub(super) fn take_back(&mut self, rows: Rows) {
        for step in rows.undo.into_iter().rev() {
            match step {
                Undo::Kind { metric, previous } => match previous {
                    Some(kind) => {
                        self.kinds.insert(metric, kind);
                    }
                    None => {
                        self.kinds.remove(&metric);
                    }
                },
                Undo::Latest {
                    host,
                    print,
                    previous,
                } => {
                    let Some(known) = self.latest.get_mut(&host) else {
                        continue;
                    };
                    match previous {
                        Some(latest) => {
                            known.insert(print, latest);
                        }
                        None => {
                            known.remove(&print);
                        }
                    }
                }
                Undo::Text { print, previous } => match previous {
                    Some(text) => {
                        self.texts.insert(print, text);
                    }
                    None => {
                        self.texts.remove(&print);
                    }
                },
            }
        }
    }
}

impl ClickHouseStore {
    /// The latest readings go last, so that one is never of a value that wasn't
    /// stored.
    pub(super) async fn write_entries(&self, rows: &Rows) -> Result<()> {
        self.insert("metrics", &rows.kinds).await?;
        self.insert("texts", &rows.texts).await?;
        self.insert("numbers", &rows.numbers).await?;
        self.insert("flags", &rows.flags).await?;
        if rows.latest.is_empty() {
            return Ok(());
        }
        let mut insert = self.client.insert::<LatestRow>("latest").await?;
        for row in rows.latest.values() {
            insert.write(row).await?;
        }
        insert.end().await?;
        Ok(())
    }
}

#[cfg(all(test, feature = "clickhouse-tests"))]
mod tests {
    use super::super::tests::{new_database, opened, with_retention};
    use super::super::wait;
    use super::{ClickHouseStore, Latest, MAX_SERIES_PER_HOST, Row};
    use crate::store::rollups::Retention;

    type TestStore = ClickHouseStore;

    include!("../contract_tests.rs");
    include!("../read_contract_tests.rs");
    include!("../rollup_contract_tests.rs");
    include!("../current_contract_tests.rs");
    include!("../upkeep_contract_tests.rs");
    include!("../worked_out_contract_tests.rs");

    fn in_memory() -> TestStore {
        opened(&new_database())
    }

    /// A writer starting on the same database, with nothing in memory but what
    /// it loads.
    fn restarted(store: TestStore) -> TestStore {
        let database: String =
            wait(store.client.query("SELECT currentDatabase()").fetch_one()).unwrap();
        drop(store);
        opened(&database)
    }

    fn at_its_limit(store: &mut TestStore, host: &str) {
        let full = (0..MAX_SERIES_PER_HOST as u64)
            .map(|print| (print, Latest::first(ms(0), None)))
            .collect();
        store.memory.entries.latest.insert(host.to_string(), full);
    }

    fn count(store: &TestStore, sql: &str) -> u64 {
        wait(store.client.query(sql).fetch_one()).unwrap()
    }

    /// How many rows of a host's each table has, by the table's name. Every row
    /// names its host, so none can belong to no host at all.
    fn rows_of(store: &TestStore, host: &str) -> Vec<(String, u64)> {
        let tables = [
            "numbers",
            "flags",
            "texts",
            "latest",
            "rollups_five_minute",
            "rollups_hour",
            "flag_rollups_five_minute",
            "flag_rollups_hour",
        ];
        let rows = |table: &str| -> u64 {
            let sql = format!("SELECT count() FROM {table} WHERE host_id = ?");
            wait(store.client.query(&sql).bind(host).fetch_one()).unwrap()
        };
        tables
            .iter()
            .map(|table| (table.to_string(), rows(table)))
            .collect()
    }

    #[derive(Row, serde::Deserialize)]
    struct NumberRead {
        host_id: String,
        metric: String,
        series: Vec<String>,
        time_ms: i64,
        value: f64,
    }

    #[derive(Row, serde::Deserialize)]
    struct FlagRead {
        host_id: String,
        metric: String,
        series: Vec<String>,
        time_ms: i64,
        value: bool,
    }

    #[derive(Row, serde::Deserialize)]
    struct TextRead {
        host_id: String,
        metric: String,
        series: Vec<String>,
        time_ms: i64,
        value: Option<String>,
    }

    #[derive(Row, serde::Deserialize)]
    struct LatestRead {
        host_id: String,
        metric: String,
        series: Vec<String>,
        time_ms: i64,
        number: Option<f64>,
        flag: Option<bool>,
        text: Option<String>,
        previous_ms: Option<i64>,
        previous_number: Option<f64>,
    }

    /// Every reading in a table, counting one sent twice once, as reads do before
    /// ClickHouse has merged them.
    fn readings(table: &str) -> String {
        format!(
            "SELECT host_id, metric, series, toUnixTimestamp64Milli(time) AS time_ms, value
             FROM {table} FINAL"
        )
    }

    fn stored_entries(store: &TestStore) -> HeldEntries {
        let client = &store.client;
        let stored: Vec<(String, String)> = wait(
            client
                .query("SELECT metric, kind FROM metrics FINAL")
                .fetch_all(),
        )
        .unwrap();
        // A number that's had a fraction has a row for each, and is a float.
        let is_float = |metric: &String| stored.contains(&(metric.clone(), "float".to_string()));
        let kinds = stored
            .iter()
            .filter(|(metric, kind)| kind != "int" || !is_float(metric))
            .cloned()
            .collect();

        let numbers: Vec<NumberRead> =
            wait(client.query(&readings("numbers")).fetch_all()).unwrap();
        let flags: Vec<FlagRead> = wait(client.query(&readings("flags")).fetch_all()).unwrap();
        let texts: Vec<TextRead> = wait(client.query(&readings("texts")).fetch_all()).unwrap();
        let latest: Vec<LatestRead> = wait(
            client
                .query(
                    "SELECT host_id, metric, series, toUnixTimestamp64Milli(time) AS time_ms,
                            number, flag, text,
                            toUnixTimestamp64Milli(previous_time) AS previous_ms, previous_number
                     FROM latest FINAL",
                )
                .fetch_all(),
        )
        .unwrap();
        let latest = latest.into_iter().map(|row| {
            let value = match (row.number, row.flag, row.text) {
                (Some(number), None, None) => HeldValue::Number(number),
                (None, Some(flag), None) => HeldValue::Flag(flag),
                (None, None, Some(text)) => HeldValue::Text(text),
                (None, None, None) => HeldValue::Nothing,
                other => panic!("a reading with more than one value: {other:?}"),
            };
            HeldLatest {
                host: row.host_id,
                metric: row.metric,
                series: row.series,
                time_ms: row.time_ms,
                value,
                previous: row.previous_ms.zip(row.previous_number),
            }
        });
        HeldEntries {
            kinds,
            numbers: numbers
                .into_iter()
                .map(|row| (row.host_id, row.metric, row.series, row.time_ms, row.value))
                .collect(),
            flags: flags
                .into_iter()
                .map(|row| (row.host_id, row.metric, row.series, row.time_ms, row.value))
                .collect(),
            texts: texts
                .into_iter()
                .map(|row| (row.host_id, row.metric, row.series, row.time_ms, row.value))
                .collect(),
            latest: latest.collect(),
        }
    }

    /// ClickHouse has no transactions, so what a failed write remembered is taken
    /// back by hand.
    #[test]
    fn a_write_that_fails_leaves_everything_to_go_again() {
        let earlier = || {
            vec![
                entry("network.received_bytes", &["eth0"], 1000, number("50")),
                entry("service.state", &["nginx"], 1000, text("active")),
                entry("check.error", &["site"], 1000, text("refused")),
            ]
        };
        let batch = || {
            let later = vec![
                entry("network.received_bytes", &["eth0"], 5000, number("100.5")),
                entry("network.received_bytes", &["eth0"], 500, number("20")),
                entry("service.state", &["nginx"], 5000, text("failed")),
                entry("check.error", &["site"], 5000, Reading::Nothing),
                entry("check.up", &["site"], 5000, flag(true)),
            ];
            [said("a", 5000, later), said("b", 5000, earlier())]
        };
        let mut store = in_memory();
        let good = store.client.clone();
        say(&mut store, "a", earlier());
        let before = held(&store);

        store.client = good.clone().with_url("http://127.0.0.1:0");
        assert!(store.write(&batch()).is_err());
        store.client = good;
        assert_eq!(held(&store), before);
        store.write(&batch()).unwrap();

        // The same as a store that never saw the write fail.
        let mut expected = in_memory();
        say(&mut expected, "a", earlier());
        expected.write(&batch()).unwrap();
        let stored = held(&store);
        assert_eq!(stored, held(&expected));
        assert_eq!(stored.texts.len(), 6);
    }

    /// A series' latest reading is written again each time it changes, and
    /// ClickHouse keeps the newest of them when it merges.
    #[test]
    fn a_series_has_one_latest_reading_once_merged() {
        let mut store = in_memory();
        let reading = |time_ms, total| {
            vec![entry(
                "network.received_bytes",
                &["eth0"],
                time_ms,
                number(total),
            )]
        };
        for (time_ms, total) in [(1000, "100"), (9000, "900"), (5000, "500"), (3000, "300")] {
            say(&mut store, "a", reading(time_ms, total));
        }
        let before = held(&store);

        let merge = "OPTIMIZE TABLE latest FINAL";
        wait(store.client.query(merge).execute()).unwrap();

        assert_eq!(count(&store, "SELECT count() FROM latest"), 1);
        assert_eq!(held(&store), before);
        assert_eq!(
            before.latest,
            [latest_of(
                "a",
                "network.received_bytes",
                &["eth0"],
                9000,
                HeldValue::Number(900.0),
                Some((5000, 500.0))
            )]
        );
    }

    /// The writer only knows the latest readings of a series after a restart, so
    /// an older one sent again is written again, and merged away.
    #[test]
    fn an_entry_sent_again_after_a_restart_is_stored_once_after_merging() {
        let mut store = in_memory();
        let reading = |time_ms| vec![entry("check.up", &["site"], time_ms, flag(true))];
        for time_ms in [1000, 2000, 3000] {
            say(&mut store, "a", reading(time_ms));
        }

        let mut store = restarted(store);
        say(&mut store, "a", reading(1000));
        assert_eq!(held(&store).flags.len(), 3);
        let merge = "OPTIMIZE TABLE flags FINAL";
        wait(store.client.query(merge).execute()).unwrap();

        assert_eq!(count(&store, "SELECT count() FROM flags"), 3);
    }

    /// Before it's merged, an entry written twice still counts once in what's
    /// charted.
    #[test]
    fn an_entry_written_twice_counts_once_before_merging() {
        let mut store = in_memory();
        let stop = "SYSTEM STOP MERGES numbers";
        wait(store.client.query(stop).execute()).unwrap();
        let usage = |time_ms, value| vec![entry("cpu.usage", &[], time_ms, number(value))];
        for (time_ms, value) in [(1000, "5"), (2000, "7"), (3000, "9")] {
            say(&mut store, "a", usage(time_ms, value));
        }
        // Only the newest two are known after a restart, so an older one is written
        // again.
        let mut store = restarted(store);
        say(&mut store, "a", usage(1000, "5"));
        assert_eq!(count(&store, "SELECT count() FROM numbers"), 4);

        // 5, 7 and 9, not 5, 5, 7 and 9.
        let result = chart(&store, "a", &cpu());
        assert_eq!(averages(&result.series[0]), [7.0], "{result:?}");
    }

    #[test]
    fn a_time_too_far_away_for_clickhouse_is_refused() {
        let mut store = in_memory();
        let after_the_last = crate::store::latest_sample() + chrono::TimeDelta::milliseconds(1);
        for time in [after_the_last, chrono::DateTime::<chrono::Utc>::MAX_UTC] {
            let sent = NewSample {
                time,
                ..said("a", 1000, Vec::new())
            };
            assert!(store.write(&[sent]).is_err(), "{time}");
            let read = vec![entry_at("cpu.usage", &[], time, number("1"))];
            assert!(store.write(&[said("a", 1000, read)]).is_err(), "{time}");
        }
        assert_eq!(held(&store), HeldEntries::default());
    }

    #[test]
    fn stats_report_the_engine_and_every_row() {
        let mut store = in_memory();
        say(
            &mut store,
            "a",
            vec![
                entry("cpu.usage", &[], 1000, number("1")),
                entry("cpu.usage", &[], 5000, number("2")),
                entry("check.up", &["site"], 5000, flag(true)),
            ],
        );

        let stats = store.reader().unwrap().stats(ms(4000)).unwrap();

        assert_eq!(stats.engine, "ClickHouse");
        assert_eq!(stats.total_rows, Some(3));
    }
}

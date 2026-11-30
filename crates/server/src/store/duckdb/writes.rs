//! Writing entries to DuckDB: each reading in a table of its own kind, and the
//! latest of every series in one row.

use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use duckdb::types::{ToSqlOutput, ValueRef};
use duckdb::{Connection, Transaction, appender_params_from_iter, params};
use maxnines_protocol::descriptions::Unit;
use maxnines_protocol::entries::Entry;
use tracing::warn;

use super::super::can_store;
use super::super::entries::{Arrival, Kept, Kind, Latest, Value, described_kind, kept};
use super::super::shared::MAX_SERIES_PER_HOST;
use super::timestamp;
use crate::catalog::Catalog;
use crate::times::Timestamp;

/// Where a batch's changes to the latest readings wait to be made in one go. It's
/// the connection's own, as nothing else has a use for it.
const CREATE_CHANGES_TABLE: &str = "
    CREATE TEMPORARY TABLE IF NOT EXISTS latest_changes (
        series_id       BIGINT    NOT NULL,
        time            TIMESTAMP NOT NULL,
        number          DOUBLE,
        flag            BOOLEAN,
        text            VARCHAR,
        previous_time   TIMESTAMP,
        previous_number DOUBLE,
        unit            VARCHAR
    );
";

/// Makes what the writer's connection needs that isn't part of the database.
pub(super) fn prepare(connection: &Connection) -> Result<()> {
    connection.execute_batch(CREATE_CHANGES_TABLE)?;
    Ok(())
}

/// Everything needed to turn an entry into rows without asking the database, as
/// the writer is the only thing that adds to these tables.
#[derive(Default)]
pub(super) struct Memory {
    /// Each metric's number, and its kind once it's had a value.
    metrics: HashMap<String, (i32, Option<Kind>)>,
    /// Each series' number, by its host and metric and then its values in order.
    series: HashMap<(i32, i32), HashMap<Vec<String>, i64>>,
    pub(super) series_per_host: HashMap<i32, usize>,
    next_series: i64,
    latest: HashMap<i64, Latest>,
    /// Text that's current, so that only a change is written.
    texts: HashMap<i64, String>,
    /// What each series' latest number is in, where only what read it could say,
    /// for a late reading to leave as it is.
    units: HashMap<i64, Unit>,
    /// Hosts and metrics already warned about, so a noisy one doesn't fill the log.
    over_limit: HashSet<i32>,
    mismatched: HashSet<i32>,
    misdescribed: HashSet<String>,
}

/// The latest reading of a series, as its row holds it.
struct LatestRow {
    /// Whether the series is new with this batch, so its row is too.
    new: bool,
    time: Timestamp,
    number: Option<f64>,
    flag: Option<bool>,
    text: Option<String>,
    previous: Option<(Timestamp, f64)>,
    /// What its number is in, where only what read it could say.
    unit: Option<Unit>,
}

/// What a batch's entries add, gathered first so it can be written in one go.
#[derive(Default)]
pub(super) struct Rows {
    metrics: Vec<(i32, String, Option<Kind>)>,
    /// Metrics whose kind changed, or that have one now.
    kinds: Vec<(i32, Kind)>,
    series: Vec<(i64, i32, i32)>,
    values: Vec<(i64, i32, String)>,
    numbers: Vec<(Timestamp, i32, i64, f64)>,
    flags: Vec<(Timestamp, i32, i64, bool)>,
    texts: Vec<(Timestamp, i64, Option<String>)>,
    /// One for each series whose latest reading changed, however often it did.
    latest: HashMap<i64, LatestRow>,
}

impl Rows {
    /// When each number and yes or no in a batch was read.
    pub(super) fn times(&self) -> impl Iterator<Item = Timestamp> + '_ {
        let numbers = self.numbers.iter().map(|(time, ..)| *time);
        numbers.chain(self.flags.iter().map(|(time, ..)| *time))
    }
}

impl Memory {
    pub(super) fn load(connection: &Connection) -> Result<Self> {
        let mut memory = Self::default();
        let mut statement = connection.prepare("SELECT id, name, kind FROM metrics")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i32>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (id, name, kind) = row?;
            let kind = kind.as_deref().and_then(Kind::parse);
            memory.metrics.insert(name, (id, kind));
        }

        let mut values: HashMap<i64, Vec<String>> = HashMap::new();
        let mut statement = connection
            .prepare("SELECT series_id, value FROM series_values ORDER BY series_id, position")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, value) = row?;
            values.entry(id).or_default().push(value);
        }

        let mut statement = connection.prepare("SELECT id, metric_id, host_number FROM series")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i32>(1)?,
                row.get::<_, i32>(2)?,
            ))
        })?;
        for row in rows {
            let (id, metric, host) = row?;
            let known = memory.series.entry((host, metric)).or_default();
            known.insert(values.remove(&id).unwrap_or_default(), id);
            *memory.series_per_host.entry(host).or_default() += 1;
            memory.next_series = memory.next_series.max(id + 1);
        }

        let mut statement = connection.prepare(
            "SELECT series_id, time, number, previous_time, previous_number, unit FROM latest",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Timestamp>(1)?,
                row.get::<_, Option<f64>>(2)?,
                row.get::<_, Option<Timestamp>>(3)?,
                row.get::<_, Option<f64>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (id, time, number, previous_time, previous_number, unit) = row?;
            if let Some(unit) = unit.as_deref().and_then(Unit::parse) {
                memory.units.insert(id, unit);
            }
            let latest = Latest {
                time,
                number,
                previous: previous_time.zip(previous_number),
            };
            memory.latest.insert(id, latest);
        }

        let mut statement = connection.prepare(
            "SELECT series_id, arg_max_null(value, time) FROM texts GROUP BY series_id
             HAVING arg_max_null(value, time) IS NOT NULL",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, text) = row?;
            memory.texts.insert(id, text);
        }
        Ok(memory)
    }

    /// A metric's number, for a value of this kind or for a run with nothing to
    /// say, which has none. `None` for a value its metric can't hold.
    fn metric(&mut self, name: &str, kind: Option<Kind>, rows: &mut Rows) -> Option<i32> {
        let Some((id, known)) = self.metrics.get_mut(name) else {
            let id = i32::try_from(self.metrics.len()).unwrap_or(i32::MAX) + 1;
            self.metrics.insert(name.to_string(), (id, kind));
            rows.metrics.push((id, name.to_string(), kind));
            return Some(id);
        };
        let id = *id;
        let (Some(kind), Some(stored)) = (kind, *known) else {
            if let Some(kind) = kind {
                *known = Some(kind);
                rows.kinds.push((id, kind));
            }
            return Some(id);
        };
        let Some(now) = stored.with(kind) else {
            if self.mismatched.insert(id) {
                warn!(
                    metric = name,
                    stored = stored.as_str(),
                    sent = kind.as_str(),
                    "a value isn't the kind its metric was first stored as, ignoring it"
                );
            }
            return None;
        };
        if now != stored {
            *known = Some(now);
            rows.kinds.push((id, now));
        }
        Some(id)
    }

    /// A series' number and whether it's new, or `None` once a host has as many
    /// series as it's allowed.
    fn series(
        &mut self,
        metric: i32,
        host: i32,
        values: &[String],
        rows: &mut Rows,
    ) -> Option<(i64, bool)> {
        let known = self.series.entry((host, metric)).or_default();
        if let Some(id) = known.get(values) {
            return Some((*id, false));
        }
        let count = self.series_per_host.entry(host).or_default();
        if *count >= MAX_SERIES_PER_HOST {
            if self.over_limit.insert(host) {
                warn!(
                    host,
                    "a host reached the limit on series, ignoring new ones"
                );
            }
            return None;
        }
        *count += 1;
        let id = self.next_series.max(1);
        self.next_series = id + 1;
        known.insert(values.to_vec(), id);
        rows.series.push((id, metric, host));
        for (position, value) in values.iter().enumerate() {
            let position = i32::try_from(position).unwrap_or(i32::MAX);
            rows.values.push((id, position, value.clone()));
        }
        Some((id, true))
    }

    /// Turns a host's entries into rows. Each has a time of its own, and one no
    /// store can keep is refused outright, as a sample's is.
    pub(super) fn add(
        &mut self,
        host: i32,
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
                Kept::Value(_, value) => Some(value),
                Kept::Nothing => None,
            };
            let kind = match kept {
                Kept::Value(kind, _) => Some(kind),
                Kept::Nothing => None,
            };
            let Some(metric) = self.metric(&entry.metric, kind, rows) else {
                continue;
            };
            let Some((series, new)) = self.series(metric, host, &entry.series, rows) else {
                continue;
            };

            let number = value.and_then(|value| value.number());
            let (arrival, latest) = match self.latest.entry(series) {
                Slot::Occupied(slot) => {
                    let latest = slot.into_mut();
                    (latest.take(time, number), *latest)
                }
                Slot::Vacant(slot) => (Arrival::Newest, *slot.insert(Latest::first(time, number))),
            };
            let row = match arrival {
                Arrival::Repeat => continue,
                Arrival::Late => None,
                Arrival::Newest => Some(LatestRow {
                    new,
                    time,
                    number,
                    unit: {
                        match entry.unit {
                            Some(unit) => self.units.insert(series, unit),
                            None => self.units.remove(&series),
                        };
                        entry.unit
                    },
                    flag: match value {
                        Some(Value::Flag(flag)) => Some(flag),
                        _ => None,
                    },
                    text: match value {
                        Some(Value::Text(text)) => Some(text.to_string()),
                        _ => None,
                    },
                    previous: latest.previous,
                }),
                // Only a number is ever the one before, so its series has no flag
                // or text.
                Arrival::Before => Some(LatestRow {
                    new,
                    time: latest.time,
                    number: latest.number,
                    unit: self.units.get(&series).copied(),
                    flag: None,
                    text: None,
                    previous: latest.previous,
                }),
            };
            if let Some(mut row) = row {
                match rows.latest.entry(series) {
                    Slot::Occupied(mut slot) => {
                        row.new = slot.get().new;
                        slot.insert(row);
                    }
                    Slot::Vacant(slot) => {
                        slot.insert(row);
                    }
                }
            }

            match value {
                Some(Value::Number(number)) => rows.numbers.push((time, metric, series, number)),
                Some(Value::Flag(flag)) => rows.flags.push((time, metric, series, flag)),
                Some(Value::Text(text)) => {
                    if self.texts.get(&series).is_none_or(|known| known != text) {
                        self.texts.insert(series, text.to_string());
                        rows.texts.push((time, series, Some(text.to_string())));
                    }
                }
                // Text its run no longer has anything to say for has stopped, so
                // the same text again is news.
                None => {
                    if arrival == Arrival::Newest && self.texts.remove(&series).is_some() {
                        rows.texts.push((time, series, None));
                    }
                }
            }
        }
        Ok(())
    }
}

fn double(number: Option<f64>) -> ToSqlOutput<'static> {
    ToSqlOutput::Borrowed(number.map_or(ValueRef::Null, ValueRef::Double))
}

fn moment(time: Option<Timestamp>) -> ToSqlOutput<'static> {
    time.map_or(ToSqlOutput::Borrowed(ValueRef::Null), timestamp)
}

/// Each appender is flushed by hand, because dropping one hides any failure.
pub(super) fn write_rows(transaction: &Transaction<'_>, rows: &Rows) -> Result<()> {
    if !rows.metrics.is_empty() {
        let mut appender = transaction.appender("metrics")?;
        for (id, name, kind) in &rows.metrics {
            appender.append_row(params![id, name, kind.map(Kind::as_str)])?;
        }
        appender.flush()?;
    }
    for (metric, kind) in &rows.kinds {
        transaction.execute(
            "UPDATE metrics SET kind = ? WHERE id = ?",
            params![kind.as_str(), metric],
        )?;
    }
    if !rows.series.is_empty() {
        let mut appender = transaction.appender("series")?;
        for (id, metric, host) in &rows.series {
            appender.append_row(params![id, metric, host])?;
        }
        appender.flush()?;
    }
    if !rows.values.is_empty() {
        let mut appender = transaction.appender("series_values")?;
        for (series, position, value) in &rows.values {
            appender.append_row(params![series, position, value])?;
        }
        appender.flush()?;
    }
    if !rows.numbers.is_empty() {
        let mut appender = transaction.appender("numbers_recent")?;
        for (time, metric, series, value) in &rows.numbers {
            let row = [
                timestamp(*time),
                ToSqlOutput::Borrowed(ValueRef::Int(*metric)),
                ToSqlOutput::Borrowed(ValueRef::BigInt(*series)),
                ToSqlOutput::Borrowed(ValueRef::Double(*value)),
            ];
            appender.append_row(appender_params_from_iter(row))?;
        }
        appender.flush()?;
    }
    if !rows.flags.is_empty() {
        let mut appender = transaction.appender("flags_recent")?;
        for (time, metric, series, value) in &rows.flags {
            let row = [
                timestamp(*time),
                ToSqlOutput::Borrowed(ValueRef::Int(*metric)),
                ToSqlOutput::Borrowed(ValueRef::BigInt(*series)),
                ToSqlOutput::Borrowed(ValueRef::Boolean(*value)),
            ];
            appender.append_row(appender_params_from_iter(row))?;
        }
        appender.flush()?;
    }
    if !rows.texts.is_empty() {
        let mut appender = transaction.appender("texts")?;
        for (time, series, text) in &rows.texts {
            let value = text
                .as_deref()
                .map_or(ValueRef::Null, |text| ValueRef::Text(text.as_bytes()));
            let row = [
                timestamp(*time),
                ToSqlOutput::Borrowed(ValueRef::BigInt(*series)),
                ToSqlOutput::Borrowed(value),
            ];
            appender.append_row(appender_params_from_iter(row))?;
        }
        appender.flush()?;
    }
    write_latest(transaction, rows)
}

/// A new series' row is added, and the rest are changed together from a table of
/// what they are now, as changing them a row at a time is far slower.
fn write_latest(transaction: &Transaction<'_>, rows: &Rows) -> Result<()> {
    for (new, table) in [(true, "latest"), (false, "latest_changes")] {
        let mut wanted = rows.latest.iter().filter(|(_, row)| row.new == new);
        if wanted.clone().next().is_none() {
            continue;
        }
        let mut appender = transaction.appender(table)?;
        for (series, latest) in &mut wanted {
            let text = latest
                .text
                .as_deref()
                .map_or(ValueRef::Null, |text| ValueRef::Text(text.as_bytes()));
            let flag = latest.flag.map_or(ValueRef::Null, ValueRef::Boolean);
            let row = [
                ToSqlOutput::Borrowed(ValueRef::BigInt(*series)),
                timestamp(latest.time),
                double(latest.number),
                ToSqlOutput::Borrowed(flag),
                ToSqlOutput::Borrowed(text),
                moment(latest.previous.map(|(time, _)| time)),
                double(latest.previous.map(|(_, number)| number)),
                ToSqlOutput::Borrowed(latest.unit.map_or(ValueRef::Null, |unit| {
                    ValueRef::Text(unit.as_str().as_bytes())
                })),
            ];
            appender.append_row(appender_params_from_iter(row))?;
        }
        appender.flush()?;
        drop(appender);
        if !new {
            transaction.execute_batch(
                "UPDATE latest
                 SET time = changed.time, number = changed.number, flag = changed.flag,
                     text = changed.text, previous_time = changed.previous_time,
                     previous_number = changed.previous_number, unit = changed.unit
                 FROM latest_changes changed
                 WHERE latest.series_id = changed.series_id;
                 DELETE FROM latest_changes;",
            )?;
        }
    }
    Ok(())
}

/// Deletes every entry of a host, by its number, which is free to be given to
/// another host afterwards.
pub(super) fn delete_host(transaction: &Transaction<'_>, host: i32) -> Result<()> {
    let tables = [
        "numbers_recent",
        "numbers",
        "flags_recent",
        "flags",
        "texts",
        "latest",
        "rollups_five_minute",
        "rollups_hour",
        "flag_rollups_five_minute",
        "flag_rollups_hour",
        "series_values",
    ];
    for table in tables {
        transaction.execute(
            &format!(
                "DELETE FROM {table} WHERE series_id IN
                     (SELECT id FROM series WHERE host_number = ?)"
            ),
            params![host],
        )?;
    }
    transaction.execute("DELETE FROM series WHERE host_number = ?", params![host])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use duckdb::Connection;

    use super::super::DuckDbStore;
    use super::MAX_SERIES_PER_HOST;
    use crate::store::rollups::Retention;

    type TestStore = DuckDbStore;

    include!("../contract_tests.rs");
    include!("../read_contract_tests.rs");
    include!("../rollup_contract_tests.rs");
    include!("../current_contract_tests.rs");
    include!("../upkeep_contract_tests.rs");
    include!("../worked_out_contract_tests.rs");

    fn in_memory() -> TestStore {
        with_retention(Retention::KEEP_EVERYTHING)
    }

    fn with_retention(retention: Retention) -> TestStore {
        let connection = Connection::open_in_memory().unwrap();
        DuckDbStore::with_connection(connection, retention).unwrap()
    }

    /// A writer starting on the same database, with nothing in memory but what
    /// it loads.
    fn restarted(store: TestStore) -> TestStore {
        let connection = store.connection.try_clone().unwrap();
        drop(store);
        DuckDbStore::with_connection(connection, Retention::KEEP_EVERYTHING).unwrap()
    }

    fn at_its_limit(store: &mut TestStore, host: &str) {
        say(store, host, vec![entry("host.up", &[], 1, flag(true))]);
        let names = store.names.as_mut().unwrap();
        let number = names.hosts[host];
        let series = &mut names.entries.series_per_host;
        series.insert(number, MAX_SERIES_PER_HOST);
    }

    /// Every row of a query.
    fn rows<T>(
        store: &TestStore,
        sql: &str,
        read: impl Fn(&duckdb::Row<'_>) -> duckdb::Result<T>,
    ) -> Vec<T> {
        let mut statement = store.connection.prepare(sql).unwrap();
        let rows = statement.query_map([], |row| read(row)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn count(store: &TestStore, sql: &str) -> i64 {
        let connection = &store.connection;
        connection.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    /// Every table that holds rows of a series.
    const OF_SERIES: [&str; 11] = [
        "series_values",
        "numbers_recent",
        "numbers",
        "flags_recent",
        "flags",
        "texts",
        "latest",
        "rollups_five_minute",
        "rollups_hour",
        "flag_rollups_five_minute",
        "flag_rollups_hour",
    ];

    /// How many rows of a host's each table has, by the table's name. Nothing may
    /// ever be left that belongs to no host at all.
    fn rows_of(store: &TestStore, host: &str) -> Vec<(String, i64)> {
        let of_host = format!(
            "SELECT s.id FROM series s JOIN hosts h ON h.number = s.host_number
             WHERE h.host_id = '{host}'"
        );
        let known = format!("SELECT count(*) FROM hosts WHERE host_id = '{host}'");
        let series = format!("SELECT count(*) FROM ({of_host})");
        let mut found = vec![
            ("hosts".to_string(), count(store, &known)),
            ("series".to_string(), count(store, &series)),
        ];
        for table in OF_SERIES {
            let rows = format!("SELECT count(*) FROM {table} WHERE series_id IN ({of_host})");
            found.push((table.to_string(), count(store, &rows)));
            let adrift = format!(
                "SELECT count(*) FROM {table}
                 WHERE series_id NOT IN (SELECT id FROM series)"
            );
            assert_eq!(count(store, &adrift), 0, "{table}");
        }
        let adrift = "SELECT count(*) FROM series
                      WHERE host_number NOT IN (SELECT number FROM hosts)";
        assert_eq!(count(store, adrift), 0, "series");
        found
    }

    fn stored_entries(store: &TestStore) -> HeldEntries {
        let mut values: std::collections::HashMap<i64, Vec<String>> = Default::default();
        let positions = rows(
            store,
            "SELECT series_id, position, value FROM series_values
             ORDER BY series_id, position",
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, usize>(1)?, row.get(2)?)),
        );
        for (series, position, value) in positions {
            let values = values.entry(series).or_default();
            assert_eq!(position, values.len(), "positions count from 0");
            values.push(value);
        }
        let series: std::collections::HashMap<i64, (String, String)> = rows(
            store,
            "SELECT s.id, h.host_id, m.name FROM series s
             JOIN hosts h ON h.number = s.host_number
             JOIN metrics m ON m.id = s.metric_id",
            |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))),
        )
        .into_iter()
        .collect();
        let named = |id: i64| {
            let (host, metric) = series[&id].clone();
            (host, metric, values.get(&id).cloned().unwrap_or_default())
        };
        let of_series = |id: i64, time_ms: i64| {
            let (host, metric, series) = named(id);
            (host, metric, series, time_ms)
        };

        let mut held = HeldEntries {
            kinds: rows(
                store,
                "SELECT name, kind FROM metrics WHERE kind IS NOT NULL",
                |row| Ok((row.get(0)?, row.get(1)?)),
            ),
            ..HeldEntries::default()
        };
        // Each reading says its metric as well as its series, and they agree.
        for table in ["all_numbers", "all_flags"] {
            let sql = format!(
                "SELECT count(*) FROM {table} r JOIN series s ON s.id = r.series_id
                 WHERE s.metric_id <> r.metric_id"
            );
            assert_eq!(count(store, &sql), 0, "{table}");
        }
        let numbers = rows(
            store,
            "SELECT series_id, epoch_ms(time), value FROM all_numbers",
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, f64>(2)?)),
        );
        for (id, time_ms, value) in numbers {
            let (host, metric, series, time_ms) = of_series(id, time_ms);
            held.numbers.push((host, metric, series, time_ms, value));
        }
        let flags = rows(
            store,
            "SELECT series_id, epoch_ms(time), value FROM all_flags",
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, bool>(2)?)),
        );
        for (id, time_ms, value) in flags {
            let (host, metric, series, time_ms) = of_series(id, time_ms);
            held.flags.push((host, metric, series, time_ms, value));
        }
        let texts = rows(
            store,
            "SELECT series_id, epoch_ms(time), value FROM texts",
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, Option<String>>(2)?)),
        );
        for (id, time_ms, value) in texts {
            let (host, metric, series, time_ms) = of_series(id, time_ms);
            held.texts.push((host, metric, series, time_ms, value));
        }

        let latest = rows(
            store,
            "SELECT series_id, epoch_ms(time), number, flag, text,
                    epoch_ms(previous_time), previous_number
             FROM latest",
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<f64>>(2)?,
                    row.get::<_, Option<bool>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<f64>>(6)?,
                ))
            },
        );
        assert_eq!(latest.len(), series.len(), "one for every series");
        for (id, time_ms, number, flag, text, previous_ms, previous) in latest {
            let (host, metric, series) = named(id);
            let value = match (number, flag, text) {
                (Some(number), None, None) => HeldValue::Number(number),
                (None, Some(flag), None) => HeldValue::Flag(flag),
                (None, None, Some(text)) => HeldValue::Text(text),
                (None, None, None) => HeldValue::Nothing,
                other => panic!("a reading with more than one value: {other:?}"),
            };
            held.latest.push(HeldLatest {
                host,
                metric,
                series,
                time_ms,
                value,
                previous: previous_ms.zip(previous),
            });
        }
        let waiting = count(store, "SELECT count(*) FROM latest_changes");
        assert_eq!(waiting, 0, "every change was made");
        held
    }

    #[test]
    fn a_write_the_database_refuses_forgets_what_it_learned() {
        let mut store = in_memory();
        store
            .connection
            .execute_batch("DROP VIEW all_flags; DROP TABLE flags_recent")
            .unwrap();

        let entries = vec![
            entry("cpu.usage", &[], 1000, number("1.5")),
            entry("check.up", &["site"], 1000, flag(true)),
        ];
        assert!(store.write(&[said("a", 1000, entries)]).is_err());

        let names = store.names.as_ref().unwrap();
        assert!(names.hosts.is_empty());
        assert!(names.entries.metrics.is_empty());
        assert!(names.entries.series.is_empty());
        assert!(names.entries.latest.is_empty());
        assert_eq!(count(&store, "SELECT count(*) FROM all_numbers"), 0);
    }

    /// Finished hours leave the tables new readings land in for the sorted ones, a
    /// piece at a time, in order of series and then time.
    #[test]
    fn finished_hours_of_entries_are_sorted_a_piece_at_a_time() {
        let mut store = in_memory();
        let start = hours_ago(3);
        // Out of order, as they arrive from several hosts.
        for (host, minute) in [("b", 2), ("a", 1), ("b", 0), ("a", 3)] {
            let time = start + MINUTE * minute;
            let entries = vec![
                entry_at("cpu.usage", &[], time, number("1.5")),
                entry_at("check.up", &["site"], time, flag(true)),
            ];
            say(&mut store, host, entries);
        }
        // This hour isn't over, so its readings stay where they landed.
        let this_hour = entry_at("cpu.usage", &[], hours_ago(0), number("1.5"));
        say(&mut store, "a", vec![this_hour]);

        let now = crate::times::now();
        let mut pieces = 0;
        while super::super::upkeep::sort_next(&mut store.connection, now, 2).unwrap() {
            pieces += 1;
        }

        // Two series of numbers and two of yes-or-nos, each a piece.
        assert_eq!(pieces, 4);
        let recent = "SELECT count(*) FROM numbers_recent";
        assert_eq!(count(&store, recent), 1);
        let recent = "SELECT count(*) FROM flags_recent";
        assert_eq!(count(&store, recent), 0);
        for table in ["numbers", "flags"] {
            let sorted = rows(
                &store,
                &format!("SELECT series_id, epoch_ms(time) FROM {table}"),
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            );
            let mut in_order = sorted.clone();
            in_order.sort();
            assert_eq!(sorted, in_order, "{table}");
            assert_eq!(sorted.len(), 4, "{table}");
        }
        assert_eq!(held(&store).numbers.len(), 5);
    }

    #[test]
    fn stats_count_every_number_and_yes_or_no_stored_as_an_entry() {
        let mut store = in_memory();
        say(
            &mut store,
            "a",
            vec![
                entry("cpu.usage", &[], 1000, number("1.5")),
                entry("cpu.usage", &[], 2000, number("2.5")),
                entry("check.up", &["site"], 1000, flag(true)),
                entry("service.state", &["nginx"], 1000, text("active")),
            ],
        );

        let stats = store.reader().unwrap().stats(ms(0)).unwrap();

        assert_eq!(stats.total_rows, Some(3));
    }

    /// A new connection has to make its own table of changes before the first
    /// write changes a row.
    #[test]
    fn entries_survive_reopening_the_file_which_is_made_with_its_folders() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("nested/m.duckdb");
        let entries = |time_ms, total| {
            vec![
                entry("network.received_bytes", &["eth0"], time_ms, number(total)),
                entry("service.state", &["nginx"], time_ms, text("active")),
            ]
        };

        let mut store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        say(&mut store, "a", entries(1000, "100"));
        store.close().unwrap();
        drop(store);

        let mut store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        say(&mut store, "a", entries(2000, "250"));

        let held = held(&store);
        assert_eq!(held.numbers.len(), 2);
        assert_eq!(held.texts.len(), 1, "unchanged text isn't saved again");
        assert_eq!(
            held.latest[0],
            latest_of(
                "a",
                "network.received_bytes",
                &["eth0"],
                2000,
                HeldValue::Number(250.0),
                Some((1000, 100.0))
            )
        );
    }

    /// A host's number is given to the next new host once it's deleted, which
    /// mustn't find the deleted host's entries under it.
    #[test]
    fn a_deleted_hosts_entries_are_gone_before_its_number_is_used_again() {
        let mut store = in_memory();
        let entries = |total| {
            vec![
                entry("network.received_bytes", &["eth0"], 5000, number(total)),
                entry("check.up", &["site"], 5000, flag(true)),
                entry("service.state", &["nginx"], 5000, text("active")),
                entry("postgres.lag", &["main"], 5000, Reading::Nothing),
            ]
        };
        say(&mut store, "kept", entries("100"));
        let kept = held(&store);
        say(&mut store, "gone", entries("200"));

        store.delete_host("gone").unwrap();

        assert_eq!(held(&store), kept);
        for table in [
            "all_numbers",
            "all_flags",
            "texts",
            "latest",
            "series_values",
        ] {
            let sql = format!(
                "SELECT count(*) FROM {table}
                 WHERE series_id NOT IN (SELECT id FROM series)"
            );
            assert_eq!(count(&store, &sql), 0, "{table}");
        }

        // An older reading than the deleted host's isn't late for the new one.
        say(
            &mut store,
            "new",
            vec![entry(
                "network.received_bytes",
                &["eth0"],
                1000,
                number("7"),
            )],
        );
        let held = held(&store);
        assert_eq!(held.latest.len(), kept.latest.len() + 1);
        assert_eq!(
            held.latest[4],
            latest_of(
                "new",
                "network.received_bytes",
                &["eth0"],
                1000,
                HeldValue::Number(7.0),
                None
            )
        );
    }

    /// A failed write rolls back what it added. If what's remembered can't be
    /// loaded again either, it isn't trusted, and it's loaded before the next
    /// write, which would otherwise skip adding what the failed one added and
    /// leave readings of nothing.
    #[test]
    fn what_could_not_be_loaded_again_is_loaded_before_the_next_write() {
        let mut store = in_memory();
        say(
            &mut store,
            "a",
            vec![entry("cpu.usage", &[], 1000, number("1.5"))],
        );
        let newcomer = || vec![entry("memory.usage", &[], 2000, number("40"))];

        // Adding a metric and loading what's remembered both need this table.
        let hide = "ALTER TABLE metrics RENAME TO metrics_away";
        store.connection.execute_batch(hide).unwrap();
        assert!(store.write(&[said("a", 2000, newcomer())]).is_err());
        assert!(store.names.is_none());
        let restore = "ALTER TABLE metrics_away RENAME TO metrics";
        store.connection.execute_batch(restore).unwrap();

        say(&mut store, "a", newcomer());
        let numbers = held(&store).numbers;
        assert!(
            numbers.contains(&of("a", "memory.usage", &[], 2000, 40.0)),
            "{numbers:?}"
        );
    }

    #[test]
    fn closing_saves_recent_writes_even_with_a_reader_open() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("m.duckdb");
        let mut store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        let reader = store.reader().unwrap();
        say(
            &mut store,
            "a",
            vec![entry("cpu.usage", &[], 1000, number("1.5"))],
        );
        assert!(path.with_extension("duckdb.wal").exists());

        store.close().unwrap();

        assert!(!path.with_extension("duckdb.wal").exists());
        let reported = reader.last_reports(ms(HOUR_MS)).unwrap();
        assert_eq!(reported.len(), 1);
    }

    /// The host deleted last had the highest number, which the next new host is
    /// given again. A reader still reading from before the delete mustn't stop that.
    #[test]
    fn a_deleted_hosts_number_can_be_used_again_while_a_reader_reads() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("m.duckdb");
        let mut store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        let usage = |time_ms| vec![entry("cpu.usage", &[], time_ms, number("1.5"))];
        say(&mut store, "kept", usage(1000));
        say(&mut store, "gone", usage(1000));
        let reading = store.connection.try_clone().unwrap();
        reading.execute_batch("BEGIN TRANSACTION").unwrap();
        let counted = |connection: &Connection, sql: &str| -> i64 {
            connection.query_row(sql, [], |row| row.get(0)).unwrap()
        };
        assert_eq!(counted(&reading, "SELECT count(*) FROM series"), 2);

        store.delete_host("gone").unwrap();
        say(&mut store, "new", usage(2000));

        let numbered = "SELECT number FROM hosts WHERE host_id = 'new'";
        assert_eq!(
            counted(&store.connection, numbered),
            2,
            "the number is used again"
        );
        let of_gone = "SELECT count(*) FROM series s JOIN hosts h ON h.number = s.host_number
                       WHERE h.host_id = 'gone'";
        assert_eq!(
            counted(&reading, of_gone),
            1,
            "the reader still sees what was there when it started"
        );
        reading.execute_batch("COMMIT").unwrap();
        say(&mut store, "new", usage(3000));
        let stored = "SELECT count(*) FROM all_numbers";
        assert_eq!(counted(&store.connection, stored), 3);
    }

    /// What the writer numbers is numbered once, which the database makes sure of,
    /// and a writer starting up carries on from what's there.
    #[test]
    fn a_number_is_used_once_and_the_writer_carries_on_from_what_is_there() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("m.duckdb");
        let store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        store
            .connection
            .execute_batch(
                "INSERT INTO metrics VALUES (1, 'cpu.usage', 'float');
                 INSERT INTO hosts VALUES (1, 'host-1');
                 INSERT INTO series VALUES (1, 1, 1);
                 INSERT INTO latest VALUES (1, TIMESTAMP '1970-01-01', 1, NULL, NULL, NULL, NULL, NULL);",
            )
            .unwrap();
        drop(store);

        let mut store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        for repeat in [
            "INSERT INTO metrics VALUES (1, 'memory.usage', 'float')",
            "INSERT INTO hosts VALUES (1, 'host-2')",
            "INSERT INTO series VALUES (1, 1, 2)",
        ] {
            assert!(store.connection.execute_batch(repeat).is_err(), "{repeat}");
        }
        let usage = || {
            vec![
                entry("cpu.usage", &[], 1000, number("1.5")),
                entry("memory.usage", &[], 1000, number("40")),
            ]
        };
        say(&mut store, "host-1", usage());
        say(&mut store, "host-2", usage());

        assert_eq!(count(&store, "SELECT count(*) FROM hosts"), 2);
        assert_eq!(count(&store, "SELECT count(*) FROM series"), 4);
        assert_eq!(held(&store).numbers.len(), 4);
    }

    /// Readings from this hour or later stay where they landed, and one that
    /// arrives late for an hour that's already sorted is sorted the next time.
    #[test]
    fn only_finished_hours_are_sorted_and_a_late_reading_is_sorted_when_it_arrives() {
        let mut store = in_memory();
        let now = crate::times::now();
        let usage = |time| vec![entry_at("cpu.usage", &[], time, number("1.5"))];
        say(&mut store, "a", usage(hours_ago(0)));
        say(&mut store, "a", usage(now + HOUR * 24));
        say(&mut store, "a", usage(hours_ago(3)));
        let sort_all = |store: &mut TestStore| {
            while super::super::upkeep::sort_next(&mut store.connection, now, 1000).unwrap() {}
        };

        sort_all(&mut store);
        assert_eq!(count(&store, "SELECT count(*) FROM numbers_recent"), 2);
        assert_eq!(count(&store, "SELECT count(*) FROM numbers"), 1);

        // An agent coming back with readings it kept while it was away.
        say(&mut store, "a", usage(hours_ago(3) + MINUTE));
        sort_all(&mut store);
        assert_eq!(count(&store, "SELECT count(*) FROM numbers"), 2);
        assert_eq!(held(&store).numbers.len(), 4);
    }

    #[test]
    fn a_sort_that_fails_changes_nothing() {
        let mut store = in_memory();
        say(
            &mut store,
            "a",
            vec![entry_at("cpu.usage", &[], hours_ago(3), number("1.5"))],
        );
        store
            .connection
            .execute_batch(
                "DROP VIEW all_numbers; DROP TABLE numbers;
                 CREATE TABLE numbers (time TIMESTAMP, metric_id INTEGER,
                                             series_id BIGINT, value DOUBLE CHECK (value > 5));
                 CREATE VIEW all_numbers AS
                     SELECT * FROM numbers UNION ALL SELECT * FROM numbers_recent;",
            )
            .unwrap();

        assert!(store.tidy(crate::times::now()).is_err());

        assert_eq!(count(&store, "SELECT count(*) FROM numbers_recent"), 1);
    }
}

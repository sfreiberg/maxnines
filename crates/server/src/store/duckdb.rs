mod entries;
mod entry_reads;
mod entry_upkeep;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeDelta, Utc};
use duckdb::types::{TimeUnit, ToSqlOutput, Value as SqlValue};
use duckdb::{Config, Connection, Transaction, params};
use serde_json::Value;

use super::entries::counted_together;
use super::rollups::{
    EXPIRE_EVERY, FIVE_MINUTES, HOUR, RATE_LEAD, Retention, Tier, full_resolution_cutoff, is_due,
    kept_since, tier_for,
};
use super::shared::{DataType, ENTRY_LABEL, StoredSeries, rebuilt_output};
use super::{
    CollectorStats, Current, LatestPoint, LatestQuery, MetricsReader, NewSample, PointsQuery,
    Store, StoreStats, StoredMetric, StoredPoints, can_store,
};
use crate::calculations::{Calculation, CalculationQuery, SMALLEST_STEP, numbered};
use crate::catalog::{Catalog, SharedCatalog};
use crate::metrics::{
    Labelled, LastSample, Metric, NewestReading, Point, Reading, Series, SeriesQuery, SeriesResult,
    Source, Trend,
};
use crate::times::{self, Timestamp, hour_of};

/// A schema change. SeaORM doesn't support DuckDB, so this mirrors how its
/// migrations work: each one runs once, in order, and is recorded.
struct Migration {
    name: &'static str,
    sql: &'static str,
}

/// Every schema change, in order. Until the first release there are no upgrade
/// steps: a change to a table is made to the migration that makes it, and a store
/// made before the change is deleted and made again.
const MIGRATIONS: &[Migration] = &[Migration {
    name: "0001_create_tables",
    sql: include_str!("migrations/0001_create_tables.sql"),
}];

/// Only the bookkeeping table is created outside a migration, because it is
/// what records them.
const CREATE_MIGRATIONS_TABLE: &str = "
    CREATE TABLE IF NOT EXISTS schema_migrations (
        name       VARCHAR   PRIMARY KEY,
        applied_at TIMESTAMP NOT NULL
    );
";

/// The most rows sorted at once, so that sorting fits in memory on any size of fleet.
const MAX_TIDY_ROWS: i64 = 250_000;

/// Everything needed to turn a value into rows without asking the database. The
/// writer is the only thing that adds to these tables, so it can keep the whole list.
#[derive(Default)]
struct Names {
    hosts: HashMap<String, i32>,
    /// The metrics and series of what's said as entries.
    entries: entries::Memory,
}

impl Names {
    fn load(connection: &Connection) -> Result<Self> {
        let mut names = Self::default();
        let mut statement = connection.prepare("SELECT number, host_id FROM hosts")?;
        for row in statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
            let (id, host_id): (i32, String) = row?;
            names.hosts.insert(host_id, id);
        }
        names.entries = entries::Memory::load(connection)?;
        Ok(names)
    }
}

/// What a batch of samples adds, gathered first so it can be written in one go.
#[derive(Default)]
struct Rows {
    hosts: Vec<(i32, String)>,
    entries: entries::Rows,
}

impl Names {
    /// Numbered after the highest, as a deleted agent leaves a gap that counting
    /// them would fill with a number still in use.
    fn host(&mut self, host_id: &str, rows: &mut Rows) -> i32 {
        if let Some(id) = self.hosts.get(host_id) {
            return *id;
        }
        let id = self
            .hosts
            .values()
            .max()
            .map_or(1, |highest| highest.saturating_add(1));
        self.hosts.insert(host_id.to_string(), id);
        rows.hosts.push((id, host_id.to_string()));
        id
    }

    fn add_sample(&mut self, new: &NewSample, rows: &mut Rows, catalog: &Catalog) -> Result<()> {
        anyhow::ensure!(can_store(new.time), "a sample's time is out of range");
        let host = self.host(&new.host_id, rows);
        self.entries
            .add(host, &new.entries, &mut rows.entries, catalog)
    }
}

/// A moment as a TIMESTAMP, which counts microseconds. The duckdb crate binds chrono's
/// times as text, which DuckDB would parse again for every row.
fn timestamp(time: Timestamp) -> ToSqlOutput<'static> {
    ToSqlOutput::Owned(SqlValue::Timestamp(
        TimeUnit::Microsecond,
        time.timestamp_micros(),
    ))
}

/// A moment written into SQL, for one that comes from the store itself rather than a
/// request.
fn timestamp_literal(time: Timestamp) -> String {
    format!("TIMESTAMP '{}'", time.format("%Y-%m-%d %H:%M:%S%.6f"))
}

/// A length of time written into SQL, in microseconds, which every length of time this
/// store uses is a whole number of. Days or months would make DuckDB bucket by the
/// calendar.
fn interval_literal(length: TimeDelta) -> String {
    let micros = length.num_microseconds().unwrap_or(i64::MAX);
    format!("INTERVAL '{micros} microseconds'")
}

/// Buckets of a length, counted from 1970 as the other store's are, rather than from
/// DuckDB's default of 2000.
fn bucket_of(time: &str, step: TimeDelta) -> String {
    format!(
        "time_bucket({}, {time}, TIMESTAMP '1970-01-01')",
        interval_literal(step)
    )
}

/// Each appender is flushed by hand, because dropping one hides any failure.
fn write_rows(transaction: &Transaction<'_>, rows: &Rows) -> Result<()> {
    if !rows.hosts.is_empty() {
        let mut appender = transaction.appender("hosts")?;
        for (id, host_id) in &rows.hosts {
            appender.append_row(params![id, host_id])?;
        }
        appender.flush()?;
    }
    entries::write_rows(transaction, &rows.entries)
}

pub struct DuckDbStore {
    connection: Connection,
    /// What's in the catalog tables. Empty after a failed write whose reload also
    /// failed, so that the next write loads it afresh rather than trusting names
    /// the rolled-back write added, which would leave samples pointing nowhere.
    names: Option<Names>,
    retention: Retention,
    /// How far each metric is rolled up, as kept in `rollup_progress`.
    progress: HashMap<String, Timestamp>,
    /// Hours to roll up again, as kept in `rollup_redo`.
    redo: BTreeSet<Timestamp>,
    /// When to next look for old data to delete.
    next_expiry: Timestamp,
    /// The metrics there are, which are what's rolled up.
    catalog: SharedCatalog,
    /// How far entries are rolled up, which every metric with any is.
    entry_upkeep: entry_upkeep::Upkeep,
}

impl DuckDbStore {
    pub fn open(path: &Path, memory_limit: &str, retention: Retention) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating folder {}", parent.display()))?;
        }
        let config = Config::default()
            .max_memory(memory_limit)
            .with_context(|| format!("invalid DuckDB memory_limit {memory_limit:?}"))?;
        let connection = Connection::open_with_flags(path, config)
            .with_context(|| format!("opening DuckDB database {}", path.display()))?;
        Self::with_connection(connection, retention)
    }

    fn with_connection(mut connection: Connection, retention: Retention) -> Result<Self> {
        migrate(&mut connection, MIGRATIONS)?;
        entries::prepare(&connection).context("preparing to store entries")?;
        let names = Names::load(&connection).context("loading metric names")?;
        let mut statement = connection.prepare("SELECT metric, done_until FROM rollup_progress")?;
        let progress = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<duckdb::Result<_>>()?;
        let mut statement = connection.prepare("SELECT hour FROM rollup_redo")?;
        let redo = statement
            .query_map([], |row| row.get(0))?
            .collect::<duckdb::Result<_>>()?;
        drop(statement);
        let entry_upkeep = entry_upkeep::Upkeep::load(&connection)
            .context("loading how far entries are rolled up")?;
        Ok(Self {
            connection,
            names: Some(names),
            retention,
            progress,
            redo,
            next_expiry: DateTime::<Utc>::MIN_UTC,
            catalog: SharedCatalog::default(),
            entry_upkeep,
        })
    }

    /// Moves part of a finished hour into the sorted table, in one transaction, so
    /// nothing can be lost or seen twice. A piece at a time, so that writes aren't kept
    /// waiting and a bigger fleet doesn't need more memory. Series are moved in order,
    /// so each one's rows stay together however many pieces its metric takes.
    fn tidy_up_to(&mut self, now: Timestamp, max_rows: i64) -> Result<bool> {
        let found = self.connection.query_row(
            "SELECT metric_id, date_trunc('hour', time) FROM samples_recent
             WHERE time < $1::TIMESTAMP LIMIT 1",
            [timestamp(hour_of(now))],
            |row| Ok((row.get::<_, i32>(0)?, row.get::<_, Timestamp>(1)?)),
        );
        let (metric, hour) = match found {
            Ok(found) => found,
            Err(duckdb::Error::QueryReturnedNoRows) => return Ok(false),
            Err(error) => return Err(error.into()),
        };

        let chosen = "WHERE metric_id = $1
                        AND time >= $2::TIMESTAMP AND time < $3::TIMESTAMP";
        let (rows, first, last): (i64, i64, i64) = self.connection.query_row(
            &format!(
                "SELECT count(*), min(series_id), max(series_id) FROM samples_recent {chosen}"
            ),
            params![metric, timestamp(hour), timestamp(hour + HOUR)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let pieces = (rows + max_rows - 1) / max_rows;
        let up_to = first + (last - first) / pieces.max(1);

        let piece = format!("{chosen} AND series_id <= $4");
        let values = params![metric, timestamp(hour), timestamp(hour + HOUR), up_to];
        // A series can only have one value at a moment, so anything more is a sample
        // sent twice, which the writer can't catch after a restart. That covers rows
        // that arrived late for an hour already sorted too.
        let already_sorted = format!(
            "SELECT series_id, time FROM samples
             WHERE metric_id = {metric}
               AND time >= {hour} AND time < {next_hour}
               AND series_id BETWEEN {first} AND {up_to}",
            hour = timestamp_literal(hour),
            next_hour = timestamp_literal(hour + HOUR),
        );
        let transaction = self.connection.transaction()?;
        transaction.execute(
            &format!(
                "INSERT INTO samples
                 SELECT DISTINCT ON (series_id, time) r.*
                 FROM samples_recent r
                 ANTI JOIN ({already_sorted}) sorted USING (series_id, time)
                 {piece}
                 ORDER BY series_id, time"
            ),
            values,
        )?;
        transaction.execute(&format!("DELETE FROM samples_recent {piece}"), values)?;
        transaction.commit()?;
        Ok(true)
    }

    /// In one transaction, so an agent is either all there or all gone.
    fn delete_host_rows(&mut self, host_id: &str) -> Result<()> {
        let transaction = self.connection.transaction()?;
        let host: i32 = match transaction.query_row(
            "SELECT number FROM hosts WHERE host_id = ?",
            params![host_id],
            |row| row.get(0),
        ) {
            Ok(host) => host,
            Err(duckdb::Error::QueryReturnedNoRows) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for table in ["samples", "samples_recent", "texts", "series_labels"] {
            transaction.execute(
                &format!(
                    "DELETE FROM {table} WHERE series_id IN (SELECT id FROM series WHERE host_number = ?)"
                ),
                params![host],
            )?;
        }
        for table in ["rollups_five_minute", "rollups_hour"] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE host_number = ?"),
                params![host],
            )?;
        }
        transaction.execute("DELETE FROM series WHERE host_number = ?", params![host])?;
        entries::delete_host(&transaction, host)?;
        transaction.execute("DELETE FROM hosts WHERE number = ?", params![host])?;
        transaction.commit()?;
        Ok(())
    }

    fn write_samples(&mut self, samples: &[NewSample]) -> Result<()> {
        if self.names.is_none() {
            let names = Names::load(&self.connection).context("reloading metric names")?;
            self.names = Some(names);
        }
        let names = self.names.as_mut().context("loading metric names")?;
        let catalog = self.catalog.get();
        let mut rows = Rows::default();
        for new in samples {
            names.add_sample(new, &mut rows, &catalog)?;
        }
        let late_entries = self
            .entry_upkeep
            .late_hours(rows.entries.times(), &self.retention);
        let transaction = self.connection.transaction()?;
        write_rows(&transaction, &rows)?;
        entry_upkeep::Upkeep::write_late(&transaction, &late_entries)?;
        transaction.commit()?;
        self.entry_upkeep.noted(late_entries);
        Ok(())
    }

    /// Every catalog metric is rolled up this far, or `None` if one hasn't started.
    fn rolled_up_until(&self) -> Option<Timestamp> {
        self.catalog
            .get()
            .all()
            .iter()
            .map(|metric| self.progress.get(&metric.name).copied())
            .min()
            .flatten()
    }

    /// Rolls up the next finished hour for every metric that's reached it, in one
    /// transaction with their progress. Hours without a single sample are skipped
    /// over, so a gap costs nothing.
    fn roll_up_next(&mut self, now: Timestamp) -> Result<bool> {
        // From 1970 while any metric hasn't started.
        let start = self.rolled_up_until().unwrap_or(DateTime::UNIX_EPOCH);
        let first: Option<Timestamp> = self
            .connection
            .query_row(
                "SELECT min(time) FROM all_samples WHERE time >= $1::TIMESTAMP",
                [timestamp(start)],
                |row| row.get(0),
            )
            .context("finding the first sample to roll up")?;
        let Some(first) = first else {
            return Ok(false);
        };
        let hour = start.max(hour_of(first));
        if !is_due(hour, now) {
            return Ok(false);
        }
        let catalog = self.catalog.get();
        let due: Vec<&Arc<Metric>> = catalog
            .all()
            .iter()
            .filter(|metric| {
                self.progress
                    .get(&metric.name)
                    .is_none_or(|done| *done <= hour)
            })
            .collect();

        let transaction = self.connection.transaction()?;
        for metric in &due {
            roll_up_hour(&transaction, metric, hour)?;
            transaction.execute(
                "DELETE FROM rollup_progress WHERE metric = ?",
                params![metric.name],
            )?;
            transaction.execute(
                "INSERT INTO rollup_progress VALUES (?, ?)",
                params![metric.name, timestamp(hour + HOUR)],
            )?;
        }
        transaction.commit()?;
        for metric in due {
            self.progress.insert(metric.name.clone(), hour + HOUR);
        }
        Ok(true)
    }

    /// Rolls up the earliest hour that got samples after it was rolled up, again.
    fn redo_next(&mut self) -> Result<bool> {
        let Some(hour) = self.redo.first().copied() else {
            return Ok(false);
        };
        let catalog = self.catalog.get();
        let transaction = self.connection.transaction()?;
        for metric in catalog.all() {
            if self
                .progress
                .get(&metric.name)
                .is_some_and(|done| *done > hour)
            {
                for table in ["rollups_five_minute", "rollups_hour"] {
                    transaction.execute(
                        &format!(
                            "DELETE FROM {table} WHERE metric = $1
                             AND time >= $2::TIMESTAMP AND time < $3::TIMESTAMP"
                        ),
                        params![metric.name, timestamp(hour), timestamp(hour + HOUR)],
                    )?;
                }
                roll_up_hour(&transaction, metric, hour)?;
            }
        }
        transaction.execute("DELETE FROM rollup_redo WHERE hour = ?", [timestamp(hour)])?;
        transaction.commit()?;
        self.redo.remove(&hour);
        Ok(true)
    }

    /// Deletes what's older than it's kept for, once an hour. Samples go only once
    /// they're rolled up, and text only once something newer replaced it, as text is
    /// only saved when it changes.
    fn expire(&mut self, now: Timestamp) -> Result<bool> {
        if now < self.next_expiry {
            return Ok(false);
        }
        let cutoff = full_resolution_cutoff(
            now,
            &self.retention,
            self.rolled_up_until(),
            self.redo.first().copied(),
        );
        let transaction = self.connection.transaction()?;
        // Nothing is from before 1970, so there's nothing to delete before then.
        let after_1970 = |cutoff: &Timestamp| *cutoff > DateTime::UNIX_EPOCH;
        if let Some(cutoff) = cutoff.filter(after_1970) {
            for table in ["samples", "samples_recent"] {
                transaction.execute(
                    &format!("DELETE FROM {table} WHERE time < $1::TIMESTAMP"),
                    [timestamp(cutoff)],
                )?;
            }
            transaction.execute(
                "DELETE FROM texts WHERE time < $1::TIMESTAMP
                 AND (series_id, time) NOT IN (SELECT series_id, max(time) FROM texts GROUP BY series_id)",
                [timestamp(cutoff)],
            )?;
        }
        let kept = [
            ("rollups_five_minute", Some(self.retention.five_minute)),
            ("rollups_hour", self.retention.hour),
        ];
        for (table, kept) in kept {
            let cutoff = kept.and_then(|kept| kept_since(now, kept));
            if let Some(cutoff) = cutoff.filter(after_1970) {
                transaction.execute(
                    &format!("DELETE FROM {table} WHERE time < $1::TIMESTAMP"),
                    [timestamp(cutoff)],
                )?;
            }
        }
        self.entry_upkeep
            .expire(&transaction, now, &self.retention)?;
        transaction.commit()?;
        self.next_expiry = now + EXPIRE_EVERY;
        Ok(false)
    }
}

/// Applies anything not yet recorded. Each migration and its record commit
/// together, so a failure leaves no half-applied change.
fn migrate(connection: &mut Connection, migrations: &[Migration]) -> Result<()> {
    connection
        .execute_batch(CREATE_MIGRATIONS_TABLE)
        .context("creating migrations table")?;

    for migration in migrations {
        let applied: i64 = connection.query_row(
            "SELECT count(*) FROM schema_migrations WHERE name = ?",
            params![migration.name],
            |row| row.get(0),
        )?;
        if applied > 0 {
            continue;
        }

        let transaction = connection.transaction()?;
        transaction
            .execute_batch(migration.sql)
            .with_context(|| format!("applying migration {}", migration.name))?;
        // When it was applied, in UTC, as every moment here is.
        transaction.execute(
            "INSERT INTO schema_migrations VALUES (?, ?)",
            params![migration.name, timestamp(times::now())],
        )?;
        transaction.commit()?;
    }
    Ok(())
}

impl Store for DuckDbStore {
    fn write(&mut self, samples: &[NewSample]) -> Result<()> {
        let result = self.write_samples(samples);
        if result.is_err() {
            // What was remembered for this batch never reached the database. If
            // that can't be reloaded now, the next write does it first.
            self.names = Names::load(&self.connection).ok();
        }
        result
    }

    fn use_catalog(&mut self, catalog: SharedCatalog) {
        self.catalog = catalog;
    }

    fn reader(&self) -> Result<Arc<dyn MetricsReader>> {
        Ok(Arc::new(DuckDbReader {
            connection: Mutex::new(self.connection.try_clone()?),
            retention: self.retention,
        }))
    }

    /// Sorting comes first, as it keeps up with what's arriving. Then hours to roll up
    /// again, as charts are wrong until they are, then new hours, then deleting.
    /// Entries are rolled up on their own, beside collectors' output.
    fn tidy(&mut self, now: Timestamp) -> Result<bool> {
        let catalog = self.catalog.get();
        Ok(self.tidy_up_to(now, MAX_TIDY_ROWS)?
            || entry_upkeep::sort_next(&mut self.connection, now, MAX_TIDY_ROWS)?
            || self.redo_next()?
            || self
                .entry_upkeep
                .redo_next(&mut self.connection, &catalog)?
            || self.roll_up_next(now)?
            || self
                .entry_upkeep
                .roll_up_next(&mut self.connection, &catalog, now)?
            || self.expire(now)?)
    }

    fn delete_host(&mut self, host_id: &str) -> Result<()> {
        let result = self
            .delete_host_rows(host_id)
            .context("deleting a host's metrics");
        // Loaded again rather than worked out, as the agent touched most of what's
        // remembered. If that fails, the next write loads it first.
        self.names = Names::load(&self.connection).ok();
        result
    }

    /// Readers can outlive this connection, which would otherwise leave recent
    /// writes for the next start to replay.
    fn close(&mut self) -> Result<()> {
        self.connection
            .execute_batch("FORCE CHECKPOINT")
            .context("saving recent writes")
    }
}

/// Reads on connections of its own, so a slow query doesn't hold up writes and
/// queries don't wait for each other.
struct DuckDbReader {
    connection: Mutex<Connection>,
    retention: Retention,
}

impl DuckDbReader {
    fn connection(&self) -> Result<Connection> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(connection.try_clone()?)
    }
}

/// Anything beyond this is skipped, along with NaN and infinity, which compare
/// as larger. No real reading is this big, and an agent could otherwise send
/// values that overflow when added up, which fails the whole query.
const LARGEST_VALUE: &str = "1e300";

/// Which rows a reading of a metric covers. `agent` is `None` for every agent.
struct Scope {
    host: Option<i32>,
    time: String,
}

/// The number of a stored metric, which is what the sorted samples are found by.
fn metric_id(connection: &Connection, collector: &str, path: &str) -> Result<Option<i32>> {
    let found = connection.query_row(
        "SELECT m.id FROM metrics m JOIN collectors c ON c.id = m.collector_id
         WHERE c.name = ? AND m.name = ?",
        params![collector, path.trim_start_matches("$.")],
        |row| row.get(0),
    );
    match found {
        Ok(id) => Ok(Some(id)),
        Err(duckdb::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// What a series is called in a result.
enum Naming<'a> {
    Fixed(&'a str),
    Label(&'a str),
    /// The values of these labels, of those the series has, as
    /// [`crate::metrics::series_name`] writes them.
    Labels(&'a [String]),
}

/// What names a template's series, and the joins that needs: each label's value,
/// with a backslash before a comma or a backslash, and a comma and a space between
/// them. A label the series doesn't have is left out, as `concat_ws` skips NULL.
fn labelled_naming(labels: &[String]) -> (String, String) {
    if labels.is_empty() {
        return ("''".to_string(), String::new());
    }
    let values: Vec<String> = (0..labels.len())
        .map(|at| format!(r"replace(replace(l{at}.value, '\', '\\'), ',', '\,')"))
        .collect();
    // The names are a template's, which only has ones made of lowercase letters,
    // digits and underscores.
    let joins: Vec<String> = labels
        .iter()
        .enumerate()
        .map(|(at, label)| {
            format!(
                "LEFT JOIN series_labels l{at} ON l{at}.series_id = se.id AND l{at}.name = '{label}'"
            )
        })
        .collect();
    (
        format!("concat_ws(', ', {})", values.join(", ")),
        joins.join(" "),
    )
}

/// One stored metric as rows of `host_id`, `time`, `series` and `v`. Metric and host
/// numbers and the names here come from the catalog, never from a request or an agent.
fn stored_values(
    connection: &Connection,
    metric: &Metric,
    path: &str,
    naming: &Naming<'_>,
    scope: &Scope,
) -> Result<String> {
    let Some(id) = metric_id(connection, &metric.collector, path)? else {
        // Nothing has reported it yet.
        return Ok(no_values(scope));
    };
    let (name, label) = match naming {
        Naming::Fixed(name) => (format!("'{name}'"), String::new()),
        Naming::Label(label) => (
            "l.value".to_string(),
            format!("JOIN series_labels l ON l.series_id = se.id AND l.name = '{label}'"),
        ),
        Naming::Labels(labels) => labelled_naming(labels),
    };
    let host = scope
        .host
        .map_or_else(String::new, |host| format!("AND se.host_number = {host}"));
    Ok(format!(
        "SELECT h.host_id, s.time, {name} AS series, s.value AS v
         FROM all_samples s
         JOIN series se ON se.id = s.series_id
         JOIN hosts h ON h.number = se.host_number
         {label}
         WHERE s.metric_id = {id} {host} AND {time}",
        time = scope.time,
    ))
}

/// No rows at all, in the shape [`stored_values`] gives them. This still takes the
/// query's parameters.
fn no_values(scope: &Scope) -> String {
    format!(
        "SELECT NULL::VARCHAR AS host_id, NULL::TIMESTAMP AS time,
                NULL::VARCHAR AS series, NULL::DOUBLE AS v
         FROM all_samples s WHERE false AND {}",
        scope.time
    )
}

fn reading_values(
    connection: &Connection,
    metric: &Metric,
    reading: Reading,
    naming: &Naming<'_>,
    scope: &Scope,
) -> Result<String> {
    match reading {
        Reading::Field(path) | Reading::Rate(path) => {
            stored_values(connection, metric, path, naming, scope)
        }
        Reading::Percent { part, whole } => Ok(format!(
            "SELECT p.host_id, p.time, p.series, p.v / NULLIF(w.v, 0) * 100 AS v
             FROM ({}) p JOIN ({}) w USING (host_id, time, series)",
            stored_values(connection, metric, part, naming, scope)?,
            stored_values(connection, metric, whole, naming, scope)?,
        )),
    }
}

/// One row per value, as `host_id`, `time`, `series` and `v`.
fn readings(connection: &Connection, metric: &Metric, scope: &Scope) -> Result<String> {
    match &metric.source {
        Source::Fields(fields) => {
            let selects = fields
                .iter()
                .map(|(name, field)| {
                    // One series by itself has no name, as a template's has none.
                    let name = if metric.named_by_title() { "" } else { name };
                    reading_values(connection, metric, *field, &Naming::Fixed(name), scope)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(selects.join(" UNION ALL "))
        }
        Source::Items { name, reading } => {
            let label = Naming::Label(name.trim_start_matches("$."));
            reading_values(connection, metric, *reading, &label, scope)
        }
        Source::Entries(reading) => reading_values(
            connection,
            metric,
            *reading,
            &Naming::Label(ENTRY_LABEL),
            scope,
        ),
        Source::Labelled(Labelled { field, labels, .. }) => {
            stored_values(connection, metric, field, &Naming::Labels(labels), scope)
        }
        // It isn't in collectors' output.
        Source::Unsent => Ok(no_values(scope)),
    }
}

fn is_rate(source: &Source) -> bool {
    match source {
        Source::Fields(fields) => fields
            .iter()
            .any(|(_, reading)| matches!(reading, Reading::Rate(_))),
        Source::Items { reading, .. } | Source::Entries(reading) => {
            matches!(reading, Reading::Rate(_))
        }
        Source::Labelled(labelled) => labelled.total,
        Source::Unsent => false,
    }
}

/// Each reading of a metric as a `computed` table of agent, time, series and value,
/// with counts made rates, each a second. A rate needs the sample before it, so the
/// first is `NULL`.
fn computed_with(connection: &Connection, metric: &Metric, scope: &Scope) -> Result<String> {
    let values = if is_rate(&metric.source) {
        "SELECT host_id, time, series,
                v / NULLIF(
                    epoch(time - lag(time) OVER (PARTITION BY host_id, series ORDER BY time)),
                    0
                ) AS v
         FROM readings"
    } else {
        "SELECT host_id, time, series, v FROM readings"
    };
    Ok(format!(
        "WITH readings AS ({readings}),
         computed AS ({values})",
        readings = readings(connection, metric, scope)?,
    ))
}

/// Parameters: from and to, both included.
fn computed_sql(connection: &Connection, metric: &Metric) -> Result<String> {
    let scope = Scope {
        host: None,
        time: "s.time >= $1::TIMESTAMP AND s.time <= $2::TIMESTAMP".to_string(),
    };
    computed_with(connection, metric, &scope)
}

/// How far a metric is rolled up, if it's started.
fn rolled_up_until(connection: &Connection, metric: &Metric) -> Result<Option<Timestamp>> {
    let found = connection.query_row(
        "SELECT done_until FROM rollup_progress WHERE metric = ?",
        params![metric.name],
        |row| row.get(0),
    );
    match found {
        Ok(done) => Ok(Some(done)),
        Err(duckdb::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Parameters: from and to. Rows of `host_id`, `time`, `series`, `low`, `high`, `summed`
/// and `samples`: rolled up for what is, at `tier`, and each sample after that, as a
/// row of its own. Rates read a little before the start, as each needs the sample
/// before it.
fn cells_sql(
    connection: &Connection,
    metric: &Metric,
    host: Option<i32>,
    tier: Tier,
    done: Option<Timestamp>,
) -> Result<String> {
    let rolled = tier.table().zip(done);
    let samples_from = match rolled {
        Some((_, done)) => format!("greatest($1::TIMESTAMP, {})", timestamp_literal(done)),
        None => "$1::TIMESTAMP".to_string(),
    };
    let lead = if is_rate(&metric.source) {
        RATE_LEAD
    } else {
        TimeDelta::zero()
    };
    let scope = Scope {
        host,
        time: format!(
            "s.time >= {samples_from} - {lead} AND s.time < $2::TIMESTAMP",
            lead = interval_literal(lead)
        ),
    };
    let mut cells = format!(
        "SELECT host_id, time, series, v AS low, v AS high, v AS summed, 1::BIGINT AS samples
         FROM ({computed} SELECT * FROM computed)
         WHERE time >= {samples_from} AND series IS NOT NULL AND abs(v) <= {LARGEST_VALUE}",
        computed = computed_with(connection, metric, &scope)?,
    );
    if let Some((table, done)) = rolled {
        let host = host.map_or_else(String::new, |host| format!("AND r.host_number = {host}"));
        // The name comes from the catalog, never from a request.
        cells.push_str(&format!(
            " UNION ALL
             SELECT h.host_id, r.time, r.series, r.low, r.high, r.summed, r.samples
             FROM {table} r JOIN hosts h ON h.number = r.host_number
             WHERE r.metric = '{name}' {host}
               AND r.time >= $1::TIMESTAMP
               AND r.time < least($2::TIMESTAMP, {done})",
            name = metric.name,
            done = timestamp_literal(done),
        ));
    }
    Ok(cells)
}

/// Parameters: from, to, how many series to keep, and the one series to read, or
/// null for all.
fn series_sql(
    connection: &Connection,
    metric: &Metric,
    host: i32,
    step: TimeDelta,
    tier: Tier,
    done: Option<Timestamp>,
) -> Result<String> {
    // One that stayed at zero is still shown, after the busier ones, as a chart
    // without it looks like it isn't being read.
    Ok(format!(
        "WITH cells AS ({cells}),
         picked AS (
             SELECT * FROM cells WHERE $4::VARCHAR IS NULL OR series = $4::VARCHAR
         ),
         ranked AS (
             SELECT series,
                    row_number() OVER (ORDER BY sum(summed) / sum(samples) DESC, series)
                        AS position,
                    count(*) OVER () AS total
             FROM picked GROUP BY series
         )
         SELECT series, {bucket} AS bucket,
                sum(summed) / sum(samples), min(low), max(high), total
         FROM picked JOIN ranked USING (series)
         WHERE position <= $3::BIGINT
         GROUP BY series, bucket, total
         ORDER BY series, bucket",
        bucket = bucket_of("time", step),
        cells = cells_sql(connection, metric, Some(host), tier, done)?,
    ))
}

/// Parameters: from, to, and how many lines to keep. A moment still filling up
/// is left out, as it would look like hosts disappearing. `members` is pairs of an
/// agent's number and the number of its group, so nothing here comes from a request.
fn calculation_sql(
    connection: &Connection,
    query: &CalculationQuery,
    members: &[(i32, usize)],
    step: TimeDelta,
    tier: Tier,
    done: Option<Timestamp>,
) -> Result<String> {
    let members: Vec<String> = members
        .iter()
        .map(|(host, group)| format!("({host}, {group})"))
        .collect();
    let line = if query.by_series {
        "series"
    } else {
        "grp::VARCHAR"
    };
    // Named lines measure different things, like memory and swap, so they can't be
    // combined. Lines of the same thing, like each disk, can. These names come from
    // the catalog, never from a request.
    let only_main_line = match &query.metric.source {
        Source::Fields([(name, _), _, ..]) if !query.by_series => format!("AND series = '{name}'"),
        _ => String::new(),
    };
    let combined = match query.calculation {
        Calculation::Avg => "avg(v)",
        Calculation::Sum => "sum(v)",
        Calculation::Min => "min(v)",
        Calculation::Max => "max(v)",
        Calculation::Count => "count(*)::DOUBLE",
    };

    Ok(format!(
        "WITH members(host_number, grp) AS (VALUES {members}),
         cells AS ({cells}),
         per_series AS (
             SELECT m.grp, u.host_id, u.series,
                    {bucket} AS bucket,
                    sum(u.summed) / sum(u.samples) AS v
             FROM cells u
             JOIN hosts h ON h.host_id = u.host_id
             JOIN members m ON m.host_number = h.number
             WHERE true {only_main_line}
             GROUP BY m.grp, u.host_id, u.series, bucket
         ),
         combined AS (
             SELECT {line} AS line, bucket, {combined} AS v
             FROM per_series
             WHERE bucket + {step} <= $2::TIMESTAMP
             GROUP BY line, bucket
         ),
         ranked AS (
             SELECT line,
                    row_number() OVER (ORDER BY avg(v) DESC, line) AS position,
                    count(*) OVER () AS total
             FROM combined GROUP BY line
         )
         SELECT line, bucket, v, total
         FROM combined JOIN ranked USING (line)
         WHERE position <= $3::BIGINT
         ORDER BY line, bucket",
        bucket = bucket_of("u.time", step),
        step = interval_literal(step),
        members = members.join(", "),
        cells = cells_sql(connection, &query.metric, None, tier, done)?,
    ))
}

/// Rolls up one hour of a metric: each 5 minutes from the samples, and then the hour
/// from those. Reads from a little before the hour, for the first rate's sample before.
fn roll_up_hour(connection: &Connection, metric: &Metric, hour: Timestamp) -> Result<()> {
    let end = hour + HOUR;
    let lead = if is_rate(&metric.source) {
        RATE_LEAD
    } else {
        TimeDelta::zero()
    };
    let scope = Scope {
        host: None,
        time: format!(
            "s.time >= {} AND s.time < {}",
            timestamp_literal(hour - lead),
            timestamp_literal(end)
        ),
    };
    // The name comes from the catalog, never from a request.
    connection
        .execute(
            &format!(
                "INSERT INTO rollups_five_minute
             SELECT '{name}', h.number, c.series, c.bucket,
                    min(c.v), max(c.v), sum(c.v), count(*)
             FROM (
                 {computed}
                 SELECT host_id, series, v, {bucket} AS bucket
                 FROM computed
                 WHERE series IS NOT NULL AND abs(v) <= {LARGEST_VALUE}
                   AND time >= {hour} AND time < {end}
             ) c JOIN hosts h ON h.host_id = c.host_id
             GROUP BY h.number, c.series, c.bucket",
                name = metric.name,
                bucket = bucket_of("time", FIVE_MINUTES),
                hour = timestamp_literal(hour),
                end = timestamp_literal(end),
                computed = computed_with(connection, metric, &scope)?,
            ),
            [],
        )
        .with_context(|| format!("rolling up 5 minutes of {}", metric.name))?;
    connection
        .execute(
            "INSERT INTO rollups_hour
         SELECT metric, host_number, series, $2::TIMESTAMP,
                min(low), max(high), sum(summed), sum(samples)::BIGINT
         FROM rollups_five_minute
         WHERE metric = $1 AND time >= $2::TIMESTAMP AND time < $3::TIMESTAMP
         GROUP BY metric, host_number, series",
            params![metric.name, timestamp(hour), timestamp(end)],
        )
        .with_context(|| format!("rolling up the hour of {}", metric.name))?;
    Ok(())
}

fn newest_sql(connection: &Connection, metric: &Metric) -> Result<String> {
    Ok(format!(
        "{computed}
         SELECT host_id, series, max(time), arg_max(v, time)
         FROM computed
         WHERE series IS NOT NULL AND abs(v) <= {LARGEST_VALUE}
         GROUP BY host_id, series
         ORDER BY host_id, series",
        computed = computed_sql(connection, metric)?,
    ))
}

/// Each series' newest value and the slope of the line that fits it best, by least
/// squares, as a change each second. Times are counted in seconds from the start, as
/// seconds since 1970 are big enough to cost the fit its precision.
fn trends_sql(connection: &Connection, metric: &Metric) -> Result<String> {
    Ok(format!(
        "{computed}
         SELECT host_id, series, max(time), arg_max(v, time), min(time), count(*),
                regr_slope(v, epoch(time - $1::TIMESTAMP))
         FROM computed
         WHERE series IS NOT NULL AND abs(v) <= {LARGEST_VALUE}
         GROUP BY host_id, series
         HAVING max(time) > min(time)
         ORDER BY host_id, series",
        computed = computed_sql(connection, metric)?,
    ))
}

/// The number of an agent the store has heard from.
fn host_number(connection: &Connection, host_id: &str) -> Result<Option<i32>> {
    let found = connection.query_row(
        "SELECT number FROM hosts WHERE host_id = ?",
        params![host_id],
        |row| row.get(0),
    );
    match found {
        Ok(id) => Ok(Some(id)),
        Err(duckdb::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl MetricsReader for DuckDbReader {
    fn series(&self, query: &SeriesQuery) -> Result<SeriesResult> {
        let connection = self.connection()?;
        let Some(host) = host_number(&connection, query.host_id)? else {
            return Ok(SeriesResult::default());
        };
        let range = query.range;
        let tier = tier_for(range.step, range.from, times::now(), &self.retention);
        // From what was said as entries, or else from collectors' output.
        let sql = match entry_reads::Read::of(&connection, query.metric, Some(host))? {
            Some(read) => read.series_sql(host, range.step, tier),
            None => {
                let done = rolled_up_until(&connection, query.metric)?;
                series_sql(&connection, query.metric, host, range.step, tier, done)?
            }
        };
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                timestamp(range.from),
                timestamp(range.to),
                i64::try_from(query.max_series)?,
                query.only,
            ],
            |row| {
                let point = Point {
                    time: row.get(1)?,
                    avg: row.get(2)?,
                    min: row.get(3)?,
                    max: row.get(4)?,
                };
                Ok((row.get::<_, String>(0)?, point, row.get::<_, i64>(5)?))
            },
        )?;

        let mut result = SeriesResult::default();
        let mut total = 0;
        for row in rows {
            let (name, point, series_total) = row?;
            total = usize::try_from(series_total)?;
            match result.series.last_mut() {
                Some(series) if series.name == name => series.points.push(point),
                _ => result.series.push(Series {
                    name,
                    points: vec![point],
                }),
            }
        }
        result.hidden = total.saturating_sub(result.series.len());
        Ok(result)
    }

    fn last_samples(&self, since: Timestamp, until: Timestamp) -> Result<Vec<LastSample>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT h.host_id, newest.time
             FROM (
                 SELECT se.host_number, max(s.time) AS time
                 FROM all_samples s JOIN series se ON se.id = s.series_id
                 WHERE s.time >= $1::TIMESTAMP AND s.time <= $2::TIMESTAMP
                   AND s.metric_id NOT IN (
                       SELECT m.id FROM metrics m JOIN collectors c ON c.id = m.collector_id
                       WHERE c.name = $3
                   )
                 GROUP BY se.host_number
             ) newest JOIN hosts h ON h.number = newest.host_number",
        )?;
        let parameters = params![timestamp(since), timestamp(until), crate::clock::COLLECTOR];
        let rows = statement.query_map(parameters, |row| {
            Ok(LastSample {
                host_id: row.get(0)?,
                time: row.get(1)?,
            })
        })?;
        // From collectors' output and from what was said as entries, whichever a
        // host said last.
        let mut newest: HashMap<String, Timestamp> = HashMap::new();
        let collected = rows.collect::<Result<Vec<_>, _>>()?;
        let entries = entry_reads::last_reports(&connection, since, until)?;
        for last in collected.into_iter().chain(entries) {
            let time = newest.entry(last.host_id).or_insert(last.time);
            *time = (*time).max(last.time);
        }
        Ok(newest
            .into_iter()
            .map(|(host_id, time)| LastSample { host_id, time })
            .collect())
    }

    fn latest_output(
        &self,
        host_id: &str,
        collector: &str,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<Option<Value>> {
        let connection = self.connection()?;
        let Some(host) = host_number(&connection, host_id)? else {
            return Ok(None);
        };

        // Numbers and texts are read in one transaction, so a sample written meanwhile
        // is seen whole or not at all: never its texts beside the numbers before it.
        let reading = connection.unchecked_transaction()?;
        let mut statement = reading.prepare(
            "SELECT se.id, m.name, m.data_type, l.name, l.value
             FROM series se
             JOIN metrics m ON m.id = se.metric_id
             JOIN collectors c ON c.id = m.collector_id
             LEFT JOIN series_labels l ON l.series_id = se.id
             WHERE se.host_number = ? AND c.name = ?
             ORDER BY se.id",
        )?;
        let rows = statement.query_map(params![host, collector], |row| {
            let label: Option<(String, String)> = match (row.get(3)?, row.get(4)?) {
                (Some(name), Some(value)) => Some((name, value)),
                _ => None,
            };
            let data_type: String = row.get(2)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                DataType::parse(&data_type),
                label,
            ))
        })?;
        // A row for each of a series' labels, in order of series, gathered into one.
        let mut series: Vec<StoredSeries> = Vec::new();
        for row in rows {
            let (id, field, data_type, label) = row?;
            if series.last().is_none_or(|(last, ..)| *last != id) {
                series.push((id, field, data_type, BTreeMap::new()));
            }
            if let (Some((name, value)), Some((.., labels))) = (label, series.last_mut()) {
                labels.insert(name, value);
            }
        }
        let Some(ids) = series
            .iter()
            .map(|(id, ..)| id.to_string())
            .reduce(|ids, id| format!("{ids}, {id}"))
        else {
            return Ok(None);
        };

        // Series numbers come from the database itself.
        let mut statement = reading.prepare(&format!(
            "WITH chosen AS (
                 SELECT time, series_id, value FROM all_samples
                 WHERE series_id IN ({ids})
                   AND time >= $1::TIMESTAMP AND time <= $2::TIMESTAMP
             )
             SELECT series_id, value FROM chosen
             WHERE time = (SELECT max(time) FROM chosen)"
        ))?;
        let rows = statement.query_map([timestamp(since), timestamp(until)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, f64>(1)?))
        })?;
        let numbers: HashMap<i64, f64> = rows.collect::<Result<_, _>>()?;

        let mut statement = reading.prepare(&format!(
            "SELECT series_id, arg_max_null(value, time) FROM texts
             WHERE series_id IN ({ids}) AND time <= $1::TIMESTAMP
             GROUP BY series_id"
        ))?;
        let rows = statement.query_map([timestamp(until)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        let mut texts = HashMap::new();
        for row in rows {
            let (id, text) = row?;
            if let Some(text) = text {
                texts.insert(id, text);
            }
        }
        if numbers.is_empty() {
            return Ok(None);
        }
        Ok(rebuilt_output(&series, &numbers, &texts))
    }

    fn newest(
        &self,
        metric: &Metric,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<NewestReading>> {
        let connection = self.connection()?;
        // From what was said as entries, or else from collectors' output.
        if let Some(read) = entry_reads::Read::of(&connection, metric, None)? {
            return read.newest(&connection, until);
        }
        let mut statement = connection.prepare(&newest_sql(&connection, metric)?)?;
        let rows = statement.query_map([timestamp(since), timestamp(until)], |row| {
            Ok(NewestReading {
                host_id: row.get(0)?,
                series: row.get(1)?,
                time: row.get(2)?,
                value: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn trends(&self, metric: &Metric, since: Timestamp, until: Timestamp) -> Result<Vec<Trend>> {
        let connection = self.connection()?;
        // From what was said as entries, or else from collectors' output.
        let sql = match entry_reads::Read::of(&connection, metric, None)? {
            Some(read) => read.trends_sql(),
            None => trends_sql(&connection, metric)?,
        };
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([timestamp(since), timestamp(until)], |row| {
            Ok((
                Trend {
                    host_id: row.get(0)?,
                    series: row.get(1)?,
                    time: row.get(2)?,
                    value: row.get(3)?,
                    first_time: row.get(4)?,
                    samples: row.get(5)?,
                    slope_per_sec: 0.0,
                },
                row.get::<_, Option<f64>>(6)?,
            ))
        })?;
        let mut trends = Vec::new();
        for row in rows {
            let (trend, slope) = row?;
            if let Some(slope) = slope.filter(|slope| slope.is_finite()) {
                trends.push(Trend {
                    slope_per_sec: slope,
                    ..trend
                });
            }
        }
        Ok(trends)
    }

    fn calculate(&self, query: &CalculationQuery) -> Result<SeriesResult> {
        let connection = self.connection()?;
        let mut statement = connection.prepare("SELECT host_id, number FROM hosts")?;
        let numbers: HashMap<String, i32> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<duckdb::Result<_>>()?;

        let (groups, places) = numbered(&query.members);
        let members: Vec<(i32, usize)> = query
            .members
            .iter()
            .zip(places)
            .filter_map(|(member, place)| Some((*numbers.get(&member.host_id)?, place)))
            .collect();
        if members.is_empty() {
            return Ok(SeriesResult::default());
        }

        let range = query.range;
        let step = range.step.max(SMALLEST_STEP);
        let tier = tier_for(step, range.from, times::now(), &self.retention);
        // From what was said as entries, or else from collectors' output.
        let sql = match entry_reads::Read::of(&connection, &query.metric, None)? {
            Some(read) => read.calculation_sql(query, &members, step, tier),
            None => {
                let done = rolled_up_until(&connection, &query.metric)?;
                calculation_sql(&connection, query, &members, step, tier, done)?
            }
        };
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                timestamp(range.from),
                timestamp(range.to),
                query.max_lines as i64
            ],
            |row| {
                let line: String = row.get(0)?;
                let time: Timestamp = row.get(1)?;
                let value: f64 = row.get(2)?;
                let total: i64 = row.get(3)?;
                Ok((line, time, value, total))
            },
        )?;

        let name_of = |line: &str| match line.parse::<usize>() {
            Ok(place) if !query.by_series => groups.get(place).map(ToString::to_string),
            _ => Some(line.to_string()),
        };
        let mut result = SeriesResult::default();
        let mut shown_of_total = 0;
        for row in rows {
            let (line, time, value, total) = row?;
            shown_of_total = total;
            let point = Point {
                time,
                avg: value,
                min: value,
                max: value,
            };
            let name = name_of(&line).unwrap_or_default();
            match result.series.last_mut() {
                Some(series) if series.name == name => series.points.push(point),
                _ => result.series.push(Series {
                    name,
                    points: vec![point],
                }),
            }
        }
        result.series.sort_by(|a, b| a.name.cmp(&b.name));
        let total = usize::try_from(shown_of_total)?;
        result.hidden = total.saturating_sub(result.series.len());
        Ok(result)
    }

    fn current(&self, host_id: &str, metrics: &[&Metric]) -> Result<Vec<Current>> {
        let connection = self.connection()?;
        match host_number(&connection, host_id)? {
            Some(host) => entry_reads::current(&connection, host, metrics),
            None => Ok(Vec::new()),
        }
    }

    fn last_reports(&self, until: Timestamp) -> Result<Vec<LastSample>> {
        let connection = self.connection()?;
        entry_reads::last_reports(&connection, DateTime::UNIX_EPOCH, until)
    }

    fn said_as_entries(&self, metric: &Metric) -> Result<bool> {
        let connection = self.connection()?;
        Ok(entry_reads::Read::of(&connection, metric, None)?.is_some())
    }

    fn stored_metrics(&self, host_id: &str) -> Result<Vec<StoredMetric>> {
        let connection = self.connection()?;
        match host_number(&connection, host_id)? {
            Some(host) => entry_reads::stored_metrics(&connection, host),
            None => Ok(Vec::new()),
        }
    }

    fn points(&self, query: &PointsQuery) -> Result<StoredPoints> {
        entry_reads::points(&self.connection()?, query, &self.retention)
    }

    fn latest_points(&self, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
        entry_reads::latest_points(&self.connection()?, query)
    }

    fn series_count(&self) -> Result<u64> {
        let connection = self.connection()?;
        // Series of collectors' output and of entries.
        let count: i64 = connection.query_row(
            "SELECT (SELECT count(*) FROM series) + (SELECT count(*) FROM entry_series)",
            [],
            |row| row.get(0),
        )?;
        Ok(count.try_into()?)
    }

    fn stats(&self, hour_ago: Timestamp) -> Result<StoreStats> {
        let connection = self.connection()?;
        let (size, write_ahead_log, memory_used, memory_limit) = connection.query_row(
            "SELECT database_size, wal_size, memory_usage, memory_limit
             FROM pragma_database_size()",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;

        // Every row is what the tables say they hold, rather than counted, and only
        // the last hour is counted by collector, as the sorted table is in time order,
        // so the rest is skipped: the page is opened often, and counting every sample
        // each time would read them all.
        let total_rows: i64 = connection.query_row(
            "SELECT coalesce(sum(estimated_size), 0)::BIGINT FROM duckdb_tables()
             WHERE schema_name = 'main' AND table_name IN (
                 'samples', 'samples_recent', 'entry_numbers', 'entry_numbers_recent',
                 'entry_flags', 'entry_flags_recent'
             )",
            [],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare(
            "SELECT c.name, sum(recent)::BIGINT, min(oldest), max(newest)
             FROM (
                 SELECT metric_id, count(*) AS recent, min(time) AS oldest, max(time) AS newest
                 FROM all_samples WHERE time >= $1::TIMESTAMP GROUP BY metric_id
             ) counted
             JOIN metrics m ON m.id = counted.metric_id
             JOIN collectors c ON c.id = m.collector_id
             GROUP BY c.name ORDER BY c.name",
        )?;
        let rows = statement.query_map([timestamp(hour_ago)], |row| {
            Ok(CollectorStats {
                name: row.get(0)?,
                rows: None,
                rows_last_hour: row.get(1)?,
                oldest_sample_at: row.get(2)?,
                newest_sample_at: row.get(3)?,
            })
        })?;

        // From collectors' output and from what was said as entries, together.
        let collectors = counted_together(
            rows.collect::<Result<_, _>>()?,
            entry_reads::last_hour(&connection, hour_ago)?,
        );
        Ok(StoreStats {
            engine: "DuckDB",
            size,
            write_ahead_log,
            memory_used,
            memory_limit,
            collectors,
            total_rows: Some(total_rows),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_memory() -> DuckDbStore {
        DuckDbStore::with_connection(
            Connection::open_in_memory().unwrap(),
            Retention::KEEP_EVERYTHING,
        )
        .unwrap()
    }

    #[test]
    fn enforces_the_memory_limit() {
        // With no temp folder DuckDB can't spill, so the limit has to hold.
        let config = Config::default()
            .max_memory("20MB")
            .unwrap()
            .with("temp_directory", "")
            .unwrap();
        let connection = Connection::open_in_memory_with_flags(config).unwrap();

        // Sorting about 100 MB of unique strings needs them all at once.
        let error = connection
            .query_row(
                "SELECT count(*) FROM (
                     SELECT md5(i::VARCHAR) || md5((i + 1)::VARCHAR) || md5((i + 2)::VARCHAR) AS s
                     FROM range(1000000) t(i) ORDER BY s
                 )",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_err();

        assert!(error.to_string().contains("Out of Memory"), "{error}");
    }

    #[test]
    fn a_migration_records_when_it_was_applied_in_utc() {
        let store = in_memory();
        let applied: i64 = store
            .connection
            .query_row(
                "SELECT max(epoch_ms(applied_at)) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let ago = crate::times::now().timestamp_millis() - applied;
        assert!((0..60_000).contains(&ago), "applied {ago}ms ago");
    }

    fn applied_migrations(connection: &Connection) -> i64 {
        connection
            .query_row("SELECT count(*) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn table_exists(connection: &Connection, name: &str) -> bool {
        let count: i64 = connection
            .query_row(
                "SELECT count(*) FROM information_schema.tables WHERE table_name = ?",
                params![name],
                |row| row.get(0),
            )
            .unwrap();
        count > 0
    }

    const FIRST: Migration = Migration {
        name: "first",
        sql: "CREATE TABLE first (id INTEGER)",
    };
    const SECOND: Migration = Migration {
        name: "second",
        sql: "CREATE TABLE second (id INTEGER)",
    };

    #[test]
    fn a_new_database_gets_every_migration_recorded() {
        let store = in_memory();
        assert_eq!(
            applied_migrations(&store.connection),
            MIGRATIONS.len() as i64
        );
    }

    #[test]
    fn a_migration_only_runs_once() {
        let mut connection = Connection::open_in_memory().unwrap();

        migrate(&mut connection, &[FIRST]).unwrap();
        // Running it again would fail, because the table already exists.
        migrate(&mut connection, &[FIRST]).unwrap();

        assert_eq!(applied_migrations(&connection), 1);
    }

    #[test]
    fn a_new_migration_applies_to_an_existing_database() {
        let mut connection = Connection::open_in_memory().unwrap();
        migrate(&mut connection, &[FIRST]).unwrap();

        migrate(&mut connection, &[FIRST, SECOND]).unwrap();

        assert!(table_exists(&connection, "second"));
        assert_eq!(applied_migrations(&connection), 2);
    }

    #[test]
    fn a_failed_migration_changes_nothing_and_stops_later_ones() {
        let mut connection = Connection::open_in_memory().unwrap();
        let broken = Migration {
            name: "broken",
            sql: "CREATE TABLE partial (id INTEGER); THIS IS NOT SQL;",
        };

        assert!(migrate(&mut connection, &[FIRST, broken, SECOND]).is_err());

        assert_eq!(applied_migrations(&connection), 1);
        assert!(!table_exists(&connection, "partial"));
        assert!(!table_exists(&connection, "second"));
    }

    #[test]
    fn migrations_are_not_repeated_after_reopening() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("db");

        DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();
        let store = DuckDbStore::open(&path, "1GB", Retention::default()).unwrap();

        assert_eq!(
            applied_migrations(&store.connection),
            MIGRATIONS.len() as i64
        );
    }

    #[test]
    fn applies_the_memory_limit() {
        let folder = tempfile::tempdir().unwrap();
        let store =
            DuckDbStore::open(&folder.path().join("db"), "512MiB", Retention::default()).unwrap();

        let limit: String = store
            .connection
            .query_row("SELECT current_setting('memory_limit')", [], |row| {
                row.get(0)
            })
            .unwrap();

        assert_eq!(limit, "512.0 MiB");
    }

    #[test]
    fn rejects_an_invalid_memory_limit() {
        let folder = tempfile::tempdir().unwrap();
        assert!(
            DuckDbStore::open(&folder.path().join("db"), "lots", Retention::default()).is_err()
        );
    }
}

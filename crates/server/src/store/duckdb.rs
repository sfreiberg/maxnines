mod reads;
mod upkeep;
mod writes;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeDelta, Utc};
use duckdb::types::{TimeUnit, ToSqlOutput, Value as SqlValue};
use duckdb::{Config, Connection, Transaction, params};

use super::rollups::{EXPIRE_EVERY, Retention, tier_for};
use super::{
    Current, LatestPoint, LatestQuery, MetricsReader, NewSample, PointsQuery, Store, StoreStats,
    StoredMetric, StoredPoints, can_store,
};
use crate::calculations::{CalculationQuery, SMALLEST_STEP, numbered};
use crate::catalog::{Catalog, SharedCatalog};
use crate::metrics::{
    LastSample, Metric, NewestReading, Point, Series, SeriesQuery, SeriesResult, Trend,
};
use crate::times::{self, Timestamp};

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
    /// The metrics and series there are.
    entries: writes::Memory,
}

impl Names {
    fn load(connection: &Connection) -> Result<Self> {
        let mut names = Self::default();
        let mut statement = connection.prepare("SELECT number, host_id FROM hosts")?;
        for row in statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
            let (id, host_id): (i32, String) = row?;
            names.hosts.insert(host_id, id);
        }
        names.entries = writes::Memory::load(connection)?;
        Ok(names)
    }
}

/// What a batch of samples adds, gathered first so it can be written in one go.
#[derive(Default)]
struct Rows {
    hosts: Vec<(i32, String)>,
    entries: writes::Rows,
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
    writes::write_rows(transaction, &rows.entries)
}

pub struct DuckDbStore {
    connection: Connection,
    /// What's in the catalog tables. Empty after a failed write whose reload also
    /// failed, so that the next write loads it afresh rather than trusting names
    /// the rolled-back write added, which would leave samples pointing nowhere.
    names: Option<Names>,
    retention: Retention,
    /// When to next look for old data to delete.
    next_expiry: Timestamp,
    /// The metrics there are, which say which are running totals.
    catalog: SharedCatalog,
    /// How far readings are rolled up, which every metric with any is.
    upkeep: upkeep::Upkeep,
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
        writes::prepare(&connection).context("preparing to store readings")?;
        let names = Names::load(&connection).context("loading metric names")?;
        let upkeep =
            upkeep::Upkeep::load(&connection).context("loading how far readings are rolled up")?;
        Ok(Self {
            connection,
            names: Some(names),
            retention,
            next_expiry: DateTime::<Utc>::MIN_UTC,
            catalog: SharedCatalog::default(),
            upkeep,
        })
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
        writes::delete_host(&transaction, host)?;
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
        let late = self
            .upkeep
            .late_hours(rows.entries.times(), &self.retention);
        let transaction = self.connection.transaction()?;
        write_rows(&transaction, &rows)?;
        upkeep::Upkeep::write_late(&transaction, &late)?;
        transaction.commit()?;
        self.upkeep.noted(late);
        Ok(())
    }

    /// Deletes what's older than it's kept for, once an hour.
    fn expire(&mut self, now: Timestamp) -> Result<bool> {
        if now < self.next_expiry {
            return Ok(false);
        }
        let transaction = self.connection.transaction()?;
        self.upkeep.expire(&transaction, now, &self.retention)?;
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
    fn tidy(&mut self, now: Timestamp) -> Result<bool> {
        let catalog = self.catalog.get();
        Ok(upkeep::sort_next(&mut self.connection, now, MAX_TIDY_ROWS)?
            || self.upkeep.redo_next(&mut self.connection, &catalog)?
            || self
                .upkeep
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
        let Some(read) = reads::Read::of(&connection, query.metric, Some(host))? else {
            return Ok(SeriesResult::default());
        };
        let sql = read.series_sql(host, range.step, tier);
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
        reads::last_reports(&self.connection()?, since, until)
    }

    fn newest(
        &self,
        metric: &Metric,
        _since: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<NewestReading>> {
        let connection = self.connection()?;
        match reads::Read::of(&connection, metric, None)? {
            Some(read) => read.newest(&connection, until),
            None => Ok(Vec::new()),
        }
    }

    fn trends(&self, metric: &Metric, since: Timestamp, until: Timestamp) -> Result<Vec<Trend>> {
        let connection = self.connection()?;
        let Some(read) = reads::Read::of(&connection, metric, None)? else {
            return Ok(Vec::new());
        };
        let sql = read.trends_sql();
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
        let Some(read) = reads::Read::of(&connection, &query.metric, None)? else {
            return Ok(SeriesResult::default());
        };
        let sql = read.calculation_sql(query, &members, step, tier);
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
            Some(host) => reads::current(&connection, host, metrics),
            None => Ok(Vec::new()),
        }
    }

    fn last_reports(&self, until: Timestamp) -> Result<Vec<LastSample>> {
        let connection = self.connection()?;
        reads::last_reports(&connection, DateTime::UNIX_EPOCH, until)
    }

    fn said_as_entries(&self, metric: &Metric) -> Result<bool> {
        let connection = self.connection()?;
        Ok(reads::Read::of(&connection, metric, None)?.is_some())
    }

    fn stored_metrics(&self, host_id: &str) -> Result<Vec<StoredMetric>> {
        let connection = self.connection()?;
        match host_number(&connection, host_id)? {
            Some(host) => reads::stored_metrics(&connection, host),
            None => Ok(Vec::new()),
        }
    }

    fn points(&self, query: &PointsQuery) -> Result<StoredPoints> {
        reads::points(&self.connection()?, query, &self.retention)
    }

    fn latest_points(&self, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
        reads::latest_points(&self.connection()?, query)
    }

    fn series_count(&self) -> Result<u64> {
        let connection = self.connection()?;
        let count: i64 =
            connection.query_row("SELECT count(*) FROM series", [], |row| row.get(0))?;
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
                 'numbers', 'numbers_recent', 'flags', 'flags_recent'
             )",
            [],
            |row| row.get(0),
        )?;
        let collectors = reads::last_hour(&connection, hour_ago)?;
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

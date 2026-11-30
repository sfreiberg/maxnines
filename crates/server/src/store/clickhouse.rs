//! Metrics in ClickHouse, for fleets too big for DuckDB. Everything's kept by name
//! rather than by number, because ClickHouse compresses sorted repeats to almost
//! nothing and works best without joins. It sorts and drops repeated samples itself
//! when it merges, so the only upkeep is rolling up and deleting what's too old.

mod reads;
mod upkeep;
mod writes;

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, TimeDelta, Utc};
use clickhouse::serde::chrono::datetime64::millis;
use clickhouse::{Client, Row};
use serde::{Deserialize, Serialize};
use tokio::runtime::{Builder, Runtime};

use super::rollups::{EXPIRE_EVERY, Retention, tier_for};
use super::{
    CollectorStats, Current, LatestPoint, LatestQuery, MetricsReader, NewSample, PointsQuery,
    Store, StoreStats, StoredMetric, StoredPoints, can_store,
};
use crate::calculations::{Calculation, CalculationQuery, SMALLEST_STEP, numbered};
use crate::catalog::{Catalog, SharedCatalog};
use crate::metrics::{
    LastSample, Metric, NewestReading, Point, Series, SeriesQuery, SeriesResult, Trend,
};
use crate::times::{self, Timestamp};

/// Anything beyond this is skipped, as in the other stores.
const LARGEST_VALUE: &str = "1e300";

const BATCH_EVERY: Duration = Duration::from_secs(1);

/// Picking hosts lists them all, which can be longer than ClickHouse's default.
const MAX_QUERY_BYTES: &str = "67108864";

/// Tables are made here, as ClickHouse has no transactions to make them all at once,
/// so each statement can safely run again, and so can a migration stopped partway.
/// Until the first release there are no upgrade steps: a change to a table is made to
/// the migration that makes it, and a store made before the change is made again.
/// Months keep partitions to a number that can't grow out of hand, whatever times
/// agents send. The hour in the sort order lets a query for what's recent skip
/// everything older.
const MIGRATIONS: &[(&str, &[&str])] = &[(
    "0001_create_tables",
    &[
        // When each host reported, so asking who's current doesn't read the readings.
        "CREATE TABLE IF NOT EXISTS reports (
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             host_id String
         )
         ENGINE = ReplacingMergeTree
         PARTITION BY toStartOfMonth(time)
         ORDER BY (time, host_id)",
        // What hosts read, one reading of one metric for one series at a time. A
        // series is its values in order, which is all there is to tell it by.
        //
        // What each metric's values are, int, float, flag or text, which is whatever
        // its first one was. A number that's had a fraction has a row for each, and is
        // a float.
        "CREATE TABLE IF NOT EXISTS metrics (
             metric String,
             kind   String
         )
         ENGINE = ReplacingMergeTree
         ORDER BY (metric, kind)",
        // Numbers as they were sent, at the time each was read. A running total is
        // kept as the total, and its rate is worked out when it's read.
        "CREATE TABLE IF NOT EXISTS numbers (
             metric  String,
             host_id String,
             series  Array(String),
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             value   Float64 CODEC(Gorilla, ZSTD(1))
         )
         ENGINE = ReplacingMergeTree
         PARTITION BY toStartOfMonth(time)
         ORDER BY (metric, toStartOfHour(time), host_id, series, time)",
        // Yes or no.
        "CREATE TABLE IF NOT EXISTS flags (
             metric  String,
             host_id String,
             series  Array(String),
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             value   Bool
         )
         ENGINE = ReplacingMergeTree
         PARTITION BY toStartOfMonth(time)
         ORDER BY (metric, toStartOfHour(time), host_id, series, time)",
        // Text, only when it changes. Nothing means it stopped.
        "CREATE TABLE IF NOT EXISTS texts (
             metric  String,
             host_id String,
             series  Array(String),
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             value   Nullable(String)
         )
         ENGINE = ReplacingMergeTree
         PARTITION BY toStartOfMonth(time)
         ORDER BY (host_id, metric, series, time)",
        // The latest reading of each series: when it was read, and its value in the
        // column for its kind, or in none of them when its run had nothing to say. A
        // number has the one read before it too, so the latest rate of a running total
        // takes one row to work out. It's written again whenever it changes, and the
        // row with the newest time is the one kept, so a reading that arrives late
        // can't replace a newer one. It's also the list of series there are, which is
        // what limits how many a host can make. It's sorted by metric first, so what's
        // newest of one metric on every host is read without the rest.
        "CREATE TABLE IF NOT EXISTS latest (
             host_id         String,
             metric          String,
             series          Array(String),
             time            DateTime64(3, 'UTC'),
             number          Nullable(Float64),
             flag            Nullable(Bool),
             text            Nullable(String),
             previous_time   Nullable(DateTime64(3, 'UTC')),
             previous_number Nullable(Float64)
         )
         ENGINE = ReplacingMergeTree(time)
         ORDER BY (metric, host_id, series)",
        // What each series of numbers came to, 5 minutes and an hour at a time, as
        // the lowest, highest and total value and how many there were. A running
        // total is rolled up as its rate, a second, which is what a chart of it shows.
        // A span rolled up again is written again with a higher version, which
        // replaces the old rows when ClickHouse merges them, and reads say FINAL until
        // then.
        "CREATE TABLE IF NOT EXISTS rollups_five_minute (
             metric  LowCardinality(String),
             host_id String,
             series  Array(String),
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             low     Float64,
             high    Float64,
             summed  Float64,
             samples UInt64,
             version UInt64
         )
         ENGINE = ReplacingMergeTree(version)
         PARTITION BY toStartOfMonth(time)
         ORDER BY (metric, host_id, series, time)",
        "CREATE TABLE IF NOT EXISTS rollups_hour (
             metric  LowCardinality(String),
             host_id String,
             series  Array(String),
             time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             low     Float64,
             high    Float64,
             summed  Float64,
             samples UInt64,
             version UInt64
         )
         ENGINE = ReplacingMergeTree(version)
         PARTITION BY toStartOfYear(time)
         ORDER BY (metric, host_id, series, time)",
        // A yes or no is never averaged: what's kept of each 5 minutes and hour is
        // whether it was ever yes and whether it was ever no, so a span was always
        // one, always the other, or both.
        "CREATE TABLE IF NOT EXISTS flag_rollups_five_minute (
             metric     LowCardinality(String),
             host_id    String,
             series     Array(String),
             time       DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             ever_true  Bool,
             ever_false Bool,
             version    UInt64
         )
         ENGINE = ReplacingMergeTree(version)
         PARTITION BY toStartOfMonth(time)
         ORDER BY (metric, host_id, series, time)",
        "CREATE TABLE IF NOT EXISTS flag_rollups_hour (
             metric     LowCardinality(String),
             host_id    String,
             series     Array(String),
             time       DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
             ever_true  Bool,
             ever_false Bool,
             version    UInt64
         )
         ENGINE = ReplacingMergeTree(version)
         PARTITION BY toStartOfYear(time)
         ORDER BY (metric, host_id, series, time)",
        // How far readings are rolled up: every hour before this. Every metric is
        // rolled up, so they all get as far, and the row with the highest version is
        // the one there is.
        "CREATE TABLE IF NOT EXISTS rollup_progress (
             done_until DateTime64(3, 'UTC'),
             version    UInt64
         )
         ENGINE = ReplacingMergeTree(version)
         ORDER BY tuple()",
        // Hours that got readings after they were rolled up, to roll up again, by
        // when each starts.
        "CREATE TABLE IF NOT EXISTS rollup_redo (hour DateTime64(3, 'UTC'))
         ENGINE = ReplacingMergeTree
         ORDER BY hour",
    ],
)];

/// One runtime for every store, as the client is async and stores aren't. It's never
/// shut down, because that isn't allowed from the async code a store can be dropped in.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("clickhouse")
            .enable_all()
            .build()
            .expect("starting the ClickHouse runtime")
    })
}

fn wait<T>(work: impl Future<Output = T>) -> T {
    runtime().block_on(work)
}

/// Text for a query. What goes through this comes from the catalog or the server's own
/// list of agents, but agents chose their IDs' labels, so nothing is taken on trust.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "\\'"))
}

#[derive(Row, Serialize)]
struct ReportRow {
    #[serde(with = "millis")]
    time: Timestamp,
    host_id: String,
}

/// What a batch of samples adds, gathered first so it can be written in one go.
#[derive(Default)]
struct Rows {
    reports: Vec<ReportRow>,
    entries: writes::Rows,
}

/// What the writer has to remember between samples.
#[derive(Default)]
struct Memory {
    /// The series there are, and their current text.
    entries: writes::Memory,
}

impl Memory {
    /// For an agent whose rows have been deleted.
    fn forget(&mut self, host: &str) {
        self.entries.forget(host);
    }

    fn add_sample(&mut self, new: &NewSample, rows: &mut Rows, catalog: &Catalog) -> Result<()> {
        anyhow::ensure!(can_store(new.time), "a sample's time is out of range");
        let host = new.host_id.as_str();
        // The newest of what the host said is when it last reported.
        let added = self
            .entries
            .add(host, &new.entries, &mut rows.entries, catalog)?;
        if let Some(time) = added {
            rows.reports.push(ReportRow {
                time,
                host_id: host.to_string(),
            });
        }
        Ok(())
    }

    /// For a batch that may never have reached the database.
    fn take_back(&mut self, rows: Rows) {
        self.entries.take_back(rows.entries);
    }
}

async fn load_memory(client: &Client) -> Result<Memory> {
    Ok(Memory {
        entries: writes::Memory::load(client).await?,
    })
}

async fn migrate(client: &Client, migrations: &[(&str, &[&str])]) -> Result<()> {
    client
        .query(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                 name String,
                 applied_at DateTime64(3, 'UTC') DEFAULT now64(3)
             ) ENGINE = MergeTree ORDER BY name",
        )
        .execute()
        .await
        .context("creating the migrations table")?;

    for (name, statements) in migrations {
        let applied: u64 = client
            .query("SELECT count() FROM schema_migrations WHERE name = ?")
            .bind(*name)
            .fetch_one()
            .await?;
        if applied > 0 {
            continue;
        }
        for statement in *statements {
            client
                .query_raw(statement)
                .execute()
                .await
                .with_context(|| format!("applying migration {name}"))?;
        }
        client
            .query("INSERT INTO schema_migrations (name) VALUES (?)")
            .bind(*name)
            .execute()
            .await?;
    }
    Ok(())
}

pub struct ClickHouseStore {
    client: Client,
    memory: Memory,
    retention: Retention,
    /// When to next look for old data to delete.
    next_expiry: Timestamp,
    /// The last version rollups were written with, as each has to be higher.
    version: u64,
    /// The metrics there are, which say which are running totals.
    catalog: SharedCatalog,
    /// How far readings are rolled up, which every metric with any is.
    upkeep: upkeep::Upkeep,
}

#[derive(Row, Serialize, Deserialize)]
struct RedoRow {
    #[serde(with = "millis")]
    hour: Timestamp,
}

#[derive(Row, Deserialize)]
struct FirstRow {
    #[serde(with = "millis::option")]
    first: Option<Timestamp>,
}

/// A password file's password, without the line break a file usually ends with.
/// Nothing else is taken off, as a password can start or end with a space.
fn file_password(text: &str) -> &str {
    text.strip_suffix('\n')
        .map_or(text, |text| text.strip_suffix('\r').unwrap_or(text))
}

impl ClickHouseStore {
    /// Can be called from anywhere, so it does its waiting on a thread of its own.
    pub fn open(
        url: &str,
        database: &str,
        user: Option<&str>,
        password_file: Option<&Path>,
        retention: Retention,
    ) -> Result<Self> {
        let mut client = Client::default().with_url(url);
        if let Some(user) = user {
            client = client.with_user(user);
        }
        if let Some(path) = password_file {
            let password = std::fs::read_to_string(path)
                .with_context(|| format!("reading password file {}", path.display()))?;
            client = client.with_password(file_password(&password));
        }
        let database = database.to_string();
        std::thread::scope(|scope| {
            let opening = scope.spawn(|| {
                wait(async {
                    client
                        .query_raw(&format!("CREATE DATABASE IF NOT EXISTS `{database}`"))
                        .execute()
                        .await
                        .context("reaching ClickHouse")?;
                    let client = client.clone().with_database(&database);
                    migrate(&client, MIGRATIONS).await?;
                    let memory = load_memory(&client).await?;
                    let upkeep = upkeep::Upkeep::load(&client).await?;
                    anyhow::Ok(Self {
                        client,
                        memory,
                        retention,
                        next_expiry: DateTime::<Utc>::MIN_UTC,
                        version: 0,
                        catalog: SharedCatalog::default(),
                        upkeep,
                    })
                })
            });
            opening
                .join()
                .unwrap_or_else(|_| bail!("opening ClickHouse panicked"))
        })
    }

    async fn insert<T>(&self, table: &str, rows: &[T]) -> Result<()>
    where
        T: Row + Serialize + for<'a> clickhouse::RowWrite<Value<'a> = T>,
    {
        if rows.is_empty() {
            return Ok(());
        }
        let mut insert = self.client.insert::<T>(table).await?;
        for row in rows {
            insert.write(row).await?;
        }
        insert.end().await?;
        Ok(())
    }

    /// Readings first and the list of series, the latest readings, last, so a
    /// delete that fails partway still knows what's left to delete when it's tried
    /// again.
    async fn delete_rows(&self, host_id: &str) -> Result<()> {
        let tables = [
            "reports",
            "numbers",
            "flags",
            "texts",
            "rollups_five_minute",
            "rollups_hour",
            "flag_rollups_five_minute",
            "flag_rollups_hour",
            "latest",
        ];
        for table in tables {
            self.client
                .query(&format!("DELETE FROM {table} WHERE host_id = ?"))
                .bind(host_id)
                .execute()
                .await
                .with_context(|| format!("deleting a host's {table}"))?;
        }
        Ok(())
    }

    async fn write_rows(&self, rows: &Rows) -> Result<()> {
        self.insert("reports", &rows.reports).await?;
        self.write_entries(&rows.entries).await
    }
}

impl ClickHouseStore {
    /// Higher than any before, so a rollup written again replaces the old one. Counting
    /// on from the clock keeps it higher than any from before a restart.
    fn next_version(&mut self) -> u64 {
        let from_the_clock = u64::try_from(times::now().timestamp_millis()).unwrap_or(0);
        self.version = self.version.saturating_add(1).max(from_the_clock);
        self.version
    }

    /// Deletes what's older than it's kept for, once an hour.
    fn expire(&mut self, now: Timestamp) -> Result<bool> {
        if now < self.next_expiry {
            return Ok(false);
        }
        let statements = self.expired(now);
        wait(async {
            for statement in &statements {
                self.client
                    .query_raw(statement)
                    .execute()
                    .await
                    .context("deleting old metrics")?;
            }
            anyhow::Ok(())
        })?;
        self.next_expiry = now + EXPIRE_EVERY;
        Ok(false)
    }
}

impl Store for ClickHouseStore {
    /// ClickHouse wants few, large inserts, about one a second.
    fn batch_every(&self) -> Duration {
        BATCH_EVERY
    }

    fn write(&mut self, samples: &[NewSample]) -> Result<()> {
        let catalog = self.catalog.get();
        let mut rows = Rows::default();
        for new in samples {
            if let Err(error) = self.memory.add_sample(new, &mut rows, &catalog) {
                self.memory.take_back(rows);
                return Err(error);
            }
        }
        let read_at: Vec<Timestamp> = rows.entries.times().collect();
        if let Err(error) = self.note_late(read_at) {
            self.memory.take_back(rows);
            return Err(error);
        }
        let result = wait(self.write_rows(&rows));
        if result.is_err() {
            // None of it may have reached the database, so it all has to go again.
            self.memory.take_back(rows);
        }
        result
    }

    fn use_catalog(&mut self, catalog: SharedCatalog) {
        self.catalog = catalog;
    }

    fn reader(&self) -> Result<Arc<dyn MetricsReader>> {
        Ok(Arc::new(ClickHouseReader {
            client: self.client.clone(),
            retention: self.retention,
        }))
    }

    /// Hours to roll up again come first, as charts are wrong until they are, then new
    /// hours, then deleting.
    fn tidy(&mut self, now: Timestamp) -> Result<bool> {
        Ok(self.redo_next()? || self.roll_up_next(now)? || self.expire(now)?)
    }

    fn delete_host(&mut self, host_id: &str) -> Result<()> {
        wait(self.delete_rows(host_id))?;
        self.memory.forget(host_id);
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

/// A moment written into SQL as one of ClickHouse's own, to the millisecond as they're
/// all kept.
fn moment(time: Timestamp) -> String {
    format!(
        "toDateTime64('{}', 3, 'UTC')",
        time.format("%Y-%m-%d %H:%M:%S%.3f")
    )
}

/// A length of time written into SQL, in milliseconds, as the times it's added to are.
fn interval(length: TimeDelta) -> String {
    format!("toIntervalMillisecond({})", length.num_milliseconds())
}

/// The start of the span of `step` that `time` falls in, counted from 1970.
fn bucket_of(time: &str, step: TimeDelta) -> String {
    format!("toStartOfInterval({time}, {})", interval(step))
}

fn time_between(from: Timestamp, to: Timestamp, upper: &str) -> String {
    format!("time >= {} AND time {upper} {}", moment(from), moment(to))
}

#[derive(Row, Deserialize)]
struct PointRow {
    series: String,
    #[serde(with = "millis")]
    bucket: Timestamp,
    avg: f64,
    min: f64,
    max: f64,
    total: u64,
}

#[derive(Row, Deserialize)]
struct LineRow {
    line: String,
    #[serde(with = "millis")]
    bucket: Timestamp,
    value: f64,
    total: u64,
}

#[derive(Row, Deserialize)]
struct LastRow {
    host_id: String,
    #[serde(with = "millis")]
    newest: Timestamp,
}

#[derive(Row, Deserialize)]
struct TrendRow {
    host_id: String,
    series: String,
    #[serde(with = "millis")]
    time: Timestamp,
    value: f64,
    #[serde(with = "millis")]
    first_time: Timestamp,
    samples: u64,
    slope: f64,
}

#[derive(Row, Deserialize)]
struct CollectorRow {
    name: String,
    rows: u64,
    #[serde(with = "millis")]
    oldest: Timestamp,
    #[serde(with = "millis")]
    newest: Timestamp,
}

#[derive(Row, Deserialize)]
struct SizeRow {
    size: String,
    rows: u64,
}

struct ClickHouseReader {
    client: Client,
    retention: Retention,
}

impl MetricsReader for ClickHouseReader {
    fn series(&self, query: &SeriesQuery) -> Result<SeriesResult> {
        let range = query.range;
        let host = format!("host_id = {}", quoted(query.host_id));
        let span = (range.from, range.to);
        let tier = tier_for(range.step, range.from, times::now(), &self.retention);
        let Some(read) = reads::Read::of(&self.client, query.metric, Some(query.host_id))? else {
            return Ok(SeriesResult::default());
        };
        let (cells, mean, overall) = (read.cells(&host, span, tier), read.mean(), read.overall());
        // One that stayed at zero is still shown, after the busier ones, as a
        // chart without it looks like it isn't being read.
        // Ranked in one pass, as ClickHouse would work a `WITH` out again for each use.
        let sql = format!(
            "SELECT series, bucket, low_v AS min, high_v AS max, mean_v AS avg,
                    toUInt64(lines) AS total
             FROM (
                 SELECT *, max(position) OVER () AS lines FROM (
                     SELECT *, dense_rank() OVER (ORDER BY overall DESC, series) AS position
                     FROM (
                         SELECT *, {overall} AS overall
                         FROM (
                             SELECT series, {bucket} AS bucket,
                                    {mean} AS mean_v,
                                    min(low) AS low_v, max(high) AS high_v,
                                    sum(summed) AS sum_v, sum(samples) AS rows_v
                             FROM ({cells}) {only}
                             GROUP BY series, bucket
                         )
                     )
                 )
             )
             WHERE position <= {max_series}
             ORDER BY series, bucket",
            bucket = bucket_of("t", range.step),
            max_series = query.max_series,
            only = query.only.map_or_else(String::new, |name| format!(
                "WHERE series = {}",
                quoted(name)
            )),
        );
        let rows: Vec<PointRow> = wait(self.client.query_raw(&sql).fetch_all())?;

        let mut result = SeriesResult::default();
        let mut total = 0;
        for row in rows {
            total = row.total as usize;
            let point = Point {
                time: row.bucket,
                avg: row.avg,
                min: row.min,
                max: row.max,
            };
            match result.series.last_mut() {
                Some(series) if series.name == row.series => series.points.push(point),
                _ => result.series.push(Series {
                    name: row.series,
                    points: vec![point],
                }),
            }
        }
        result.hidden = total.saturating_sub(result.series.len());
        Ok(result)
    }

    fn last_samples(&self, since: Timestamp, until: Timestamp) -> Result<Vec<LastSample>> {
        let sql = format!(
            "SELECT host_id, max(time) AS newest FROM reports WHERE {} GROUP BY host_id",
            time_between(since, until, "<=")
        );
        let rows: Vec<LastRow> = wait(self.client.query_raw(&sql).fetch_all())?;
        Ok(rows
            .into_iter()
            .map(|row| LastSample {
                host_id: row.host_id,
                time: row.newest,
            })
            .collect())
    }

    fn newest(
        &self,
        metric: &Metric,
        _since: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<NewestReading>> {
        match reads::Read::of(&self.client, metric, None)? {
            Some(read) => read.newest(&self.client, until),
            None => Ok(Vec::new()),
        }
    }

    /// The slope is a change each second. Times are counted in seconds from the start,
    /// as seconds since 1970 are big enough to cost the fit its precision.
    fn trends(&self, metric: &Metric, since: Timestamp, until: Timestamp) -> Result<Vec<Trend>> {
        let scope = time_between(since, until, "<=");
        let Some(read) = reads::Read::of(&self.client, metric, None)? else {
            return Ok(Vec::new());
        };
        let values = read.computed(&scope);
        let sql = format!(
            "SELECT host_id, series, max(t) AS time, argMax(v, t) AS value,
                    min(t) AS first_time, count() AS samples,
                    tupleElement(simpleLinearRegression(toFloat64(t - {since}), v), 1) AS slope
             FROM ({values})
             GROUP BY host_id, series
             HAVING time > first_time
             ORDER BY host_id, series",
            since = moment(since),
        );
        let rows: Vec<TrendRow> = wait(self.client.query_raw(&sql).fetch_all())?;
        Ok(rows
            .into_iter()
            .filter(|row| row.slope.is_finite())
            .map(|row| Trend {
                host_id: row.host_id,
                series: row.series,
                time: row.time,
                value: row.value,
                first_time: row.first_time,
                samples: row.samples,
                slope_per_sec: row.slope,
            })
            .collect())
    }

    fn calculate(&self, query: &CalculationQuery) -> Result<SeriesResult> {
        if query.members.is_empty() {
            return Ok(SeriesResult::default());
        }
        let (groups, places) = numbered(&query.members);
        let hosts: Vec<String> = query
            .members
            .iter()
            .map(|member| quoted(&member.host_id))
            .collect();
        let hosts = hosts.join(", ");

        let range = query.range;
        let step = range.step.max(SMALLEST_STEP);
        // The list of hosts is by far the longest part of the query, so it's only
        // written once, and the list of groups only if there's more than one.
        let (places, line) = if query.by_series {
            (String::new(), "series".to_string())
        } else if groups.len() == 1 {
            (String::new(), "'0'".to_string())
        } else {
            let places: Vec<String> = places.iter().map(ToString::to_string).collect();
            (
                format!(", [{}] AS places", places.join(", ")),
                "toString(transform(host_id, chosen, places, 0))".to_string(),
            )
        };
        let chosen = "has(chosen, host_id)";
        let span = (range.from, range.to);
        let tier = tier_for(step, range.from, times::now(), &self.retention);
        let Some(read) = reads::Read::of(&self.client, &query.metric, None)? else {
            return Ok(SeriesResult::default());
        };
        let (cells, mean) = (read.cells(chosen, span, tier), read.mean());
        let combined = match query.calculation {
            Calculation::Avg => "avg(v)",
            Calculation::Sum => "sum(v)",
            Calculation::Min => "min(v)",
            Calculation::Max => "max(v)",
            Calculation::Count => "toFloat64(count())",
        };
        // Ranked in one pass, as ClickHouse would work a `WITH` out again for each use.
        let sql = format!(
            "WITH [{hosts}] AS chosen{places}
             SELECT line, bucket, toFloat64(combined) AS value,
                    toUInt64(lines) AS total
             FROM (
                 SELECT *, max(position) OVER () AS lines FROM (
                     SELECT *, dense_rank() OVER (ORDER BY overall DESC, line) AS position
                     FROM (
                         SELECT *, avg(combined) OVER (PARTITION BY line) AS overall
                         FROM (
                             SELECT line, bucket, {combined} AS combined FROM (
                                 SELECT {line} AS line, host_id, series,
                                        {bucket} AS bucket,
                                        {mean} AS v
                                 FROM ({cells})
                                 GROUP BY line, host_id, series, bucket
                             )
                             WHERE bucket + {step} <= {to}
                             GROUP BY line, bucket
                         )
                     )
                 )
             )
             WHERE position <= {max_lines}
             ORDER BY line, bucket",
            bucket = bucket_of("t", step),
            step = interval(step),
            to = moment(range.to),
            max_lines = query.max_lines,
        );
        let rows: Vec<LineRow> = wait(
            self.client
                .query_raw(&sql)
                .with_setting("max_query_size", MAX_QUERY_BYTES)
                .fetch_all(),
        )?;

        let name_of = |line: &str| match line.parse::<usize>() {
            Ok(place) if !query.by_series => groups.get(place).map(ToString::to_string),
            _ => Some(line.to_string()),
        };
        let mut result = SeriesResult::default();
        let mut total = 0;
        for row in rows {
            total = row.total as usize;
            let point = Point {
                time: row.bucket,
                avg: row.value,
                min: row.value,
                max: row.value,
            };
            let name = name_of(&row.line).unwrap_or_default();
            match result.series.last_mut() {
                Some(series) if series.name == name => series.points.push(point),
                _ => result.series.push(Series {
                    name,
                    points: vec![point],
                }),
            }
        }
        result.series.sort_by(|a, b| a.name.cmp(&b.name));
        result.hidden = total.saturating_sub(result.series.len());
        Ok(result)
    }

    fn current(&self, host_id: &str, metrics: &[&Metric]) -> Result<Vec<Current>> {
        reads::current(&self.client, host_id, metrics)
    }

    fn last_reports(&self, until: Timestamp) -> Result<Vec<LastSample>> {
        reads::last_reports(&self.client, until)
    }

    fn said_as_entries(&self, metric: &Metric) -> Result<bool> {
        Ok(reads::Read::of(&self.client, metric, None)?.is_some())
    }

    fn stored_metrics(&self, host_id: &str) -> Result<Vec<StoredMetric>> {
        reads::stored_metrics(&self.client, host_id)
    }

    fn points(&self, query: &PointsQuery) -> Result<StoredPoints> {
        reads::points(&self.client, query, &self.retention)
    }

    fn latest_points(&self, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
        reads::latest_points(&self.client, query)
    }

    fn series_count(&self) -> Result<u64> {
        let count = self
            .client
            .query("SELECT count() FROM latest FINAL")
            .fetch_one();
        Ok(wait(count)?)
    }

    /// Sizes come from ClickHouse's own records of its files, which cost nothing to read.
    /// Rows by collector only cover the last hour, as a count of everything would read
    /// every metric on every look at the Server page.
    fn stats(&self, hour_ago: Timestamp) -> Result<StoreStats> {
        let size: SizeRow = wait(
            self.client
                .query(
                    "SELECT formatReadableSize(sum(bytes_on_disk)) AS size, sum(rows) AS rows
                     FROM system.parts WHERE active AND database = currentDatabase()
                       AND table IN ('numbers', 'flags')",
                )
                .fetch_one(),
        )?;
        let memory_used: String = wait(
            self.client
                .query(
                    "SELECT formatReadableSize(value) FROM system.metrics
                     WHERE metric = 'MemoryTracking'",
                )
                .fetch_one(),
        )?;
        // Counted under what their metrics' names start with.
        let sql = format!(
            "SELECT splitByChar('.', metric)[1] AS name, count() AS rows,
                    min(time) AS oldest, max(time) AS newest
             FROM (
                 SELECT metric, time FROM numbers WHERE time >= {hour_ago}
                 UNION ALL
                 SELECT metric, time FROM flags WHERE time >= {hour_ago}
             )
             GROUP BY name ORDER BY name",
            hour_ago = moment(hour_ago),
        );
        let rows: Vec<CollectorRow> = wait(self.client.query_raw(&sql).fetch_all())?;
        let collectors = rows
            .into_iter()
            .map(|row| {
                CollectorStats {
                    name: row.name,
                    // Counting all time per collector would scan the whole table.
                    rows: None,
                    rows_last_hour: i64::try_from(row.rows).unwrap_or(i64::MAX),
                    oldest_sample_at: row.oldest,
                    newest_sample_at: row.newest,
                }
            })
            .collect();
        Ok(StoreStats {
            engine: "ClickHouse",
            size: size.size,
            write_ahead_log: "None".to_string(),
            memory_used,
            memory_limit: "Set by ClickHouse".to_string(),
            collectors,
            total_rows: i64::try_from(size.rows).ok(),
        })
    }
}

#[cfg(test)]
mod quoting {
    use super::quoted;

    #[test]
    fn text_can_not_break_out_of_its_quotes() {
        assert_eq!(quoted("plain"), "'plain'");
        assert_eq!(quoted("it's"), r"'it\'s'");
        assert_eq!(quoted(r"back\"), r"'back\\'");
        assert_eq!(quoted(r"\' OR 1=1"), r"'\\\' OR 1=1'");
    }
}

#[cfg(test)]
mod password_files {
    use super::file_password;

    #[test]
    fn only_the_line_break_a_file_ends_with_is_taken_off() {
        assert_eq!(file_password("s3cret\n"), "s3cret");
        assert_eq!(file_password("s3cret\r\n"), "s3cret");
        assert_eq!(file_password(" s3cret "), " s3cret ");
        assert_eq!(file_password(" s3cret \n"), " s3cret ");
        assert_eq!(file_password("s3cret\n\n"), "s3cret\n");
    }
}

#[cfg(all(test, feature = "clickhouse-tests"))]
mod tests {
    use super::*;

    type TestStore = ClickHouseStore;

    fn url() -> String {
        std::env::var("MAXNINES_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:18123".to_string())
    }

    /// A name of its own for every test, as tests run at the same time. Process IDs
    /// come round again and databases are left behind, so it has when this run
    /// started in it too, or a later run could find an old run's rows.
    pub(super) fn new_database() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        static RUN: std::sync::LazyLock<i64> =
            std::sync::LazyLock::new(|| crate::times::now().timestamp());
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("test_{}_{}_{next}", *RUN, std::process::id())
    }

    pub(super) fn opened(database: &str) -> TestStore {
        ClickHouseStore::open(&url(), database, None, None, Retention::KEEP_EVERYTHING).unwrap()
    }

    pub(super) fn with_retention(retention: Retention) -> TestStore {
        ClickHouseStore::open(&url(), &new_database(), None, None, retention).unwrap()
    }

    fn count(store: &TestStore, sql: &str) -> u64 {
        wait(store.client.query(sql).fetch_one()).unwrap()
    }

    #[test]
    fn migrations_are_not_repeated_after_reopening() {
        let database = new_database();
        opened(&database);
        let store = opened(&database);
        assert_eq!(
            count(&store, "SELECT count() FROM schema_migrations"),
            MIGRATIONS.len() as u64
        );
    }

    #[test]
    fn a_password_stays_out_of_errors() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("password");
        std::fs::write(&path, "hunter2-not-in-logs\n").unwrap();

        let error = ClickHouseStore::open(
            &url(),
            "x",
            Some("nobody"),
            Some(&path),
            Retention::default(),
        )
        .err()
        .expect("that user doesn't exist");

        assert!(!format!("{error:#}").contains("hunter2"), "{error:#}");
    }

    #[test]
    fn a_server_that_can_not_be_reached_says_so() {
        let result =
            ClickHouseStore::open("http://127.0.0.1:1", "x", None, None, Retention::default());
        let error = result.err().expect("nothing's listening there");
        assert!(
            format!("{error:#}").contains("reaching ClickHouse"),
            "{error:#}"
        );
    }
}

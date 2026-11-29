//! Keeping entries in DuckDB: rolling each finished hour up, so long ranges are
//! quick and outlast the readings, and deleting what's older than it's kept for.
//!
//! Every metric with numbers or yes-or-nos is rolled up, whether or not anything
//! describes it, so one hour is done for all of them at once and how far that's
//! got is one moment. A number keeps its lowest, highest, total and count for each
//! 5 minutes and hour, so a spike survives and an average stays exact. A running
//! total is rolled up as its rate, which is what a chart of it shows. A yes or no
//! is never averaged: it keeps whether it was ever yes and ever no.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use chrono::DateTime;
use duckdb::{Connection, Transaction, params};

use super::super::rollups::{
    FIVE_MINUTES, HOUR, RATE_LEAD, Retention, full_resolution_cutoff, hours_to_redo, is_due,
    kept_since,
};
use super::{LARGEST_VALUE, bucket_of, timestamp, timestamp_literal};
use crate::catalog::Catalog;
use crate::times::{self, Timestamp, hour_of};

/// Where rollups of numbers and of yes-or-nos are kept, 5 minutes and an hour at a
/// time.
const ROLLUPS: [&str; 4] = [
    "entry_rollups_five_minute",
    "entry_rollups_hour",
    "entry_flag_rollups_five_minute",
    "entry_flag_rollups_hour",
];

/// How far rolling entries up has got, as the database has it.
#[derive(Default)]
pub(super) struct Upkeep {
    /// Every hour before this is rolled up, once any is, as kept in
    /// `entry_rollup_progress`.
    done_until: Option<Timestamp>,
    /// Hours to roll up again, as kept in `entry_rollup_redo`.
    redo: BTreeSet<Timestamp>,
}

impl Upkeep {
    pub(super) fn load(connection: &Connection) -> Result<Self> {
        let done_until = connection.query_row(
            "SELECT max(done_until) FROM entry_rollup_progress",
            [],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare("SELECT hour FROM entry_rollup_redo")?;
        let redo = statement
            .query_map([], |row| row.get(0))?
            .collect::<duckdb::Result<_>>()?;
        Ok(Self { done_until, redo })
    }

    /// Hours that readings at these times land in that are already rolled up, and
    /// not yet waiting to be rolled up again.
    pub(super) fn late_hours(
        &self,
        times: impl IntoIterator<Item = Timestamp>,
        retention: &Retention,
    ) -> BTreeSet<Timestamp> {
        let Some(done_until) = self.done_until else {
            return BTreeSet::new();
        };
        let full_since = kept_since(times::now(), retention.full);
        let mut hours = hours_to_redo(times, done_until, full_since);
        hours.retain(|hour| !self.redo.contains(hour));
        hours
    }

    /// Notes hours to roll up again, in the transaction that stores what was late.
    pub(super) fn write_late(
        transaction: &Transaction<'_>,
        hours: &BTreeSet<Timestamp>,
    ) -> Result<()> {
        for hour in hours {
            transaction.execute(
                "INSERT INTO entry_rollup_redo VALUES (?)",
                [timestamp(*hour)],
            )?;
        }
        Ok(())
    }

    /// Remembers hours noted by [`Self::write_late`], once they're stored.
    pub(super) fn noted(&mut self, hours: BTreeSet<Timestamp>) {
        self.redo.extend(hours);
    }

    /// Rolls up the next finished hour, in one transaction with how far that's got.
    /// Hours without a single reading are skipped over, so a gap costs nothing.
    pub(super) fn roll_up_next(
        &mut self,
        connection: &mut Connection,
        catalog: &Catalog,
        now: Timestamp,
    ) -> Result<bool> {
        let start = self.done_until.unwrap_or(DateTime::UNIX_EPOCH);
        let first: Option<Timestamp> = connection
            .query_row(
                "SELECT least(
                     (SELECT min(time) FROM entry_all_numbers WHERE time >= $1::TIMESTAMP),
                     (SELECT min(time) FROM entry_all_flags WHERE time >= $1::TIMESTAMP)
                 )",
                [timestamp(start)],
                |row| row.get(0),
            )
            .context("finding the first entry to roll up")?;
        let Some(first) = first else {
            return Ok(false);
        };
        let hour = start.max(hour_of(first));
        if !is_due(hour, now) {
            return Ok(false);
        }
        let totals = totals(connection, catalog)?;
        let transaction = connection.transaction()?;
        roll_up_hour(&transaction, &totals, hour)?;
        transaction.execute("DELETE FROM entry_rollup_progress", [])?;
        transaction.execute(
            "INSERT INTO entry_rollup_progress VALUES (?)",
            [timestamp(hour + HOUR)],
        )?;
        transaction.commit()?;
        self.done_until = Some(hour + HOUR);
        Ok(true)
    }

    /// Rolls up the earliest hour that got readings after it was rolled up, again.
    pub(super) fn redo_next(
        &mut self,
        connection: &mut Connection,
        catalog: &Catalog,
    ) -> Result<bool> {
        let Some(hour) = self.redo.first().copied() else {
            return Ok(false);
        };
        let totals = totals(connection, catalog)?;
        let transaction = connection.transaction()?;
        if self.done_until.is_some_and(|done| done > hour) {
            for table in ROLLUPS {
                transaction.execute(
                    &format!(
                        "DELETE FROM {table}
                         WHERE time >= $1::TIMESTAMP AND time < $2::TIMESTAMP"
                    ),
                    [timestamp(hour), timestamp(hour + HOUR)],
                )?;
            }
            roll_up_hour(&transaction, &totals, hour)?;
        }
        transaction.execute(
            "DELETE FROM entry_rollup_redo WHERE hour = ?",
            [timestamp(hour)],
        )?;
        transaction.commit()?;
        self.redo.remove(&hour);
        Ok(true)
    }

    /// Deletes what's older than it's kept for. Readings go only once they're
    /// rolled up, and text only once something newer replaced it, as text is only
    /// saved when it changes. The latest reading of a series stays however old it
    /// is, as it's still the latest.
    pub(super) fn expire(
        &self,
        transaction: &Transaction<'_>,
        now: Timestamp,
        retention: &Retention,
    ) -> Result<()> {
        let cutoff =
            full_resolution_cutoff(now, retention, self.done_until, self.redo.first().copied());
        // Nothing is from before 1970, so there's nothing to delete before then.
        let after_1970 = |cutoff: &Timestamp| *cutoff > DateTime::UNIX_EPOCH;
        if let Some(cutoff) = cutoff.filter(after_1970) {
            let readings = [
                "entry_numbers",
                "entry_numbers_recent",
                "entry_flags",
                "entry_flags_recent",
            ];
            for table in readings {
                transaction.execute(
                    &format!("DELETE FROM {table} WHERE time < $1::TIMESTAMP"),
                    [timestamp(cutoff)],
                )?;
            }
            transaction.execute(
                "DELETE FROM entry_texts WHERE time < $1::TIMESTAMP
                 AND (series_id, time) NOT IN (
                     SELECT series_id, max(time) FROM entry_texts GROUP BY series_id
                 )",
                [timestamp(cutoff)],
            )?;
        }
        let five_minute = Some(retention.five_minute);
        let kept =
            ROLLUPS
                .into_iter()
                .zip([five_minute, retention.hour, five_minute, retention.hour]);
        for (table, kept) in kept {
            let cutoff = kept.and_then(|kept| kept_since(now, kept));
            if let Some(cutoff) = cutoff.filter(after_1970) {
                transaction.execute(
                    &format!("DELETE FROM {table} WHERE time < $1::TIMESTAMP"),
                    [timestamp(cutoff)],
                )?;
            }
        }
        Ok(())
    }
}

/// The numbers of the stored metrics that are running totals, which is what their
/// descriptions say. One nothing describes is rolled up as the numbers it was sent
/// as.
fn totals(connection: &Connection, catalog: &Catalog) -> Result<Vec<i32>> {
    let mut statement =
        connection.prepare("SELECT id, name FROM entry_metrics WHERE kind IN ('int', 'float')")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, i32>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut totals = Vec::new();
    for row in rows {
        let (id, name) = row?;
        let described = catalog.find_known(&name);
        if described.is_some_and(|metric| metric.stored.as_ref().is_some_and(|stored| stored.total))
        {
            totals.push(id);
        }
    }
    Ok(totals)
}

/// Rolls up one hour of every metric: each 5 minutes from the readings, and then
/// the hour from those. A rate reads from a little before the hour, for its first
/// reading's one before. The numbers of metrics come from the database itself.
fn roll_up_hour(connection: &Connection, totals: &[i32], hour: Timestamp) -> Result<()> {
    let end = hour + HOUR;
    let bucket = bucket_of("time", FIVE_MINUTES);
    let (from, to) = (timestamp_literal(hour), timestamp_literal(end));
    let listed: Vec<String> = totals.iter().map(ToString::to_string).collect();
    let listed = listed.join(", ");
    let not_totals = if totals.is_empty() {
        String::new()
    } else {
        format!("AND metric_id NOT IN ({listed})")
    };
    connection
        .execute(
            &format!(
                "INSERT INTO entry_rollups_five_minute
                 SELECT metric_id, series_id, {bucket} AS bucket,
                        min(value), max(value), sum(value), count(*)
                 FROM entry_all_numbers
                 WHERE time >= {from} AND time < {to} AND abs(value) <= {LARGEST_VALUE}
                       {not_totals}
                 GROUP BY metric_id, series_id, bucket"
            ),
            [],
        )
        .context("rolling up 5 minutes of numbers")?;
    if !totals.is_empty() {
        connection
            .execute(
                &format!(
                    "INSERT INTO entry_rollups_five_minute
                     SELECT metric_id, series_id, {bucket} AS bucket,
                            min(v), max(v), sum(v), count(*)
                     FROM (
                         SELECT metric_id, series_id, time,
                                CASE WHEN value < lag(value) OVER reading THEN 0
                                     ELSE value - lag(value) OVER reading END
                                    / NULLIF(epoch(time - lag(time) OVER reading), 0) AS v
                         FROM entry_all_numbers
                         WHERE metric_id IN ({listed}) AND time >= {lead} AND time < {to}
                         WINDOW reading AS (PARTITION BY series_id ORDER BY time)
                     )
                     WHERE time >= {from} AND abs(v) <= {LARGEST_VALUE}
                     GROUP BY metric_id, series_id, bucket",
                    lead = timestamp_literal(hour - RATE_LEAD),
                ),
                [],
            )
            .context("rolling up 5 minutes of running totals")?;
    }
    connection
        .execute(
            &format!(
                "INSERT INTO entry_rollups_hour
                 SELECT metric_id, series_id, {from},
                        min(low), max(high), sum(summed), sum(samples)::BIGINT
                 FROM entry_rollups_five_minute
                 WHERE time >= {from} AND time < {to}
                 GROUP BY metric_id, series_id"
            ),
            [],
        )
        .context("rolling up an hour of numbers")?;
    connection
        .execute(
            &format!(
                "INSERT INTO entry_flag_rollups_five_minute
                 SELECT metric_id, series_id, {bucket} AS bucket,
                        bool_or(value), bool_or(NOT value)
                 FROM entry_all_flags
                 WHERE time >= {from} AND time < {to}
                 GROUP BY metric_id, series_id, bucket"
            ),
            [],
        )
        .context("rolling up 5 minutes of yes-or-nos")?;
    connection
        .execute(
            &format!(
                "INSERT INTO entry_flag_rollups_hour
                 SELECT metric_id, series_id, {from}, bool_or(ever_true), bool_or(ever_false)
                 FROM entry_flag_rollups_five_minute
                 WHERE time >= {from} AND time < {to}
                 GROUP BY metric_id, series_id"
            ),
            [],
        )
        .context("rolling up an hour of yes-or-nos")?;
    Ok(())
}

/// The tables new readings land in, each with the sorted one its finished hours
/// move to.
const SORTED: [(&str, &str); 2] = [
    ("entry_numbers_recent", "entry_numbers"),
    ("entry_flags_recent", "entry_flags"),
];

/// Moves part of a finished hour of readings into their sorted table, if any are
/// waiting to be. A piece at a time, so that writes aren't kept waiting and a
/// bigger fleet doesn't need more memory.
pub(super) fn sort_next(
    connection: &mut Connection,
    now: Timestamp,
    max_rows: i64,
) -> Result<bool> {
    for (recent, sorted) in SORTED {
        if sort_piece(connection, recent, sorted, now, max_rows)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Moves a piece of one metric's finished hour from `recent` to `sorted`, in one
/// transaction, so nothing can be lost or seen twice. Series are moved in order, so
/// each one's rows stay together however many pieces its metric takes.
fn sort_piece(
    connection: &mut Connection,
    recent: &str,
    sorted: &str,
    now: Timestamp,
    max_rows: i64,
) -> Result<bool> {
    let found = connection.query_row(
        &format!(
            "SELECT metric_id, date_trunc('hour', time) FROM {recent}
             WHERE time < $1::TIMESTAMP LIMIT 1"
        ),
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
    let (rows, first, last): (i64, i64, i64) = connection.query_row(
        &format!("SELECT count(*), min(series_id), max(series_id) FROM {recent} {chosen}"),
        params![metric, timestamp(hour), timestamp(hour + HOUR)],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let pieces = (rows + max_rows - 1) / max_rows;
    let up_to = first + (last - first) / pieces.max(1);

    let piece = format!("{chosen} AND series_id <= $4");
    let values = params![metric, timestamp(hour), timestamp(hour + HOUR), up_to];
    // A series has one reading at a moment, so anything more is an entry sent
    // twice, which the writer only catches for a series' two newest readings once
    // it's been restarted. That covers rows that arrived late for an hour already
    // sorted too.
    let already_sorted = format!(
        "SELECT series_id, time FROM {sorted}
         WHERE metric_id = {metric}
           AND time >= {hour} AND time < {next_hour}
           AND series_id BETWEEN {first} AND {up_to}",
        hour = timestamp_literal(hour),
        next_hour = timestamp_literal(hour + HOUR),
    );
    let transaction = connection.transaction()?;
    transaction.execute(
        &format!(
            "INSERT INTO {sorted}
             SELECT DISTINCT ON (series_id, time) r.*
             FROM {recent} r
             ANTI JOIN ({already_sorted}) sorted USING (series_id, time)
             {piece}
             ORDER BY series_id, time"
        ),
        values,
    )?;
    transaction.execute(&format!("DELETE FROM {recent} {piece}"), values)?;
    transaction.commit()?;
    Ok(true)
}

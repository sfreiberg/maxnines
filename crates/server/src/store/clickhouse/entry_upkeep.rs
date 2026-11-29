//! Keeping entries in ClickHouse: rolling each finished hour up, so long ranges are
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
use clickhouse::serde::chrono::datetime64::millis;
use clickhouse::{Client, Row};
use serde::{Deserialize, Serialize};

use super::super::rollups::{
    FIVE_MINUTES, HOUR, RATE_LEAD, full_resolution_cutoff, hours_to_redo, is_due, kept_since,
};
use super::{
    ClickHouseStore, FirstRow, LARGEST_VALUE, RedoRow, bucket_of, moment, quoted, time_between,
    wait,
};
use crate::times::{self, Timestamp, hour_of};

/// How far rolling entries up has got, as the database has it.
#[derive(Default)]
pub(super) struct Upkeep {
    /// Every hour before this is rolled up, once any is, as kept in
    /// `entry_rollup_progress`.
    done_until: Option<Timestamp>,
    /// Hours to roll up again, as kept in `entry_rollup_redo`.
    redo: BTreeSet<Timestamp>,
}

#[derive(Row, Serialize, Deserialize)]
struct Progress {
    #[serde(with = "millis")]
    done_until: Timestamp,
    version: u64,
}

impl Upkeep {
    pub(super) async fn load(client: &Client) -> Result<Self> {
        let progress: Vec<Progress> = client
            .query(
                "SELECT done_until, version FROM entry_rollup_progress
                 ORDER BY version DESC LIMIT 1",
            )
            .fetch_all()
            .await
            .context("loading how far entries are rolled up")?;
        let redo: Vec<RedoRow> = client
            .query("SELECT hour FROM entry_rollup_redo FINAL")
            .fetch_all()
            .await
            .context("loading the hours of entries to roll up again")?;
        Ok(Self {
            done_until: progress.first().map(|row| row.done_until),
            redo: redo.into_iter().map(|row| row.hour).collect(),
        })
    }
}

impl ClickHouseStore {
    /// Notes the hours that readings at these times land in that are already rolled
    /// up, to be rolled up again. Noted before the readings are stored, so an hour
    /// can't be left out: if they then fail, the hour is only rolled up again with
    /// nothing new.
    pub(super) fn note_late_entries(
        &mut self,
        times: impl IntoIterator<Item = Timestamp>,
    ) -> Result<()> {
        let Some(done_until) = self.entry_upkeep.done_until else {
            return Ok(());
        };
        let full_since = kept_since(times::now(), self.retention.full);
        let mut hours = hours_to_redo(times, done_until, full_since);
        hours.retain(|hour| !self.entry_upkeep.redo.contains(hour));
        if hours.is_empty() {
            return Ok(());
        }
        let redo: Vec<RedoRow> = hours.iter().map(|hour| RedoRow { hour: *hour }).collect();
        wait(self.insert("entry_rollup_redo", &redo))?;
        self.entry_upkeep.redo.extend(hours);
        Ok(())
    }

    /// The stored metrics that are running totals, which is what their descriptions
    /// say, each quoted for a query. One nothing describes is rolled up as the
    /// numbers it was sent as.
    async fn stored_totals(&self) -> Result<Vec<String>> {
        let numbers: Vec<String> = self
            .client
            .query("SELECT DISTINCT metric FROM entry_metrics WHERE kind IN ('int', 'float')")
            .fetch_all()
            .await
            .context("listing the metrics to roll up")?;
        let catalog = self.catalog.get();
        let is_total = |name: &String| {
            let described = catalog.find_known(name);
            described
                .is_some_and(|metric| metric.stored.as_ref().is_some_and(|stored| stored.total))
        };
        Ok(numbers
            .iter()
            .filter(|name| is_total(name))
            .map(|name| quoted(name))
            .collect())
    }

    /// Rolls up one hour of every metric: each 5 minutes from the readings, and then
    /// the hour from those. A rate reads from a little before the hour, for its
    /// first reading's one before. An entry sent again is only dropped when
    /// ClickHouse merges, so each reading is counted once.
    async fn roll_up_entries(&self, hour: Timestamp, version: u64) -> Result<()> {
        let end = hour + HOUR;
        let within = time_between(hour, end, "<");
        let start = moment(hour);
        let totals = self.stored_totals().await?.join(", ");
        let not_totals = if totals.is_empty() {
            String::new()
        } else {
            format!("AND metric NOT IN ({totals})")
        };
        let numbers = "INSERT INTO entry_rollups_five_minute
                 (metric, host_id, series, time, low, high, summed, samples, version)";
        let mut statements = vec![format!(
            "{numbers}
             SELECT metric, host_id, series, {span} AS span,
                    min(value), max(value), sum(value), count(), {version}
             FROM (
                 SELECT metric, host_id, series, time, value FROM entry_numbers
                 WHERE {within} AND abs(value) <= {LARGEST_VALUE} {not_totals}
                 LIMIT 1 BY metric, host_id, series, time
             )
             GROUP BY metric, host_id, series, span",
            span = bucket_of("time", FIVE_MINUTES),
        )];
        if !totals.is_empty() {
            statements.push(format!(
                "{numbers}
                 SELECT metric, host_id, series, {span} AS span,
                        min(rate), max(rate), sum(rate), count(), {version}
                 FROM (
                     SELECT metric, host_id, series, t, toFloat64(assumeNotNull(v)) AS rate
                     FROM (
                         SELECT metric, host_id, series, t,
                                if(read < before.1, 0, read - before.1) * 1000.0
                                    / nullIf(dateDiff('millisecond', before.2, t), 0) AS v
                         FROM (
                             SELECT metric, host_id, series, t, read,
                                    lagInFrame(tuple(toNullable(read), toNullable(t))) OVER (
                                        PARTITION BY metric, host_id, series ORDER BY t
                                        ROWS BETWEEN 1 PRECEDING AND CURRENT ROW
                                    ) AS before
                             FROM (
                                 SELECT metric, host_id, series, time AS t, value AS read
                                 FROM entry_numbers
                                 WHERE metric IN ({totals}) AND {lead}
                                 LIMIT 1 BY metric, host_id, series, time
                             )
                         )
                     )
                     WHERE t >= {start} AND v IS NOT NULL AND abs(v) <= {LARGEST_VALUE}
                 )
                 GROUP BY metric, host_id, series, span",
                span = bucket_of("t", FIVE_MINUTES),
                lead = time_between(hour - RATE_LEAD, end, "<"),
            ));
        }
        statements.push(format!(
            "INSERT INTO entry_rollups_hour
                 (metric, host_id, series, time, low, high, summed, samples, version)
             SELECT metric, host_id, series, {start},
                    min(low), max(high), sum(summed), sum(samples), {version}
             FROM entry_rollups_five_minute FINAL
             WHERE {within}
             GROUP BY metric, host_id, series"
        ));
        statements.push(format!(
            "INSERT INTO entry_flag_rollups_five_minute
                 (metric, host_id, series, time, ever_true, ever_false, version)
             SELECT metric, host_id, series, {span} AS span,
                    max(value), max(NOT value), {version}
             FROM (
                 SELECT metric, host_id, series, time, value FROM entry_flags
                 WHERE {within}
                 LIMIT 1 BY metric, host_id, series, time
             )
             GROUP BY metric, host_id, series, span",
            span = bucket_of("time", FIVE_MINUTES),
        ));
        statements.push(format!(
            "INSERT INTO entry_flag_rollups_hour
                 (metric, host_id, series, time, ever_true, ever_false, version)
             SELECT metric, host_id, series, {start},
                    max(ever_true), max(ever_false), {version}
             FROM entry_flag_rollups_five_minute FINAL
             WHERE {within}
             GROUP BY metric, host_id, series"
        ));
        for statement in &statements {
            self.client
                .query_raw(statement)
                .execute()
                .await
                .context("rolling up an hour of entries")?;
        }
        Ok(())
    }

    /// Rolls up the next finished hour. Hours without a single reading are skipped
    /// over, so a gap costs nothing. Without transactions, a rollup that stops
    /// partway is simply done again, and replaces what it wrote.
    pub(super) fn roll_up_next_entries(&mut self, now: Timestamp) -> Result<bool> {
        let start = self.entry_upkeep.done_until.unwrap_or(DateTime::UNIX_EPOCH);
        let sql = format!(
            "SELECT minOrNull(first) AS first FROM (
                 SELECT minOrNull(time) AS first FROM entry_numbers WHERE time >= {start}
                 UNION ALL
                 SELECT minOrNull(time) AS first FROM entry_flags WHERE time >= {start}
             )",
            start = moment(start)
        );
        let first: FirstRow = wait(self.client.query_raw(&sql).fetch_one())
            .context("finding the first entry to roll up")?;
        let Some(first) = first.first else {
            return Ok(false);
        };
        let hour = start.max(hour_of(first));
        if !is_due(hour, now) {
            return Ok(false);
        }
        let version = self.next_version();
        let progress = [Progress {
            done_until: hour + HOUR,
            version,
        }];
        wait(async {
            self.roll_up_entries(hour, version).await?;
            self.insert("entry_rollup_progress", &progress).await
        })?;
        self.entry_upkeep.done_until = Some(hour + HOUR);
        Ok(true)
    }

    /// Rolls up the earliest hour that got readings after it was rolled up, again.
    pub(super) fn redo_next_entries(&mut self) -> Result<bool> {
        let Some(hour) = self.entry_upkeep.redo.first().copied() else {
            return Ok(false);
        };
        let version = self.next_version();
        let done = self.entry_upkeep.done_until.is_some_and(|done| done > hour);
        wait(async {
            if done {
                self.roll_up_entries(hour, version).await?;
            }
            self.client
                .query_raw(&format!(
                    "DELETE FROM entry_rollup_redo WHERE hour = {}",
                    moment(hour)
                ))
                .execute()
                .await
                .context("noting an hour of entries was rolled up again")
        })?;
        self.entry_upkeep.redo.remove(&hour);
        Ok(true)
    }

    /// What deletes the entries older than they're kept for. Readings go only once
    /// they're rolled up, and text only once something newer replaced it, as text
    /// is only saved when it changes. The latest reading of a series stays however
    /// old it is, as it's still the latest.
    pub(super) fn expired_entries(&self, now: Timestamp) -> Vec<String> {
        let cutoff = full_resolution_cutoff(
            now,
            &self.retention,
            self.entry_upkeep.done_until,
            self.entry_upkeep.redo.first().copied(),
        );
        let mut statements = Vec::new();
        // Nothing is from before 1970, and ClickHouse can't write a time much before it.
        let after_1970 = |cutoff: &Timestamp| *cutoff > DateTime::UNIX_EPOCH;
        if let Some(cutoff) = cutoff.filter(after_1970) {
            let before = format!("time < {}", moment(cutoff));
            // When a host reported is kept as long as what it said then.
            statements.push(format!("DELETE FROM reports WHERE {before}"));
            statements.push(format!("DELETE FROM entry_numbers WHERE {before}"));
            statements.push(format!("DELETE FROM entry_flags WHERE {before}"));
            statements.push(format!(
                "DELETE FROM entry_texts WHERE {before}
                 AND (host_id, metric, series, time) NOT IN (
                     SELECT host_id, metric, series, max(time) FROM entry_texts
                     GROUP BY host_id, metric, series
                 )"
            ));
        }
        let five_minute = Some(self.retention.five_minute);
        let kept = [
            ("entry_rollups_five_minute", five_minute),
            ("entry_rollups_hour", self.retention.hour),
            ("entry_flag_rollups_five_minute", five_minute),
            ("entry_flag_rollups_hour", self.retention.hour),
        ];
        for (table, kept) in kept {
            let cutoff = kept.and_then(|kept| kept_since(now, kept));
            if let Some(cutoff) = cutoff.filter(after_1970) {
                statements.push(format!(
                    "DELETE FROM {table} WHERE time < {}",
                    moment(cutoff)
                ));
            }
        }
        statements
    }
}

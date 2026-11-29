//! Reading what was said as entries from ClickHouse, for a metric whose description
//! says how it's stored. A running total is kept as the total and read here as how
//! fast it was changing, a yes or no is never averaged, and what's newest comes from
//! the table of latest readings rather than from every reading there is.

use anyhow::Result;
use chrono::TimeDelta;
use clickhouse::serde::chrono::datetime64::millis;
use clickhouse::{Client, Row};
use serde::Deserialize;

use super::super::entries::Kind;
use super::super::rollups::{FIVE_MINUTES, HOUR, RATE_LEAD, Retention, Tier, tier_for};
use super::super::{
    Current, CurrentValue, LatestPoint, LatestQuery, PointsQuery, RolledPoint, StoredMetric,
    StoredPoint, StoredPoints,
};
use super::{LARGEST_VALUE, MAX_QUERY_BYTES, moment, quoted, time_between, wait};
use crate::metrics::{LastSample, Metric, NewestReading, StoredKind};
use crate::times::{self, Timestamp};

/// How a metric's readings become the numbers a chart or a condition is given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Values {
    /// As they were sent. Text has no numbers, so reading it this way finds none.
    Numbers,
    /// A running total, as its change each second since the reading before.
    Rates,
    /// Yes as 1 and no as 0.
    Flags,
}

/// A metric the entry tables hold, and how to read it.
pub(super) struct Read {
    /// Its name, quoted for a query.
    metric: String,
    values: Values,
    /// Whether each run covers only the series under one first value.
    per_item: bool,
    /// Every hour before this is rolled up, once any is.
    done: Option<Timestamp>,
}

/// Whether there are entries to read a metric from, and how far they're rolled up.
#[derive(Row, Deserialize)]
struct Found {
    entries: u64,
    #[serde(with = "millis::option")]
    done: Option<Timestamp>,
    /// The kinds stored for the metric: none before its first value, and two for
    /// a number that's had a fraction.
    kinds: Vec<String>,
}

/// The name of a series whose values are the array `parts`, as
/// [`crate::metrics::series_name`] writes them: each with a backslash before a
/// comma or a backslash, and a comma and a space between them.
const NAME: &str = r"arrayStringConcat(
    arrayMap(part -> replaceAll(replaceAll(part, '\\', '\\\\'), ',', '\\,'), parts), ', ')";

#[derive(Row, Deserialize)]
struct NewestRow {
    host_id: String,
    series: String,
    #[serde(with = "millis")]
    time: Timestamp,
    value: f64,
}

impl Read {
    /// How to read a metric from the entry tables, when its description says how
    /// it's stored and there are entries for it: from `host`, or from any host at
    /// all. Otherwise there's nothing, and it's read from collectors' output.
    pub(super) fn of(client: &Client, metric: &Metric, host: Option<&str>) -> Result<Option<Self>> {
        let Some(stored) = &metric.stored else {
            return Ok(None);
        };
        let name = quoted(&metric.name);
        let host = host.map_or_else(String::new, |host| {
            format!("AND host_id = {}", quoted(host))
        });
        // The table is sorted by metric and then host, so this reads next to nothing.
        let sql = format!(
            "SELECT count() AS entries,
                    (SELECT maxOrNull(done_until) FROM entry_rollup_progress) AS done,
                    (SELECT groupUniqArray(kind) FROM entry_metrics WHERE metric = {name}) AS kinds
             FROM (SELECT 1 FROM entry_latest WHERE metric = {name} {host} LIMIT 1)"
        );
        let found: Found = wait(client.query_raw(&sql).fetch_one())?;
        if found.entries == 0 {
            return Ok(None);
        }
        // What its description says its values are, or else what its first was.
        let first = || kind_of(&found.kinds).map(Kind::stored);
        let values = match stored.kind.or_else(first) {
            Some(StoredKind::Flag) => Values::Flags,
            Some(StoredKind::Number) if stored.total => Values::Rates,
            Some(StoredKind::Number | StoredKind::Text) | None => Values::Numbers,
        };
        Ok(Some(Self {
            metric: name,
            values,
            per_item: stored.per_item,
            done: found.done,
        }))
    }

    /// The table a tier's rollups of the metric are in, and how far they go, if
    /// the tier is a rolled-up one and anything is rolled up yet.
    fn rolled(&self, tier: Tier) -> Option<(&'static str, Timestamp)> {
        let table = match (tier, self.values) {
            (Tier::Full, _) => return None,
            (Tier::FiveMinutes, Values::Flags) => "entry_flag_rollups_five_minute",
            (Tier::Hour, Values::Flags) => "entry_flag_rollups_hour",
            (Tier::FiveMinutes, Values::Numbers | Values::Rates) => "entry_rollups_five_minute",
            (Tier::Hour, Values::Numbers | Values::Rates) => "entry_rollups_hour",
        };
        Some((table, self.done?))
    }

    /// Each reading of the metric as rows of `host_id`, `t`, `series` and `v`, with
    /// `t` the time it was read and `series` its series' name, and with a running
    /// total made a rate. A rate needs the reading before it, so a series' first is
    /// dropped, and a total that went backwards started again, which is no change.
    /// `scope` narrows down the rows, and is always worked out here. An entry sent
    /// again is only dropped when ClickHouse merges, so each is read once until then.
    pub(super) fn computed(&self, scope: &str) -> String {
        let (table, value) = match self.values {
            Values::Numbers | Values::Rates => ("entry_numbers", "value"),
            Values::Flags => ("entry_flags", "toFloat64(value)"),
        };
        let rate = match self.values {
            Values::Rates => {
                "if(v < before.1, 0, v - before.1) * 1000.0
                     / nullIf(dateDiff('millisecond', before.2, t), 0)"
            }
            Values::Numbers | Values::Flags => "v",
        };
        // The reading before, as its value and when it was read. Both are nothing for
        // a series' first.
        let before = match self.values {
            Values::Rates => {
                ", lagInFrame(tuple(toNullable(v), toNullable(t))) OVER (
                     PARTITION BY host_id, parts ORDER BY t
                     ROWS BETWEEN 1 PRECEDING AND CURRENT ROW
                 ) AS before"
            }
            Values::Numbers | Values::Flags => "",
        };
        format!(
            "SELECT host_id, t, {NAME} AS series, toFloat64(assumeNotNull(v2)) AS v FROM (
                 SELECT host_id, t, parts, {rate} AS v2 FROM (
                     SELECT host_id, t, parts, v {before} FROM (
                         SELECT host_id, time AS t, series AS parts, {value} AS v
                         FROM {table} WHERE metric = {metric} AND {scope}
                         LIMIT 1 BY host_id, series, time
                     )
                 )
             ) WHERE v2 IS NOT NULL AND abs(v2) <= {LARGEST_VALUE}",
            metric = self.metric,
        )
    }

    /// How far before a span its readings are read from, as a rate needs the
    /// reading before it.
    fn lead(&self) -> TimeDelta {
        match self.values {
            Values::Rates => RATE_LEAD,
            Values::Numbers | Values::Flags => TimeDelta::zero(),
        }
    }

    /// What a span of time comes to from its cells. A yes or no is never averaged:
    /// it's 1 for a span that was always yes, 0 for one that was always no, and
    /// halfway for one that was both.
    pub(super) fn mean(&self) -> &'static str {
        match self.values {
            Values::Numbers | Values::Rates => "sum(summed) / sum(samples)",
            Values::Flags => "(min(low) + max(high)) / 2",
        }
    }

    /// What a whole series comes to, from rows that each have a span's `low_v`,
    /// `high_v`, `sum_v` and `rows_v`, for choosing the highest.
    pub(super) fn overall(&self) -> &'static str {
        match self.values {
            Values::Numbers | Values::Rates => {
                "sum(sum_v) OVER (PARTITION BY series) / sum(rows_v) OVER (PARTITION BY series)"
            }
            Values::Flags => {
                "(min(low_v) OVER (PARTITION BY series) + max(high_v) OVER (PARTITION BY series)) / 2"
            }
        }
    }

    /// Rows of `host_id`, `t`, `series`, `low`, `high`, `summed` and `samples`
    /// between two times: rolled up for what is, at `tier`, and each reading after
    /// that, as a row of its own. A yes or no that's rolled up is low if it was ever
    /// no and high if it was ever yes, and its total and count aren't used. `hosts`
    /// narrows the rows down, and is always worked out here.
    pub(super) fn cells(
        &self,
        hosts: &str,
        (from, to): (Timestamp, Timestamp),
        tier: Tier,
    ) -> String {
        let rolled = self.rolled(tier);
        let readings_from = rolled.map_or(from, |(_, done)| from.max(done));
        let scope = format!(
            "{hosts} AND {}",
            time_between(readings_from - self.lead(), to, "<")
        );
        let mut cells = format!(
            "SELECT host_id, t, series, v AS low, v AS high, v AS summed, toUInt64(1) AS samples
             FROM ({values}) WHERE t >= {readings_from}",
            values = self.computed(&scope),
            readings_from = moment(readings_from),
        );
        if let Some((table, done)) = rolled {
            let columns = match self.values {
                Values::Numbers | Values::Rates => "low, high, summed, samples",
                Values::Flags => {
                    "if(ever_false, 0., 1.) AS low, if(ever_true, 1., 0.) AS high,
                     0. AS summed, toUInt64(0) AS samples"
                }
            };
            cells.push_str(&format!(
                " UNION ALL
                 SELECT host_id, t, {NAME} AS series, low, high, summed, samples FROM (
                     SELECT host_id, time AS t, series AS parts, {columns}
                     FROM {table} FINAL
                     WHERE metric = {metric} AND {hosts} AND {within}
                 )",
                metric = self.metric,
                within = time_between(from, to.min(done), "<"),
            ));
        }
        cells
    }

    /// The newest value of each series, across every host, from the table of latest
    /// readings. However old a reading is, it's the newest there is, so nothing is
    /// too old to count. What tells a series that's gone from one that's only quiet
    /// is its run: every entry of a run has the same time, so the series that are
    /// still there are the ones read at the newest time, for the host or, where the
    /// metric is read an item at a time, for the host's item. A run with nothing to
    /// say counts as the newest and has no value. Readings dated after `until` are
    /// left out, as a clock that's far ahead would otherwise hide everything else.
    pub(super) fn newest(&self, client: &Client, until: Timestamp) -> Result<Vec<NewestReading>> {
        let value = match self.values {
            Values::Numbers => "number",
            Values::Rates => {
                "if(number < previous_number, 0, number - previous_number) * 1000.0
                     / nullIf(dateDiff('millisecond', previous_time, time), 0)"
            }
            Values::Flags => "toFloat64(flag)",
        };
        // A series with no values is told from one whose first is empty.
        let item = if self.per_item {
            ", series[1], empty(series)"
        } else {
            ""
        };
        let sql = format!(
            "SELECT host_id, {NAME} AS series, time, toFloat64(assumeNotNull(read)) AS value
             FROM (
                 SELECT host_id, series AS parts, time, {value} AS read,
                        max(time) OVER (PARTITION BY host_id {item}) AS run
                 FROM entry_latest FINAL
                 WHERE metric = {metric} AND time <= {until}
             )
             WHERE time = run AND read IS NOT NULL AND abs(read) <= {LARGEST_VALUE}
             ORDER BY host_id, series",
            metric = self.metric,
            until = moment(until),
        );
        let rows: Vec<NewestRow> = wait(client.query_raw(&sql).fetch_all())?;
        Ok(rows
            .into_iter()
            .map(|row| NewestReading {
                host_id: row.host_id,
                series: row.series,
                time: row.time,
                value: row.value,
            })
            .collect())
    }
}

#[derive(Row, Deserialize)]
struct CurrentRow {
    metric: String,
    series: Vec<String>,
    #[serde(with = "millis")]
    time: Timestamp,
    number: Option<f64>,
    flag: Option<bool>,
    text: Option<String>,
}

#[derive(Row, Deserialize)]
struct StoredRow {
    name: String,
    kinds: Vec<String>,
}

#[derive(Row, Deserialize)]
struct PointRow {
    host_id: String,
    metric: String,
    series: String,
    #[serde(with = "millis")]
    time: Timestamp,
    value: f64,
}

/// Names written as a list for a query.
fn listed(names: &[&str]) -> String {
    let names: Vec<String> = names.iter().map(|name| quoted(name)).collect();
    names.join(", ")
}

/// SQL that narrows rows down by `host_id` to those of the hosts asked for, which
/// is every host when none are named.
fn of_hosts(hosts: Option<&[&str]>) -> String {
    match hosts {
        None => "1".to_string(),
        // A list of no hosts isn't SQL, so it's written as what matches none.
        Some([]) => "0".to_string(),
        Some(hosts) => format!("host_id IN ({})", listed(hosts)),
    }
}

#[derive(Row, Deserialize)]
struct LatestRow {
    host_id: String,
    metric: String,
    series: String,
    #[serde(with = "millis")]
    time: Timestamp,
    value: Option<f64>,
    #[serde(with = "millis::option")]
    previous_time: Option<Timestamp>,
    previous_number: Option<f64>,
}

/// What each series of metrics was last read as, across every host, as it was
/// stored, with a yes or no as 1 or 0, and the number read before it, in order of
/// host, series and then metric. A series is left out when its metric's newest run
/// didn't have it, a run being a host's every series of the metric or, when the
/// metrics are read an item at a time, the ones under one first value.
pub(super) fn latest_points(client: &Client, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
    if query.metrics.is_empty() {
        return Ok(Vec::new());
    }
    // A series with no values is told from one whose first is empty.
    let item = match query.per_item {
        true => ", series[1], empty(series)",
        false => "",
    };
    let sql = format!(
        "SELECT host_id, metric, {NAME} AS series, time, value, previous_time, previous_number
         FROM (
             SELECT host_id, metric, series AS parts, time,
                    coalesce(number, toFloat64(flag)) AS value,
                    previous_time, previous_number,
                    max(time) OVER (PARTITION BY metric, host_id {item}) AS run
             FROM entry_latest FINAL
             WHERE metric IN ({metrics}) AND time <= {until}
         )
         WHERE time = run
         ORDER BY host_id, series, metric",
        metrics = listed(query.metrics),
        until = moment(query.until),
    );
    let rows: Vec<LatestRow> = wait(client.query_raw(&sql).fetch_all())?;
    Ok(rows
        .into_iter()
        .map(|row| LatestPoint {
            host_id: row.host_id,
            metric: row.metric,
            series: row.series,
            time: row.time,
            value: row.value,
            previous: row.previous_time.zip(row.previous_number),
        })
        .collect())
}

#[derive(Row, Deserialize)]
struct RolledRow {
    host_id: String,
    metric: String,
    series: String,
    #[serde(with = "millis")]
    time: Timestamp,
    low: f64,
    high: f64,
    mean: f64,
    samples: u64,
}

#[derive(Row, Deserialize)]
struct DoneRow {
    #[serde(with = "millis::option")]
    done: Option<Timestamp>,
}

/// What metrics were between two times, as stored, with a yes or no as 1 or 0:
/// each reading, or, for a step that a chart of a stored metric would read rolled
/// up, what each rolled-up span came to as far as hours are rolled up, and each
/// reading after that. Each list is in order of host, series, time and then metric.
/// An entry sent again is only dropped when ClickHouse merges, so each is read
/// once until then.
pub(super) fn points(
    client: &Client,
    query: &PointsQuery,
    retention: &Retention,
) -> Result<StoredPoints> {
    let mut stored = StoredPoints::none(query.from);
    if query.metrics.is_empty() {
        return Ok(stored);
    }
    let of = format!(
        "metric IN ({metrics}) AND {hosts}",
        metrics = listed(query.metrics),
        hosts = of_hosts(query.hosts),
    );
    // Naming every host can be longer than ClickHouse's default.
    let asked = |sql: &str| {
        client
            .query_raw(sql)
            .with_setting("max_query_size", MAX_QUERY_BYTES)
    };

    let tier = query.step.map_or(Tier::Full, |step| {
        tier_for(step, query.from, times::now(), retention)
    });
    let rolled = match tier {
        Tier::Full => None,
        Tier::FiveMinutes => Some(("five_minute", FIVE_MINUTES)),
        Tier::Hour => Some(("hour", HOUR)),
    };
    let progress = "SELECT maxOrNull(done_until) AS done FROM entry_rollup_progress";
    let done = match rolled {
        Some(_) => wait(client.query_raw(progress).fetch_one::<DoneRow>())?.done,
        None => None,
    };
    if let (Some((tier, span)), Some(done)) = (rolled, done) {
        stored.read_from = query.from.max(done);
        stored.span = span;
        let within = time_between(query.from, query.to.min(done), "<");
        let sql = format!(
            "SELECT host_id, metric, {NAME} AS series, t AS time, low, high, mean, samples
             FROM (
                 SELECT * FROM (
                     SELECT host_id, toString(metric) AS metric, time AS t, series AS parts,
                            low, high, summed / samples AS mean, samples
                     FROM entry_rollups_{tier} FINAL
                     WHERE {of} AND {within}
                 )
                 UNION ALL
                 SELECT * FROM (
                     SELECT host_id, toString(metric) AS metric, time AS t, series AS parts,
                            if(ever_false, 0., 1.) AS low, if(ever_true, 1., 0.) AS high,
                            (low + high) / 2 AS mean, toUInt64(0) AS samples
                     FROM entry_flag_rollups_{tier} FINAL
                     WHERE {of} AND {within}
                 )
             )
             ORDER BY host_id, series, time, metric"
        );
        let rows: Vec<RolledRow> = wait(asked(&sql).fetch_all())?;
        let spans = rows.into_iter().map(|row| RolledPoint {
            host_id: row.host_id,
            metric: row.metric,
            series: row.series,
            time: row.time,
            low: row.low,
            high: row.high,
            mean: row.mean,
            samples: row.samples,
        });
        stored.rolled = spans.collect();
    }

    let within = time_between(stored.read_from - query.lead, query.to, "<");
    let readings = |table: &str, value: &str| {
        format!(
            "SELECT host_id, metric, time AS t, series AS parts, {value} AS v
             FROM {table}
             WHERE {of} AND {within}
             LIMIT 1 BY host_id, metric, series, time"
        )
    };
    let sql = format!(
        "SELECT host_id, metric, {NAME} AS series, t AS time, v AS value FROM (
             SELECT * FROM ({numbers}) UNION ALL SELECT * FROM ({flags})
         )
         ORDER BY host_id, series, time, metric",
        numbers = readings("entry_numbers", "value"),
        flags = readings("entry_flags", "toFloat64(value)"),
    );
    let rows: Vec<PointRow> = wait(asked(&sql).fetch_all())?;
    let read = rows.into_iter().map(|row| StoredPoint {
        host_id: row.host_id,
        metric: row.metric,
        series: row.series,
        time: row.time,
        value: row.value,
    });
    stored.read = read.collect();
    Ok(stored)
}

/// What each series of these metrics was last read as on one host, by the metrics'
/// names, from the table of latest readings. A series is left out when its metric's
/// newest run didn't have it, a run being the host's every series of the metric or,
/// for a metric read an item at a time, the ones under one first value.
pub(super) fn current(client: &Client, host: &str, metrics: &[&Metric]) -> Result<Vec<Current>> {
    if metrics.is_empty() {
        return Ok(Vec::new());
    }
    let listed = |metrics: Vec<&&Metric>| {
        let names: Vec<String> = metrics.iter().map(|metric| quoted(&metric.name)).collect();
        names.join(", ")
    };
    let read_by_item = |metric: &&&Metric| {
        let stored = metric.stored.as_ref();
        stored.is_some_and(|stored| stored.per_item)
    };
    let by_item = listed(metrics.iter().filter(read_by_item).collect());
    // A series with no values is told from one whose first is empty.
    let item = if by_item.is_empty() {
        String::new()
    } else {
        format!(
            ", if(metric IN ({by_item}), series[1], ''),
               metric IN ({by_item}) AND empty(series)"
        )
    };
    let sql = format!(
        "SELECT metric, series, time, number, flag, text FROM (
             SELECT metric, series, time, number, flag, text,
                    max(time) OVER (PARTITION BY metric {item}) AS run
             FROM entry_latest FINAL
             WHERE metric IN ({names}) AND host_id = {host}
         )
         WHERE time = run",
        names = listed(metrics.iter().collect()),
        host = quoted(host),
    );
    // Naming every metric of a page can be longer than ClickHouse's default.
    let rows: Vec<CurrentRow> = wait(
        client
            .query_raw(&sql)
            .with_setting("max_query_size", MAX_QUERY_BYTES)
            .fetch_all(),
    )?;
    let mut current: Vec<Current> = rows
        .into_iter()
        .map(|row| Current {
            metric: row.metric,
            series: row.series,
            time: row.time,
            value: match (row.number, row.flag, row.text) {
                (Some(number), ..) => CurrentValue::Number(number),
                (None, Some(flag), _) => CurrentValue::Flag(flag),
                (None, None, Some(text)) => CurrentValue::Text(text),
                (None, None, None) => CurrentValue::Nothing,
            },
        })
        .collect();
    current.sort_by(|a, b| (&a.metric, &a.series).cmp(&(&b.metric, &b.series)));
    Ok(current)
}

/// When each host's newest entry was read, up to `until`, from the table of latest
/// readings. The server's readings of a host's clock don't count.
pub(super) fn last_reports(client: &Client, until: Timestamp) -> Result<Vec<LastSample>> {
    let sql = format!(
        "SELECT host_id, max(time) AS newest FROM entry_latest FINAL
         WHERE time <= {until} AND NOT startsWith(metric, {clock})
         GROUP BY host_id",
        until = moment(until),
        clock = quoted(&format!("{}.", crate::clock::COLLECTOR)),
    );
    let rows: Vec<super::LastRow> = wait(client.query_raw(&sql).fetch_all())?;
    Ok(rows
        .into_iter()
        .map(|row| LastSample {
            host_id: row.host_id,
            time: row.newest,
        })
        .collect())
}

/// What a metric's values are from the kinds stored for it, once it's had a value.
/// A number that's had a fraction has two kinds stored, which are both numbers.
fn kind_of(kinds: &[String]) -> Option<Kind> {
    let kinds = kinds.iter().filter_map(|kind| Kind::parse(kind));
    kinds.reduce(|known, kind| known.with(kind).unwrap_or(known))
}

/// The metrics a host has sent entries for, in order of name, each with what its
/// values are once it's had one.
pub(super) fn stored_metrics(client: &Client, host: &str) -> Result<Vec<StoredMetric>> {
    let sql = format!(
        "SELECT stored.metric AS name, groupUniqArray(kinds.kind) AS kinds
         FROM (SELECT DISTINCT metric FROM entry_latest WHERE host_id = {host}) AS stored
         LEFT JOIN entry_metrics AS kinds ON kinds.metric = stored.metric
         GROUP BY name
         ORDER BY name",
        host = quoted(host),
    );
    let rows: Vec<StoredRow> = wait(client.query_raw(&sql).fetch_all())?;
    Ok(rows
        .into_iter()
        .map(|row| StoredMetric {
            name: row.name,
            kind: kind_of(&row.kinds).map(Kind::stored),
        })
        .collect())
}

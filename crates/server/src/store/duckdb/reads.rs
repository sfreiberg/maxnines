//! Reading metrics from DuckDB, each as its description says it's stored. A running total is kept as the total and read here as how
//! fast it was changing, a yes or no is never averaged, and what's newest comes from
//! the table of latest readings rather than from every reading there is.

use anyhow::Result;
use chrono::TimeDelta;
use duckdb::{Connection, params};

use super::super::entries::{Kind, is_clock};
use super::super::rollups::{FIVE_MINUTES, HOUR, RATE_LEAD, Retention, Tier, tier_for};
use super::super::{
    CollectorStats, Current, CurrentValue, LatestPoint, LatestQuery, PointsQuery, RolledPoint,
    StoredMetric, StoredPoint, StoredPoints,
};
use super::{LARGEST_VALUE, bucket_of, interval_literal, timestamp, timestamp_literal};
use crate::calculations::{Calculation, CalculationQuery};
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
    id: i32,
    values: Values,
    /// Whether each run covers only the series under one first value.
    per_item: bool,
    /// Every hour before this is rolled up, once any is.
    done: Option<Timestamp>,
}

/// Parameters every reading of a span of time takes: from and to.
const FROM: &str = "$1::TIMESTAMP";
const TO: &str = "$2::TIMESTAMP";

impl Read {
    /// How to read a metric, when its description says how it's stored and
    /// something of it is: from `host`, or from any host at all. Otherwise there's
    /// nothing to read.
    pub(super) fn of(
        connection: &Connection,
        metric: &Metric,
        host: Option<i32>,
    ) -> Result<Option<Self>> {
        let stored = &metric.stored;
        let found = connection.query_row(
            "SELECT m.id, (SELECT max(done_until) FROM rollup_progress), m.kind
             FROM metrics m
             WHERE m.name = $1 AND ($2::INTEGER IS NULL OR EXISTS (
                 SELECT 1 FROM series s
                 WHERE s.metric_id = m.id AND s.host_number = $2::INTEGER
             ))",
            params![metric.name, host],
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, Option<String>>(2)?)),
        );
        let (id, done, kind) = match found {
            Ok(found) => found,
            Err(duckdb::Error::QueryReturnedNoRows) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        // What its description says its values are, or else what its first was.
        let first = || kind.as_deref().and_then(Kind::parse).map(Kind::stored);
        let values = match stored.kind.or_else(first) {
            Some(StoredKind::Flag) => Values::Flags,
            Some(StoredKind::Number) if stored.total => Values::Rates,
            Some(StoredKind::Number | StoredKind::Text) | None => Values::Numbers,
        };
        Ok(Some(Self {
            id,
            values,
            per_item: stored.per_item,
            done,
        }))
    }

    /// The table a tier's rollups of the metric are in, and how far they go, if
    /// the tier is a rolled-up one and anything is rolled up yet.
    fn rolled(&self, tier: Tier) -> Option<(&'static str, Timestamp)> {
        let table = match (tier, self.values) {
            (Tier::Full, _) => return None,
            (Tier::FiveMinutes, Values::Flags) => "flag_rollups_five_minute",
            (Tier::Hour, Values::Flags) => "flag_rollups_hour",
            (Tier::FiveMinutes, Values::Numbers | Values::Rates) => "rollups_five_minute",
            (Tier::Hour, Values::Numbers | Values::Rates) => "rollups_hour",
        };
        Some((table, self.done?))
    }

    /// The metric's series, as [`chosen`] gives them.
    fn chosen(&self, hosts: &str, only: &str) -> String {
        chosen(&format!("metric_id = {}", self.id), hosts, only)
    }

    /// Each reading of the chosen series in a span of time, as `series_id`, `time`
    /// and `v`, with a running total made a rate. A rate needs the reading before
    /// it, so a series' first is `NULL`, and a total that went backwards started
    /// again, which is no change. `time` is SQL for the span, over `s.time`.
    fn computed(&self, time: &str) -> String {
        let (table, value) = match self.values {
            Values::Numbers | Values::Rates => ("all_numbers", "s.value"),
            Values::Flags => ("all_flags", "CASE WHEN s.value THEN 1.0 ELSE 0.0 END"),
        };
        let readings = format!(
            "SELECT s.series_id, s.time, {value} AS v FROM {table} s
             WHERE s.metric_id = {id} AND s.series_id IN (SELECT id FROM chosen) AND {time}",
            id = self.id,
        );
        if self.values != Values::Rates {
            return readings;
        }
        format!(
            "SELECT series_id, time,
                    CASE WHEN v < lag(v) OVER reading THEN 0 ELSE v - lag(v) OVER reading END
                        / NULLIF(epoch(time - lag(time) OVER reading), 0) AS v
             FROM ({readings})
             WINDOW reading AS (PARTITION BY series_id ORDER BY time)"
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
    fn mean(&self) -> &'static str {
        match self.values {
            Values::Numbers | Values::Rates => "sum(summed) / sum(samples)",
            Values::Flags => "(min(low) + max(high)) / 2",
        }
    }

    /// Tables named `chosen` and `cells`, the second with rows of `host_number`,
    /// `time`, `series`, `low`, `high`, `summed` and `samples` between [`FROM`] and
    /// [`TO`]: rolled up for what is, at `tier`, and each reading after that, as a
    /// row of its own. A yes or no that's rolled up is low if it was ever no and
    /// high if it was ever yes, and its total and count aren't used.
    fn cells(&self, hosts: &str, only: &str, tier: Tier) -> String {
        let rolled = self.rolled(tier);
        let readings_from = match rolled {
            Some((_, done)) => format!("greatest({FROM}, {})", timestamp_literal(done)),
            None => FROM.to_string(),
        };
        let time = format!(
            "s.time >= {readings_from} - {lead} AND s.time < {TO}",
            lead = interval_literal(self.lead())
        );
        let mut cells = format!(
            "SELECT c.host_number, r.time, c.series,
                    r.v AS low, r.v AS high, r.v AS summed, 1::BIGINT AS samples
             FROM ({computed}) r JOIN chosen c ON c.id = r.series_id
             WHERE r.time >= {readings_from} AND abs(r.v) <= {LARGEST_VALUE}",
            computed = self.computed(&time),
        );
        if let Some((table, done)) = rolled {
            let columns = match self.values {
                Values::Numbers | Values::Rates => "r.low, r.high, r.summed, r.samples",
                Values::Flags => {
                    "CASE WHEN r.ever_false THEN 0.0 ELSE 1.0 END,
                     CASE WHEN r.ever_true THEN 1.0 ELSE 0.0 END, 0.0, 0::BIGINT"
                }
            };
            cells.push_str(&format!(
                " UNION ALL
                 SELECT c.host_number, r.time, c.series, {columns}
                 FROM {table} r JOIN chosen c ON c.id = r.series_id
                 WHERE r.metric_id = {id}
                   AND r.time >= {FROM} AND r.time < least({TO}, {done})",
                id = self.id,
                done = timestamp_literal(done),
            ));
        }
        format!(
            "chosen AS ({chosen}),
             cells AS ({cells})",
            chosen = self.chosen(hosts, only),
        )
    }

    /// One host's chart of the metric. Parameters: from, to, how many series to
    /// keep, and the one series to read, or null for all. Rows of a series' name, a
    /// bucket, what it comes to, its lowest and highest, and how many series there
    /// were to choose from.
    pub(super) fn series_sql(&self, host: i32, step: TimeDelta, tier: Tier) -> String {
        let host = format!("AND host_number = {host}");
        let only = "AND ($4::VARCHAR IS NULL OR coalesce(named.series, '') = $4::VARCHAR)";
        // One that stayed at zero is still shown, after the busier ones, as a chart
        // without it looks like it isn't being read.
        format!(
            "WITH {cells},
             ranked AS (
                 SELECT series,
                        row_number() OVER (ORDER BY {mean} DESC, series) AS position,
                        count(*) OVER () AS total
                 FROM cells GROUP BY series
             )
             SELECT series, {bucket} AS bucket, {mean}, min(low), max(high), total
             FROM cells JOIN ranked USING (series)
             WHERE position <= $3::BIGINT
             GROUP BY series, bucket, total
             ORDER BY series, bucket",
            cells = self.cells(&host, only, tier),
            mean = self.mean(),
            bucket = bucket_of("time", step),
        )
    }

    /// The metric combined across hosts. Parameters: from, to, and how many lines
    /// to keep. A moment still filling up is left out, as it would look like hosts
    /// disappearing. `members` is pairs of a host's number and the number of its
    /// group, so nothing here comes from a request.
    pub(super) fn calculation_sql(
        &self,
        query: &CalculationQuery,
        members: &[(i32, usize)],
        step: TimeDelta,
        tier: Tier,
    ) -> String {
        let members: Vec<String> = members
            .iter()
            .map(|(host, group)| format!("({host}, {group})"))
            .collect();
        let line = if query.by_series {
            "series"
        } else {
            "grp::VARCHAR"
        };
        let combined = match query.calculation {
            Calculation::Avg => "avg(v)",
            Calculation::Sum => "sum(v)",
            Calculation::Min => "min(v)",
            Calculation::Max => "max(v)",
            Calculation::Count => "count(*)::DOUBLE",
        };
        // A metric with a fixed set of measures, such as memory and swap, is
        // combined by its first, as the others measure something else, unless each
        // is a line of its own.
        let main_line = match (query.by_series, query.metric.series.first()) {
            (false, Some(first)) => format!("AND coalesce(named.series, '') = {}", quoted(first)),
            _ => String::new(),
        };
        format!(
            "WITH members(host_number, grp) AS (VALUES {members}),
             {cells},
             per_series AS (
                 SELECT m.grp, u.host_number, u.series,
                        {bucket} AS bucket,
                        {mean} AS v
                 FROM cells u JOIN members m ON m.host_number = u.host_number
                 GROUP BY m.grp, u.host_number, u.series, bucket
             ),
             combined AS (
                 SELECT {line} AS line, bucket, {combined} AS v
                 FROM per_series
                 WHERE bucket + {step} <= {TO}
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
            members = members.join(", "),
            cells = self.cells(
                "AND host_number IN (SELECT host_number FROM members)",
                &main_line,
                tier,
            ),
            mean = self.mean(),
            bucket = bucket_of("u.time", step),
            step = interval_literal(step),
        )
    }

    /// Each series' newest value and the slope of the line that fits its readings
    /// best, across every host. Parameters: since and until, both included.
    pub(super) fn trends_sql(&self) -> String {
        format!(
            "WITH chosen AS ({chosen})
             SELECT h.host_id, c.series, max(r.time), arg_max(r.v, r.time), min(r.time),
                    count(*), regr_slope(r.v, epoch(r.time - {FROM}))
             FROM ({computed}) r
             JOIN chosen c ON c.id = r.series_id
             JOIN hosts h ON h.number = c.host_number
             WHERE abs(r.v) <= {LARGEST_VALUE}
             GROUP BY h.host_id, c.series
             HAVING max(r.time) > min(r.time)
             ORDER BY h.host_id, c.series",
            chosen = self.chosen("", ""),
            computed = self.computed(&format!("s.time >= {FROM} AND s.time <= {TO}")),
        )
    }

    /// The newest value of each series, across every host, from the table of latest
    /// readings. However old a reading is, it's the newest there is, so nothing is
    /// too old to count. What tells a series that's gone from one that's only quiet
    /// is its run: every entry of a run has the same time, so the series that are
    /// still there are the ones read at the newest time, for the host or, where the
    /// metric is read an item at a time, for the host's item. A run with nothing to
    /// say counts as the newest and has no value. Readings dated after `until` are
    /// left out, as a clock that's far ahead would otherwise hide everything else.
    pub(super) fn newest(
        &self,
        connection: &Connection,
        until: Timestamp,
    ) -> Result<Vec<NewestReading>> {
        let value = match self.values {
            Values::Numbers => "l.number",
            Values::Rates => {
                "CASE WHEN l.number < l.previous_number THEN 0
                      ELSE l.number - l.previous_number END
                     / NULLIF(epoch(l.time - l.previous_time), 0)"
            }
            Values::Flags => "CASE WHEN l.flag THEN 1.0 WHEN NOT l.flag THEN 0.0 END",
        };
        let sql = format!(
            "WITH chosen AS ({chosen}),
             current AS (
                 SELECT c.host_number, c.series, l.time, {value} AS v
                 FROM chosen c JOIN latest l ON l.series_id = c.id
                 WHERE l.time <= $1::TIMESTAMP
                 QUALIFY l.time = max(l.time) OVER (PARTITION BY {run})
             )
             SELECT h.host_id, n.series, n.time, n.v
             FROM current n JOIN hosts h ON h.number = n.host_number
             WHERE abs(n.v) <= {LARGEST_VALUE}
             ORDER BY h.host_id, n.series",
            chosen = self.chosen("", ""),
            run = self.run("c"),
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([timestamp(until)], |row| {
            Ok(NewestReading {
                host_id: row.get(0)?,
                series: row.get(1)?,
                time: row.get(2)?,
                value: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// What a run of the metric covers, as columns of the chosen series: a host's
    /// every series, or the ones under one first value.
    fn run(&self, chosen: &str) -> String {
        if self.per_item {
            format!("{chosen}.host_number, {chosen}.item")
        } else {
            format!("{chosen}.host_number")
        }
    }
}

/// Metrics' series as `id`, `metric_id`, `host_number`, `series` and `item`: each
/// one's name, which is its values as [`crate::metrics::series_name`] writes them,
/// and the first of its values, if it has any. `metrics` is SQL that says which
/// metrics by `metric_id`, `hosts` is SQL that narrows their series down by
/// `host_number`, so that only those hosts' series are named, and `only` narrows
/// them down by name. All three are always worked out here.
fn chosen(metrics: &str, hosts: &str, only: &str) -> String {
    let of_hosts = format!("SELECT id, metric_id, host_number FROM series WHERE {metrics} {hosts}");
    format!(
        r"SELECT se.id, se.metric_id, se.host_number, coalesce(named.series, '') AS series,
                 named.item
          FROM ({of_hosts}) se
          LEFT JOIN (
              SELECT v.series_id,
                     string_agg(
                         replace(replace(v.value, '\', '\\'), ',', '\,'), ', '
                         ORDER BY v.position
                     ) AS series,
                     min(v.value) FILTER (WHERE v.position = 0) AS item
              FROM series_values v
              WHERE v.series_id IN (SELECT id FROM ({of_hosts}))
              GROUP BY v.series_id
          ) named ON named.series_id = se.id
          WHERE true {only}"
    )
}

/// The numbers the entry tables know metrics by, for those of `names` they hold,
/// written as a list for SQL, or nothing if they hold none of them.
fn numbers_of(connection: &Connection, names: &[&str]) -> Result<Option<String>> {
    if names.is_empty() {
        return Ok(None);
    }
    let names: Vec<String> = names.iter().map(|name| quoted(name)).collect();
    let mut statement = connection.prepare(&format!(
        "SELECT id FROM metrics WHERE name IN ({})",
        names.join(", ")
    ))?;
    let ids = statement.query_map([], |row| row.get::<_, i32>(0))?;
    let ids: Vec<String> = ids
        .map(|id| id.map(|id| id.to_string()))
        .collect::<Result<_, _>>()?;
    Ok((!ids.is_empty()).then(|| ids.join(", ")))
}

/// SQL that narrows series down by `host_number` to those of the hosts asked for,
/// which is every host when none are named.
fn of_hosts(hosts: Option<&[&str]>) -> String {
    let Some(hosts) = hosts else {
        return String::new();
    };
    let hosts: Vec<String> = hosts.iter().map(|host| quoted(host)).collect();
    // A list of no hosts isn't SQL, so it's written as one that matches none.
    let listed = match hosts.is_empty() {
        true => "NULL".to_string(),
        false => hosts.join(", "),
    };
    format!("AND host_number IN (SELECT number FROM hosts WHERE host_id IN ({listed}))")
}

/// What each series of metrics was last read as, across every host, as it was
/// stored, with a yes or no as 1 or 0, and the number read before it, in order of
/// host, series and then metric. A series is left out when its metric's newest run
/// didn't have it, a run being a host's every series of the metric or, when the
/// metrics are read an item at a time, the ones under one first value.
pub(super) fn latest_points(
    connection: &Connection,
    query: &LatestQuery,
) -> Result<Vec<LatestPoint>> {
    let Some(metrics) = numbers_of(connection, query.metrics)? else {
        return Ok(Vec::new());
    };
    let item = match query.per_item {
        true => ", c.item",
        false => "",
    };
    let sql = format!(
        "WITH chosen AS ({chosen})
         SELECT h.host_id, m.name, c.series, l.time,
                coalesce(l.number, CASE WHEN l.flag THEN 1.0 WHEN NOT l.flag THEN 0.0 END),
                l.previous_time, l.previous_number
         FROM chosen c
         JOIN latest l ON l.series_id = c.id
         JOIN metrics m ON m.id = c.metric_id
         JOIN hosts h ON h.number = c.host_number
         WHERE l.time <= $1::TIMESTAMP
         QUALIFY l.time = max(l.time) OVER (PARTITION BY c.metric_id, c.host_number {item})
         ORDER BY h.host_id, c.series, m.name",
        chosen = chosen(&format!("metric_id IN ({metrics})"), "", ""),
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map([timestamp(query.until)], |row| {
        let previous: Option<Timestamp> = row.get(5)?;
        let before: Option<f64> = row.get(6)?;
        Ok(LatestPoint {
            host_id: row.get(0)?,
            metric: row.get(1)?,
            series: row.get(2)?,
            time: row.get(3)?,
            value: row.get(4)?,
            previous: previous.zip(before),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// What metrics were between two times, as stored, with a yes or no as 1 or 0:
/// each reading, or, for a step that a chart of a stored metric would read rolled
/// up, what each rolled-up span came to as far as hours are rolled up, and each
/// reading after that. Each list is in order of host, series, time and then metric.
pub(super) fn points(
    connection: &Connection,
    query: &PointsQuery,
    retention: &Retention,
) -> Result<StoredPoints> {
    let mut stored = StoredPoints::none(query.from);
    let Some(metrics) = numbers_of(connection, query.metrics)? else {
        return Ok(stored);
    };
    let chosen = chosen(
        &format!("metric_id IN ({metrics})"),
        &of_hosts(query.hosts),
        "",
    );
    // Rows of `series_id`, `time` and whatever else, each with its host's ID, its
    // metric's name and its series' name before the rest.
    let named = |rows: &str, rest: &str| {
        format!(
            "WITH chosen AS ({chosen})
             SELECT h.host_id, m.name, c.series, r.time, {rest}
             FROM ({rows}) r
             JOIN chosen c ON c.id = r.series_id
             JOIN metrics m ON m.id = c.metric_id
             JOIN hosts h ON h.number = c.host_number
             ORDER BY h.host_id, c.series, r.time, m.name"
        )
    };
    let within = format!(
        "metric_id IN ({metrics}) AND series_id IN (SELECT id FROM chosen)
         AND time >= {FROM} AND time < {TO}"
    );

    let tier = query.step.map_or(Tier::Full, |step| {
        tier_for(step, query.from, times::now(), retention)
    });
    let done: Option<Timestamp> =
        connection.query_row("SELECT max(done_until) FROM rollup_progress", [], |row| {
            row.get(0)
        })?;
    let rolled = match (tier, done) {
        (Tier::Full, _) | (_, None) => None,
        (Tier::FiveMinutes, Some(done)) => Some(("five_minute", FIVE_MINUTES, done)),
        (Tier::Hour, Some(done)) => Some(("hour", HOUR, done)),
    };
    if let Some((tier, span, done)) = rolled {
        stored.read_from = query.from.max(done);
        stored.span = span;
        let spans = format!(
            "SELECT series_id, time, low, high, summed / samples AS mean, samples
             FROM rollups_{tier} WHERE {within}
             UNION ALL
             SELECT series_id, time, low, high, (low + high) / 2, 0::BIGINT
             FROM (
                 SELECT series_id, time,
                        CASE WHEN ever_false THEN 0.0 ELSE 1.0 END AS low,
                        CASE WHEN ever_true THEN 1.0 ELSE 0.0 END AS high
                 FROM flag_rollups_{tier} WHERE {within}
             )"
        );
        let mut statement =
            connection.prepare(&named(&spans, "r.low, r.high, r.mean, r.samples"))?;
        let span = [timestamp(query.from), timestamp(query.to.min(done))];
        let rows = statement.query_map(span, |row| {
            Ok(RolledPoint {
                host_id: row.get(0)?,
                metric: row.get(1)?,
                series: row.get(2)?,
                time: row.get(3)?,
                low: row.get(4)?,
                high: row.get(5)?,
                mean: row.get(6)?,
                samples: row.get(7)?,
            })
        })?;
        stored.rolled = rows.collect::<Result<_, _>>()?;
    }

    let readings = format!(
        "SELECT series_id, time, value AS v FROM all_numbers WHERE {within}
         UNION ALL
         SELECT series_id, time, CASE WHEN value THEN 1.0 ELSE 0.0 END
         FROM all_flags WHERE {within}"
    );
    let mut statement = connection.prepare(&named(&readings, "r.v"))?;
    let span = [
        timestamp(stored.read_from - query.lead),
        timestamp(query.to),
    ];
    let rows = statement.query_map(span, |row| {
        Ok(StoredPoint {
            host_id: row.get(0)?,
            metric: row.get(1)?,
            series: row.get(2)?,
            time: row.get(3)?,
            value: row.get(4)?,
        })
    })?;
    stored.read = rows.collect::<Result<_, _>>()?;
    Ok(stored)
}

/// Text written into SQL, for a metric's name, which an agent may have chosen.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// What each series of these metrics was last read as on one host, by the metrics'
/// names, from the table of latest readings. A series is left out when its metric's
/// newest run didn't have it, a run being the host's every series of the metric or,
/// for a metric read an item at a time, the ones under one first value.
pub(super) fn current(
    connection: &Connection,
    host: i32,
    metrics: &[&Metric],
) -> Result<Vec<Current>> {
    if metrics.is_empty() {
        return Ok(Vec::new());
    }
    let listed = |metrics: Vec<&&Metric>| {
        let names: Vec<String> = metrics.iter().map(|metric| quoted(&metric.name)).collect();
        names.join(", ")
    };
    let read_by_item = |metric: &&&Metric| metric.stored.per_item;
    let by_item = listed(metrics.iter().filter(read_by_item).collect());
    let item = if by_item.is_empty() {
        String::new()
    } else {
        format!(", CASE WHEN m.name IN ({by_item}) THEN first.value END")
    };
    let sql = format!(
        "WITH current AS (
             SELECT m.name, se.id, l.time, l.number, l.flag, l.text, l.unit
             FROM series se
             JOIN metrics m ON m.id = se.metric_id
             JOIN latest l ON l.series_id = se.id
             LEFT JOIN series_values first
                 ON first.series_id = se.id AND first.position = 0
             WHERE se.host_number = {host} AND m.name IN ({names})
             QUALIFY l.time = max(l.time) OVER (PARTITION BY se.metric_id {item})
         )
         SELECT c.name, c.id, c.time, c.number, c.flag, c.text, v.value, c.unit
         FROM current c LEFT JOIN series_values v ON v.series_id = c.id
         ORDER BY c.id, v.position",
        names = listed(metrics.iter().collect()),
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map([], |row| {
        let number: Option<f64> = row.get(3)?;
        let flag: Option<bool> = row.get(4)?;
        let text: Option<String> = row.get(5)?;
        let value = match (number, flag, text) {
            (Some(number), ..) => CurrentValue::Number(number),
            (None, Some(flag), _) => CurrentValue::Flag(flag),
            (None, None, Some(text)) => CurrentValue::Text(text),
            (None, None, None) => CurrentValue::Nothing,
        };
        let unit: Option<String> = row.get(7)?;
        let reading = Current {
            metric: row.get(0)?,
            series: Vec::new(),
            time: row.get(2)?,
            value,
            unit: unit
                .as_deref()
                .and_then(maxnines_protocol::descriptions::Unit::parse),
        };
        Ok((
            row.get::<_, i64>(1)?,
            reading,
            row.get::<_, Option<String>>(6)?,
        ))
    })?;
    // A row for each of a series' values, in order, gathered into one.
    let mut current: Vec<(i64, Current)> = Vec::new();
    for row in rows {
        let (id, reading, part) = row?;
        if current.last().is_none_or(|(last, _)| *last != id) {
            current.push((id, reading));
        }
        if let (Some(part), Some((_, reading))) = (part, current.last_mut()) {
            reading.series.push(part);
        }
    }
    let mut current: Vec<Current> = current.into_iter().map(|(_, reading)| reading).collect();
    current.sort_by(|a, b| (&a.metric, &a.series).cmp(&(&b.metric, &b.series)));
    Ok(current)
}

/// The metrics a host has sent entries for, in order of name, each with what its
/// values are once it's had one.
pub(super) fn stored_metrics(connection: &Connection, host: i32) -> Result<Vec<StoredMetric>> {
    let mut statement = connection.prepare(
        "SELECT m.name, m.kind FROM metrics m
         WHERE m.id IN (SELECT metric_id FROM series WHERE host_number = ?)
         ORDER BY m.name",
    )?;
    let rows = statement.query_map(params![host], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })?;
    let mut metrics = Vec::new();
    for row in rows {
        let (name, kind) = row?;
        let kind = kind.as_deref().and_then(Kind::parse).map(Kind::stored);
        metrics.push(StoredMetric { name, kind });
    }
    Ok(metrics)
}

/// When each host's newest entry was read, between two times, from the table of
/// latest readings. The server's readings of a host's clock don't count.
pub(super) fn last_reports(
    connection: &Connection,
    since: Timestamp,
    until: Timestamp,
) -> Result<Vec<LastSample>> {
    let mut statement = connection.prepare("SELECT id, name FROM metrics")?;
    let metrics = statement.query_map([], |row| {
        Ok((row.get::<_, i32>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut clocks = Vec::new();
    for metric in metrics {
        let (id, name) = metric?;
        if is_clock(&name) {
            clocks.push(id.to_string());
        }
    }
    // The numbers of metrics come from the database itself.
    let from_hosts = if clocks.is_empty() {
        String::new()
    } else {
        format!("AND se.metric_id NOT IN ({})", clocks.join(", "))
    };
    let mut statement = connection.prepare(&format!(
        "SELECT h.host_id, max(l.time)
         FROM latest l
         JOIN series se ON se.id = l.series_id
         JOIN hosts h ON h.number = se.host_number
         WHERE l.time <= $2::TIMESTAMP {from_hosts}
         GROUP BY h.host_id
         HAVING max(l.time) >= $1::TIMESTAMP"
    ))?;
    let rows = statement.query_map([timestamp(since), timestamp(until)], |row| {
        Ok(LastSample {
            host_id: row.get(0)?,
            time: row.get(1)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// How many numbers and yes-or-nos were stored since `hour_ago`, by what their
/// metrics' names start with.
pub(super) fn last_hour(
    connection: &Connection,
    hour_ago: Timestamp,
) -> Result<Vec<CollectorStats>> {
    let mut statement = connection.prepare(
        "SELECT split_part(m.name, '.', 1) AS name, sum(counted.recent)::BIGINT,
                min(counted.oldest), max(counted.newest)
         FROM (
             SELECT metric_id, count(*) AS recent, min(time) AS oldest, max(time) AS newest
             FROM all_numbers WHERE time >= $1::TIMESTAMP GROUP BY metric_id
             UNION ALL
             SELECT metric_id, count(*), min(time), max(time)
             FROM all_flags WHERE time >= $1::TIMESTAMP GROUP BY metric_id
         ) counted
         JOIN metrics m ON m.id = counted.metric_id
         GROUP BY name ORDER BY name",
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
    Ok(rows.collect::<Result<_, _>>()?)
}

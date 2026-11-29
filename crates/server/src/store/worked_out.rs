//! Metrics that are worked out each time they're read, as a template's `value`
//! metrics are, whichever store keeps what they're worked out from. Nothing is
//! stored for one: its description names the stored metrics its CEL reads, a store
//! hands over their readings as they were said, and [`ReadValue`] works a value out
//! from each time they were read together. What's asked of the metric is then
//! answered from those values just as a store answers it from a stored metric's.
//!
//! A reader of a store goes inside a [`WorkedOutReader`], which answers for these
//! metrics and leaves every other to the store.

// Nothing describes a metric as worked out until the catalog is made from what
// describes them, so nothing but the tests makes one of these yet.
#![cfg_attr(not(test), expect(dead_code))]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::Result;
use cel::Value as CelValue;
use chrono::TimeDelta;
use serde_json::Value;

use super::rollups::RATE_LEAD;
use super::{
    Current, LatestPoint, LatestQuery, MetricsReader, PointsQuery, StoreStats, StoredMetric,
    StoredPoint,
};
use crate::calculations::{Calculation, CalculationQuery, SMALLEST_STEP};
use crate::metrics::{
    Input, LastSample, Metric, NewestReading, Point, Series, SeriesQuery, SeriesResult, StoredKind,
    Trend, WorkedOut,
};
use crate::templates::values::{Before, ReadValue, facts_of};
use crate::times::Timestamp;

/// Anything further from zero isn't a usable number, as the stores have it for
/// what they read themselves.
const LARGEST_VALUE: f64 = 1e300;

/// Where hosts' facts come from, for a `value` that reads them.
pub trait HostFacts: Send + Sync {
    /// Each of these hosts' current facts, in their natural shape, by the host's
    /// ID. A host with none can be left out.
    fn current(&self, host_ids: &[&str]) -> Result<HashMap<String, Value>>;
}

/// Reads metrics from a store, working out the ones that are worked out when
/// they're read.
pub struct WorkedOutReader {
    stored: Arc<dyn MetricsReader>,
    facts: Arc<dyn HostFacts>,
}

/// A metric that's worked out when it's read, ready to be.
struct Worked<'a> {
    /// Nothing if its CEL isn't CEL, which saving a template refuses, so it has
    /// no values.
    value: Option<ReadValue>,
    described: &'a WorkedOut,
    /// Whether what it works out to is a yes or no, which is never averaged.
    flag: bool,
    /// Whether its inputs are read an item at a time, as it would be were it
    /// stored.
    per_item: bool,
}

/// What each input was read as at each time one series' inputs were read, the
/// inputs in the order their metric's description names them.
type Readings = BTreeMap<Timestamp, Vec<Option<f64>>>;

/// A host's ID and the name of one of its series.
type SeriesKey = (String, String);

/// What a metric came to over a span of time: one value, or several put together.
/// It holds what a store keeps of a span, so spans add up the same way here.
#[derive(Debug, Clone, Copy)]
struct Cell {
    time: Timestamp,
    low: f64,
    high: f64,
    summed: f64,
    samples: f64,
}

/// Cells put together.
#[derive(Debug, Clone, Copy)]
struct Span {
    low: f64,
    high: f64,
    summed: f64,
    samples: f64,
}

impl Span {
    fn of(cell: &Cell) -> Self {
        Self {
            low: cell.low,
            high: cell.high,
            summed: cell.summed,
            samples: cell.samples,
        }
    }

    fn add(&mut self, cell: &Cell) {
        self.low = self.low.min(cell.low);
        self.high = self.high.max(cell.high);
        self.summed += cell.summed;
        self.samples += cell.samples;
    }

    /// What the span comes to. A yes or no is never averaged: it's 1 for a span
    /// that was always yes, 0 for one that was always no, and halfway for one
    /// that was both.
    fn mean(&self, flag: bool) -> f64 {
        match flag {
            true => (self.low + self.high) / 2.0,
            false => self.summed / self.samples,
        }
    }
}

impl<'a> Worked<'a> {
    /// How a metric is worked out, if its description says it is.
    fn of(metric: &'a Metric) -> Option<Self> {
        let stored = metric.stored.as_ref()?;
        let described = stored.worked_out.as_ref()?;
        Some(Self {
            value: ReadValue::of(described),
            described,
            flag: stored.kind == StoredKind::Flag,
            per_item: stored.per_item,
        })
    }

    /// The names its inputs are stored under, each once.
    fn stored_as(&self) -> Vec<&'a str> {
        let mut names: Vec<&str> = Vec::new();
        for input in &self.described.inputs {
            if !names.contains(&input.metric.as_str()) {
                names.push(&input.metric);
            }
        }
        names
    }

    /// How far before a span its inputs are read from, as a running total's
    /// change needs the reading before it.
    fn lead(&self) -> TimeDelta {
        match self.described.inputs.iter().any(|input| input.total) {
            true => RATE_LEAD,
            false => TimeDelta::zero(),
        }
    }

    /// Stored readings gathered into what each series' inputs were read as at
    /// each time. A metric can be an input under more than one name.
    fn gathered(&self, points: Vec<StoredPoint>) -> BTreeMap<SeriesKey, Readings> {
        let inputs = &self.described.inputs;
        let mut gathered: BTreeMap<SeriesKey, Readings> = BTreeMap::new();
        for point in points {
            let readings = gathered.entry((point.host_id, point.series)).or_default();
            let read = readings
                .entry(point.time)
                .or_insert_with(|| vec![None; inputs.len()]);
            for (index, input) in inputs.iter().enumerate() {
                if input.metric == point.metric {
                    read[index] = Some(point.value);
                }
            }
        }
        gathered
    }
}

impl WorkedOutReader {
    pub fn new(stored: Arc<dyn MetricsReader>, facts: Arc<dyn HostFacts>) -> Self {
        Self { stored, facts }
    }

    /// The facts of the hosts whose series these are, ready for CEL, if the
    /// metric's CEL reads any.
    fn facts_for<T>(
        &self,
        value: &ReadValue,
        series: &BTreeMap<SeriesKey, T>,
    ) -> Result<HashMap<String, CelValue>> {
        if !value.reads_facts() {
            return Ok(HashMap::new());
        }
        let mut hosts: Vec<&str> = series.keys().map(|(host, _)| host.as_str()).collect();
        hosts.dedup();
        let facts = self.facts.current(&hosts)?;
        Ok(facts
            .into_iter()
            .map(|(host, facts)| (host, facts_of(&facts)))
            .collect())
    }

    /// Each value of a metric between two times, for `hosts` or for every host,
    /// by series and in order of time, each as a cell of its own. Nothing at all
    /// if none of its inputs has a reading stored there, which is how things are
    /// for a host that hasn't said anything as entries.
    fn cells(
        &self,
        worked: &Worked,
        hosts: Option<&[&str]>,
        (from, to): (Timestamp, Timestamp),
    ) -> Result<Option<BTreeMap<SeriesKey, Vec<Cell>>>> {
        let points = self.stored.points(&PointsQuery {
            metrics: &worked.stored_as(),
            hosts,
            from: from - worked.lead(),
            to,
        })?;
        if points.is_empty() {
            return Ok(None);
        }
        let Some(value) = &worked.value else {
            return Ok(Some(BTreeMap::new()));
        };
        let gathered = worked.gathered(points);
        let facts = self.facts_for(value, &gathered)?;
        let mut cells = BTreeMap::new();
        for (series, readings) in gathered {
            let facts = facts.get(&series.0).unwrap_or(&CelValue::Null);
            let values = value.over(&readings, facts).into_iter();
            let usable = values
                .filter(|(time, value)| *time >= from && value.abs() <= LARGEST_VALUE)
                .map(|(time, value)| Cell {
                    time,
                    low: value,
                    high: value,
                    summed: value,
                    samples: 1.0,
                });
            let usable: Vec<Cell> = usable.collect();
            if !usable.is_empty() {
                cells.insert(series, usable);
            }
        }
        Ok(Some(cells))
    }

    /// The newest value of each series of a metric, across every host, from what
    /// its inputs were last read as: the ones read at the series' newest time,
    /// which are all of them when they're read together. The reading before is
    /// the one the store kept with each latest reading, at the latest time any of
    /// them has one for, so a total whose own was read at another time has no
    /// change. Nothing at all if no input has a latest reading.
    fn newest_of(&self, worked: &Worked, until: Timestamp) -> Result<Option<Vec<NewestReading>>> {
        let latest = self.stored.latest_points(&LatestQuery {
            metrics: &worked.stored_as(),
            per_item: worked.per_item,
            until,
        })?;
        if latest.is_empty() {
            return Ok(None);
        }
        let Some(value) = &worked.value else {
            return Ok(Some(Vec::new()));
        };
        let mut gathered: BTreeMap<SeriesKey, Vec<LatestPoint>> = BTreeMap::new();
        for point in latest {
            let series = (point.host_id.clone(), point.series.clone());
            gathered.entry(series).or_default().push(point);
        }
        let facts = self.facts_for(value, &gathered)?;
        let inputs = &worked.described.inputs;
        let mut newest = Vec::new();
        for ((host_id, series), points) in gathered {
            let Some(time) = points.iter().map(|point| point.time).max() else {
                continue;
            };
            let read_then = |input: &Input| {
                let mut then = points.iter().filter(|point| point.time == time);
                then.find(|point| point.metric == input.metric)
            };
            let earlier = inputs
                .iter()
                .filter_map(|input| Some(read_then(input)?.previous?.0))
                .max();
            let now: Vec<Option<f64>> =
                inputs.iter().map(|input| read_then(input)?.value).collect();
            let read_before: Vec<Option<f64>> = inputs
                .iter()
                .map(|input| {
                    let (read_at, number) = read_then(input)?.previous?;
                    (Some(read_at) == earlier).then_some(number)
                })
                .collect();
            let before = earlier.map(|earlier| Before {
                secs: (time - earlier).as_seconds_f64(),
                read: &read_before,
            });
            let facts = facts.get(&host_id).unwrap_or(&CelValue::Null);
            let worked_out = value.at(&now, before, facts);
            if let Some(value) = worked_out.filter(|value| value.abs() <= LARGEST_VALUE) {
                newest.push(NewestReading {
                    host_id,
                    series,
                    time,
                    value,
                });
            }
        }
        Ok(Some(newest))
    }
}

/// Which way a series has been heading, from its values in order of time: its
/// newest, and the slope of the straight line that fits them best, a second.
/// Nothing unless it has values at two different times. Times are counted in
/// seconds from `since`, as seconds since 1970 are big enough to cost the fit its
/// precision.
fn trend(host_id: String, series: String, cells: &[Cell], since: Timestamp) -> Option<Trend> {
    let (first, last) = (cells.first()?, cells.last()?);
    if last.time <= first.time {
        return None;
    }
    let count = cells.len() as f64;
    let at = |cell: &Cell| (cell.time - since).as_seconds_f64();
    let mean_at = cells.iter().map(at).sum::<f64>() / count;
    let mean_value = cells.iter().map(|cell| cell.summed).sum::<f64>() / count;
    let together: f64 = cells
        .iter()
        .map(|cell| (at(cell) - mean_at) * (cell.summed - mean_value))
        .sum();
    let spread: f64 = cells.iter().map(|cell| (at(cell) - mean_at).powi(2)).sum();
    let slope = together / spread;
    slope.is_finite().then_some(Trend {
        host_id,
        series,
        time: last.time,
        value: last.summed,
        first_time: first.time,
        samples: cells.len() as u64,
        slope_per_sec: slope,
    })
}

/// The start of the span of `step` that `time` falls in, counted from 1970 as the
/// stores count theirs.
fn bucket_of(time: Timestamp, step: TimeDelta) -> Timestamp {
    let step = step.num_milliseconds().max(1);
    let into = time.timestamp_millis().rem_euclid(step);
    time - TimeDelta::milliseconds(into)
}

/// One host's chart from its series' cells, as a store makes one from a stored
/// metric's: bucketed by `step`, keeping the `max_series` that come to the most
/// over the whole chart, and then in order of name, with how many were left out.
fn charted(
    cells: BTreeMap<SeriesKey, Vec<Cell>>,
    step: TimeDelta,
    max_series: usize,
    only: Option<&str>,
    flag: bool,
) -> SeriesResult {
    let mut series: Vec<Line> = Vec::new();
    for ((_, name), cells) in cells {
        if only.is_some_and(|only| only != name) {
            continue;
        }
        let Some(first) = cells.first() else {
            continue;
        };
        let mut overall = Span::of(first);
        cells[1..].iter().for_each(|cell| overall.add(cell));
        let points = bucketed(&cells, step)
            .into_iter()
            .map(|(time, span)| Point {
                time,
                avg: span.mean(flag),
                min: span.low,
                max: span.high,
            });
        series.push(Line {
            name,
            overall: overall.mean(flag),
            points: points.collect(),
        });
    }
    highest(series, max_series)
}

/// A line of a chart, with what it comes to over the whole chart.
struct Line {
    name: String,
    overall: f64,
    points: Vec<Point>,
}

/// One series' cells put together into each span of `step`.
fn bucketed(cells: &[Cell], step: TimeDelta) -> BTreeMap<Timestamp, Span> {
    let mut buckets: BTreeMap<Timestamp, Span> = BTreeMap::new();
    for cell in cells {
        buckets
            .entry(bucket_of(cell.time, step))
            .and_modify(|span| span.add(cell))
            .or_insert_with(|| Span::of(cell));
    }
    buckets
}

/// The `keep` lines that come to the most, in order of name, with how many were
/// left out. One that stayed at zero is still shown, after the busier ones.
fn highest(mut lines: Vec<Line>, keep: usize) -> SeriesResult {
    lines.sort_by(|a, b| b.overall.total_cmp(&a.overall).then(a.name.cmp(&b.name)));
    let hidden = lines.len().saturating_sub(keep);
    lines.truncate(keep);
    lines.sort_by(|a, b| a.name.cmp(&b.name));
    SeriesResult {
        series: lines
            .into_iter()
            .map(|line| Series {
                name: line.name,
                points: line.points,
            })
            .collect(),
        hidden,
    }
}

/// Hosts' series combined into lines, as a store combines a stored metric's. Each
/// series is put together within a moment of `step` first, so a host that's read
/// more often doesn't count for more, and then counts towards the line of each
/// group its host is in, or towards its own name's line. A moment still filling up
/// is left out, as it would look like hosts disappearing. Each point's average,
/// lowest and highest are all the combined value.
fn combined(
    cells: &BTreeMap<SeriesKey, Vec<Cell>>,
    query: &CalculationQuery,
    step: TimeDelta,
    flag: bool,
) -> SeriesResult {
    let mut lines: BTreeMap<&str, BTreeMap<Timestamp, Vec<f64>>> = BTreeMap::new();
    for ((host_id, series), cells) in cells {
        let moments = bucketed(cells, step);
        for member in query.members.iter().filter(|m| m.host_id == *host_id) {
            let line = match query.by_series {
                true => series.as_str(),
                false => member.group.as_str(),
            };
            for (moment, span) in &moments {
                if *moment + step <= query.range.to {
                    let values = lines.entry(line).or_default().entry(*moment);
                    values.or_default().push(span.mean(flag));
                }
            }
        }
    }
    let combine = |values: &[f64]| match query.calculation {
        Calculation::Avg => values.iter().sum::<f64>() / values.len() as f64,
        Calculation::Sum => values.iter().sum(),
        Calculation::Min => values.iter().copied().fold(f64::INFINITY, f64::min),
        Calculation::Max => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        Calculation::Count => values.len() as f64,
    };
    let lines = lines.into_iter().map(|(name, moments)| {
        let points: Vec<Point> = moments
            .into_iter()
            .map(|(time, values)| {
                let value = combine(&values);
                Point {
                    time,
                    avg: value,
                    min: value,
                    max: value,
                }
            })
            .collect();
        let overall = points.iter().map(|point| point.avg).sum::<f64>() / points.len() as f64;
        Line {
            name: name.to_string(),
            overall,
            points,
        }
    });
    highest(lines.collect(), query.max_lines)
}

impl MetricsReader for WorkedOutReader {
    fn series(&self, query: &SeriesQuery) -> Result<SeriesResult> {
        let Some(worked) = Worked::of(query.metric) else {
            return self.stored.series(query);
        };
        let range = query.range;
        let hosts = [query.host_id];
        match self.cells(&worked, Some(&hosts), (range.from, range.to))? {
            Some(cells) => Ok(charted(
                cells,
                range.step,
                query.max_series,
                query.only,
                worked.flag,
            )),
            // What the server worked out as collectors' output arrived is stored
            // under the metric's own name, and read as any metric is.
            None => self.stored.series(query),
        }
    }

    fn last_samples(&self, since: Timestamp, until: Timestamp) -> Result<Vec<LastSample>> {
        self.stored.last_samples(since, until)
    }

    fn latest_output(
        &self,
        host_id: &str,
        collector: &str,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<Option<Value>> {
        self.stored.latest_output(host_id, collector, since, until)
    }

    fn newest(
        &self,
        metric: &Metric,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<NewestReading>> {
        let Some(worked) = Worked::of(metric) else {
            return self.stored.newest(metric, since, until);
        };
        match self.newest_of(&worked, until)? {
            Some(newest) => Ok(newest),
            // What the server worked out as collectors' output arrived is stored
            // under the metric's own name, and read as any metric is.
            None => self.stored.newest(metric, since, until),
        }
    }

    fn trends(&self, metric: &Metric, since: Timestamp, until: Timestamp) -> Result<Vec<Trend>> {
        let Some(worked) = Worked::of(metric) else {
            return self.stored.trends(metric, since, until);
        };
        // Both ends count, and every time is a whole millisecond.
        let span = (since, until + TimeDelta::milliseconds(1));
        let Some(cells) = self.cells(&worked, None, span)? else {
            // What the server worked out as collectors' output arrived is stored
            // under the metric's own name, and read as any metric is.
            return self.stored.trends(metric, since, until);
        };
        let trends = cells
            .into_iter()
            .filter_map(|((host_id, series), cells)| trend(host_id, series, &cells, since));
        Ok(trends.collect())
    }

    fn stats(&self, hour_ago: Timestamp) -> Result<StoreStats> {
        self.stored.stats(hour_ago)
    }

    fn series_count(&self) -> Result<u64> {
        self.stored.series_count()
    }

    fn calculate(&self, query: &CalculationQuery) -> Result<SeriesResult> {
        let Some(worked) = Worked::of(&query.metric) else {
            return self.stored.calculate(query);
        };
        let range = query.range;
        let step = range.step.max(SMALLEST_STEP);
        let hosts: Vec<&str> = query.members.iter().map(|m| m.host_id.as_str()).collect();
        match self.cells(&worked, Some(&hosts), (range.from, range.to))? {
            Some(cells) => Ok(combined(&cells, query, step, worked.flag)),
            // What the server worked out as collectors' output arrived is stored
            // under the metric's own name, and read as any metric is.
            None => self.stored.calculate(query),
        }
    }

    fn current(&self, host_id: &str, metrics: &[&Metric]) -> Result<Vec<Current>> {
        self.stored.current(host_id, metrics)
    }

    fn stored_metrics(&self, host_id: &str) -> Result<Vec<StoredMetric>> {
        self.stored.stored_metrics(host_id)
    }

    fn points(&self, query: &PointsQuery) -> Result<Vec<StoredPoint>> {
        self.stored.points(query)
    }

    fn latest_points(&self, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
        self.stored.latest_points(query)
    }
}

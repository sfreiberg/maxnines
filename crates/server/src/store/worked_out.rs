//! Metrics that are worked out each time they're read, as a template's `value`
//! metrics are, whichever store keeps what they're worked out from. Nothing is
//! stored for one: its description names the stored metrics its CEL reads, a store
//! hands over their readings as they were said, and [`ReadValue`] works a value out
//! from each time they were read together. What's asked of the metric is then
//! answered from those values just as a store answers it from a stored metric's.
//!
//! Over a range long enough to be read from what's rolled up, there are no
//! readings to work values out from, only what each input came to over each span.
//! The metric is worked out from those, which [`rolled_cell`] says exactly how, so
//! its average is the CEL of its inputs' averages and its peaks are approximate.
//!
//! A reader of a store goes inside a [`WorkedOutReader`], which answers for these
//! metrics and leaves every other to the store.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::Result;
use cel::Value as CelValue;
use chrono::TimeDelta;
use serde_json::Value;

use super::rollups::RATE_LEAD;
use super::{
    Current, LatestPoint, LatestQuery, MetricsReader, PointsQuery, StoreStats, StoredMetric,
    StoredPoints,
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
            flag: stored.kind == Some(StoredKind::Flag),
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

    /// What a store handed over, each as its series, its time, its metric and what
    /// the metric was then, gathered into what each series' inputs were at each
    /// time. A metric can be an input under more than one name.
    fn gathered<T: Copy>(
        &self,
        points: impl IntoIterator<Item = (SeriesKey, Timestamp, String, T)>,
    ) -> BTreeMap<SeriesKey, BTreeMap<Timestamp, Vec<Option<T>>>> {
        let inputs = &self.described.inputs;
        let mut gathered: BTreeMap<SeriesKey, BTreeMap<Timestamp, Vec<Option<T>>>> =
            BTreeMap::new();
        for (series, time, metric, was) in points {
            let at_each = gathered.entry(series).or_default();
            let then = at_each
                .entry(time)
                .or_insert_with(|| vec![None; inputs.len()]);
            for (index, input) in inputs.iter().enumerate() {
                if input.metric == metric {
                    then[index] = Some(was);
                }
            }
        }
        gathered
    }
}

/// What a store kept of one input over one rolled-up span.
#[derive(Debug, Clone, Copy)]
struct RolledInput {
    low: f64,
    high: f64,
    mean: f64,
    samples: u64,
}

/// What a metric came to over a span that's read rolled up, from what a store kept
/// of each of its inputs over that span, as nothing is kept for the metric itself.
///
/// - Its average is its CEL worked out from the inputs' averages.
/// - Its lowest and highest are the lowest and highest of up to three values: that
///   average, the CEL worked out from every input's lowest, and the CEL worked out
///   from every input's highest. One of the last two that can't be worked out,
///   as when it divides by nothing, is left out.
/// - A running total's lowest, highest and average are those of its rate each
///   second, which the CEL's `rate(x)` gives back, and a yes or no's are 0 if it
///   was ever no, 1 if it was ever yes, and halfway between the two.
/// - There's no value for a span whose average can't be worked out.
///
/// So the average is that of the inputs' averages, not of the values there would
/// have been, and a peak is approximate: the inputs needn't have been at their
/// lowest or highest together, and the CEL needn't be at its highest where they
/// are. When spans are put together into a longer one, each counts for as many
/// readings as the input with the fewest had, a yes or no's not being counted.
fn rolled_cell(
    value: &ReadValue,
    time: Timestamp,
    inputs: &[Option<RolledInput>],
    span: TimeDelta,
    facts: &CelValue,
) -> Option<Cell> {
    let secs = span.as_seconds_f64();
    let worked_out = |part: fn(&RolledInput) -> f64| {
        let came_to: Vec<Option<f64>> = inputs
            .iter()
            .map(|input| input.as_ref().map(part))
            .collect();
        let value = value.spanning(&came_to, secs, facts);
        value.filter(|value| value.abs() <= LARGEST_VALUE)
    };
    let mean = worked_out(|input| input.mean)?;
    let ends = [
        worked_out(|input| input.low),
        worked_out(|input| input.high),
    ];
    let ends = ends.into_iter().flatten();
    let (low, high) = ends.fold((mean, mean), |(low, high), end| {
        (low.min(end), high.max(end))
    });
    let counted = inputs.iter().flatten().map(|input| input.samples);
    let readings = counted.filter(|samples| *samples > 0).min().unwrap_or(1) as f64;
    Some(Cell {
        time,
        low,
        high,
        summed: mean * readings,
        samples: readings,
    })
}

impl WorkedOutReader {
    pub fn new(stored: Arc<dyn MetricsReader>, facts: Arc<dyn HostFacts>) -> Self {
        Self { stored, facts }
    }

    /// The facts of the hosts these series are of, ready for CEL, if the metric's
    /// CEL reads any.
    fn facts_for<'s>(
        &self,
        value: &ReadValue,
        series: impl Iterator<Item = &'s SeriesKey>,
    ) -> Result<HashMap<String, CelValue>> {
        if !value.reads_facts() {
            return Ok(HashMap::new());
        }
        let mut hosts: Vec<&str> = series.map(|(host, _)| host.as_str()).collect();
        hosts.sort_unstable();
        hosts.dedup();
        let facts = self.facts.current(&hosts)?;
        Ok(facts
            .into_iter()
            .map(|(host, facts)| (host, facts_of(&facts)))
            .collect())
    }

    /// What a metric was between two times, for `hosts` or for every host, by
    /// series and in order of time: a cell for each value worked out from a
    /// reading of its inputs, and, where a chart of this `step` is read from
    /// what's rolled up, a cell for each rolled-up span before those, as
    /// [`rolled_cell`] works it out. Nothing at all if nothing is stored there for
    /// any of its inputs, which is how things are for a host that has only sent
    /// collectors' output, and told apart from no values so that's read instead.
    fn cells(
        &self,
        worked: &Worked,
        hosts: Option<&[&str]>,
        (from, to): (Timestamp, Timestamp),
        step: Option<TimeDelta>,
    ) -> Result<Option<BTreeMap<SeriesKey, Vec<Cell>>>> {
        let stored = self.stored.points(&PointsQuery {
            metrics: &worked.stored_as(),
            hosts,
            from,
            to,
            lead: worked.lead(),
            step,
        })?;
        if stored.read.is_empty() && stored.rolled.is_empty() {
            return Ok(None);
        }
        let Some(value) = &worked.value else {
            return Ok(Some(BTreeMap::new()));
        };
        let rolled = worked.gathered(stored.rolled.into_iter().map(|point| {
            let came_to = RolledInput {
                low: point.low,
                high: point.high,
                mean: point.mean,
                samples: point.samples,
            };
            let series = (point.host_id, point.series);
            (series, point.time, point.metric, came_to)
        }));
        let read: BTreeMap<SeriesKey, Readings> =
            worked.gathered(stored.read.into_iter().map(|point| {
                let series = (point.host_id, point.series);
                (series, point.time, point.metric, point.value)
            }));
        let facts = self.facts_for(value, rolled.keys().chain(read.keys()))?;
        let facts_about = |series: &SeriesKey| facts.get(&series.0).unwrap_or(&CelValue::Null);

        // What's rolled up is all before the readings, so each series stays in
        // order of time.
        let mut cells: BTreeMap<SeriesKey, Vec<Cell>> = BTreeMap::new();
        for (series, spans) in rolled {
            let facts = facts_about(&series);
            let came_to = spans
                .into_iter()
                .filter_map(|(time, inputs)| rolled_cell(value, time, &inputs, stored.span, facts));
            let came_to: Vec<Cell> = came_to.collect();
            if !came_to.is_empty() {
                cells.insert(series, came_to);
            }
        }
        for (series, readings) in read {
            let values = value.over(&readings, facts_about(&series)).into_iter();
            let usable = values
                .filter(|(time, value)| *time >= stored.read_from && value.abs() <= LARGEST_VALUE)
                .map(|(time, value)| Cell {
                    time,
                    low: value,
                    high: value,
                    summed: value,
                    samples: 1.0,
                });
            let usable: Vec<Cell> = usable.collect();
            if !usable.is_empty() {
                cells.entry(series).or_default().extend(usable);
            }
        }
        Ok(Some(cells))
    }

    /// The newest value of each series of a metric, across every host, from what
    /// its inputs were last read as: the ones read at the series' newest time,
    /// which are all of them when they're read together. The reading before is
    /// the one the store kept with each latest reading, at the latest time any of
    /// them has one for, so a total whose own was read at another time has no
    /// change. Nothing at all if no input has a latest reading, which is how things
    /// are when hosts have only sent collectors' output, and told apart from no
    /// values so that's read instead.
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
        let facts = self.facts_for(value, gathered.keys())?;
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
        match self.cells(
            &worked,
            Some(&hosts),
            (range.from, range.to),
            Some(range.step),
        )? {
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
        let Some(cells) = self.cells(&worked, None, span, None)? else {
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
        match self.cells(&worked, Some(&hosts), (range.from, range.to), Some(step))? {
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

    fn last_reports(&self, until: Timestamp) -> Result<Vec<LastSample>> {
        self.stored.last_reports(until)
    }

    fn said_as_entries(&self, metric: &Metric) -> Result<bool> {
        let Some(worked) = Worked::of(metric) else {
            return self.stored.said_as_entries(metric);
        };
        // It's worked out from entries once any of what it's worked out from is
        // said as them, and until then it's read from collectors' output.
        for input in worked.stored_as() {
            let said = crate::metrics::raw(input, None);
            if said.is_some_and(|input| self.stored.said_as_entries(&input).unwrap_or(false)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn points(&self, query: &PointsQuery) -> Result<StoredPoints> {
        self.stored.points(query)
    }

    fn latest_points(&self, query: &LatestQuery) -> Result<Vec<LatestPoint>> {
        self.stored.latest_points(query)
    }
}

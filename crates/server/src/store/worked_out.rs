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
use super::{Current, MetricsReader, PointsQuery, StoreStats, StoredMetric, StoredPoint};
use crate::calculations::CalculationQuery;
use crate::metrics::{
    LastSample, Metric, NewestReading, Point, Series, SeriesQuery, SeriesResult, StoredKind, Trend,
    WorkedOut,
};
use crate::templates::values::{ReadValue, facts_of};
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
    struct Charted {
        name: String,
        overall: f64,
        points: Vec<Point>,
    }
    let mut series: Vec<Charted> = Vec::new();
    for ((_, name), cells) in cells {
        if only.is_some_and(|only| only != name) {
            continue;
        }
        let Some(first) = cells.first() else {
            continue;
        };
        let mut overall = Span::of(first);
        let mut buckets: BTreeMap<Timestamp, Span> = BTreeMap::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                overall.add(cell);
            }
            buckets
                .entry(bucket_of(cell.time, step))
                .and_modify(|span| span.add(cell))
                .or_insert_with(|| Span::of(cell));
        }
        let points = buckets.into_iter().map(|(time, span)| Point {
            time,
            avg: span.mean(flag),
            min: span.low,
            max: span.high,
        });
        series.push(Charted {
            name,
            overall: overall.mean(flag),
            points: points.collect(),
        });
    }
    // One that stayed at zero is still shown, after the busier ones.
    series.sort_by(|a, b| b.overall.total_cmp(&a.overall).then(a.name.cmp(&b.name)));
    let hidden = series.len().saturating_sub(max_series);
    series.truncate(max_series);
    series.sort_by(|a, b| a.name.cmp(&b.name));
    SeriesResult {
        series: series
            .into_iter()
            .map(|series| Series {
                name: series.name,
                points: series.points,
            })
            .collect(),
        hidden,
    }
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
        self.stored.newest(metric, since, until)
    }

    fn trends(&self, metric: &Metric, since: Timestamp, until: Timestamp) -> Result<Vec<Trend>> {
        self.stored.trends(metric, since, until)
    }

    fn stats(&self, hour_ago: Timestamp) -> Result<StoreStats> {
        self.stored.stats(hour_ago)
    }

    fn series_count(&self) -> Result<u64> {
        self.stored.series_count()
    }

    fn calculate(&self, query: &CalculationQuery) -> Result<SeriesResult> {
        self.stored.calculate(query)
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
}

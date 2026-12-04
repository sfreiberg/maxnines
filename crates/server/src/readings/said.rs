//! What a host last said of some metrics, read by the metrics' names: each
//! series' newest reading, as the kind of value it is, and what's going wrong
//! reading them.
//!
//! What a host said is how it is until it says otherwise, however long ago that
//! was, while the host is reporting. Something that's going wrong was said after
//! whatever it covers was last read, as a newer reading would have ended it, so
//! what it covers has no reading now.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::OnceCell;

use crate::app_state::AppState;
use crate::metrics::{self, Currency, Metric};
use crate::models::MetricError;
use maxnines_protocol::descriptions::Unit;

use crate::store::{Current, CurrentValue};
use crate::times::Timestamp;

/// Reads what one host last said, as of one moment. Whether the host is
/// reporting, what it's told to read, and what's going wrong on it are each
/// found out once, however many readings are asked for.
pub struct Reader<'a> {
    state: &'a AppState,
    host_id: &'a str,
    currency: Currency,
    errors: OnceCell<Vec<MetricError>>,
}

impl<'a> Reader<'a> {
    pub fn new(state: &'a AppState, host_id: &'a str, now: Timestamp) -> Self {
        Self {
            state,
            host_id,
            currency: state.metrics.as_of(now),
            errors: OnceCell::new(),
        }
    }

    /// What the host last said of these built-in metrics, or nothing if it has
    /// said nothing of them, or isn't reporting.
    pub async fn said(&self, names: &[&str]) -> Result<Option<Said>> {
        let find = |name: &&str| metrics::find(name).with_context(|| format!("no metric {name}"));
        let wanted: Vec<Arc<Metric>> = names.iter().map(find).collect::<Result<_>>()?;
        let metrics = &self.state.metrics;
        let current = metrics.current_of(self.host_id, &wanted, &self.currency);
        let Some(current) = current.await? else {
            return Ok(None);
        };
        let kept = || self.state.database.metric_errors(self.host_id);
        let kept = self.errors.get_or_try_init(kept).await?;
        // Nothing ends an error for what's no longer read, so it isn't said.
        let errors: Vec<MetricError> = kept
            .iter()
            .filter(|error| {
                let metric = wanted.iter().find(|metric| metric.name == error.metric);
                metric.is_some_and(|metric| current.told.runs(&metric.collector, &error.series))
            })
            .cloned()
            .collect();
        let mut readings = current.readings;
        readings.retain(|reading| {
            let covers = |error: &MetricError| {
                error.metric == reading.metric && reading.series.starts_with(&error.series)
            };
            !errors.iter().any(covers)
        });
        let said = Said { readings, errors };
        Ok((!said.is_empty()).then_some(said))
    }
}

/// What a host last said of some metrics.
#[derive(Debug, Default)]
pub struct Said {
    /// In order of metric and then series.
    readings: Vec<Current>,
    errors: Vec<MetricError>,
}

impl Said {
    fn is_empty(&self) -> bool {
        self.readings.is_empty() && self.errors.is_empty()
    }

    fn value(&self, metric: &str, series: &[&str]) -> Option<&CurrentValue> {
        let reading = self
            .readings
            .iter()
            .find(|reading| reading.metric == metric && reading.series == series)?;
        Some(&reading.value)
    }

    /// What the series' number is in, where only what read it could say, such as
    /// a custom metric's value from the suffix its command printed.
    pub fn unit(&self, metric: &str, series: &[&str]) -> Option<Unit> {
        let reading = self
            .readings
            .iter()
            .find(|reading| reading.metric == metric && reading.series == series)?;
        reading.unit
    }

    /// A number, if that's what the series of the metric was last read as.
    pub fn number(&self, metric: &str, series: &[&str]) -> Option<f64> {
        match self.value(metric, series)? {
            CurrentValue::Number(number) if number.is_finite() => Some(*number),
            _ => None,
        }
    }

    /// A number of things, which is never less than none.
    pub fn count(&self, metric: &str, series: &[&str]) -> Option<u64> {
        self.number(metric, series).map(|count| count as u64)
    }

    /// A yes or a no, if that's what it was last read as.
    pub fn flag(&self, metric: &str, series: &[&str]) -> Option<bool> {
        match self.value(metric, series)? {
            CurrentValue::Flag(yes) => Some(*yes),
            _ => None,
        }
    }

    /// Text, if that's what it was last read as.
    pub fn text(&self, metric: &str, series: &[&str]) -> Option<String> {
        match self.value(metric, series)? {
            CurrentValue::Text(text) if !text.is_empty() => Some(text.clone()),
            _ => None,
        }
    }

    /// What each series anything was read for starts with, once each, in order:
    /// the drives, for a drive's metrics.
    pub fn items(&self) -> Vec<&str> {
        let first = self.readings.iter().filter_map(|read| read.series.first());
        let items: BTreeSet<&str> = first.map(String::as_str).collect();
        items.into_iter().collect()
    }

    /// Each number read for a series of a metric that's one part longer than an
    /// item's own, by that part, in order: each of a command's several values.
    pub fn under(&self, metric: &str, item: &str) -> Vec<(&str, f64)> {
        let mut under = Vec::new();
        for reading in &self.readings {
            if let ([first, part], CurrentValue::Number(number)) =
                (reading.series.as_slice(), &reading.value)
                && reading.metric == metric
                && first == item
                && number.is_finite()
            {
                under.push((part.as_str(), *number));
            }
        }
        under
    }

    /// The same, with what something is going wrong for and has no reading.
    pub fn items_and_failing(&self) -> Vec<&str> {
        let failing = self.errors.iter().filter_map(|error| error.series.first());
        let mut items: BTreeSet<&str> = failing.map(String::as_str).collect();
        items.extend(self.items());
        items.into_iter().collect()
    }

    /// What's going wrong reading exactly this series, by any of the metrics.
    pub fn error(&self, series: &[&str]) -> Option<String> {
        let error = self.errors.iter().find(|error| error.series == series)?;
        Some(error.message.clone())
    }

    /// What's going wrong reading exactly this series of one metric.
    pub fn error_of(&self, metric: &str, series: &[&str]) -> Option<String> {
        let of = |error: &&MetricError| error.metric == metric && error.series == series;
        let error = self.errors.iter().find(of)?;
        Some(error.message.clone())
    }

    /// Everything that's going wrong, each said once, in order of the metric and
    /// series it was first said of.
    pub fn errors(&self) -> Vec<String> {
        let mut messages: Vec<String> = Vec::new();
        for error in &self.errors {
            if !messages.contains(&error.message) {
                messages.push(error.message.clone());
            }
        }
        messages
    }
}

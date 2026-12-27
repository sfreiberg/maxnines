//! Metrics a template works out with CEL, `value = "<CEL>"`, which the server does,
//! as agents have no CEL: for a query, from the other columns of its rows, and for a
//! counters block, from the counter's own reading, `value`, which the worked-out
//! number is read in place of.
//!
//! Nothing is worked out as it arrives. Only what was read is stored, and a `value`
//! metric is worked out from that each time it's read, by [`ReadValue`], with the
//! host's facts under `facts`, so one whose CEL changes is right for all the time
//! there is.

use std::collections::{BTreeMap, BTreeSet};

use cel::common::ast::IdedExpr;
use cel::extractors::Arguments;
use cel::{Context as CelContext, ExecutionError, Program, Value as CelValue};
use serde_json::{Map, Value, json};

use maxnines_protocol::templates::Template;

use crate::cel_env::{FUNCTIONS, add_sums, fractions};
use crate::metrics::{Input, WorkedOut};
use crate::times::Timestamp;

/// A running total's change each second, for a template's `value` metrics.
pub const RATE: &str = "rate";
/// What the host's facts are under.
const FACTS: &str = "facts";

/// What a counters block's `value` calls the counter's own reading.
pub const VALUE: &str = "value";

/// A metric's CEL, ready to work out, or nothing if it isn't CEL.
fn compiled(value: &str) -> Option<IdedExpr> {
    let program = Program::compile(value).ok()?;
    let mut expr = program.expression().clone();
    fractions(&mut expr);
    Some(expr)
}

/// A `value` metric as it's worked out when it's read, from readings of the stored
/// metrics its CEL names, its inputs. Each value comes from one reading of each
/// input, all for the same series of the same host and read at the same time, as
/// the columns of a query's row are and the counters of a block.
///
/// An input that's a running total is stored as the total, and is here what it
/// changed by since the reading before, as it was when agents sent the change, so
/// `rate(x)` is that over the seconds between the two. A total that went backwards
/// started again, which is no change. The reading before is the series' last at an
/// earlier time, whichever of the inputs it had, so a total it didn't have has no
/// change, and nor has any total at a series' first reading.
///
/// For a counters block's metric, the input its CEL calls `value` is the stored
/// reading of the metric itself, which what's worked out is read in place of.
pub struct ReadValue {
    expr: IdedExpr,
    /// What the CEL calls each input and whether it's a running total, in the
    /// order a reading gives them.
    inputs: Vec<(String, bool)>,
}

/// What a series' inputs were read as the time before, and how many seconds
/// before that was.
#[derive(Debug, Clone, Copy)]
pub struct Before<'a> {
    pub secs: f64,
    pub read: &'a [Option<f64>],
}

impl ReadValue {
    /// A metric's CEL and its inputs, each as what the CEL calls it and whether
    /// it's a running total. Nothing if it isn't CEL, which saving a template
    /// refuses.
    pub fn compile(value: &str, inputs: impl IntoIterator<Item = (String, bool)>) -> Option<Self> {
        Some(Self {
            expr: compiled(value)?,
            inputs: inputs.into_iter().collect(),
        })
    }

    /// A metric as its description says it's worked out, whose readings are given
    /// in the order the description names its inputs.
    pub fn of(described: &WorkedOut) -> Option<Self> {
        let inputs = described.inputs.iter();
        Self::compile(
            &described.expr,
            inputs.map(|input| (input.name.clone(), input.total)),
        )
    }

    /// Whether its CEL reads the host's facts, which needn't be found if not.
    pub fn reads_facts(&self) -> bool {
        self.expr.references().has_variable(FACTS)
    }

    /// The metric's value at one time, from what each input was read as then, in
    /// the order the inputs were given, with nothing for one that wasn't read.
    /// Nothing if it can't be worked out, as when its CEL names an input that
    /// wasn't read. `facts` are the host's, as [`facts_of`] gives them.
    pub fn at(
        &self,
        read: &[Option<f64>],
        before: Option<Before<'_>>,
        facts: &CelValue,
    ) -> Option<f64> {
        let mut numbers = Map::new();
        for (index, (name, total)) in self.inputs.iter().enumerate() {
            let Some(now) = read.get(index).copied().flatten() else {
                continue;
            };
            let number = match total {
                false => now,
                true => {
                    let earlier = before.and_then(|before| before.read.get(index).copied());
                    let Some(earlier) = earlier.flatten() else {
                        continue;
                    };
                    (now - earlier).max(0.0)
                }
            };
            numbers.insert(name.clone(), json!(number));
        }
        evaluate(
            &self.expr,
            &numbers,
            facts,
            before.map(|before| before.secs),
        )
    }

    /// The metric's value at each time one series' inputs were read, in order of
    /// time, for the times it can be worked out at.
    pub fn over(
        &self,
        readings: &BTreeMap<Timestamp, Vec<Option<f64>>>,
        facts: &CelValue,
    ) -> Vec<(Timestamp, f64)> {
        let mut values = Vec::new();
        let mut last: Option<(Timestamp, &[Option<f64>])> = None;
        for (time, read) in readings {
            let before = last.map(|(earlier, read)| Before {
                secs: (*time - earlier).as_seconds_f64(),
                read,
            });
            if let Some(value) = self.at(read, before, facts) {
                values.push((*time, value));
            }
            last = Some((*time, read));
        }
        values
    }

    /// The metric's value over a span of `secs` seconds, from what each input came
    /// to over it rather than from a reading of each, which is all there is once
    /// readings are rolled up. A running total came to a rate each second, and its
    /// CEL is given what it changed by over the span at that rate, so `rate(x)` is
    /// the rate again. Nothing if it can't be worked out.
    pub fn spanning(&self, came_to: &[Option<f64>], secs: f64, facts: &CelValue) -> Option<f64> {
        let mut numbers = Map::new();
        for (index, (name, total)) in self.inputs.iter().enumerate() {
            let Some(came_to) = came_to.get(index).copied().flatten() else {
                continue;
            };
            let number = match total {
                false => came_to,
                true => came_to * secs,
            };
            numbers.insert(name.clone(), json!(number));
        }
        evaluate(&self.expr, &numbers, facts, Some(secs))
    }
}

/// A host's facts, in their natural shape, as a `value` metric's CEL reads them
/// under `facts`. They're made ready once, however many values use them.
pub fn facts_of(facts: &Value) -> CelValue {
    cel::to_value(facts).unwrap_or(CelValue::Null)
}

/// How each of a template's `value` metrics is worked out when it's read, by the
/// metric's whole name, for its description to say. The inputs are what its CEL
/// names: for a query's metric, the query's columns, each stored under its own
/// name, and a total if the query says so, and for a counters block's, the block's
/// counters, with `value` the metric's own stored reading. A name that's neither is
/// an input all the same, one that's never read, so the metric isn't worked out.
/// One that isn't CEL is left out, as saving a template refuses it.
pub fn read_values(template: &Template) -> Vec<(String, WorkedOut)> {
    let stored_as = |key: &str| format!("{}.{key}", template.key);
    let mut all = Vec::new();
    let blocks = template
        .queries
        .iter()
        .map(|query| (&query.metrics, false))
        .chain(template.counters.iter().map(|block| (&block.metrics, true)));
    for (metrics, counters) in blocks {
        for metric in metrics {
            let Some(value) = &metric.value else {
                continue;
            };
            let Some(names) = inputs_named(value) else {
                continue;
            };
            let inputs = names.into_iter().map(|name| {
                let key = match counters && name == VALUE {
                    true => &metric.key,
                    false => &name,
                };
                Input {
                    metric: stored_as(key),
                    total: metrics.iter().any(|other| other.key == *key && other.total),
                    name,
                }
            });
            let described = WorkedOut {
                expr: value.clone(),
                inputs: inputs.collect(),
            };
            all.push((stored_as(&metric.key), described));
        }
    }
    all
}

/// What a `value`'s CEL calls the inputs it reads, which is every name in it but
/// the host's facts, in order of name, so a description is the same each time it's
/// made. Nothing if it isn't CEL.
pub fn inputs_named(value: &str) -> Option<BTreeSet<String>> {
    let expr = compiled(value)?;
    let references = expr.references();
    let names = references.variables().into_iter();
    let inputs = names.filter(|name| *name != FACTS);
    Some(inputs.map(str::to_string).collect())
}

/// A metric's value from a row's numbers and the host's facts, as CEL, or nothing if
/// it can't be worked out.
fn evaluate(
    expr: &IdedExpr,
    numbers: &Map<String, Value>,
    facts: &CelValue,
    elapsed: Option<f64>,
) -> Option<f64> {
    let mut context = CelContext::with_env(FUNCTIONS.clone());
    for (name, value) in numbers {
        context.add_variable_from_value(name.as_str(), CelValue::Float(value.as_f64()?));
    }
    // A map is shared, not copied, so this costs the same however many facts.
    context.add_variable_from_value(FACTS, facts.clone());
    let rate = move |Arguments(args): Arguments| -> Result<CelValue, ExecutionError> {
        let change = match args.as_slice() {
            [CelValue::Float(change)] => *change,
            [CelValue::Int(change)] => *change as f64,
            [CelValue::UInt(change)] => *change as f64,
            _ => return Err(ExecutionError::function_error(RATE, "takes one number")),
        };
        match elapsed.filter(|secs| *secs > 0.0) {
            Some(secs) => Ok(CelValue::Float(change / secs)),
            None => Err(ExecutionError::function_error(
                RATE,
                "has nothing earlier to compare with",
            )),
        }
    };
    context.add_function(RATE, rate).ok()?;
    add_sums(&mut context);
    let value = match context.resolve(expr).ok()? {
        CelValue::Float(number) => number,
        CelValue::Int(number) => number as f64,
        CelValue::UInt(number) => number as f64,
        CelValue::Bool(yes) => f64::from(u8::from(yes)),
        _ => return None,
    };
    value.is_finite().then_some(value)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A `value` metric to work out when it's read, from inputs that are each what
    /// its CEL calls them and whether they're running totals.
    fn read_value(value: &str, inputs: &[(&str, bool)]) -> ReadValue {
        let inputs = inputs
            .iter()
            .map(|(name, total)| (name.to_string(), *total));
        ReadValue::compile(value, inputs).unwrap()
    }

    /// What one series' inputs were read as, by the second each was read at.
    fn readings(rows: &[(i64, &[Option<f64>])]) -> BTreeMap<Timestamp, Vec<Option<f64>>> {
        rows.iter()
            .map(|(secs, read)| (crate::times::from_ms(secs * 1000), read.to_vec()))
            .collect()
    }

    /// What was worked out, by the second it's for.
    fn read(value: &ReadValue, rows: &[(i64, &[Option<f64>])], facts: &Value) -> Vec<(i64, f64)> {
        let worked = value.over(&readings(rows), &facts_of(facts));
        let seconds = |(time, value): (Timestamp, f64)| (time.timestamp(), value);
        worked.into_iter().map(seconds).collect()
    }

    /// The throughput query's hits, reads, commits and backends.
    const THROUGHPUT: [(&str, bool); 4] = [
        ("hits", true),
        ("reads", true),
        ("commits", true),
        ("backends", false),
    ];

    #[test]
    fn a_value_is_worked_out_when_read_from_stored_numbers_and_totals() {
        let rows: [(i64, &[Option<f64>]); 3] = [
            (0, &[Some(1000.0), Some(500.0), Some(40.0), Some(3.0)]),
            (10, &[Some(1090.0), Some(510.0), Some(60.0), Some(4.0)]),
            (30, &[Some(1090.0), Some(540.0), Some(120.0), Some(5.0)]),
        ];
        // A total's first reading has nothing before it to have changed from.
        let cache_hit = read_value("rate(hits) / (rate(hits) + rate(reads)) * 100", &THROUGHPUT);
        assert_eq!(
            read(&cache_hit, &rows, &Value::Null),
            [(10, 90.0), (30, 0.0)]
        );
        // Over the seconds between one reading and the next, however many.
        let per_sec = read_value("rate(commits)", &THROUGHPUT);
        assert_eq!(read(&per_sec, &rows, &Value::Null), [(10, 2.0), (30, 3.0)]);
        // A number that isn't a total is what it was read as, from the first.
        let doubled = read_value("backends * 2", &THROUGHPUT);
        assert_eq!(
            read(&doubled, &rows, &Value::Null),
            [(0, 6.0), (10, 8.0), (30, 10.0)]
        );
        let always = read_value("1", &THROUGHPUT);
        assert_eq!(read(&always, &rows, &Value::Null).len(), 3);
    }

    #[test]
    fn a_total_that_went_backwards_when_read_is_no_change() {
        let per_sec = read_value("rate(commits)", &[("commits", true)]);
        let rows: [(i64, &[Option<f64>]); 3] = [
            (0, &[Some(500.0)]),
            // The database restarted, and counts from nothing again.
            (10, &[Some(30.0)]),
            (20, &[Some(50.0)]),
        ];
        assert_eq!(read(&per_sec, &rows, &Value::Null), [(10, 0.0), (20, 2.0)]);
    }

    #[test]
    fn a_value_naming_what_wasnt_read_isnt_worked_out_when_read() {
        let inputs = [("hits", true), ("backends", false)];
        let rows: [(i64, &[Option<f64>]); 4] = [
            (0, &[Some(100.0), Some(3.0)]),
            (10, &[Some(150.0), None]),
            (20, &[None, Some(4.0)]),
            // The reading before had no hits, so there's no knowing their change.
            (30, &[Some(400.0), Some(5.0)]),
        ];
        let sum = read_value("rate(hits) + backends", &inputs);
        assert_eq!(read(&sum, &rows, &Value::Null), []);
        let hits = read_value("rate(hits)", &inputs);
        assert_eq!(read(&hits, &rows, &Value::Null), [(10, 5.0)]);
        let backends = read_value("backends", &inputs);
        assert_eq!(
            read(&backends, &rows, &Value::Null),
            [(0, 3.0), (20, 4.0), (30, 5.0)]
        );
        // Nor one naming something that isn't an input at all, or that isn't CEL.
        let unknown = read_value("backends + waiting", &inputs);
        assert_eq!(read(&unknown, &rows, &Value::Null), []);
        assert!(ReadValue::compile("backends +", Vec::new()).is_none());
    }

    #[test]
    fn a_counters_value_is_worked_out_when_read_from_its_own_reading_and_the_hosts_facts() {
        let facts = json!({ "cpu": { "logical_cores": 4 } });
        let rows: [(i64, &[Option<f64>]); 2] = [(0, &[Some(3.0)]), (10, &[Some(5.0)])];
        // A yes or no is 1 or 0.
        let running = read_value("value == 3", &[(VALUE, false)]);
        assert_eq!(read(&running, &rows, &facts), [(0, 1.0), (10, 0.0)]);
        let cpu = read_value("value / facts.cpu.logical_cores", &[(VALUE, false)]);
        assert_eq!(read(&cpu, &rows, &facts), [(0, 0.75), (10, 1.25)]);
        // A host with no such fact has no value.
        assert_eq!(read(&cpu, &rows, &json!({})), []);
        assert_eq!(read(&cpu, &rows, &Value::Null), []);
    }

    #[test]
    fn a_value_is_worked_out_over_a_span_from_what_its_inputs_came_to() {
        let facts = facts_of(&Value::Null);
        // Over five minutes, 8 hits and 2 reads a second, with 3 connected.
        let came_to = [Some(8.0), Some(2.0), None, Some(3.0)];
        let cache_hit = read_value("rate(hits) / (rate(hits) + rate(reads)) * 100", &THROUGHPUT);
        assert_eq!(cache_hit.spanning(&came_to, 300.0, &facts), Some(80.0));
        // A total by itself is what it changed by over the span.
        let hits = read_value("hits", &THROUGHPUT);
        assert_eq!(hits.spanning(&came_to, 300.0, &facts), Some(2400.0));
        let doubled = read_value("backends * 2", &THROUGHPUT);
        assert_eq!(doubled.spanning(&came_to, 300.0, &facts), Some(6.0));
        // Nothing was kept of commits.
        let per_sec = read_value("rate(commits)", &THROUGHPUT);
        assert_eq!(per_sec.spanning(&came_to, 300.0, &facts), None);
    }
}

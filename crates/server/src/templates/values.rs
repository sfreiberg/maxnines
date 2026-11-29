//! Metrics a template works out with CEL, `value = "<CEL>"`, which the server does
//! as an agent's samples arrive, as agents have no CEL: for a query, from the other
//! columns of its rows, and for a counters block, from the counter's own reading,
//! `value`, which the worked-out number then takes the place of.
//!
//! Each row an agent sends says which query or counters block it's from, which is
//! taken out before it's stored. Each metric is worked out for the rows of its
//! query or block, from each row's numbers by their names, with the host's facts
//! under `facts`. `rate(x)` is a running total's change over the seconds since that
//! query last sent that series, so its first sample has none, and nor does one sent
//! late, after a newer one, as an agent sends samples it kept while away. A metric
//! naming a column the row doesn't have isn't worked out, and nor is one left out
//! where it runs, as its `since` is past the version found there.
//!
//! What agents say as entries isn't worked out as it arrives. Only what was read is
//! stored, and a `value` metric is worked out from that each time it's read, by
//! [`ReadValue`], so one whose CEL changes is right for all the time there is.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cel::common::ast::IdedExpr;
use cel::extractors::Arguments;
use cel::{Context as CelContext, ExecutionError, Program, Value as CelValue};
use chrono::TimeDelta;
use serde_json::{Map, Value, json};

use maxnines_protocol::Sample;
use maxnines_protocol::templates::work::{QUERY_FIELD, TemplateWork, collector_of};
use maxnines_protocol::templates::{Metric, Template};

use crate::cel_env::{FUNCTIONS, add_sums, fractions};
use crate::metrics::{INSTANCE_LABEL, Input, WorkedOut};
use crate::times::Timestamp;

/// A running total's change each second, for a template's `value` metrics.
pub const RATE: &str = "rate";
/// What the host's facts are under.
const FACTS: &str = "facts";

/// How long a series no sample has had is remembered, which is longer than any
/// query's interval can be.
const FORGET_AFTER: TimeDelta = TimeDelta::days(2);

/// What a counters block's `value` calls the counter's own reading.
pub const VALUE: &str = "value";

/// The metrics one of a template's queries or counters blocks works out, compiled.
pub struct QueryValues {
    /// The template's key.
    template: String,
    /// The query's or the counters block's key.
    query: String,
    /// Whether it's a counters block, whose metrics work out from their own reading.
    counters: bool,
    metrics: Vec<(String, IdedExpr)>,
}

/// The metrics a template that's on works out with CEL, by query and counters
/// block. One that doesn't compile is left out, as saving a template refuses it.
pub fn worked_out(template: &Template) -> Vec<QueryValues> {
    if !template.enabled {
        return Vec::new();
    }
    let compiled = |metrics: &[Metric]| -> Vec<(String, IdedExpr)> {
        metrics
            .iter()
            .filter_map(|metric| Some((metric.key.clone(), compiled(metric.value.as_deref()?)?)))
            .collect()
    };
    let queries = template
        .queries
        .iter()
        .filter(|query| query.enabled)
        .map(|query| (&query.key, false, compiled(&query.metrics)));
    let counters = template
        .counters
        .iter()
        .filter(|counters| counters.enabled)
        .map(|counters| (&counters.key, true, compiled(&counters.metrics)));
    queries
        .chain(counters)
        .filter(|(_, _, metrics)| !metrics.is_empty())
        .map(|(key, counters, metrics)| QueryValues {
            template: template.key.clone(),
            query: key.clone(),
            counters,
            metrics,
        })
        .collect()
}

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
#[cfg_attr(not(test), expect(dead_code))]
pub fn read_values(template: &Template) -> Vec<(String, WorkedOut)> {
    let stored_as = |key: &str| format!("{}.{key}", template.key);
    // In order of name, so a description is the same each time it's made.
    let named = |value: &str| -> Option<BTreeSet<String>> {
        let expr = compiled(value)?;
        let references = expr.references();
        let names = references.variables().into_iter();
        let inputs = names.filter(|name| *name != FACTS);
        Some(inputs.map(str::to_string).collect())
    };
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
            let Some(names) = named(value) else {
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

/// When each query last sent each series on a connection, to work out rates.
#[derive(Debug, Default)]
pub struct LastSent(HashMap<(String, String), Timestamp>);

/// Works out each `value` metric for the rows of a sample, adding it to each row
/// of its query, or putting it in place of a counter's reading. `sent` is what the
/// agent was last sent to read, and `facts` the host's, in their natural shape.
pub fn work_out(
    sample: &mut Sample,
    queries: &[QueryValues],
    sent: &[TemplateWork],
    facts: &Value,
    last_sent: &mut LastSent,
) {
    // Once a sample, however many rows and metrics use it.
    let Ok(facts) = cel::to_value(facts) else {
        return;
    };
    for query in queries {
        let collector = collector_of(&query.template);
        let Some(Value::Array(rows)) = sample.metrics.get_mut(&collector) else {
            continue;
        };
        let mut seen: HashSet<String> = HashSet::new();
        for row in rows.iter_mut() {
            let Some(row) = row.as_object_mut() else {
                continue;
            };
            // Rows of the template's other queries are left alone, before anything
            // of theirs is copied.
            if row.get(QUERY_FIELD).and_then(Value::as_str) != Some(query.query.as_str()) {
                continue;
            }
            let labels = row
                .get("labels")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let numbers: Map<String, Value> = row
                .iter()
                .filter(|(_, value)| value.is_number())
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            let database = labels.get(INSTANCE_LABEL).and_then(Value::as_str);
            let mut sent_for = sent
                .iter()
                .filter(|work| work.template == query.template)
                .filter(|work| work.database.as_deref() == database);
            // Whether each metric is read where the row is from: a query's, unless
            // it's left out, or a counters block's, if it was sent.
            let read: Box<dyn Fn(&str) -> bool> = match query.counters {
                false => {
                    let Some(omit) = sent_for
                        .find_map(|work| work.queries.iter().find(|sent| sent.key == query.query))
                        .map(|sent| &sent.omit)
                    else {
                        continue;
                    };
                    Box::new(move |key: &str| !omit.iter().any(|left_out| left_out == key))
                }
                true => {
                    let Some(block) = sent_for
                        .find_map(|work| work.counters.iter().find(|sent| sent.key == query.query))
                    else {
                        continue;
                    };
                    Box::new(move |key: &str| block.metrics.iter().any(|metric| metric.key == key))
                }
            };
            let series = Value::Object(labels).to_string();
            seen.insert(series.clone());
            let elapsed = last_sent.note(&collector, &query.query, series, sample.time);
            for (key, expr) in &query.metrics {
                if !read(key) {
                    continue;
                }
                if query.counters {
                    // The counter's reading, which what's worked out takes the place of.
                    let Some(reading) = row.remove(key) else {
                        continue;
                    };
                    let mut numbers = numbers.clone();
                    numbers.insert(VALUE.to_string(), reading);
                    if let Some(value) = evaluate(expr, &numbers, &facts, elapsed) {
                        row.insert(key.clone(), json!(value));
                    }
                } else if !row.contains_key(key)
                    && let Some(value) = evaluate(expr, &numbers, &facts, elapsed)
                {
                    row.insert(key.clone(), json!(value));
                }
            }
        }
        last_sent.forget(&collector, &query.query, &seen, sample.time);
    }
}

impl LastSent {
    /// Notes that a query sent a series at `time`, giving the seconds since it last
    /// did, or nothing for its first, or one older than what's been noted.
    fn note(
        &mut self,
        collector: &str,
        query: &str,
        series: String,
        time: Timestamp,
    ) -> Option<f64> {
        let key = (format!("{collector}\n{query}"), series);
        match self.0.get(&key) {
            Some(last) if *last >= time => None,
            last => {
                let elapsed = last.map(|last| (time - *last).as_seconds_f64());
                self.0.insert(key, time);
                elapsed
            }
        }
    }

    /// Forgets the series a query no longer sends: those not among what it just
    /// sent, if it sent any, and any not sent for a long while.
    fn forget(&mut self, collector: &str, query: &str, sent: &HashSet<String>, time: Timestamp) {
        let of_query = format!("{collector}\n{query}");
        self.0.retain(|(owner, series), last| {
            let gone = *owner == of_query && !sent.is_empty() && !sent.contains(series);
            !gone && time - *last < FORGET_AFTER
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// Takes out what each of a template's rows says of its query, and the columns only
/// there for working others out, whose names start with `_`, once they've been
/// used, so they aren't stored.
pub fn strip_queries(sample: &mut Sample) {
    for (collector, rows) in sample.metrics.iter_mut() {
        if !collector.starts_with("template.") {
            continue;
        }
        for row in rows.as_array_mut().into_iter().flatten() {
            if let Some(row) = row.as_object_mut() {
                // What it's from starts with `_` too.
                row.retain(|name, _| !name.starts_with('_'));
            }
        }
    }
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

    use chrono::TimeDelta;
    use maxnines_protocol::templates::work::QueryWork;

    use super::*;

    const PG: &str = r#"
        template "pg" {
          name     = "PG"
          database = "postgres"
          query "throughput" {
            sql = "SELECT sum(numbackends) AS backends, sum(blks_hit) AS hits, sum(blks_read) AS reads, sum(xact_commit) AS commits FROM pg_stat_database"
            metrics = {
              hits      = { total = true }
              reads     = { total = true }
              commits   = { total = true }
              cache_hit = { value = "rate(hits) / (rate(hits) + rate(reads)) * 100", unit = "%" }
              per_sec   = { value = "rate(commits)" }
              newer     = { value = "backends * 2", since = "15" }
              always    = { value = "1" }
            }
          }
          query "sessions" {
            sql = "SELECT count(*) AS backends FROM pg_stat_activity"
          }
          query "slots" {
            sql     = "SELECT slot_name AS slot, 1 AS held FROM pg_replication_slots"
            labels  = ["slot"]
            metrics = { doubled = { value = "held * 2" } }
          }
        }
    "#;

    fn sent(omit: &[&str]) -> Vec<TemplateWork> {
        let query = |key: &str, omit: &[&str]| QueryWork {
            key: key.to_string(),
            sql: "SELECT".to_string(),
            rows: None,
            interval: None,
            labels: Vec::new(),
            columns: Default::default(),
            totals: Vec::new(),
            metrics: Vec::new(),
            omit: omit.iter().map(|key| (*key).to_string()).collect(),
        };
        vec![TemplateWork {
            template: "pg".to_string(),
            database: Some("main".to_string()),
            awaiting: Vec::new(),
            discover: Vec::new(),
            queries: vec![
                query("throughput", omit),
                query("sessions", &[]),
                query("slots", &[]),
            ],
            counters: Vec::new(),
        }]
    }

    fn sample(at: Timestamp, rows: Value) -> Sample {
        Sample {
            time: at,
            metrics: BTreeMap::from([("template.pg".to_string(), rows)]),
        }
    }

    fn worked(at: Timestamp, rows: Value, omit: &[&str], last_sent: &mut LastSent) -> Vec<Value> {
        let template = maxnines_protocol::templates::parse(PG).unwrap();
        let mut sample = sample(at, rows);
        work_out(
            &mut sample,
            &worked_out(&template),
            &sent(omit),
            &Value::Null,
            last_sent,
        );
        sample.metrics["template.pg"].as_array().unwrap().clone()
    }

    fn throughput(backends: u64, totals: Option<(u64, u64, u64)>) -> Value {
        let mut row = json!({ "labels": { "instance": "main" }, "_query": "throughput", "backends": backends });
        if let Some((hits, reads, commits)) = totals {
            row["hits"] = json!(hits);
            row["reads"] = json!(reads);
            row["commits"] = json!(commits);
        }
        row
    }

    #[test]
    fn a_value_is_worked_out_from_its_rows_numbers_and_their_rates() {
        let mut last_sent = LastSent::default();
        let start = crate::times::now();
        // The agent's first read has no totals' changes, and no rate is known.
        let first = worked(start, json!([throughput(3, None)]), &[], &mut last_sent);
        assert_eq!(first[0]["newer"], 6.0);
        assert!(first[0].get("per_sec").is_none(), "{}", first[0]);

        // The next has the changes, and the time since the first.
        let at = start + TimeDelta::seconds(10);
        let second = worked(
            at,
            json!([throughput(3, Some((90, 10, 20)))]),
            &["newer"],
            &mut last_sent,
        );
        assert_eq!(second[0]["cache_hit"], 90.0);
        assert_eq!(second[0]["per_sec"], 2.0);
        // Left out where its since is past the version found.
        assert!(second[0].get("newer").is_none(), "{}", second[0]);
    }

    #[test]
    fn a_value_is_only_worked_out_for_its_own_querys_rows() {
        let mut last_sent = LastSent::default();
        let rows = json!([
            throughput(3, None),
            { "labels": { "instance": "main" }, "_query": "sessions", "backends": 5 },
            { "labels": { "instance": "main" }, "up": 1 },
            { "labels": { "instance": "main", "slot": "a" }, "_query": "slots", "held": 1 },
        ]);
        let read = worked(crate::times::now(), rows, &[], &mut last_sent);
        // Not on another query's row, though it has a column of the same name, nor
        // on whether the database is up.
        assert_eq!(read[0]["always"], 1.0);
        assert!(read[1].get("always").is_none(), "{}", read[1]);
        assert!(read[2].get("always").is_none(), "{}", read[2]);
        assert!(read[3].get("always").is_none(), "{}", read[3]);
        assert_eq!(read[3]["doubled"], 2.0);
    }

    #[test]
    fn a_sample_sent_late_has_no_rate_and_moves_nothing_back() {
        let mut last_sent = LastSent::default();
        let start = crate::times::now();
        let row = || json!([throughput(3, Some((10, 10, 10)))]);
        worked(start, row(), &[], &mut last_sent);
        worked(start + TimeDelta::seconds(10), row(), &[], &mut last_sent);
        let late = worked(start + TimeDelta::seconds(5), row(), &[], &mut last_sent);
        assert!(late[0].get("per_sec").is_none(), "{}", late[0]);
        let next = worked(start + TimeDelta::seconds(20), row(), &[], &mut last_sent);
        assert_eq!(next[0]["per_sec"], 1.0);
    }

    #[test]
    fn what_a_row_says_of_its_query_is_not_stored() {
        let mut sample = sample(crate::times::now(), json!([throughput(1, None)]));
        strip_queries(&mut sample);
        assert!(sample.metrics["template.pg"][0].get("_query").is_none());
    }

    #[test]
    fn series_a_query_no_longer_sends_are_forgotten() {
        let mut last_sent = LastSent::default();
        let start = crate::times::now();
        let slot = |name: &str| json!({ "labels": { "instance": "main", "slot": name }, "_query": "slots", "held": 1 });
        worked(start, json!([slot("a"), slot("b")]), &[], &mut last_sent);
        assert_eq!(last_sent.len(), 2);
        worked(
            start + TimeDelta::seconds(10),
            json!([slot("c")]),
            &[],
            &mut last_sent,
        );
        assert_eq!(last_sent.len(), 1);
        // And anything not sent for days.
        worked(
            start + TimeDelta::days(3),
            json!([throughput(1, None)]),
            &[],
            &mut last_sent,
        );
        assert_eq!(last_sent.len(), 1);
    }

    #[test]
    fn a_counters_value_takes_the_place_of_its_reading_with_the_hosts_facts() {
        let template = maxnines_protocol::templates::parse(
            r#"template "iis" {
                 name    = "IIS"
                 service = "W3SVC"
                 counters "pools" {
                   object  = "APP_POOL_WAS"
                   label   = "pool"
                   metrics = {
                     pool_state   = "Current Application Pool State"
                     pool_running = { counter = "Current Application Pool State", value = "value == 3" }
                     pool_cpu     = { counter = "% Processor Time", value = "value / facts.cpu.logical_cores" }
                     newer        = { counter = "Newer", value = "value * 2", since = "10" }
                   }
                 }
               }"#,
        )
        .unwrap();
        let found = json!({ "version": "9" });
        let sent = crate::templates::work::host_work(&template, found.as_object());
        // Only from a later version than the one found, so not read.
        assert!(
            sent.counters[0]
                .metrics
                .iter()
                .all(|metric| metric.key != "newer"),
            "{sent:?}"
        );
        let facts = json!({ "cpu": { "logical_cores": 4 } });
        let mut sample = Sample {
            time: crate::times::now(),
            metrics: BTreeMap::from([(
                "template.iis".to_string(),
                json!([
                    { "labels": { "pool": "a" }, "_query": "pools", "pool_state": 3, "pool_running": 3, "pool_cpu": 50 },
                    { "labels": { "pool": "b" }, "_query": "pools", "pool_state": 5, "pool_running": 5 },
                ]),
            )]),
        };
        work_out(
            &mut sample,
            &worked_out(&template),
            &[sent],
            &facts,
            &mut LastSent::default(),
        );
        let rows = &sample.metrics["template.iis"];
        assert_eq!(rows[0]["pool_state"], 3);
        assert_eq!(rows[0]["pool_running"], 1.0);
        assert_eq!(rows[0]["pool_cpu"], 12.5);
        assert_eq!(rows[1]["pool_running"], 0.0);
        assert!(rows[1].get("pool_cpu").is_none(), "{}", rows[1]);
    }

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

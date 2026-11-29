//! Reads what templates have this agent read: for each database a template runs
//! for, its discover blocks and queries, as the server worked them out for this
//! host, and on Windows, for a template that runs once on the host, its registry
//! values, counter sets and performance counters. How databases are read is in
//! [`maxnines_checks::templates::reader`], which the server shares for hosts with
//! no agent: a task for each database, on the background runtime. How the host is
//! read is in [`maxnines_collectors::host_templates`], as each sample is taken. A
//! sample takes what's been read since the last one.
//!
//! A new config changes each database's task only as much as its work changed: one
//! whose work is the same carries on, and one whose work changed keeps its
//! connection, what it found, and the running totals of each query whose SQL is
//! the same. A template on the host keeps its counters, and their running totals,
//! for each counters block that's the same.
//!
//! The same readings are entries too: a template's metric is `<its key>.<column>`,
//! and a series is the database it's read for, if it's for one, then the row's
//! labels. Each run of a query or a counters block is handed over once, with the
//! time it was read, apart from what a sample takes, so neither takes the other's.

use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_checks::templates::reader::{Reader, Results};
use maxnines_collectors::host_templates::HostTemplates;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::{
    DISCOVERED, Discovered, ERRORS, TemplateWork, collector_of,
};
use serde_json::{Value, json};

use crate::background::runtime;
use crate::collector::Collector;
use crate::databases::DatabaseDefinitions;

pub struct TemplateCollector {
    reader: Reader,
    results: Results,
    host: HostTemplates,
    /// How often a sample is taken.
    interval: Duration,
    /// What discovery found for what was last read, until it's handed over.
    found: Vec<Discovered>,
}

impl TemplateCollector {
    /// Starts reading `work`, each query every `interval` unless it says. A database
    /// the agent's config doesn't define is reported as down.
    pub fn new(
        work: &[TemplateWork],
        definitions: &DatabaseDefinitions,
        interval: Duration,
    ) -> Result<Self> {
        let reader = Reader::new();
        let mut collector = Self {
            results: reader.results(),
            reader,
            host: HostTemplates::default(),
            interval,
            found: Vec::new(),
        };
        collector.update(work, definitions, interval)?;
        Ok(collector)
    }

    /// Changes what's read to `work`: a database's task whose work is the same
    /// carries on, one whose work changed is told, and the rest stop or start. If
    /// it fails, nothing has changed.
    pub fn update(
        &mut self,
        work: &[TemplateWork],
        definitions: &DatabaseDefinitions,
        interval: Duration,
    ) -> Result<()> {
        let runtime = runtime()?;
        self.interval = interval;
        self.host.update(work);
        self.reader.update(work, interval, &runtime, |name| {
            definitions
                .get(name)
                .ok_or_else(|| anyhow::anyhow!("the agent's config has no database by that name"))
                .and_then(|definition| definition.database(name))
        });
        Ok(())
    }
}

impl Collector for TemplateCollector {
    fn name(&self) -> &'static str {
        "templates"
    }

    fn spreads(&self) -> bool {
        true
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    /// Every metric the templates read now can say something of, which changes
    /// with what they're told to read. A SELECT's columns are known once it has
    /// given a row, so they're among these from then on.
    fn metrics(&self) -> Vec<String> {
        let mut metrics = self.reader.metrics();
        metrics.extend(self.host.metrics());
        metrics.sort_unstable();
        metrics.dedup();
        metrics
    }

    fn reads_on_its_own(&self) -> bool {
        true
    }

    /// Each run finished since this was last asked, with the time it was read:
    /// databases' as their tasks read them, and the host's counters as they're
    /// read now, at `time`. Nothing before anything's been read. What discovery
    /// found is taken with them, for [`Collector::found`].
    fn read(&mut self, time: DateTime<Utc>) -> Result<Vec<Entry>> {
        let (mut entries, found) = self.reader.read_with_found();
        self.found.extend(found);
        entries.extend(self.host.read(self.interval, time));
        self.found.extend(self.host.found());
        Ok(entries)
    }

    fn found(&mut self) -> Vec<Discovered> {
        std::mem::take(&mut self.found)
    }

    fn collect(&mut self) -> Result<Value> {
        let mut entries = self.results.take();
        let host = self.host.collect(self.interval);
        for (template, rows) in host.rows {
            let read = entries
                .entry(collector_of(&template))
                .or_insert_with(|| json!([]));
            if let Value::Array(all) = read {
                all.extend(rows);
            }
        }
        for (entry, said) in [
            (
                DISCOVERED,
                host.discovered
                    .into_iter()
                    .filter_map(|one| serde_json::to_value(one).ok())
                    .collect::<Vec<Value>>(),
            ),
            (
                ERRORS,
                host.errors
                    .into_iter()
                    .filter_map(|one| serde_json::to_value(one).ok())
                    .collect(),
            ),
        ] {
            if said.is_empty() {
                continue;
            }
            if let Value::Array(all) = entries.entry(entry).or_insert_with(|| json!([])) {
                all.extend(said);
            }
        }
        Ok(match entries.is_empty() {
            // Nothing read yet.
            true => Value::Null,
            false => Value::Object(entries),
        })
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{every_entry_is_for_its_metrics, said, time};
    use maxnines_protocol::templates::work::{DiscoverWork, QueryWork};

    use super::*;

    // How databases are read is tested with the reader, in maxnines_checks.

    #[test]
    fn a_database_the_config_does_not_define_is_down() {
        let work = TemplateWork {
            template: "pg".to_string(),
            database: Some("nowhere".to_string()),
            awaiting: Vec::new(),
            discover: vec![DiscoverWork {
                key: "server".to_string(),
                interval: Duration::from_secs(3600),
                sql: Some("SELECT 1 AS one".to_string()),
                columns: Default::default(),
                registry: Vec::new(),
                counter_sets: Default::default(),
            }],
            queries: Vec::new(),
            counters: Vec::new(),
        };
        let mut collector =
            TemplateCollector::new(&[work], &DatabaseDefinitions::new(), Duration::from_secs(1))
                .unwrap();
        let output = collector.collect().unwrap();
        assert_eq!(
            output["template.pg"],
            json!([{ "labels": { "instance": "nowhere" }, "up": 0 }])
        );
        assert!(output.get(DISCOVERED).is_none());
        // Why, once, until it changes.
        assert_eq!(
            output[ERRORS],
            json!([{
                "template": "pg",
                "database": "nowhere",
                "errors": { "connecting": "the agent's config has no database by that name" },
            }])
        );
        let again = collector.collect().unwrap();
        assert!(again.get(ERRORS).is_none(), "{again}");
    }

    #[test]
    fn templates_with_nothing_to_read_say_nothing() {
        let mut collector =
            TemplateCollector::new(&[], &DatabaseDefinitions::new(), Duration::from_secs(1))
                .unwrap();
        assert_eq!(collector.read(time()).unwrap(), []);
        assert!(collector.metrics().is_empty());
    }

    /// What's read once there's anything, which a task of its own says, as of
    /// when it said it, here moved to the time tests compare.
    fn read_soon(collector: &mut TemplateCollector) -> Vec<Entry> {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let read = collector.read(time()).unwrap();
            if !read.is_empty() {
                let at_test_time = |entry| Entry {
                    time: time(),
                    ..entry
                };
                return read.into_iter().map(at_test_time).collect();
            }
            assert!(std::time::Instant::now() < deadline, "nothing was said");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// As entries it's why on every metric, said at once and then once each
    /// interval, and a sample still has all it had.
    #[test]
    fn a_database_the_config_does_not_define_says_so_on_every_metric() {
        let work = |database: &str| TemplateWork {
            template: "pg".to_string(),
            database: Some(database.to_string()),
            awaiting: Vec::new(),
            discover: Vec::new(),
            queries: vec![QueryWork {
                key: "replication".to_string(),
                sql: "SHOW REPLICA STATUS".to_string(),
                rows: None,
                interval: None,
                labels: vec!["channel".to_string()],
                columns: [
                    ("channel", "Channel_Name"),
                    ("lag", "Seconds_Behind_Source"),
                ]
                .into_iter()
                .map(|(name, column)| (name.to_string(), column.to_string()))
                .collect(),
                totals: Vec::new(),
                metrics: Vec::new(),
                omit: Vec::new(),
            }],
            counters: Vec::new(),
        };
        let definitions = DatabaseDefinitions::new();
        let interval = Duration::from_secs(3600);
        let mut collector =
            TemplateCollector::new(&[work("nowhere")], &definitions, interval).unwrap();
        let why = json!({ "error": "the agent's config has no database by that name" });
        let wanted = [
            ("pg.up[nowhere]".to_string(), json!(false)),
            ("pg.lag[nowhere]".to_string(), why.clone()),
        ];
        let entries = read_soon(&mut collector);
        assert_eq!(said(&entries), wanted);
        every_entry_is_for_its_metrics(&collector, &entries);
        // Not again until its interval comes round.
        assert_eq!(collector.read(time()).unwrap(), []);
        // The sample has what it would have had were no entries read.
        let output = collector.collect().unwrap();
        assert_eq!(
            output["template.pg"],
            json!([{ "labels": { "instance": "nowhere" }, "up": 0 }])
        );
        assert_eq!(output[ERRORS].as_array().map(Vec::len), Some(1));

        // What it can say something of is what it reads now.
        assert!(collector.metrics().contains(&"pg.lag".to_string()));
        let mut other = work("elsewhere");
        other.template = "mysql".to_string();
        collector.update(&[other], &definitions, interval).unwrap();
        assert!(collector.metrics().contains(&"mysql.lag".to_string()));
        assert!(!collector.metrics().contains(&"pg.lag".to_string()));
        let entries = read_soon(&mut collector);
        assert_eq!(
            said(&entries),
            [
                ("mysql.up[elsewhere]".to_string(), json!(false)),
                ("mysql.lag[elsewhere]".to_string(), why),
            ]
        );
    }
}

//! Where each template runs: for each host it's on and for, each database it reads
//! there, or the host itself, what discovery found, which of its discover blocks,
//! queries and counters blocks are read there now, and what's going wrong reading
//! them. Worked out as each host's agent, or the server for a host with no agent,
//! is sent what to read, so it's what they read.
//!
//! What's going wrong is said two ways. What's sent with collectors' output names
//! the part that failed, which is kept as it's said. Entries say it of each metric
//! that couldn't be read, and [`said_wrong`] finds the part that gives each of
//! those metrics among what's read now. Nothing ends an error for a part that's no
//! longer read, as nothing runs to say so, which is why only what's read now is
//! shown.

use std::collections::BTreeMap;

use anyhow::Result;
use maxnines_checks::databases::is_database;
use maxnines_protocol::entries::split_metric;
use maxnines_protocol::templates::work::{ACCOUNT, ACCOUNTS, CONNECTING, TemplateWork, part_name};
use serde::Serialize;
use serde_json::{Map, Value};

use super::UP;
use super::hosts::{DatabaseKinds, agent_databases};
use super::work::{Discoveries, assigned_work, instance_of};
use crate::app_state::AppState;
use crate::facts::unflatten;
use crate::models::MetricError;
use crate::registration::HostState;
use crate::rule_engine::Host;
use crate::times::Timestamp;

/// A template read on a host, for a database or the host itself.
#[derive(Debug, Clone, Serialize)]
pub struct RunsOn {
    pub host_id: String,
    pub hostname: String,
    pub template_id: i64,
    pub template_key: String,
    pub template_name: String,
    /// The database it reads, or none for a template that runs once on the host.
    pub database: Option<String>,
    /// What discovery found there, by name, or nothing yet.
    pub found: Map<String, Value>,
    /// The keys of its discover blocks read there.
    pub discover: Vec<String>,
    /// The keys of its queries read there now, as what discovery found picks.
    pub queries: Vec<String>,
    /// The keys of its counters blocks read there now.
    pub counters: Vec<String>,
    /// What's going wrong reading it there.
    pub errors: Vec<RunError>,
}

/// Something going wrong reading a template somewhere.
#[derive(Debug, Clone, Serialize)]
pub struct RunError {
    /// `connecting`, `account`, or a part, as `query sessions`.
    pub part: String,
    pub message: String,
    pub since: Timestamp,
}

/// Whether a metric is one of those that say what the account a database is read
/// with may do, which whatever reads the database's templates reads.
fn is_of_account(metric: &str) -> bool {
    maxnines_checks::descriptions::by_collector()
        .filter(|(collector, _)| *collector == ACCOUNTS)
        .flat_map(|(_, table)| table)
        .any(|description| description.name == metric)
}

/// What's read now that gives a template's metric, as an error names a part: the
/// query or counters block that reads it, `connecting` for whether the database
/// is up, and the discover block a metric is waiting on while nothing has been
/// found. Nothing for a metric that nothing read now gives.
fn part_giving(work: &TemplateWork, name: &str) -> Option<String> {
    if name == UP && work.database.is_some() {
        return Some(CONNECTING.to_string());
    }
    let reads = |metrics: &[String]| metrics.iter().any(|metric| metric == name);
    if let Some(query) = work.queries.iter().find(|query| reads(&query.metrics)) {
        return Some(part_name("query", &query.key));
    }
    let counts = |block: &&maxnines_protocol::templates::work::CountersWork| {
        block.metrics.iter().any(|metric| metric.key == name)
    };
    if let Some(block) = work.counters.iter().find(counts) {
        return Some(part_name("counters", &block.key));
    }
    if reads(&work.awaiting) {
        // What it waits on is what its template's discovery finds, whichever of
        // its blocks that is.
        return Some(match work.discover.as_slice() {
            [only] => part_name("discover", &only.key),
            _ => "discover".to_string(),
        });
    }
    None
}

/// What a host's metric errors say is going wrong reading one template there, for
/// one database or on the host, by the part read now that gives each metric. An
/// error on a metric nothing read now gives is left out: its query was turned off
/// or isn't for what discovery found, so nothing runs to say it's over. Several
/// metrics of one part that say the same are one error, since the first of them
/// said it.
pub fn said_wrong(
    template_key: &str,
    work: &TemplateWork,
    errors: &[MetricError],
) -> Vec<RunError> {
    // A database template's series each start with the database they're of, and
    // an error with no series at all is of them all.
    let here = |error: &MetricError| match &work.database {
        Some(database) => error.series.first().is_none_or(|first| first == database),
        None => true,
    };
    let part_of = |error: &MetricError| -> Option<String> {
        if is_of_account(&error.metric) {
            let read_for = work.database.as_ref()?;
            let theirs = error.series.first().is_some_and(|first| first == read_for);
            return theirs.then(|| ACCOUNT.to_string());
        }
        let (prefix, name) = split_metric(&error.metric)?;
        (prefix == template_key && here(error))
            .then(|| part_giving(work, name))
            .flatten()
    };
    let mut wrong: BTreeMap<(String, &str), Timestamp> = BTreeMap::new();
    for error in errors {
        if let Some(part) = part_of(error) {
            let since = wrong.entry((part, &error.message)).or_insert(error.since);
            *since = (*since).min(error.since);
        }
    }
    wrong
        .into_iter()
        .map(|((part, message), since)| RunError {
            part,
            message: message.to_string(),
            since,
        })
        .collect()
}

/// Where templates run: on the host `host_id`, or every host, of the template
/// `template_id`, or every template. Those going wrong come first.
pub async fn runs(
    state: &AppState,
    host_id: Option<&str>,
    template_id: Option<i64>,
) -> Result<Vec<RunsOn>> {
    let hosts: Vec<_> = state
        .registry
        .list()
        .await
        .into_iter()
        .filter(|host| host.state == HostState::Approved && !host.is_local())
        .filter(|host| host_id.is_none_or(|id| host.id == id))
        .collect();
    let facts = match host_id {
        Some(id) => state.database.facts_of(&[id]).await?,
        None => state.database.all_current_facts().await?,
    };
    let checks = state.database.list_remote_checks().await?;
    let discoveries = state.database.all_discoveries().await?;
    let mut errors: BTreeMap<(String, i64, Option<String>), Vec<RunError>> = BTreeMap::new();
    for error in state.database.template_errors(host_id, template_id).await? {
        errors
            .entry((error.host_id, error.template_id, error.database))
            .or_default()
            .push(RunError {
                part: error.part,
                message: error.message,
                since: error.since,
            });
    }
    // What hosts say is going wrong as entries, by the metric that couldn't be read.
    let metric_errors = match host_id {
        Some(id) => BTreeMap::from([(id.to_string(), state.database.metric_errors(id).await?)]),
        None => state.database.all_metric_errors().await?,
    };
    let templates = state.database.running_templates();
    let none = Discoveries::new();

    let mut runs = Vec::new();
    for host in hosts {
        let flat = facts.get(&host.id).cloned().unwrap_or_default();
        let facts = unflatten(&flat);
        let databases: DatabaseKinds = match host.is_agentless() {
            // What the server reads itself, through its database checks.
            true => checks
                .iter()
                .filter(|check| {
                    check.input.host_id == host.id
                        && check.input.enabled
                        && check.input.read_stats
                        && is_database(check.input.check.kind)
                })
                .map(|check| {
                    let kind = check.input.check.kind.as_str().to_string();
                    (check.input.check.name.clone(), kind)
                })
                .collect(),
            false => agent_databases(&facts),
        };
        let on = Host::new(&facts, &host.id);
        let found = discoveries.get(&host.id).unwrap_or(&none);
        for assigned in templates.for_host(&on) {
            if template_id.is_some_and(|id| id != assigned.id()) {
                continue;
            }
            for work in assigned_work(assigned, &on, &databases, found) {
                let instance = instance_of(work.database.as_deref());
                let key = (host.id.clone(), assigned.id(), work.database.clone());
                // What was said with collectors' output, and then what entries say.
                let mut wrong = errors.remove(&key).unwrap_or_default();
                if let Some(said) = metric_errors.get(&host.id) {
                    wrong.extend(said_wrong(&assigned.template().key, &work, said));
                }
                runs.push(RunsOn {
                    host_id: host.id.clone(),
                    hostname: host.hostname.clone(),
                    template_id: assigned.id(),
                    template_key: assigned.template().key.clone(),
                    template_name: assigned.template().name.clone(),
                    found: found
                        .get(&(assigned.id(), instance))
                        .cloned()
                        .unwrap_or_default(),
                    discover: work.discover.iter().map(|d| d.key.clone()).collect(),
                    queries: work.queries.iter().map(|q| q.key.clone()).collect(),
                    counters: work.counters.iter().map(|c| c.key.clone()).collect(),
                    errors: wrong,
                    database: work.database,
                });
            }
        }
    }
    runs.sort_by(|a, b| {
        (
            a.errors.is_empty(),
            &a.hostname,
            &a.template_name,
            &a.database,
        )
            .cmp(&(
                b.errors.is_empty(),
                &b.hostname,
                &b.template_name,
                &b.database,
            ))
    });
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use maxnines_protocol::templates::work::{
        CounterWork, CountersWork, DiscoverWork, Instances, QueryWork,
    };

    use super::*;
    use crate::times::from_ms;

    fn error(metric: &str, series: &[&str], message: &str, since_ms: i64) -> MetricError {
        MetricError {
            metric: metric.to_string(),
            series: series.iter().map(|part| part.to_string()).collect(),
            message: message.to_string(),
            since: from_ms(since_ms),
        }
    }

    fn query(key: &str, metrics: &[&str]) -> QueryWork {
        QueryWork {
            key: key.to_string(),
            sql: "SELECT 1".to_string(),
            rows: None,
            interval: None,
            labels: Vec::new(),
            columns: Default::default(),
            totals: Vec::new(),
            metrics: metrics.iter().map(|metric| metric.to_string()).collect(),
            omit: Vec::new(),
        }
    }

    fn discover(key: &str) -> DiscoverWork {
        DiscoverWork {
            key: key.to_string(),
            interval: std::time::Duration::from_secs(60),
            sql: Some("SELECT 1 AS version".to_string()),
            columns: Default::default(),
            registry: Vec::new(),
            counter_sets: Default::default(),
        }
    }

    fn work(database: Option<&str>) -> TemplateWork {
        TemplateWork {
            template: "pg".to_string(),
            database: database.map(str::to_string),
            discover: vec![discover("server")],
            queries: vec![
                query("sessions", &["connections", "_limit"]),
                query("replication", &["lag", "lag_bytes"]),
            ],
            counters: Vec::new(),
            awaiting: vec!["slot_retained".to_string()],
        }
    }

    fn said(wrong: &[RunError]) -> Vec<(&str, &str, i64)> {
        wrong
            .iter()
            .map(|error| {
                let since = error.since.timestamp_millis();
                (error.part.as_str(), error.message.as_str(), since)
            })
            .collect()
    }

    #[test]
    fn an_error_is_shown_under_the_part_read_now_that_gives_its_metric() {
        let errors = [
            // Every metric a query reads says the query failed, each for itself.
            error("pg.lag", &["main"], "permission denied", 3000),
            error("pg.lag_bytes", &["main"], "permission denied", 2000),
            // One for a single series, under the same query.
            error("pg.connections", &["main", "app"], "not a number", 4000),
            error("pg._limit", &["main"], "no such setting", 4000),
            error("pg.up", &["main"], "connection refused", 1000),
            error(
                "pg.slot_retained",
                &["main"],
                "discovery found nothing",
                5000,
            ),
            error(
                "database_account.superuser",
                &["main"],
                "can't read roles",
                6000,
            ),
            // Another database's, another template's, and one of a query that
            // isn't read now.
            error("pg.lag", &["other"], "elsewhere", 1),
            error("database_account.superuser", &["other"], "elsewhere", 1),
            error("mysql.lag", &["main"], "another template", 1),
            error("pg.bloat", &["main"], "its query is off", 1),
            error("cpu.usage", &[], "a collector", 1),
        ];
        let wrong = said_wrong("pg", &work(Some("main")), &errors);
        assert_eq!(
            said(&wrong),
            [
                ("account", "can't read roles", 6000),
                ("connecting", "connection refused", 1000),
                ("discover server", "discovery found nothing", 5000),
                ("query replication", "permission denied", 2000),
                ("query sessions", "no such setting", 4000),
                ("query sessions", "not a number", 4000),
            ]
        );
        assert_eq!(said(&said_wrong("pg", &work(Some("idle")), &errors)), []);
    }

    #[test]
    fn an_error_said_of_every_database_shows_for_each_and_a_host_template_takes_any_series() {
        let everywhere = [error("pg.lag", &[], "the agent can't run queries", 1000)];
        for database in ["main", "other"] {
            let wrong = said_wrong("pg", &work(Some(database)), &everywhere);
            assert_eq!(
                said(&wrong),
                [("query replication", "the agent can't run queries", 1000)]
            );
        }

        // A template that runs once on a host has no database to tell apart, isn't
        // up or down, and has no account.
        let mut on_host = work(None);
        on_host.template = "iis".to_string();
        on_host.queries.clear();
        on_host.discover.push(discover("version"));
        on_host.counters = vec![CountersWork {
            key: "pools".to_string(),
            object: "APP_POOL_WAS".to_string(),
            instances: Instances::Labelled("pool".to_string()),
            exclude: Vec::new(),
            groups: Default::default(),
            join: None,
            labels: vec!["pool".to_string()],
            interval: None,
            metrics: vec![CounterWork {
                key: "pool_state".to_string(),
                counter: "Current Application Pool State".to_string(),
                total: false,
                highest: false,
            }],
        }];
        let errors = [
            error("iis.pool_state", &["web"], "no such counter", 2000),
            error("iis.slot_retained", &[], "nothing found yet", 3000),
            error("iis.up", &[], "not something it has", 1),
            error("database_account.superuser", &["web"], "not a database", 1),
        ];
        assert_eq!(
            said(&said_wrong("iis", &on_host, &errors)),
            [
                ("counters pools", "no such counter", 2000),
                // With more than one discover block, which one isn't known.
                ("discover", "nothing found yet", 3000),
            ]
        );
    }
}

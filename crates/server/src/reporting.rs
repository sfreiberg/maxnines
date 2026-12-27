//! Whether a host is reporting, and what of it the server knows it's still told to
//! read: the two things that decide whether what a host last said is still how
//! it is now, however long ago that was. Pages and alerts both ask here, so they
//! agree.
//!
//! A host with an agent is reporting while its agent is connected and hasn't gone
//! quiet: it has said something within a few of the intervals it's set to read
//! at. The server reads itself and the hosts with no agent, so theirs never stop.
//!
//! A check, a check command, a watched file or a page is something a host was
//! told to read by name. Once it's no longer told to, nothing newer will ever be
//! said of it, so what was last said isn't current: [`Items`] has what a host is
//! told to read now. The same goes for a template's query or counters block that
//! no longer runs for a database, as its `when` no longer holds of what discovery
//! found there, or the database is gone.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError};

use anyhow::Result;
use chrono::TimeDelta;
use maxnines_collectors::descriptions::AGENT_COLLECTOR;
use maxnines_protocol::{CollectorSettings, default_status_page, metrics_page_name};
use tracing::error;

use maxnines_protocol::entries::split_metric;
use maxnines_protocol::templates::work::TemplateWork;

use crate::agent_configs::AgentConfigs;
use crate::facts::{FlatFacts, unflatten};
use crate::metrics::Metric;
use crate::models::Database;
use crate::presence::Presence;
use crate::registration::{HostRecord, Registry};
use crate::rule_engine::Host;
use crate::templates::hosts::{RunningTemplates, agentless_databases};
use crate::templates::own_database::OwnWork;
use crate::templates::work::work_for;
use crate::times::Timestamp;

/// A connected host isn't reporting once it has sent nothing for this many of its
/// intervals, so one set to send a sample every ten minutes isn't silent between
/// them. A first sample can take up to an interval longer than the rest, and a
/// write can be held back to batch it, so this many means samples really have
/// stopped, not that one is late.
pub const MISSED_SAMPLES: i32 = 3;
/// Nor for less than this, however often it sends, so how often isn't worked out
/// for every host every time.
pub const MIN_SILENCE: TimeDelta = TimeDelta::minutes(1);

/// How often a host sends, as its config says, or nothing if its config can't be
/// worked out.
async fn interval(configs: &AgentConfigs, host_id: &str) -> Option<TimeDelta> {
    match configs.config_for(host_id).await {
        Ok(resolved) => TimeDelta::from_std(resolved.config.interval).ok(),
        Err(error) => {
            let error = format!("{error:#}");
            error!(
                host_id,
                error, "working out how often a host sends samples failed"
            );
            None
        }
    }
}

/// Whether this long without a sample makes a host quiet: at least
/// [`MIN_SILENCE`], and a few of its intervals.
pub async fn silent_for(configs: &AgentConfigs, host_id: &str, quiet_for: TimeDelta) -> bool {
    quiet_for >= MIN_SILENCE
        && match interval(configs, host_id).await {
            Some(every) => quiet_for >= every * MISSED_SAMPLES,
            None => true,
        }
}

/// Whether a host that last said anything at `last` has sent nothing for as long
/// as a silence has to be. One that never said anything is quiet.
pub async fn quiet_lately(
    configs: &AgentConfigs,
    host_id: &str,
    last: Option<Timestamp>,
    now: Timestamp,
) -> bool {
    match last {
        Some(taken) => silent_for(configs, host_id, now - taken).await,
        None => true,
    }
}

/// What says whether hosts are reporting, and what each is told to read.
#[derive(Clone)]
pub struct Reporting {
    presence: Arc<Presence>,
    registry: Arc<Registry>,
    configs: Arc<AgentConfigs>,
    database: Database,
    /// What's read of the server's own database now.
    own_work: OwnWork,
}

impl Reporting {
    pub fn new(
        presence: Arc<Presence>,
        registry: Arc<Registry>,
        configs: Arc<AgentConfigs>,
        database: Database,
        own_work: OwnWork,
    ) -> Self {
        Self {
            presence,
            registry,
            configs,
            database,
            own_work,
        }
    }

    /// Whether a host is reporting now, going by when it last said anything.
    async fn is_reporting(
        &self,
        host: &HostRecord,
        last: Option<Timestamp>,
        now: Timestamp,
    ) -> bool {
        if host.is_local() || host.is_agentless() {
            return true;
        }
        let connected = self.presence.get(&host.id).is_some_and(|seen| seen.online);
        connected && !quiet_lately(&self.configs, &host.id, last, now).await
    }

    /// Which of the hosts that last said anything at these times are reporting
    /// now. One the server no longer knows isn't.
    pub async fn hosts(
        &self,
        last: &HashMap<String, Timestamp>,
        now: Timestamp,
    ) -> HashSet<String> {
        let mut reporting = HashSet::new();
        for host in self.registry.list().await {
            let Some(last) = last.get(&host.id) else {
                continue;
            };
            if self.is_reporting(&host, Some(*last), now).await {
                reporting.insert(host.id);
            }
        }
        reporting
    }

    /// What a host is told to read now of each collector that reads what it's
    /// told to by name: what the server reads for it itself, and what its agent's
    /// config has.
    pub async fn items(&self, host_id: &str) -> Result<Items> {
        let mut items = Items::default();
        let checks = self.database.list_remote_checks().await?;
        for check in &checks {
            if check.input.host_id == host_id && check.input.enabled {
                items.add(CHECKS, check.input.check.name.clone());
            }
        }
        for page in self.database.metrics_pages_of(host_id).await? {
            items.add(OPENMETRICS, page.input.name().to_string());
        }
        let Some(host) = self.registry.get(host_id).await else {
            return Ok(items);
        };
        let templates = self.database.running_templates();
        // The server reads its own database itself, with the templates it was
        // built with.
        if host.is_local() {
            let work = self.own_work.lock().unwrap_or_else(PoisonError::into_inner);
            items.templates = Some(TemplatesRead {
                work: work.clone(),
                templates,
            });
            return Ok(items);
        }
        if host.is_agentless() {
            let facts: FlatFacts = self
                .database
                .current_facts(host_id)
                .await?
                .into_iter()
                .map(|fact| (fact.name, fact.value))
                .collect();
            let facts = unflatten(&facts);
            let on = Host::new(&facts, host_id);
            let databases = agentless_databases(&checks, host_id);
            let found = self.database.discoveries(host_id).await?;
            items.templates = Some(TemplatesRead {
                work: work_for(&templates, &on, &databases, &found),
                templates,
            });
            return Ok(items);
        }
        let resolved = self.configs.config_for(host_id).await?;
        let mut collectors = HashSet::new();
        for (collector, settings) in &resolved.config.collectors {
            if settings.enabled {
                items.add_configured(collector, settings);
                collectors.insert(collector.clone());
            }
        }
        items.collectors = Some(collectors);
        items.templates = Some(TemplatesRead {
            work: resolved.config.templates,
            templates,
        });
        Ok(items)
    }
}

const CHECKS: &str = "checks";
const COMMANDS: &str = "commands";
const FILES: &str = "files";
const OPENMETRICS: &str = "openmetrics";
/// The collectors that read a status page each.
const STATUS_PAGES: [&str; 3] = ["apache", "nginx", "php_fpm"];

/// What a status page is called, as the agent that reads it has it: its address
/// without the query.
fn status_page_name(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

/// What a host is told to read now, by the collector that reads it.
#[derive(Default)]
pub struct Items {
    items: HashMap<&'static str, HashSet<String>>,
    /// The collectors its agent's config has turned on, or nothing for a host the
    /// server reads itself, which is never told to stop.
    collectors: Option<HashSet<String>>,
    /// What's read for its templates, or nothing for a host the server doesn't
    /// know, which is never told to stop.
    templates: Option<TemplatesRead>,
}

/// What's read for a host's templates now, with the templates it's worked out
/// from.
struct TemplatesRead {
    work: Vec<TemplateWork>,
    templates: Arc<RunningTemplates>,
}

impl Items {
    /// Whether a collector is one whose items the server knows, so that one it
    /// isn't told to read any more is known to be gone.
    pub fn known_for(collector: &str) -> Option<&'static str> {
        [CHECKS, COMMANDS, FILES, OPENMETRICS]
            .into_iter()
            .chain(STATUS_PAGES)
            .find(|known| *known == collector)
    }

    fn add(&mut self, collector: &'static str, item: String) {
        self.items.entry(collector).or_default().insert(item);
    }

    /// Adds what a config's settings for a collector have it read.
    fn add_configured(&mut self, collector: &str, settings: &CollectorSettings) {
        let Some(collector) = Self::known_for(collector) else {
            return;
        };
        let listed = |list: &Option<Vec<String>>| list.clone().unwrap_or_default();
        let items: Vec<String> = match collector {
            CHECKS => {
                let checks = settings.checks.iter().flatten();
                let local = settings.local_checks.iter().flatten();
                checks
                    .map(|check| check.name.clone())
                    .chain(local.map(|check| check.name.clone()))
                    .collect()
            }
            COMMANDS => listed(&settings.names),
            FILES => listed(&settings.paths),
            OPENMETRICS => {
                let urls = settings.urls.iter().flatten();
                urls.map(|url| metrics_page_name(url).to_string())
                    .chain(listed(&settings.local_pages))
                    .collect()
            }
            // One with no pages named reads the usual one.
            page => match settings.urls.as_deref() {
                Some(urls) if !urls.is_empty() => urls
                    .iter()
                    .map(|url| status_page_name(url).to_string())
                    .collect(),
                _ => default_status_page(page)
                    .map(|url| status_page_name(url).to_string())
                    .into_iter()
                    .collect(),
            },
        };
        for item in items {
            self.add(collector, item);
        }
    }

    /// Whether the host is still told to read this item of a collector's.
    pub fn has(&self, collector: &str, item: &str) -> bool {
        let items = self.items.get(collector);
        items.is_some_and(|items| items.contains(item))
    }

    /// Whether the host still reads a series of a metric: one of a template's
    /// while what gives it runs, one read an item at a time while it's told to
    /// read the item, and any other while the host reports.
    pub fn reads(&self, metric: &Metric, series: &[String]) -> bool {
        if metric.template.is_some() {
            return self.reads_template_metric(&metric.name, series);
        }
        match crate::metrics::configured(metric) {
            Some(collector) => series.first().is_some_and(|item| self.has(collector, item)),
            None => true,
        }
    }

    /// Whether the host still reads what an error on a metric is of, the series
    /// that start with `series`: one of a template's while what gives it runs,
    /// and otherwise while the host runs what reads it, as [`Self::runs`] says.
    pub fn reads_error_of(&self, metric: &Metric, series: &[String]) -> bool {
        match metric.template {
            Some(_) => self.reads_template_metric(&metric.name, series),
            None => self.runs(&metric.collector, series),
        }
    }

    /// Whether the host still reads a series of a template's metric, by the
    /// metric's full name: whether what reads it for the database the series is
    /// of, or on the host, runs. A series with no parts, said of a database
    /// template's every database, is read while any of them reads it. A metric of
    /// no template there is isn't read.
    pub fn reads_template_metric(&self, metric: &str, series: &[String]) -> bool {
        let Some(read) = &self.templates else {
            return true;
        };
        let Some((key, name)) = split_metric(metric) else {
            return false;
        };
        let Some(template) = read.templates.by_key(key) else {
            return false;
        };
        read.work.iter().any(|work| {
            work.template == key
                && work
                    .database
                    .as_ref()
                    .is_none_or(|database| series.first().is_none_or(|first| first == database))
                && template.reads(work, name)
        })
    }

    /// Whether the host still runs what reads a series of one of a collector's
    /// metrics: the item the series is of, for a collector whose items are known,
    /// or any of them for what's said of them all, and otherwise the collector
    /// itself. Every agent reads its own use of the host, whatever its config, and
    /// the server reads the clock of every host that has one.
    pub fn runs(&self, collector: &str, series: &[String]) -> bool {
        if let Some(known) = Self::known_for(collector) {
            return match series.first() {
                Some(item) => self.has(known, item),
                None => self.items.get(known).is_some_and(|items| !items.is_empty()),
            };
        }
        match &self.collectors {
            Some(on) => {
                collector == AGENT_COLLECTOR
                    || collector == crate::clock::COLLECTOR
                    || on.contains(collector)
            }
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settings(json: serde_json::Value) -> CollectorSettings {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn what_a_config_has_a_host_read_is_known_by_the_names_it_is_said_under() {
        let mut items = Items::default();
        let checks = json!({
            "checks": [{ "name": "site", "kind": "http", "target": "https://example.com" }],
            "local_checks": [{ "name": "database" }],
        });
        items.add_configured("checks", &settings(checks));
        items.add_configured("commands", &settings(json!({ "names": ["backup"] })));
        items.add_configured("files", &settings(json!({ "paths": ["/var/log/app.log"] })));
        let pages = json!({
            "urls": ["https://app.example.com:9100/metrics?x=1"],
            "local_pages": ["billing"],
        });
        items.add_configured("openmetrics", &settings(pages));
        let apache = json!({ "urls": ["http://localhost:8080/server-status?auto"] });
        items.add_configured("apache", &settings(apache));
        items.add_configured("nginx", &settings(json!({})));
        // Nothing the server knows the items of.
        items.add_configured("services", &settings(json!({ "names": ["nginx.service"] })));

        for (collector, item) in [
            ("checks", "site"),
            ("checks", "database"),
            ("commands", "backup"),
            ("files", "/var/log/app.log"),
            ("openmetrics", "app.example.com:9100"),
            ("openmetrics", "billing"),
            ("apache", "http://localhost:8080/server-status"),
            ("nginx", "http://localhost/nginx_status"),
        ] {
            assert!(items.has(collector, item), "{collector} {item}");
        }
        assert!(!items.has("checks", "backup"));
        assert!(!items.has("php_fpm", "http://localhost/status"));
        assert!(!items.has("services", "nginx.service"));
        assert_eq!(Items::known_for("services"), None);
        assert_eq!(Items::known_for("files"), Some("files"));
    }

    #[test]
    fn a_collector_runs_while_its_host_is_told_to_run_it() {
        let series =
            |parts: &[&str]| -> Vec<String> { parts.iter().map(|part| part.to_string()).collect() };
        let mut items = Items::default();
        items.add_configured("files", &settings(json!({ "paths": ["/var/log/app.log"] })));
        items.collectors = Some(HashSet::from(["files".to_string(), "smart".to_string()]));

        assert!(items.runs("smart", &series(&[])));
        assert!(items.runs("smart", &series(&["disk0"])));
        assert!(!items.runs("gpu", &series(&[])));
        // Whatever its config says.
        assert!(items.runs(AGENT_COLLECTOR, &series(&[])));
        assert!(items.runs(crate::clock::COLLECTOR, &series(&[])));
        // One whose items are known runs each of those, and none it has no items for.
        assert!(items.runs("files", &series(&["/var/log/app.log", "x"])));
        assert!(items.runs("files", &series(&[])));
        assert!(!items.runs("files", &series(&["/gone"])));
        assert!(!items.runs("checks", &series(&[])));

        // What the server reads itself is never told to stop.
        let own = Items::default();
        assert!(own.runs("server", &series(&[])) && own.runs("unifi", &series(&[])));
        assert!(!own.runs("checks", &series(&["site"])));
    }
}

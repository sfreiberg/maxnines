//! Which hosts each template is for, and what it runs for on each.
//!
//! A template is for the hosts given it by hand, and those its `applies_to`
//! condition picks by their facts. With neither, it's for every host. On a host
//! it's for, what it runs for is found from the host's databases and facts: each
//! database of its kind, the service if the host has it, or the host itself. A
//! host's databases are those its agent's config has, or, on a host with no agent,
//! its database checks that read stats.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use serde_json::Value;

use maxnines_checks::databases::is_database;
use maxnines_protocol::is_page_name;
use maxnines_protocol::templates::work::TemplateWork;
use maxnines_protocol::templates::{Target, Template};

use super::{Part, UP, parts_giving};
use crate::remote_checks::RemoteCheck;
use crate::rule_engine::{Condition, Host};

/// A template as it runs, with which hosts it's for.
#[derive(Debug, Clone)]
pub struct Running {
    pub id: i64,
    /// As it runs: what someone chose in place of each part, on or off as they chose.
    pub template: Template,
    /// The hosts given it by hand.
    pub host_ids: BTreeSet<String>,
}

/// Which hosts a template's condition picks.
enum Picks {
    /// It has none, so it's for every host, or only those given it by hand.
    Unsaid,
    /// Those it's true of.
    Matching(Condition),
    /// None, as it doesn't compile, as a config rule's doesn't. Saving one is
    /// refused, so only one saved before that could be.
    Broken,
}

/// A template ready to say which hosts it's for.
pub struct Assigned {
    pub running: Running,
    picks: Picks,
    /// The parts that give each of its metrics, by short name.
    gives: HashMap<String, Vec<Part>>,
}

impl Assigned {
    pub fn new(running: Running) -> Self {
        let picks = match running.template.applies_to.as_deref() {
            None => Picks::Unsaid,
            Some(text) => Condition::compile(text).map_or(Picks::Broken, Picks::Matching),
        };
        let gives = parts_giving(&running.template);
        Self {
            running,
            picks,
            gives,
        }
    }

    pub fn id(&self) -> i64 {
        self.running.id
    }

    pub fn template(&self) -> &Template {
        &self.running.template
    }

    /// Whether it says which hosts it's for, rather than being for them all, so
    /// working it out needs hosts' facts or IDs.
    pub fn is_narrowed(&self) -> bool {
        !matches!(self.picks, Picks::Unsaid) || !self.running.host_ids.is_empty()
    }

    /// Whether it needs hosts' facts to say which it's for.
    pub fn uses_facts(&self) -> bool {
        matches!(self.picks, Picks::Matching(_))
    }

    /// Whether it's for this host, whether it's on or not.
    pub fn is_for(&self, host: &Host) -> bool {
        let by_hand = self.running.host_ids.contains(host.id);
        by_hand
            || match &self.picks {
                Picks::Unsaid => self.running.host_ids.is_empty(),
                Picks::Matching(condition) => condition.check(host).unwrap_or(false),
                Picks::Broken => false,
            }
    }

    /// What it runs for on a host it's for, from the host's databases and facts:
    /// the names of its databases of the template's kind, or nothing for a
    /// template that runs once on the host. Empty when it finds nothing to run for.
    pub fn instances(&self, facts: &Value, databases: &DatabaseKinds) -> Vec<Option<String>> {
        instances(self.template(), facts, databases)
    }

    /// Whether `work`, what's read of it for one database or on a host, reads its
    /// metric `name`, by its short name: whether a part that gives it runs, it's
    /// waiting for discovery, or it's whether the database is up.
    pub fn reads(&self, work: &TemplateWork, name: &str) -> bool {
        if (name == UP && work.database.is_some()) || work.awaiting.iter().any(|m| m == name) {
            return true;
        }
        let parts = self.gives.get(name).map_or(&[][..], Vec::as_slice);
        parts.iter().any(|part| match part {
            Part::Query(key) => work.queries.iter().any(|query| query.key == *key),
            Part::Counters(key) => work.counters.iter().any(|block| block.key == *key),
        })
    }
}

/// The databases on a host that templates can read, by name, with each one's kind.
pub type DatabaseKinds = BTreeMap<String, String>;

/// The databases an agent's config has, as its facts say. A name its config
/// couldn't have is a fact gone wrong, so it's left out.
pub fn agent_databases(facts: &Value) -> DatabaseKinds {
    facts["agent"]["databases"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| is_page_name(name))
        .filter_map(|(name, kind)| Some((name.clone(), kind.as_str()?.to_string())))
        .collect()
}

/// The databases the server reads itself for a host with no agent: those its
/// database checks that read stats are of, by the checks' names.
pub fn agentless_databases(checks: &[RemoteCheck], host_id: &str) -> DatabaseKinds {
    checks
        .iter()
        .filter(|check| {
            check.input.host_id == host_id
                && check.input.enabled
                && check.input.read_stats
                && is_database(check.input.check.kind)
        })
        .map(|check| {
            let kind = check.input.check.kind.as_str().to_string();
            (check.input.check.name.clone(), kind)
        })
        .collect()
}

/// What a template runs for on a host with these facts and databases. See
/// [`Assigned::instances`].
pub fn instances(
    template: &Template,
    facts: &Value,
    databases: &DatabaseKinds,
) -> Vec<Option<String>> {
    match &template.target {
        None => vec![None],
        Some(Target::Database(kind)) => databases
            .iter()
            .filter(|(_, found)| *found == kind)
            .map(|(name, _)| Some(name.clone()))
            .collect(),
        Some(Target::Service(service)) => {
            let has = facts["services"].as_array().is_some_and(|services| {
                services.iter().any(|found| {
                    found
                        .as_str()
                        .is_some_and(|found| found.eq_ignore_ascii_case(service))
                })
            });
            if has { vec![None] } else { Vec::new() }
        }
        Some(Target::Os(systems)) => {
            let family = facts["os"]["family"].as_str();
            if systems.iter().any(|system| Some(system.as_str()) == family) {
                vec![None]
            } else {
                Vec::new()
            }
        }
    }
}

/// Every template there is, each with which hosts it's for, made again whenever
/// a template changes, or the hosts it's for do.
#[derive(Default)]
pub struct RunningTemplates {
    all: Vec<Assigned>,
}

impl RunningTemplates {
    pub fn new(running: impl IntoIterator<Item = Running>) -> Self {
        Self {
            all: running.into_iter().map(Assigned::new).collect(),
        }
    }

    pub fn all(&self) -> &[Assigned] {
        &self.all
    }

    pub fn get(&self, id: i64) -> Option<&Assigned> {
        self.all.iter().find(|assigned| assigned.id() == id)
    }

    /// The template with this key.
    pub fn by_key(&self, key: &str) -> Option<&Assigned> {
        self.all
            .iter()
            .find(|assigned| assigned.template().key == key)
    }

    /// The templates that are on and for this host.
    pub fn for_host<'a>(&'a self, host: &'a Host<'a>) -> impl Iterator<Item = &'a Assigned> + 'a {
        self.all
            .iter()
            .filter(move |assigned| assigned.template().enabled && assigned.is_for(host))
    }
}

/// The templates as they are now, shared by everything that asks which hosts
/// they're for.
#[derive(Clone, Default)]
pub struct SharedTemplates(Arc<RwLock<Arc<RunningTemplates>>>);

impl SharedTemplates {
    pub fn get(&self) -> Arc<RunningTemplates> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set(&self, templates: RunningTemplates) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(templates);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn template(target: Option<Target>, applies_to: Option<&str>) -> Template {
        let mut template = maxnines_protocol::templates::parse(
            r#"template "app" {
                 name = "App"
               }"#,
        )
        .unwrap();
        template.target = target;
        template.applies_to = applies_to.map(str::to_string);
        template
    }

    fn assigned(applies_to: Option<&str>, by_hand: &[&str]) -> Assigned {
        Assigned::new(Running {
            id: 1,
            template: template(None, applies_to),
            host_ids: by_hand.iter().map(|id| (*id).to_string()).collect(),
        })
    }

    #[test]
    fn a_template_is_for_every_host_until_it_says_which() {
        let web = json!({ "custom": { "role": "web" } });
        let db = json!({ "custom": { "role": "db" } });
        let is_for =
            |assigned: &Assigned, facts: &Value, id: &str| assigned.is_for(&Host::new(facts, id));

        let everywhere = assigned(None, &[]);
        assert!(is_for(&everywhere, &web, "a") && is_for(&everywhere, &db, "b"));
        assert!(!everywhere.is_narrowed());

        // Hosts given it by hand are the only ones, without a condition.
        let by_hand = assigned(None, &["b"]);
        assert!(!is_for(&by_hand, &web, "a") && is_for(&by_hand, &db, "b"));

        // With one, they're on top of those it picks.
        let picked = assigned(Some("facts.custom.role == 'web'"), &["b"]);
        assert!(is_for(&picked, &web, "a") && is_for(&picked, &db, "b"));
        assert!(!is_for(&picked, &db, "c"));

        // One that can't be worked out picks nothing.
        let broken = assigned(Some("facts.custom.role =="), &[]);
        assert!(!is_for(&broken, &web, "a"));
    }

    #[test]
    fn what_a_template_runs_for_comes_from_the_hosts_facts() {
        let facts = json!({
            "os": { "family": "windows" },
            "agent": { "databases": { "orders": "postgres", "cache": "mysql", "stock": "postgres" } },
            "services": ["W3SVC", "Spooler"],
        });
        let databases = agent_databases(&facts);
        let for_target = |target| instances(&template(Some(target), None), &facts, &databases);

        assert_eq!(
            for_target(Target::Database("postgres".into())),
            [Some("orders".to_string()), Some("stock".to_string())]
        );
        assert!(for_target(Target::Database("mongodb".into())).is_empty());
        assert_eq!(for_target(Target::Service("w3svc".into())), [None]);
        assert!(for_target(Target::Service("MSSQLSERVER".into())).is_empty());
        assert_eq!(for_target(Target::Os(vec!["windows".into()])), [None]);
        assert!(for_target(Target::Os(vec!["linux".into()])).is_empty());
        assert_eq!(instances(&template(None, None), &facts, &databases), [None]);

        // A name no agent's config could have is a fact gone wrong.
        let odd =
            json!({ "agent": { "databases": { "two words": "postgres", "ok": "postgres" } } });
        assert_eq!(
            agent_databases(&odd),
            DatabaseKinds::from([("ok".to_string(), "postgres".to_string())])
        );
    }
}

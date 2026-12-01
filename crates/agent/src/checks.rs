//! The checks collector. The checks themselves are in `maxnines_checks`, as the
//! server runs them too.
//!
//! A config rule gives two sorts. Checks with nothing secret, such as a website's,
//! come whole from the server. Checks that sign in, such as of an SSH or mail
//! server, are `check` blocks in the agent's own config, with where they reach
//! and how they sign in, and the server only picks which of those to run and how
//! often. So a login never comes from the server, never goes to it, and is only
//! ever sent where the agent's own config says.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, Utc};
use maxnines_checks::descriptions::CHECK;
use maxnines_checks::{Credentials, limit, run_signed_in};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::{Check, CheckKind, LocalCheck, MAX_CHECK_NAME_LEN, is_check_name};
use serde::Deserialize;

use crate::collector::Collector;
use maxnines_collectors::{Reading, Schedule};

/// How long a check gets to report once its own time limit is up.
const GRACE: Duration = Duration::from_secs(1);

/// How many checks the agent's config can define.
const MAX_DEFINED: usize = 64;

/// A check the agent's config allows, with how it signs in:
///
/// ```hcl
/// check "bastion" {
///   kind             = "ssh"
///   target           = "bastion.example.com:22"
///   username         = "monitor"
///   private_key_file = "/etc/maxnines/bastion_key"
///   host_key         = "SHA256:Dfij..."
/// }
///
/// check "mail" {
///   kind     = "imap"
///   target   = "mail.example.com:993"
///   tls      = true
///   username = "monitor@example.com"
///   password = env("MAIL_PASSWORD")
/// }
/// ```
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckDefinition {
    kind: String,
    target: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    /// For SSH: a private key in OpenSSH's format, without a passphrase.
    #[serde(default)]
    private_key_file: Option<PathBuf>,
    /// The key itself, read when the config is.
    #[serde(skip)]
    private_key: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    insecure: Option<bool>,
    #[serde(default)]
    host_key: Option<String>,
    /// For MQTT: where to send a test message.
    #[serde(default)]
    topic: Option<String>,
}

impl fmt::Debug for CheckDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckDefinition")
            .field("kind", &self.kind)
            .field("target", &self.target)
            .field("username", &self.username)
            .field("private_key_file", &self.private_key_file)
            .finish_non_exhaustive()
    }
}

impl CheckDefinition {
    /// The check, timed as the server asks.
    fn check(&self, name: &str, timing: &LocalCheck) -> Result<Check> {
        let kind = CheckKind::parse(&self.kind)
            .with_context(|| format!("{:?} isn't a kind of check", self.kind))?;
        let mut check = Check::new(name, kind, &self.target);
        check.tls = self.tls;
        check.insecure = self.insecure;
        check.host_key = self.host_key.clone();
        check.topic = self.topic.clone();
        check.timeout = timing.timeout;
        check.interval = timing.interval;
        Ok(check)
    }

    fn credentials(&self) -> Option<Credentials> {
        let credentials = Credentials {
            username: self.username.clone(),
            password: self.password.clone(),
            private_key: self.private_key.clone(),
        };
        (credentials != Credentials::default()).then_some(credentials)
    }
}

/// The checks the agent's config allows, by name.
pub type CheckDefinitions = BTreeMap<String, CheckDefinition>;

/// Checks each definition, and reads any key file, so a mistake stops the agent
/// starting rather than every check failing later.
/// A relative key file is from `folder`, the config file's.
pub fn load_check_definitions(definitions: &mut CheckDefinitions, folder: &Path) -> Result<()> {
    ensure!(
        definitions.len() <= MAX_DEFINED,
        "the config can define at most {MAX_DEFINED} checks"
    );
    for (name, definition) in definitions.iter_mut() {
        let problem = |what: &str| anyhow!("check {name:?} in the agent's config {what}");
        // An empty one, as from an environment variable that isn't set, is none, so
        // it's never sent, and never stands in the way of a key.
        for given in [&mut definition.username, &mut definition.password] {
            if given.as_deref() == Some("") {
                *given = None;
            }
        }
        ensure!(
            is_check_name(name),
            problem(&format!(
                "needs a name of up to {MAX_CHECK_NAME_LEN} characters that isn't blank \
                 and has no control characters, such as tabs"
            ))
        );
        let check = definition
            .check(name, &LocalCheck::new(name))
            .map_err(|error| problem(&format!("has a problem: {error:#}")))?;
        // Anything without a login is better given whole by the server.
        ensure!(
            check.kind.signs_in(),
            problem("is a kind that never signs in, so give it in a config rule instead")
        );
        // Reading a database's stats says it's up and that it can be signed in to.
        ensure!(
            !maxnines_checks::databases::is_database(check.kind),
            problem("is a database, so give it as a database block, which reads its stats too")
        );
        check.validate()?;
        let username = definition.username.is_some();
        let secret = definition.password.is_some() || definition.private_key_file.is_some();
        ensure!(
            username || secret,
            problem("needs a username or a password")
        );
        ensure!(
            definition.password.is_none() || definition.private_key_file.is_none(),
            problem("has a password or a private key, not both")
        );
        ensure!(
            definition.private_key_file.is_none()
                || check.kind.sign_in().is_some_and(|needs| needs.key),
            problem("can only sign in with a private key if it's an SSH check")
        );
        if let Some(why) = maxnines_checks::sign_in_problem(&check, username, secret) {
            return Err(problem(&format!("can never sign in: {why}")));
        }
        if let Some(path) = &mut definition.private_key_file {
            *path = folder.join(&*path);
            let key = std::fs::read_to_string(&*path).with_context(|| {
                format!(
                    "reading the private key for check {name:?} from {}",
                    path.display()
                )
            })?;
            definition.private_key = Some(key);
        }
    }
    Ok(())
}

/// Each check's newest result, as the checks themselves give it, which is how the
/// server keeps the results of the checks it runs too.
/// One check, run on its own interval under its own name, or why it can't be.
pub struct CheckCollector {
    ready: Ready,
    /// The config's interval, which no check runs more often than.
    interval: Duration,
}

/// A check ready to run, or why one the server asked for can't.
enum Ready {
    Run(Box<Check>, Option<Credentials>),
    Broken { name: String, why: String },
}

impl Ready {
    /// A check the server sent whole.
    fn sent(check: Check) -> Self {
        if check.kind == CheckKind::Unknown {
            return Self::Broken {
                name: check.name,
                why: CheckKind::UNKNOWN_MESSAGE.to_string(),
            };
        }
        Self::Run(Box::new(check), None)
    }

    fn local(choice: &LocalCheck, definitions: &CheckDefinitions) -> Self {
        let name = &choice.name;
        let Some(definition) = definitions.get(name) else {
            return Self::Broken {
                name: name.clone(),
                why: format!("the agent's config has no check named {name:?}"),
            };
        };
        match definition.check(name, choice) {
            Ok(check) => Self::Run(Box::new(check), definition.credentials()),
            Err(error) => Self::Broken {
                name: name.clone(),
                why: format!("{error:#}"),
            },
        }
    }
}

/// A check runs with every sample unless it asks for longer. It never runs more
/// often than samples are sent.
fn every(wanted: Option<Duration>, interval: Duration) -> Duration {
    wanted.unwrap_or(interval).max(interval)
}

impl CheckCollector {
    /// One for each check: `checks` come whole from the server, and never sign in.
    /// `local` picks from the checks the agent's config defines.
    pub fn each(
        checks: Vec<Check>,
        local: &[LocalCheck],
        definitions: &CheckDefinitions,
        interval: Duration,
    ) -> Vec<Box<dyn Collector>> {
        checks
            .into_iter()
            .map(Ready::sent)
            .chain(local.iter().map(|choice| Ready::local(choice, definitions)))
            .map(|ready| Box::new(Self { ready, interval }) as Box<dyn Collector>)
            .collect()
    }
}

impl Collector for CheckCollector {
    fn name(&self) -> &'static str {
        "checks"
    }

    fn descriptions(&self) -> &'static [Description] {
        &CHECK
    }

    fn series(&self) -> Vec<String> {
        let name = match &self.ready {
            Ready::Run(check, _) => &check.name,
            Ready::Broken { name, .. } => name,
        };
        vec![name.clone()]
    }

    fn schedule(&self) -> Schedule {
        match &self.ready {
            Ready::Run(check, _) => {
                Schedule::every(every(check.interval, self.interval)).limit(limit(check) + GRACE)
            }
            Ready::Broken { .. } => Schedule::every(self.interval),
        }
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move {
            match &self.ready {
                Ready::Run(check, credentials) => {
                    let result = run_signed_in(check, credentials.as_ref()).await;
                    Ok(result.entries(time))
                }
                Ready::Broken { why, .. } => Err(anyhow!("{why}")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use maxnines_checks::{CheckResult, Findings};
    use std::sync::Arc;

    use serde_json::json;
    use std::net::TcpListener;
    use std::thread;

    use maxnines_collectors::entries::testing::{
        every_entry_is_for_its_metrics, time, try_read_now,
    };
    use maxnines_protocol::entries::{Entry, EntryValue};

    use super::*;
    use crate::running::testing::each_is_for_a_series;

    /// One that can't run, so nothing is reached.
    fn checking_nothing() -> CheckCollector {
        CheckCollector {
            ready: Ready::Broken {
                name: "nothing".to_string(),
                why: "it can't run".to_string(),
            },
            interval: Duration::from_secs(3600),
        }
    }

    /// One reading of each check, by name: what it read, or why it couldn't.
    fn read_each(
        collectors: Vec<Box<dyn Collector>>,
    ) -> BTreeMap<String, Result<Vec<Entry>, String>> {
        collectors
            .into_iter()
            .map(|mut collector| {
                let name = collector.series()[0].clone();
                let read =
                    try_read_now(collector.as_mut(), time()).map_err(|error| error.to_string());
                (name, read)
            })
            .collect()
    }

    /// Whether a check's reading says it's up.
    fn up(read: &[Entry]) -> Option<bool> {
        read.iter()
            .find(|entry| entry.metric == "check.up")
            .and_then(|entry| match &entry.reading {
                maxnines_protocol::entries::Reading::Value(EntryValue::Bool(up)) => Some(*up),
                _ => None,
            })
    }

    /// What a result says is in `maxnines_checks`, which the server shares. Here
    /// it's only that what the collector says is of metrics it says are its own
    /// and as it describes them.
    #[test]
    fn the_collector_says_what_each_result_says_of_its_own_metrics() {
        let collector = checking_nothing();
        let found = |check: Check, findings: Findings| CheckResult {
            name: check.name,
            kind: check.kind,
            up: true,
            error: None,
            findings,
        };
        let site = Check::new("site", CheckKind::Http, "https://example.com/");
        let site = CheckResult {
            up: false,
            error: Some("it answered 503".to_string()),
            ..found(
                site,
                Findings {
                    status: Some(503),
                    compressed: Some(true),
                    cert_valid_until: Some("2026-12-30T00:00:00Z".parse().unwrap()),
                    domain_error: Some("the registry didn't answer in time".to_string()),
                    ..Findings::default()
                },
            )
        };
        let results = [
            found(
                Check::new("port", CheckKind::Tcp, "192.0.2.1:22"),
                Findings {
                    response_secs: Some(0.02),
                    ..Findings::default()
                },
            ),
            site,
            found(
                Check::new("cache", CheckKind::Memcached, "192.0.2.1:11211"),
                Findings {
                    memory_used_bytes: Some(250),
                    memory_limit_bytes: Some(1000),
                    ..Findings::default()
                },
            ),
            CheckResult::failed(
                &Check::new("burrow", CheckKind::Unknown, ""),
                CheckKind::UNKNOWN_MESSAGE,
            ),
            CheckResult::timed_out(&Check::new("gateway", CheckKind::Ping, "192.0.2.1")),
        ];
        let entries: Vec<Entry> = results
            .iter()
            .flat_map(|result| result.entries(time()))
            .collect();
        assert!(!entries.is_empty());
        each_is_for_a_series(&entries);
        every_entry_is_for_its_metrics(&collector, &entries);
    }

    #[test]
    fn the_collector_reports_what_its_checks_found() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let check = Check::new("a", CheckKind::Tcp, &target);
        let interval = Duration::from_secs(15);
        let read = read_each(CheckCollector::each(
            vec![check],
            &[],
            &CheckDefinitions::new(),
            interval,
        ));
        assert_eq!(up(read["a"].as_ref().unwrap()), Some(true), "{read:?}");
    }

    /// A newer server can add a kind of check without the other checks stopping.
    #[test]
    fn a_check_of_a_kind_it_does_not_know_says_so_and_the_others_run() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let config: maxnines_protocol::AgentConfig = serde_json::from_value(json!({
            "collectors": { "checks": { "checks": [
                { "name": "burrow", "kind": "gopher", "target": "gopher.example.com:70" },
                { "name": "port", "kind": "tcp", "target": target },
            ] } },
        }))
        .unwrap();
        config.validate_sent().unwrap();
        let checks = config.collectors["checks"].checks.clone().unwrap();
        let collectors = CheckCollector::each(
            checks,
            &[],
            &CheckDefinitions::new(),
            Duration::from_secs(15),
        );
        let read = read_each(collectors);
        assert_eq!(up(read["port"].as_ref().unwrap()), Some(true), "{read:?}");
        assert_eq!(read["burrow"], Err(CheckKind::UNKNOWN_MESSAGE.to_string()));
        assert!(CheckKind::UNKNOWN_MESSAGE.contains("upgrading"));
    }

    #[test]
    fn a_check_runs_as_often_as_it_asks_but_never_more_than_samples_are_sent() {
        let interval = Duration::from_secs(15);
        assert_eq!(every(None, interval), interval);
        assert_eq!(every(Some(Duration::from_secs(1)), interval), interval);
        assert_eq!(
            every(Some(Duration::from_secs(61)), interval),
            Duration::from_secs(61)
        );
    }

    /// A check asking for a longer interval than the config's runs on it.
    #[test]
    fn a_slower_check_runs_less_often() {
        let target = "127.0.0.1:1";
        let fast = Check::new("fast", CheckKind::Tcp, target);
        let slow = Check {
            interval: Some(Duration::from_secs(60)),
            ..Check::new("slow", CheckKind::Tcp, target)
        };
        let interval = Duration::from_secs(15);
        let collectors =
            CheckCollector::each(vec![fast, slow], &[], &CheckDefinitions::new(), interval);
        let every: Vec<Option<Duration>> =
            collectors.iter().map(|one| one.schedule().every).collect();
        assert_eq!(every, [Some(interval), Some(Duration::from_secs(60))]);
    }

    /// Somewhere to connect to that counts the connections.
    fn counted() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = count.clone();
        thread::spawn(move || {
            for _ in listener.incoming() {
                counting.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        (target, count)
    }

    fn defined(kind: &str, target: &str) -> CheckDefinition {
        CheckDefinition {
            kind: kind.to_string(),
            target: target.to_string(),
            username: Some("monitor".to_string()),
            password: Some("s3cret".to_string()),
            private_key_file: None,
            private_key: None,
            tls: None,
            insecure: None,
            host_key: None,
            topic: None,
        }
    }

    #[test]
    fn a_defined_check_signs_in_one_way_and_its_key_is_read_at_once() {
        let folder = tempfile::tempdir().unwrap();
        let key = folder.path().join("key");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        let mut definitions = CheckDefinitions::from([
            ("mail".to_string(), defined("imap", "mail.example.com:993")),
            (
                "bastion".to_string(),
                CheckDefinition {
                    password: None,
                    private_key_file: Some(key.clone()),
                    ..defined("ssh", "bastion.example.com:22")
                },
            ),
        ]);
        load_check_definitions(&mut definitions, Path::new("")).unwrap();
        let read = definitions["bastion"].private_key.as_deref().unwrap();
        assert!(read.contains("OPENSSH"));
        assert!(!format!("{:?}", definitions["mail"]).contains("s3cret"));

        for (bad, why) in [
            (defined("tcp", "a:1"), "never signs in"),
            (defined("gopher", "a:1"), "isn't a kind of check"),
            // Its database block reads whether it answers along with its stats.
            (
                defined("redis", "127.0.0.1:6379"),
                "give it as a database block",
            ),
            (defined("imap", "noport"), "host:port"),
            // A broker that can't upgrade to TLS is only sent a password on this host.
            (
                defined("mqtt", "mqtt.example.com:1883"),
                "can never sign in: a password is only sent without TLS",
            ),
            (
                CheckDefinition {
                    password: None,
                    ..defined("ldap", "ldap.example.com:389")
                },
                "can never sign in: signing in needs a password",
            ),
            (
                CheckDefinition {
                    username: None,
                    password: None,
                    ..defined("imap", "a:1")
                },
                "needs a username or a password",
            ),
            // As from an environment variable that isn't set.
            (
                CheckDefinition {
                    username: None,
                    password: Some(String::new()),
                    ..defined("imap", "a:1")
                },
                "needs a username or a password",
            ),
            (
                CheckDefinition {
                    password: None,
                    ..defined("ssh", "a:22")
                },
                "can never sign in: signing in needs a password or a private key",
            ),
            (
                CheckDefinition {
                    private_key_file: Some(key.clone()),
                    ..defined("ssh", "a:22")
                },
                "not both",
            ),
            (
                CheckDefinition {
                    password: None,
                    private_key_file: Some(folder.path().join("key")),
                    ..defined("imap", "a:993")
                },
                "only sign in with a private key if it's an SSH check",
            ),
            // A broker elsewhere without TLS would be refused for a password, but
            // what's wrong is the key.
            (
                CheckDefinition {
                    password: None,
                    private_key_file: Some(folder.path().join("key")),
                    ..defined("mqtt", "mqtt.example.com:1883")
                },
                "only sign in with a private key if it's an SSH check",
            ),
            (
                CheckDefinition {
                    password: None,
                    private_key_file: Some(folder.path().join("missing")),
                    ..defined("ssh", "a:22")
                },
                "reading the private key",
            ),
        ] {
            let mut definitions = CheckDefinitions::from([("x".to_string(), bad)]);
            let error = format!(
                "{:#}",
                load_check_definitions(&mut definitions, Path::new("")).unwrap_err()
            );
            assert!(error.contains(why), "{error}");
        }
    }

    /// As from `env("…", "")` with the variable unset, which is no password at all.
    #[test]
    fn an_empty_password_is_none() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(
            folder.path().join("key"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        let mut definitions = CheckDefinitions::from([
            (
                "bastion".to_string(),
                CheckDefinition {
                    password: Some(String::new()),
                    private_key_file: Some(PathBuf::from("key")),
                    ..defined("ssh", "bastion.example.com:22")
                },
            ),
            (
                "broker".to_string(),
                CheckDefinition {
                    password: Some(String::new()),
                    ..defined("mqtt", "127.0.0.1:1883")
                },
            ),
        ]);

        load_check_definitions(&mut definitions, folder.path()).unwrap();

        let broker = definitions["broker"].credentials().unwrap();
        assert_eq!(broker.username.as_deref(), Some("monitor"));
        assert_eq!(broker.password, None);
        assert_eq!(definitions["bastion"].password, None);
    }

    #[test]
    fn a_relative_key_file_is_from_the_config_files_folder() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(
            folder.path().join("key"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        let mut definitions = CheckDefinitions::from([(
            "bastion".to_string(),
            CheckDefinition {
                password: None,
                private_key_file: Some(PathBuf::from("key")),
                ..defined("ssh", "bastion.example.com:22")
            },
        )]);

        load_check_definitions(&mut definitions, folder.path()).unwrap();

        let bastion = &definitions["bastion"];
        assert!(bastion.private_key.as_deref().unwrap().contains("OPENSSH"));
        assert_eq!(bastion.private_key_file, Some(folder.path().join("key")));
    }

    #[test]
    fn a_rule_runs_the_checks_the_config_defines_and_only_those() {
        let (target, reached) = counted();
        let definitions = CheckDefinitions::from([("cache".to_string(), defined("smtp", &target))]);
        let local = [
            LocalCheck {
                timeout: Some(Duration::from_secs(1)),
                ..LocalCheck::new("cache")
            },
            LocalCheck::new("nowhere"),
        ];
        let interval = Duration::from_secs(15);
        let read = read_each(CheckCollector::each(
            Vec::new(),
            &local,
            &definitions,
            interval,
        ));
        // It went where the config says.
        assert!(read["cache"].is_ok(), "{read:?}");
        assert!(reached.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert_eq!(
            read["nowhere"],
            Err("the agent's config has no check named \"nowhere\"".to_string())
        );
    }
}

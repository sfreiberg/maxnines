//! What the server reads for templates on hosts with no agent, from each database
//! check that reads stats, as an agent reads the databases its config has. The
//! check's name is the database's, and its kind decides which database templates
//! are for it, as long as the template is for the host too.
//!
//! It's worked out the same way as an agent's work, with the same limits, read
//! with the same reader agents use, and what's read is said as entries from the
//! check's host each time the check runs, as an agent says it: what couldn't be
//! read is kept with what's going wrong on the host, and what discovery found is
//! handed over apart and kept with the host. A template's `value` metrics are
//! worked out when they're read, so nothing here works them out.
//! What's read changes when templates, the checks or what discovery found change,
//! and at least once a minute, for a change of the host's facts. When it changes,
//! why a metric waited for discovery is over for each that no longer does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use maxnines_checks::databases::{self as stats, is_database};
use maxnines_checks::templates::reader::Reader;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::{Discovered, TemplateWork};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tracing::warn;

use super::hosts::{DatabaseKinds, RunningTemplates};
use super::work::{Discoveries, forget_unread, keep_read, no_longer_awaited, work_for};
use crate::facts::{FlatFacts, unflatten};
use crate::metric_errors::MetricErrors;
use crate::models::Database;
use crate::remote_checks::RemoteCheck;
use crate::rule_engine::Host;
use crate::store::{NewSample, Said, WriterCommand};
use crate::times::{self, Timestamp};

/// How long what's read is kept without being worked out again, so a change of a
/// host's facts, which nothing else says, is seen.
const REWORK_EVERY: Duration = Duration::from_secs(60);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one database check has read for templates.
struct CheckReads {
    /// Shared with the check's run, which asks it what it has read once the
    /// check is done.
    reader: Arc<Mutex<Reader>>,
    /// What it reads now.
    sent: Arc<Mutex<Vec<TemplateWork>>>,
}

/// A check that reads a database's stats, as what it reads is worked out from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReadCheck {
    id: i64,
    host_id: String,
    name: String,
    /// What kind of database it is.
    kind: &'static str,
}

/// What was worked out, and what from.
struct Worked {
    templates: Arc<RunningTemplates>,
    /// What discovery found on the hosts read, so a change on another host doesn't
    /// have it all worked out again.
    discoveries: BTreeMap<String, Discoveries>,
    checks: Vec<ReadCheck>,
    at: Instant,
    /// By check ID.
    work: HashMap<i64, Vec<TemplateWork>>,
}

/// What templates have the server read on hosts with no agent.
#[derive(Default)]
pub struct AgentlessTemplates {
    /// By check ID.
    checks: HashMap<i64, CheckReads>,
    worked: Option<Worked>,
}

impl AgentlessTemplates {
    /// Reads what templates have read through `checks`, those on `agentless`
    /// hosts, by ID, that read a database's stats, and stops what isn't read any
    /// more. When what a check reads changes, why a metric waited for discovery is
    /// over, in `errors`, for each that no longer waits.
    pub async fn keep(
        &mut self,
        database: &Database,
        errors: &MetricErrors,
        checks: &[RemoteCheck],
        agentless: &BTreeMap<String, String>,
    ) -> Result<()> {
        let reading: Vec<&RemoteCheck> = checks
            .iter()
            .filter(|check| {
                check.input.enabled
                    && check.input.read_stats
                    && is_database(check.input.check.kind)
                    && agentless.contains_key(&check.input.host_id)
            })
            .collect();
        let mut read: Vec<ReadCheck> = reading
            .iter()
            .map(|check| ReadCheck {
                id: check.id,
                host_id: check.input.host_id.clone(),
                name: check.input.check.name.clone(),
                kind: check.input.check.kind.as_str(),
            })
            .collect();
        read.sort();
        let templates = database.running_templates();
        let discoveries = database.all_discoveries().await?;
        let here: BTreeMap<String, Discoveries> = read
            .iter()
            .filter_map(|check| {
                let found = discoveries.get(&check.host_id)?;
                Some((check.host_id.clone(), found.clone()))
            })
            .collect();
        let current = self.worked.as_ref().is_some_and(|worked| {
            Arc::ptr_eq(&worked.templates, &templates)
                && worked.discoveries == here
                && worked.checks == read
                && worked.at.elapsed() < REWORK_EVERY
        });
        if !current {
            let before: BTreeSet<String> = self
                .worked
                .as_ref()
                .map(|worked| worked.checks.iter().map(|c| c.host_id.clone()).collect())
                .unwrap_or_default();
            let made_at = times::now();
            let work = work_out_all(database, &templates, &discoveries, &read, before).await?;
            if let Some(before) = &self.worked {
                end_awaited(errors, before, &work, made_at).await;
            }
            self.worked = Some(Worked {
                templates,
                discoveries: here,
                checks: read,
                at: Instant::now(),
                work,
            });
        }
        let Some(worked) = &self.worked else {
            return Ok(());
        };

        let ids: BTreeSet<i64> = reading.iter().map(|check| check.id).collect();
        let runtime = Handle::current();
        // A check that's still running shares its reader, which would otherwise
        // go on reading until that run is done, and hand over what it read after
        // the check stopped reading anything. So it's told to read nothing.
        for (_, stopped) in self.checks.iter().filter(|(id, _)| !ids.contains(id)) {
            let nowhere = |_: &str| Err(anyhow!("nothing is read"));
            lock(&stopped.reader).update(&[], Duration::ZERO, &runtime, nowhere);
            lock(&stopped.sent).clear();
        }
        self.checks.retain(|id, _| ids.contains(id));
        for check in reading {
            let work = worked.work.get(&check.id).cloned().unwrap_or_default();
            let reads = self.checks.entry(check.id).or_insert_with(|| CheckReads {
                reader: Arc::new(Mutex::new(Reader::new())),
                sent: Arc::default(),
            });
            // A login that can't be had now is down until it can.
            lock(&reads.reader).update(&work, check.input.interval, &runtime, |_| {
                let credentials = check
                    .input
                    .sign_in
                    .credentials()
                    .map_err(|why| anyhow!(why))?;
                Ok(stats::Database {
                    check: check.input.check.clone(),
                    credentials: credentials.unwrap_or_default(),
                })
            });
            *lock(&reads.sent) = work;
        }
        Ok(())
    }

    /// What a check has read for templates, to save when it runs, if it reads any.
    pub fn reads(&self, check_id: i64) -> Option<ReadSoFar> {
        let reads = self.checks.get(&check_id)?;
        Some(ReadSoFar {
            reader: reads.reader.clone(),
            sent: reads.sent.clone(),
        })
    }
}

/// Says why metrics waited for discovery is over, as of `made_at`, for each that
/// what a check read `before` had waiting and `work`, what each reads now, by
/// check ID, doesn't: one its template no longer reads, and every one of a
/// template or check that isn't read any more.
async fn end_awaited(
    errors: &MetricErrors,
    before: &Worked,
    work: &HashMap<i64, Vec<TemplateWork>>,
    made_at: Timestamp,
) {
    let mut over: BTreeMap<&str, Vec<Entry>> = BTreeMap::new();
    for check in &before.checks {
        let was = before.work.get(&check.id).map_or(&[][..], Vec::as_slice);
        let is = work.get(&check.id).map_or(&[][..], Vec::as_slice);
        let ended = no_longer_awaited(was, is, made_at);
        if !ended.is_empty() {
            over.entry(&check.host_id).or_default().extend(ended);
        }
    }
    for (host_id, entries) in over {
        if let Err(error) = errors.keep(host_id, &entries).await {
            warn!(
                host_id,
                error = format!("{error:#}"),
                "saving that metrics no longer wait for discovery failed"
            );
        }
    }
}

/// Works out what each check reads, by check ID, from what templates there are and
/// what discovery found, and forgets what discovery found for anything not read
/// any more, on these hosts or those read `before`.
async fn work_out_all(
    database: &Database,
    templates: &RunningTemplates,
    discoveries: &BTreeMap<String, Discoveries>,
    read: &[ReadCheck],
    before: BTreeSet<String>,
) -> Result<HashMap<i64, Vec<TemplateWork>>> {
    let mut by_host: BTreeMap<&str, Vec<&ReadCheck>> = BTreeMap::new();
    for check in read {
        by_host.entry(&check.host_id).or_default().push(check);
    }
    let mut work = HashMap::new();
    let empty = Discoveries::new();
    for (host_id, checks) in &by_host {
        let facts: FlatFacts = database
            .current_facts(host_id)
            .await?
            .into_iter()
            .map(|fact| (fact.name, fact.value))
            .collect();
        let facts = unflatten(&facts);
        let host = Host::new(&facts, host_id);
        let databases: DatabaseKinds = checks
            .iter()
            .map(|check| (check.name.clone(), check.kind.to_string()))
            .collect();
        let found = discoveries.get(*host_id).unwrap_or(&empty);
        let all = work_for(templates, &host, &databases, found);
        forget_unread(database, host_id, &all).await;
        for check in checks {
            let mine: Vec<TemplateWork> = all
                .iter()
                .filter(|one| one.database.as_deref() == Some(check.name.as_str()))
                .cloned()
                .collect();
            work.insert(check.id, mine);
        }
    }
    // A host read before and not now has nothing read.
    for host_id in before {
        if !by_host.contains_key(host_id.as_str()) {
            forget_unread(database, &host_id, &[]).await;
        }
    }
    Ok(work)
}

/// What one check has read for templates since it last ran.
pub struct ReadSoFar {
    reader: Arc<Mutex<Reader>>,
    sent: Arc<Mutex<Vec<TemplateWork>>>,
}

impl ReadSoFar {
    /// Says what's been read as entries from the check's host, and keeps what
    /// discovery found, as an agent hands them over.
    pub async fn save(self, to: Saving<'_>) {
        let time = times::now();
        let (entries, found) = {
            let reader = lock(&self.reader);
            (reader.read(time), reader.found())
        };
        save_read(entries, found, &self.sent, time, to).await;
    }
}

/// Where what's read is kept: as a host's, by its ID and name.
pub struct Saving<'a> {
    pub database: &'a Database,
    pub writer: &'a mpsc::Sender<WriterCommand>,
    pub errors: &'a MetricErrors,
    pub host_id: String,
    pub hostname: String,
}

/// Takes what's been read for a host's templates, handed over at `time`: what
/// discovery `found`, for what's still read, by `sent`, is kept with the host,
/// what couldn't be read is kept with what's going wrong on it, and what was
/// read goes to the writer.
pub async fn save_read(
    entries: Vec<Entry>,
    mut found: Vec<Discovered>,
    sent: &Mutex<Vec<TemplateWork>>,
    time: Timestamp,
    to: Saving<'_>,
) {
    let Saving {
        database,
        writer,
        errors,
        host_id,
        hostname,
    } = to;
    // Only for what's still read, as what's read may have changed.
    keep_read(&mut found, &lock(sent));
    if !found.is_empty()
        && let Err(error) = database.save_discovered(&host_id, &found, time).await
    {
        warn!(
            host_id,
            error = format!("{error:#}"),
            "saving what discovery found failed"
        );
    }
    if entries.is_empty() {
        return;
    }
    if let Err(error) = errors.keep(&host_id, &entries).await {
        warn!(
            host_id,
            error = format!("{error:#}"),
            "saving what's going wrong reading templates failed"
        );
    }
    let command = WriterCommand::Save(NewSample {
        host_id,
        hostname,
        time,
        said: Said::Entries(entries),
    });
    if writer.send(command).await.is_err() {
        warn!("the metrics writer has stopped, so what templates read was dropped");
    }
}

//! Reads what templates have something read, for agents and for the server alike:
//! for each database a template runs for, its discover blocks and queries, as the
//! server worked them out for that host. How each statement is run is in
//! [`super::Session`].
//!
//! Each database is a task of its own, with one connection, running each discover
//! block and query when it's due. Discovery runs first, then on its own schedule,
//! and again whenever the connection had to be opened, as the database may have
//! restarted. A database that doesn't answer is tried once each time a growing wait
//! runs out, and one that has nothing due is checked every sample, so `up` is
//! always as recent as a sample. What the account it signs in as may do beyond
//! reading is read each time it connects, and every few minutes. What's been read
//! since it was last taken is given as a sample's entries: each template's rows
//! under `template.<key>`, whether each database answered as `up`, what discovery
//! found under `discovered`, which the server uses to work out what to read next,
//! and each database's account under `database_accounts`.
//!
//! The same readings are kept as entries too, as [`super::entries`] says them, for
//! [`Reader::read`] to hand over apart from the above: the newest run of each
//! query, whether the database answered, and its account, each with the time it
//! was read, and each handed over once. Every run says its errors, not only the
//! first to have them, and a database that can't be reached is that error on
//! everything every query there reads. While discovery has found nothing, the
//! queries that wait for it don't run, so why it failed, or why the database
//! couldn't be reached, is the error of what they'd read, each time it's tried.
//! When discovery then works, a run says nothing of each of them, as of then, in
//! place of that error: what it found may leave a query that reads them unsent for
//! good, and an error is only over once a newer run doesn't repeat it.
//!
//! New work changes each task only as much as its work changed: one whose work is
//! the same carries on, and one whose work changed keeps its connection, what it
//! found, and the running totals of each query whose SQL is the same. One whose
//! database is now somewhere else, or signed in to differently, starts again.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_protocol::entries::{Entry, Reading};
use maxnines_protocol::templates::work::{
    ACCOUNT, ACCOUNTS, CONNECTING, DISCOVERED, Discovered, ERRORS, TemplateErrors, TemplateWork,
    check_statement, collector_of, error_text, part_name,
};
use serde_json::{Map, Value, json};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, interval, sleep_until};
use tracing::warn;

use super::{
    INSTANCE_LABEL, Privileges, Session, Totals, discovered, entries, from_reply, metric_rows,
    picked,
};
use crate::databases::{Database, TIMEOUT};
use crate::jitter;

/// What's been read since it was last taken.
#[derive(Default)]
struct Read {
    /// Each template's rows, by its key.
    rows: BTreeMap<String, Vec<Value>>,
    /// Whether each database answered last time, by template and database.
    up: BTreeMap<(String, String), bool>,
    discovered: Vec<Discovered>,
    /// What discovery found, until it's handed over on its own. Kept apart from
    /// `discovered`, which a sample takes, so taking either leaves the other.
    found: Vec<Discovered>,
    /// What each database's account may do beyond reading, by the database's name,
    /// once it's been read.
    accounts: BTreeMap<String, Privileges>,
    /// What's going wrong, for each template and database whose errors changed.
    errors: Vec<TemplateErrors>,
    /// The entries of the newest run of each part of a template's reading of a
    /// database, by template, database and part, until they're handed over. Kept
    /// apart from the rows above, so taking either leaves the other.
    runs: BTreeMap<(String, String, Part), Vec<Entry>>,
    /// The entries of the newest reading of each database's account, by the
    /// database's name, until they're handed over.
    account_runs: BTreeMap<String, Vec<Entry>>,
    /// The columns each query's rows last had, by template and database and then
    /// the query's key, which is how a SELECT's metrics are known.
    seen: BTreeMap<(String, String), BTreeMap<String, Vec<String>>>,
}

/// A part of a template's reading of a database that's read, and said as
/// entries, on its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// Whether the database answered.
    Up,
    /// One query, by its key.
    Query(String),
    /// What waits for discovery: why it can't be read, while discovery has found
    /// nothing, and then nothing, once it has.
    Awaiting,
}

impl Read {
    /// Says what discovery found for a template and database now, in place of
    /// anything found for them that hasn't been taken yet. `discovered` is the
    /// copy a sample of collectors' output takes, and goes when that does.
    fn say_found(&mut self, found: Discovered) {
        for said in [&mut self.discovered, &mut self.found] {
            said.retain(|one| (&one.template, &one.database) != (&found.template, &found.database));
            said.push(found.clone());
        }
    }

    /// Says what's going wrong reading a template for a database now, in place of
    /// anything said of it that hasn't been taken yet.
    fn say_errors(&mut self, template: &str, database: &str, errors: BTreeMap<String, String>) {
        self.errors.retain(|said| {
            (said.template.as_str(), said.database.as_deref()) != (template, Some(database))
        });
        self.errors.push(TemplateErrors {
            template: template.to_string(),
            database: Some(database.to_string()),
            errors,
        });
    }
}

/// How long after failing to reach a database it's tried again, at first, and at
/// most, each wait twice the last. A discover block that fails is tried again on the
/// same waits, up to its interval.
#[cfg(not(test))]
pub const FIRST_RETRY: Duration = Duration::from_secs(5);
#[cfg(not(test))]
pub const MAX_RETRY: Duration = Duration::from_secs(60);
#[cfg(test)]
pub const FIRST_RETRY: Duration = Duration::from_millis(100);
#[cfg(test)]
pub const MAX_RETRY: Duration = Duration::from_millis(400);
/// How often what the account may do is read again while connected, so taking a
/// privilege away shows within minutes.
const ACCOUNT_EVERY: Duration = Duration::from_secs(5 * 60);

/// What one database's task is told to do: its work, and how often a sample is.
type Told = (TemplateWork, Duration);

/// One database's task.
/// A database's one connection, shared by every template that reads it, with
/// when what its account may do was last read, so that's read once for them all.
struct Shared {
    session: Session,
    /// The connection it was read on, as [`Session::connections`] counts them,
    /// and when.
    account_read: Option<(u64, Instant)>,
}

impl Shared {
    fn new(database: Database) -> Self {
        Self {
            session: Session::new(database),
            account_read: None,
        }
    }
}

/// A template and database that can't be read: why, and the task that says so
/// once each interval, as a database's task says what it read.
struct Unreadable {
    error: String,
    told: watch::Sender<Told>,
    saying: AbortHandle,
}

struct Task {
    told: watch::Sender<Told>,
    /// Where it reads, and how it signs in, as it was started with.
    database: Database,
    running: AbortHandle,
}

/// What's been read, shared by the tasks that read it and whoever takes it.
#[derive(Clone, Default)]
pub struct Results(Arc<Mutex<Read>>);

impl Results {
    fn lock(&self) -> MutexGuard<'_, Read> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes what's been read since the last time, as a sample's entries: nothing
    /// before anything's been read.
    pub fn take(&self) -> Map<String, Value> {
        let mut read = self.lock();
        let mut rows = std::mem::take(&mut read.rows);
        for ((template, database), up) in &read.up {
            rows.entry(template.clone()).or_default().push(json!({
                "labels": { INSTANCE_LABEL: database },
                "up": u8::from(*up),
            }));
        }
        let mut entries: Map<String, Value> = rows
            .into_iter()
            .map(|(template, rows)| (collector_of(&template), Value::Array(rows)))
            .collect();
        if !read.accounts.is_empty() {
            let accounts = read.accounts.iter().map(|(database, account)| {
                json!({
                    "name": database,
                    "overprivileged": u8::from(account.overprivileged()),
                    "superuser": u8::from(account.superuser),
                    "writes": u8::from(account.writes),
                    "manages": u8::from(account.manages),
                    "server_files": u8::from(account.server_files),
                })
            });
            entries.insert(ACCOUNTS.to_string(), accounts.collect());
        }
        let errors = std::mem::take(&mut read.errors);
        if !errors.is_empty() {
            let errors = errors
                .iter()
                .filter_map(|one| serde_json::to_value(one).ok());
            entries.insert(ERRORS.to_string(), errors.collect());
        }
        let found = std::mem::take(&mut read.discovered);
        if !found.is_empty() {
            let found = found.into_iter().map(|one| {
                json!({ "template": one.template, "database": one.database, "values": one.values })
            });
            entries.insert(DISCOVERED.to_string(), found.collect());
        }
        entries
    }
}

/// Reads the work it's given, a task for each template and database.
#[derive(Default)]
pub struct Reader {
    results: Results,
    /// By template and database.
    tasks: HashMap<(String, String), Task>,
    /// Each template and database that can't be read, as where the database is
    /// can't be said, by template and database.
    unreadable: HashMap<(String, String), Unreadable>,
    /// What's read now, by template and database.
    work: BTreeMap<(String, String), TemplateWork>,
    /// Each database's connection, by name, as long as a task reads it.
    sessions: HashMap<String, (Database, Weak<tokio::sync::Mutex<Shared>>)>,
}

impl Reader {
    pub fn new() -> Self {
        Self::default()
    }

    /// What's been read, to take as samples are made.
    pub fn results(&self) -> Results {
        self.results.clone()
    }

    /// Changes what's read to `work`, each query every `every` unless it says, on
    /// `runtime`. `database` says where each database is, by its name, and how to
    /// sign in to it: one it can't say is reported as down. A database's task
    /// whose work is the same carries on, one whose work changed is told, one whose
    /// database changed starts again, and the rest stop or start.
    pub fn update(
        &mut self,
        work: &[TemplateWork],
        every: Duration,
        runtime: &Handle,
        database: impl Fn(&str) -> Result<Database>,
    ) {
        let mut wanted: HashMap<(String, String), &TemplateWork> = HashMap::new();
        for one in work {
            // Only a database template has anything to read so far.
            if let Some(name) = &one.database {
                wanted.insert((one.template.clone(), name.clone()), one);
            }
        }
        let mut found: HashMap<String, Result<Database>> = HashMap::new();
        for (_, name) in wanted.keys() {
            found.entry(name.clone()).or_insert_with(|| database(name));
        }
        // What isn't wanted any more, or is somewhere else now, stops, and says
        // nothing more: its task finds whoever told it gone before it says anything.
        // What can't be read for another reason now says that instead.
        self.unreadable.retain(|key, kept| {
            let same = wanted.contains_key(key)
                && found.get(&key.1).is_some_and(|now| {
                    now.as_ref()
                        .is_err_and(|error| format!("{error:#}") == kept.error)
                });
            if !same {
                kept.saying.abort();
            }
            same
        });
        self.tasks.retain(|key, task| {
            let keep = wanted.contains_key(key)
                && found
                    .get(&key.1)
                    .is_some_and(|now| now.as_ref().is_ok_and(|now| *now == task.database));
            if !keep {
                task.running.abort();
            }
            keep
        });
        {
            let mut read = self.results.lock();
            let reads = |database: &String| wanted.keys().any(|(_, name)| name == database);
            read.up.retain(|key, _| wanted.contains_key(key));
            read.accounts.retain(|database, _| reads(database));
            read.runs.retain(|(template, database, part), entries| {
                wanted
                    .get(&(template.clone(), database.clone()))
                    .is_some_and(|work| part.still_said(work, entries))
            });
            read.account_runs.retain(|database, _| reads(database));
            read.found.retain(|found| {
                let database = found.database.clone().unwrap_or_default();
                wanted.contains_key(&(found.template.clone(), database))
            });
            read.seen.retain(|key, _| wanted.contains_key(key));
        }
        self.work = wanted
            .iter()
            .map(|(key, work)| (key.clone(), (*work).clone()))
            .collect();

        for (key, one) in wanted {
            if let Some(task) = self.tasks.get(&key) {
                let told = (one.clone(), every);
                task.told.send_if_modified(|current| {
                    let changed = *current != told;
                    *current = told;
                    changed
                });
                continue;
            }
            let (template, name) = &key;
            match &found[name] {
                Ok(database) => {
                    let (told, listening) = watch::channel((one.clone(), every));
                    let running = runtime.spawn(run(
                        listening,
                        name.clone(),
                        self.shared(name, database),
                        self.results.clone(),
                    ));
                    self.tasks.insert(
                        key,
                        Task {
                            told,
                            database: database.clone(),
                            running: running.abort_handle(),
                        },
                    );
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    let told = (one.clone(), every);
                    let mut read = self.results.lock();
                    if let Some(kept) = self.unreadable.get(&key) {
                        kept.told.send_if_modified(|current| {
                            let changed = *current != told;
                            *current = told;
                            changed
                        });
                    } else {
                        warn!(
                            template,
                            database = name,
                            error,
                            "a template can't read a database"
                        );
                        let errors = BTreeMap::from([(CONNECTING.to_string(), error_text(&error))]);
                        read.say_errors(template, name, errors);
                        let (told, listening) = watch::channel(told);
                        let why = error_text(&error);
                        let results = self.results.clone();
                        let saying =
                            runtime.spawn(say_unreadable(listening, name.clone(), why, results));
                        let saying = saying.abort_handle();
                        let kept = Unreadable {
                            error,
                            told,
                            saying,
                        };
                        self.unreadable.insert(key.clone(), kept);
                    }
                    read.up.insert(key, false);
                }
            }
        }
    }

    /// Every metric what's read now can say something of: for each template and
    /// database, whether it's up and its queries' columns, as far as they're
    /// known, and what each database's account may do.
    pub fn metrics(&self) -> Vec<String> {
        let read = self.results.lock();
        let none = BTreeMap::new();
        let mut metrics: Vec<String> = self
            .work
            .iter()
            .flat_map(|(key, work)| entries::metrics(work, read.seen.get(key).unwrap_or(&none)))
            .collect();
        if !self.work.is_empty() {
            metrics.extend(entries::ACCOUNT_METRICS.map(String::from));
        }
        metrics.sort_unstable();
        metrics.dedup();
        metrics
    }

    /// What discovery has found since this was last asked, for each template and
    /// database it found anything new for, and none twice. It isn't entries, as
    /// the server keeps it with the host to work out what's read next, so it's
    /// handed over on its own. A sample's own copy is left for
    /// [`Results::take`], which leaves this.
    pub fn found(&self) -> Vec<Discovered> {
        std::mem::take(&mut self.results.lock().found)
    }

    /// What's been read since this was last asked, as entries, each with the time
    /// it was read, and none twice: nothing before anything's been read. Taking a
    /// sample's rows leaves these, and this leaves those.
    pub fn read(&self) -> Vec<Entry> {
        let mut read = self.results.lock();
        self.entries_of(&mut read)
    }

    /// [`Self::read`] and [`Self::found`] at once, so what a run of discovery
    /// found comes with the run that says it worked, which a task says at the
    /// same moment.
    pub fn read_with_found(&self) -> (Vec<Entry>, Vec<Discovered>) {
        let mut read = self.results.lock();
        let entries = self.entries_of(&mut read);
        (entries, std::mem::take(&mut read.found))
    }

    /// Takes what's been read as entries out of `read`, as [`Self::read`] says.
    fn entries_of(&self, read: &mut Read) -> Vec<Entry> {
        let runs = std::mem::take(&mut read.runs);
        let accounts = std::mem::take(&mut read.account_runs);
        // Only what's still read, as a run may have finished as its work changed.
        let mut all: Vec<Entry> = runs
            .into_iter()
            .filter_map(|((template, database, part), mut entries)| {
                let work = self.work.get(&(template, database))?;
                part.still_said(work, &mut entries).then_some(entries)
            })
            .flatten()
            .collect();
        let read = |database: &String| self.work.keys().any(|(_, name)| name == database);
        all.extend(
            accounts
                .into_iter()
                .filter(|(database, _)| read(database))
                .flat_map(|(_, entries)| entries),
        );
        all
    }

    /// The connection to `name` that the templates reading it share, made anew if
    /// none reads it or it's somewhere else now.
    fn shared(&mut self, name: &str, database: &Database) -> Arc<tokio::sync::Mutex<Shared>> {
        self.sessions
            .retain(|_, (_, shared)| shared.strong_count() > 0);
        let kept = self
            .sessions
            .get(name)
            .filter(|(kept, _)| kept == database)
            .and_then(|(_, shared)| shared.upgrade());
        kept.unwrap_or_else(|| {
            let shared = Arc::new(tokio::sync::Mutex::new(Shared::new(database.clone())));
            let weak = Arc::downgrade(&shared);
            self.sessions
                .insert(name.to_string(), (database.clone(), weak));
            shared
        })
    }
}

impl Part {
    /// Whether a run of this is still to be said now that `work` is what's read,
    /// leaving in `entries` only what is. A query's run is while the query is
    /// still read. Why something waits for discovery is only said of what `work`
    /// still has waiting. That discovery worked is said of everything that
    /// waited, whatever is read now: the work that follows it has nothing
    /// waiting, and may have no query that reads a metric that was, so nothing
    /// else would ever end the error that metric had.
    fn still_said(&self, work: &TemplateWork, run: &mut Vec<Entry>) -> bool {
        match self {
            Self::Up => true,
            Self::Query(key) => work.queries.iter().any(|query| query.key == *key),
            Self::Awaiting => {
                run.retain(|entry| {
                    !matches!(entry.reading, Reading::Error(_)) || entries::is_awaiting(work, entry)
                });
                !run.is_empty()
            }
        }
    }
}

/// What a round says of the metrics that wait for discovery, if anything. In a
/// round where discovery `worked`, at that time, it's nothing, in place of why
/// they couldn't be read. While nothing has been `found`, it's why this round
/// `failed` to find anything, and when: the database couldn't be reached, or a
/// discover block's statement failed. A round that didn't try says nothing new.
fn said_of_awaiting(
    work: &TemplateWork,
    database: &str,
    found: bool,
    worked: Option<DateTime<Utc>>,
    failed: Option<&(String, DateTime<Utc>)>,
) -> Option<Vec<Entry>> {
    if work.awaiting.is_empty() {
        return None;
    }
    if let Some(time) = worked {
        return Some(entries::awaited(work, database, time));
    }
    match failed {
        Some((why, time)) if !found => Some(entries::awaiting(work, database, why, *time)),
        _ => None,
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        for task in self.tasks.values() {
            task.running.abort();
        }
        for unreadable in self.unreadable.values() {
            unreadable.saying.abort();
        }
    }
}

/// Says why a template can't read a database, `error`, once each interval, as
/// a database's task says what it read: that it isn't up, and why on everything
/// its queries read and on everything waiting for its discovery, which can't run
/// either. New work is said at once, then each interval. It stops once whoever
/// told it is gone.
async fn say_unreadable(
    mut told: watch::Receiver<Told>,
    database: String,
    error: String,
    results: Results,
) {
    let none = BTreeMap::new();
    let mut schedule = interval(told.borrow().1);
    loop {
        tokio::select! {
            _ = schedule.tick() => {}
            changed = told.changed() => {
                if changed.is_err() {
                    return;
                }
                schedule = interval(told.borrow().1);
                continue;
            }
        }
        let (work, _) = told.borrow_and_update().clone();
        let time = read_now();
        let up = entries::up(&work.template, &database, false, time);
        let mut runs = vec![(Part::Up, up)];
        let queries = entries::unreachable(&work, &database, &none, &error, time);
        runs.extend(
            queries
                .into_iter()
                .map(|(query, entries)| (Part::Query(query), entries)),
        );
        if !work.awaiting.is_empty() {
            let waiting = entries::awaiting(&work, &database, &error, time);
            runs.push((Part::Awaiting, waiting));
        }
        let mut read = results.lock();
        // Asked while holding what's read, as a database's task asks.
        if told.has_changed().is_err() {
            return;
        }
        for (part, entries) in runs {
            let key = (work.template.clone(), database.clone(), part);
            read.runs.insert(key, entries);
        }
    }
}

/// When one discover block runs next, how long it waits after failing, and what
/// it found last, if it's found anything yet.
struct DiscoverAt {
    at: Instant,
    retry: Duration,
    found: Option<Map<String, Value>>,
}

impl DiscoverAt {
    fn now(now: Instant) -> Self {
        Self {
            at: now,
            retry: FIRST_RETRY,
            found: None,
        }
    }
}

/// When one query runs next, its running totals, and the columns its rows last
/// had, which its entries are for when it gives no rows or fails.
struct QueryAt {
    at: Instant,
    totals: Totals,
    seen: Vec<String>,
}

impl QueryAt {
    fn new(at: Instant) -> Self {
        Self {
            at,
            totals: Totals::default(),
            seen: Vec::new(),
        }
    }
}

/// Where a database's task is with what it was told, carried over when it's told
/// something new as much as what it does is the same.
struct Schedule {
    work: TemplateWork,
    every: Duration,
    discover: Vec<DiscoverAt>,
    queries: Vec<QueryAt>,
}

/// What every discover block found, together, or nothing if none has found
/// anything yet.
fn found_by(blocks: &[DiscoverAt]) -> Option<Map<String, Value>> {
    let mut all: Option<Map<String, Value>> = None;
    for block in blocks {
        if let Some(found) = &block.found {
            all.get_or_insert_with(Map::new).extend(
                found
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone())),
            );
        }
    }
    all
}

impl Schedule {
    fn new((work, every): Told, now: Instant, before: Option<Self>) -> Self {
        let mut before = before;
        let discover = work
            .discover
            .iter()
            .map(|discover| {
                // The same block keeps its place and what it found; a new or
                // changed one runs now, and what one that's gone found goes with it.
                let same = before.as_mut().and_then(|before| {
                    let index = before
                        .work
                        .discover
                        .iter()
                        .position(|old| old == discover)?;
                    Some(std::mem::replace(
                        &mut before.discover[index],
                        DiscoverAt::now(now),
                    ))
                });
                same.unwrap_or_else(|| DiscoverAt::now(now))
            })
            .collect();
        let queries = work
            .queries
            .iter()
            .map(|query| {
                let interval = query.interval.unwrap_or(every);
                let same = before.as_mut().and_then(|before| {
                    let index = before
                        .work
                        .queries
                        .iter()
                        .position(|old| old.key == query.key && old.sql == query.sql)?;
                    let kept = std::mem::replace(&mut before.queries[index], QueryAt::new(now));
                    let old = before.work.queries[index].interval.unwrap_or(before.every);
                    // Its totals carry on, and what its rows had; it keeps its time
                    // unless that changed.
                    let at = match old == interval {
                        true => kept.at,
                        false => now + jitter(interval.min(every)),
                    };
                    Some(QueryAt { at, ..kept })
                });
                // A new one starts at a random point in its first interval, as
                // samples do.
                same.unwrap_or_else(|| QueryAt::new(now + jitter(interval.min(every))))
            })
            .collect();
        Self {
            work,
            every,
            discover,
            queries,
        }
    }
}

/// Reads one database for whatever templates have it read, for as long as it's
/// wanted, taking each change of what it's told as it comes.
///
/// While the database doesn't answer, nothing is run: it's tried once each time a
/// wait runs out, the waits growing to [`MAX_RETRY`], and `up` says so. Once it
/// answers, and whenever it has to be connected to again, as after a restart,
/// discovery runs at once. A discover block that fails is tried again sooner than
/// its interval. With nothing due for a while, the connection is checked every
/// sample, so `up` is always as recent as a sample.
async fn run(
    mut told: watch::Receiver<Told>,
    database: String,
    shared: Arc<tokio::sync::Mutex<Shared>>,
    results: Results,
) {
    let start = Instant::now();
    let mut schedule = Schedule::new(told.borrow_and_update().clone(), start, None);
    // What was last said discovery found.
    let mut said: Option<Map<String, Value>> = None;
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    // What was last said is going wrong: nothing yet, so the first round says it,
    // even that all's well, in place of anything said before it started.
    let mut said_errors: Option<BTreeMap<String, String>> = None;
    let mut connections = 0;
    let mut retry_at = start;
    let mut retry = FIRST_RETRY;
    let mut check_at = start;
    let mut account_at = start;

    loop {
        // Held for the round, as the templates reading a database take turns on
        // its one connection.
        let mut held = shared.lock().await;
        let Shared {
            session,
            account_read,
        } = &mut *held;
        let now = Instant::now();
        let Schedule {
            work,
            every,
            discover: discover_at,
            queries: query_at,
        } = &mut schedule;
        let every = *every;
        let key = (work.template.clone(), database.clone());
        // When a discover block last worked this round, if any did.
        let mut discovered_at: Option<DateTime<Utc>> = None;
        let mut account = None;
        let mut rows = Vec::new();
        // What this round says as entries: each query that ran, the account if it
        // was read, and why the database couldn't be reached if it couldn't.
        let mut runs: Vec<(Part, Vec<Entry>)> = Vec::new();
        let mut account_run = None;
        let mut unreached: Option<(String, DateTime<Utc>)> = None;
        // Why the first discover block to fail this round did, and when.
        let mut undiscovered: Option<(String, DateTime<Utc>)> = None;
        // Whether anything was asked of the database, so whether it answers was
        // found out rather than remembered.
        let mut asked = false;
        // One try at reaching it each time the wait runs out, whatever's due.
        let reachable = session.is_up() || {
            if now >= retry_at {
                asked = true;
                match session.open(TIMEOUT).await {
                    Ok(()) => {
                        retry = FIRST_RETRY;
                        errors.remove(CONNECTING);
                    }
                    Err(error) => {
                        unreached = Some((said_of(&error), read_now()));
                        note(work, &database, CONNECTING, &error, &mut errors);
                        retry_at = Instant::now() + retry;
                        retry = (retry * 2).min(MAX_RETRY);
                    }
                }
                check_at = Instant::now() + every;
            }
            session.is_up()
        };
        if reachable {
            // Connected anew, so it may have restarted: discover again, now.
            if session.connections() != connections {
                connections = session.connections();
                discover_at.iter_mut().for_each(|block| block.at = now);
                account_at = now;
            }
            // Once for every template reading it, on each connection and every
            // few minutes.
            let account_due = account_read
                .is_none_or(|(on, at)| on != session.connections() || now >= at + ACCOUNT_EVERY);
            if account_at <= now && session.is_up() && account_due {
                asked = true;
                match session.privileges().await {
                    Ok(privileges) => {
                        account_run =
                            Some(entries::account(&database, Ok(&privileges), read_now()));
                        account = Some(privileges);
                        errors.remove(ACCOUNT);
                    }
                    Err(error) => {
                        let why = said_of(&error);
                        account_run = Some(entries::account(&database, Err(&why), read_now()));
                        note(work, &database, ACCOUNT, &error, &mut errors);
                    }
                }
                *account_read = Some((session.connections(), now));
                account_at = now + ACCOUNT_EVERY;
                check_at = now + every;
            } else if account_at <= now {
                account_at = now + ACCOUNT_EVERY;
            }
            for (block, discover) in discover_at.iter_mut().zip(&work.discover) {
                // A database's discover blocks all have SQL, as work is checked.
                let Some(sql) = &discover.sql else {
                    continue;
                };
                if block.at > now || !session.is_up() {
                    continue;
                }
                asked = true;
                match session.run(sql, TIMEOUT).await {
                    Ok(rows) => {
                        let rows = from_reply(rows, &discover.columns, None);
                        block.found = Some(discovered(&rows));
                        discovered_at = Some(read_now());
                        errors.remove(&part_name("discover", &discover.key));
                        block.at = now + discover.interval;
                        block.retry = FIRST_RETRY;
                    }
                    Err(error) => {
                        undiscovered.get_or_insert_with(|| (said_of(&error), read_now()));
                        let part = part_name("discover", &discover.key);
                        note(work, &database, &part, &error, &mut errors);
                        // Sooner than its interval, as what it finds is waited on.
                        block.at = now + block.retry.min(discover.interval);
                        block.retry = (block.retry * 2).min(MAX_RETRY);
                    }
                }
                check_at = now + every;
            }
            for (at, query) in query_at.iter_mut().zip(&work.queries) {
                if at.at > now || !session.is_up() {
                    continue;
                }
                at.at = now + query.interval.unwrap_or(every);
                asked = true;
                let ran = match check_statement(&query.key, &query.sql) {
                    Ok(()) => session.run(&query.sql, TIMEOUT).await,
                    Err(refused) => Err(refused),
                };
                // When it was read, which everything this run says has.
                let time = read_now();
                let run = match ran {
                    Ok(read) => {
                        let read = picked(read, query);
                        rows.extend(metric_rows(&read, query, &database, &mut at.totals));
                        errors.remove(&part_name("query", &query.key));
                        if let Some(seen) = entries::seen(query, &read) {
                            at.seen = seen;
                        }
                        let columns = entries::columns(query, &at.seen);
                        entries::read(&work.template, &database, query, &read, &columns, time)
                    }
                    Err(error) => {
                        let part = part_name("query", &query.key);
                        note(work, &database, &part, &error, &mut errors);
                        let columns = entries::columns(query, &at.seen);
                        let why = said_of(&error);
                        entries::failed(&work.template, &database, &columns, &why, time)
                    }
                };
                runs.push((Part::Query(query.key.clone()), run));
                check_at = now + every;
            }
            // Nothing ran for a while, so see that it still answers.
            if now >= check_at && session.is_up() {
                asked = true;
                if let Err(error) = session.ping(TIMEOUT).await {
                    unreached = Some((said_of(&error), read_now()));
                    note(work, &database, CONNECTING, &error, &mut errors);
                }
                check_at = now + every;
            }
            if !session.is_up() {
                retry_at = Instant::now() + retry;
                retry = (retry * 2).min(MAX_RETRY);
            }
        }
        // What each query's rows last had, by its key.
        let seen: BTreeMap<String, Vec<String>> = work
            .queries
            .iter()
            .zip(query_at.iter())
            .filter(|(_, at)| !at.seen.is_empty())
            .map(|(query, at)| (query.key.clone(), at.seen.clone()))
            .collect();
        // It couldn't be reached, so nothing any query reads could be read.
        if let Some((why, time)) = &unreached
            && !session.is_up()
        {
            let queries = entries::unreachable(work, &database, &seen, why, *time);
            runs.extend(
                queries
                    .into_iter()
                    .map(|(query, entries)| (Part::Query(query), entries)),
            );
        }
        let found = found_by(discover_at);
        // While discovery has found nothing, no query that waits for it runs to
        // say why it isn't read: why the database couldn't be reached, or why
        // discovery failed, is said of what they'd read, each time it's tried.
        // Once it works, that's said of them too, as of when it did.
        let why = match &unreached {
            Some(unreached) if !session.is_up() => Some(unreached),
            _ => undiscovered.as_ref(),
        };
        let waiting = said_of_awaiting(work, &database, found.is_some(), discovered_at, why);
        if let Some(waiting) = waiting {
            runs.push((Part::Awaiting, waiting));
        }
        if asked {
            let up = entries::up(&work.template, &database, session.is_up(), read_now());
            runs.push((Part::Up, up));
        }
        // Said again whenever discovery ran, and when what was found changes as
        // what it's told to discover does.
        let say = found.is_some() && (discovered_at.is_some() || found != said);
        {
            let mut read = results.lock();
            // Whoever told it to read has stopped it, and may have forgotten what it
            // said, so it says nothing more. Asked while holding what's read, so it
            // can't say anything after that's forgotten.
            if told.has_changed().is_err() {
                return;
            }
            read.rows
                .entry(work.template.clone())
                .or_default()
                .extend(rows);
            read.up.insert(key.clone(), session.is_up());
            if let Some(account) = account {
                read.accounts.insert(database.clone(), account);
            }
            // The newest run of each in place of one not handed over yet, so what's
            // kept is no more than what's read.
            for (part, entries) in runs {
                read.runs
                    .insert((key.0.clone(), key.1.clone(), part), entries);
            }
            if let Some(entries) = account_run {
                read.account_runs.insert(database.clone(), entries);
            }
            if read.seen.get(&key) != Some(&seen) {
                read.seen.insert(key.clone(), seen);
            }
            // Only what's still read, as what it's told to read may have changed.
            errors.retain(|part, _| still_read(work, part));
            if said_errors.as_ref() != Some(&errors) {
                read.say_errors(&key.0, &key.1, errors.clone());
                said_errors = Some(errors.clone());
            }
            if say && let Some(found) = &found {
                read.say_found(Discovered {
                    template: key.0.clone(),
                    database: Some(database.clone()),
                    values: found.clone(),
                });
            }
        }
        if say {
            said = found;
        }

        let next = match session.is_up() {
            true => discover_at
                .iter()
                .map(|block| block.at)
                .chain(query_at.iter().map(|query| query.at))
                .chain([check_at, account_at])
                .min()
                .unwrap_or(check_at),
            // Nothing runs until it answers again.
            false => retry_at,
        };
        drop(held);
        tokio::select! {
            () = sleep_until(next) => {}
            changed = told.changed() => {
                if changed.is_err() {
                    // Whoever wanted it read has gone.
                    return;
                }
                let now = Instant::now();
                let new = told.borrow_and_update().clone();
                schedule = Schedule::new(new, now, Some(schedule));
            }
        }
    }
}

/// When something was just read.
fn read_now() -> DateTime<Utc> {
    maxnines_protocol::time::now()
}

/// An error as it's said, by an entry and among a template's errors alike.
fn said_of(error: &anyhow::Error) -> String {
    error_text(&format!("{error:#}"))
}

/// Whether what an error is about is still read by `work`.
fn still_read(work: &TemplateWork, part: &str) -> bool {
    part == CONNECTING
        || part == ACCOUNT
        || work
            .discover
            .iter()
            .any(|discover| part == part_name("discover", &discover.key))
        || work
            .queries
            .iter()
            .any(|query| part == part_name("query", &query.key))
}

/// Says what went wrong with a statement, once until it changes, as it's likely
/// to go wrong the same way every time.
fn note(
    work: &TemplateWork,
    database: &str,
    key: &str,
    error: &anyhow::Error,
    errors: &mut BTreeMap<String, String>,
) {
    let text = said_of(error);
    if errors.get(key) != Some(&text) {
        warn!(
            template = work.template,
            database,
            statement = key,
            error = text,
            "a template's SQL failed"
        );
        errors.insert(key.to_string(), text);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use anyhow::anyhow;
    use maxnines_collectors::entries::testing::{said, time};
    use maxnines_protocol::entries::{EntryValue, Reading};
    use maxnines_protocol::templates::work::{DiscoverWork, QueryWork};
    use maxnines_protocol::{Check, CheckKind};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::sleep;

    use super::*;
    use crate::Credentials;

    fn work(database: &str) -> TemplateWork {
        TemplateWork {
            template: "pg".to_string(),
            database: Some(database.to_string()),
            awaiting: Vec::new(),
            discover: vec![DiscoverWork {
                key: "server".to_string(),
                interval: Duration::from_secs(3600),
                sql: Some(
                    "SELECT current_setting('server_version') AS version, \
                     pg_is_in_recovery() AS replica"
                        .to_string(),
                ),
                columns: Default::default(),
                registry: Vec::new(),
                counter_sets: Default::default(),
            }],
            queries: vec![QueryWork {
                key: "throughput".to_string(),
                sql: "SELECT datname AS name, xact_commit AS commits, numbackends AS backends \
                      FROM pg_stat_database WHERE datname = 'postgres'"
                    .to_string(),
                rows: None,
                interval: None,
                labels: vec!["name".to_string()],
                columns: Default::default(),
                totals: vec!["commits".to_string()],
                metrics: Vec::new(),
                omit: Vec::new(),
            }],
            counters: Vec::new(),
        }
    }

    /// The throwaway PostgreSQL tests use, from `MAXNINES_TEST_CHECK_POSTGRES` as
    /// `host:port username [password]`, reached at `target` if given.
    fn real(target: Option<&str>) -> Option<Database> {
        let value = std::env::var("MAXNINES_TEST_CHECK_POSTGRES").ok()?;
        let mut words = value.split_whitespace();
        let (real, username) = (words.next()?, words.next()?);
        Some(Database {
            check: Check::new("main", CheckKind::Postgres, target.unwrap_or(real)),
            credentials: Credentials {
                username: Some(username.to_string()),
                password: words.next().map(String::from),
                private_key: None,
            },
        })
    }

    fn reading(work: &[TemplateWork], every: Duration, database: &Database) -> Reader {
        let mut reader = Reader::new();
        reader.update(work, every, &Handle::current(), |_| Ok(database.clone()));
        reader
    }

    /// Takes what's read until `done` says it has what it waits for.
    async fn take_until(results: &Results, done: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut all = Map::new();
        loop {
            for (name, value) in results.take() {
                match (all.get_mut(&name), value) {
                    (Some(Value::Array(rows)), Value::Array(more)) => rows.extend(more),
                    (_, value) => {
                        all.insert(name, value);
                    }
                }
            }
            let so_far = Value::Object(all.clone());
            if done(&so_far) {
                return so_far;
            }
            assert!(Instant::now() < deadline, "{so_far}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn has(output: &Value, column: &str) -> bool {
        output["template.pg"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row.get(column).is_some()))
    }

    fn says_up(output: &Value, up: u8) -> bool {
        output["template.pg"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["up"] == up))
    }

    #[tokio::test]
    async fn templates_reading_one_database_share_its_connection() {
        let database = Database {
            check: Check::new("main", CheckKind::Postgres, "127.0.0.1:1"),
            credentials: Credentials::default(),
        };
        let mut other = work("main");
        other.template = "other".to_string();
        let mut reader = reading(&[work("main"), other], Duration::from_secs(60), &database);
        let shared = || reader.sessions["main"].1.strong_count();
        assert_eq!(shared(), 2);

        // Somewhere else, it's a connection of its own.
        let moved = Database {
            check: Check::new("main", CheckKind::Postgres, "127.0.0.1:2"),
            ..database
        };
        reader.update(
            &[work("main")],
            Duration::from_secs(60),
            &Handle::current(),
            |_| Ok(moved.clone()),
        );
        assert!(reader.sessions["main"].0 == moved);
    }

    #[tokio::test]
    async fn a_database_that_can_not_be_said_is_down() {
        let mut reader = Reader::new();
        reader.update(
            &[work("nowhere")],
            Duration::from_secs(1),
            &Handle::current(),
            |_| Err(anyhow!("no database by that name")),
        );
        let output = Value::Object(reader.results().take());
        assert_eq!(
            output["template.pg"],
            json!([{ "labels": { "instance": "nowhere" }, "up": 0 }])
        );
        assert!(output.get(DISCOVERED).is_none());
        assert_eq!(
            output[ERRORS],
            json!([{
                "template": "pg",
                "database": "nowhere",
                "errors": { "connecting": "no database by that name" },
            }])
        );
    }

    /// Reads entries until `done` says it has what it waits for, with all it read.
    async fn read_until(reader: &Reader, done: impl Fn(&[Entry]) -> bool) -> Vec<Entry> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut all = Vec::new();
        loop {
            all.extend(reader.read());
            if done(&all) {
                return all;
            }
            assert!(Instant::now() < deadline, "{all:?}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    /// The readings of a metric for `main` alone, in the order they were read.
    fn readings<'a>(entries: &'a [Entry], metric: &str) -> Vec<&'a Reading> {
        entries
            .iter()
            .filter(|entry| entry.metric == metric && entry.series == ["main"])
            .map(|entry| &entry.reading)
            .collect()
    }

    fn key() -> (String, String) {
        ("pg".to_string(), "main".to_string())
    }

    #[test]
    fn nothing_is_handed_over_before_anything_is_read() {
        let mut reader = Reader::new();
        assert_eq!(reader.read(), []);
        assert!(reader.metrics().is_empty());
        reader.work.insert(key(), work("main"));
        assert_eq!(reader.read(), []);
    }

    #[test]
    fn each_run_is_handed_over_once_and_apart_from_a_samples_rows() {
        let mut reader = Reader::new();
        reader.work.insert(key(), work("main"));
        let up = entries::up("pg", "main", true, time());
        let account = entries::account("main", Ok(&Privileges::default()), time());
        let finish = |reader: &Reader| {
            let mut read = reader.results.lock();
            let part = |part: Part| ("pg".to_string(), "main".to_string(), part);
            read.runs.insert(part(Part::Up), up.clone());
            // A run of a query that's no longer read, as its work changed meanwhile.
            let gone = entries::failed("pg", "main", &["old".to_string()], "no", time());
            read.runs
                .insert(part(Part::Query("gone".to_string())), gone);
            read.account_runs
                .insert("main".to_string(), account.clone());
            read.account_runs
                .insert("elsewhere".to_string(), account.clone());
            let row = json!({ "labels": { "instance": "main" }, "backends": 1.0 });
            read.rows.insert("pg".to_string(), vec![row]);
        };
        let both: Vec<Entry> = up.iter().chain(&account).cloned().collect();

        // Entries first: each once, and the sample's rows are still there.
        finish(&reader);
        assert_eq!(reader.read(), both);
        assert_eq!(reader.read(), []);
        let output = Value::Object(reader.results().take());
        assert_eq!(output["template.pg"][0]["backends"], 1.0);

        // The sample's rows first: the entries are still there.
        finish(&reader);
        assert!(has(&Value::Object(reader.results().take()), "backends"));
        assert!(!has(&Value::Object(reader.results().take()), "backends"));
        assert_eq!(reader.read(), both);
        assert_eq!(reader.read(), []);
    }

    fn found_in(database: &str, version: u64) -> Discovered {
        Discovered {
            template: "pg".to_string(),
            database: Some(database.to_string()),
            values: json!({ "version": version }).as_object().unwrap().clone(),
        }
    }

    #[test]
    fn what_discovery_found_is_handed_over_once_and_apart_from_a_sample() {
        let reader = Reader::new();
        assert_eq!(reader.found(), []);

        // Found again before anyone asked, only the newest is there to hand over.
        reader.results.lock().say_found(found_in("main", 16));
        reader.results.lock().say_found(found_in("other", 16));
        reader.results.lock().say_found(found_in("main", 17));
        assert_eq!(
            reader.found(),
            [found_in("other", 16), found_in("main", 17)]
        );
        assert_eq!(reader.found(), []);

        // A sample's own copy is still there, and taking that first leaves this.
        let sample = reader.results().take();
        assert_eq!(
            sample[DISCOVERED],
            json!([
                { "template": "pg", "database": "other", "values": { "version": 16 } },
                { "template": "pg", "database": "main", "values": { "version": 17 } },
            ])
        );
        reader.results.lock().say_found(found_in("main", 18));
        assert!(reader.results().take().contains_key(DISCOVERED));
        assert!(!reader.results().take().contains_key(DISCOVERED));
        assert_eq!(reader.found(), [found_in("main", 18)]);
    }

    /// A task says what discovery found and that it worked at once, so they're
    /// taken together, and go together.
    #[tokio::test]
    async fn what_discovery_found_is_taken_with_the_run_that_says_it_worked() {
        let mut reader = Reader::new();
        let waiting = waiting_for(&["lag"]);
        let nowhere = |_: &str| Err(anyhow!("no database by that name"));
        let every = Duration::from_secs(3600);
        reader.update(
            std::slice::from_ref(&waiting),
            every,
            &Handle::current(),
            nowhere,
        );
        {
            let mut read = reader.results.lock();
            let run = ("pg".to_string(), "main".to_string(), Part::Awaiting);
            read.runs
                .insert(run, entries::awaited(&waiting, "main", time()));
            read.say_found(found_in("main", 16));
        }

        let (entries, found) = reader.read_with_found();
        assert_eq!(said(&entries), [("pg.lag[main]".to_string(), Value::Null)]);
        assert_eq!(found, [found_in("main", 16)]);
        assert_eq!(reader.read_with_found(), (Vec::new(), Vec::new()));
    }

    #[tokio::test]
    async fn what_was_found_for_what_is_no_longer_read_is_not_handed_over() {
        let mut reader = Reader::new();
        reader.results.lock().say_found(found_in("main", 16));
        reader.results.lock().say_found(found_in("gone", 16));
        let nowhere = |_: &str| Err(anyhow!("no database by that name"));
        let every = Duration::from_secs(1);
        reader.update(&[work("main")], every, &Handle::current(), nowhere);
        assert_eq!(reader.found(), [found_in("main", 16)]);
    }

    /// A database the reader can't be told of has no task to read it, so one says
    /// why as a task that read it would: at once, then once each interval. A
    /// sample is told why only once.
    #[tokio::test(start_paused = true)]
    async fn a_database_that_can_not_be_said_says_why_on_every_metric_each_interval() {
        let mut reader = Reader::new();
        let mut pg = work("nowhere");
        pg.queries[0].labels = vec!["name".to_string()];
        // Its work names what it reads, so it's every one of them, though no run
        // has ever given a row.
        pg.queries[0].metrics = vec!["commits".to_string(), "backends".to_string()];
        // And what waits for its discovery, which can't run either.
        pg.awaiting = vec!["lag".to_string()];
        let every = Duration::from_secs(60);
        reader.update(&[pg], every, &Handle::current(), |_| {
            Err(anyhow!("no database by that name"))
        });
        let mut metrics: Vec<&str> = entries::ACCOUNT_METRICS.to_vec();
        metrics.extend(["pg.backends", "pg.commits", "pg.lag", "pg.up"]);
        metrics.sort_unstable();
        assert_eq!(reader.metrics(), metrics);
        let why = json!({ "error": "no database by that name" });
        let wanted = [
            ("pg.up[nowhere]".to_string(), json!(false)),
            ("pg.commits[nowhere]".to_string(), why.clone()),
            ("pg.backends[nowhere]".to_string(), why.clone()),
            ("pg.lag[nowhere]".to_string(), why),
        ];
        tokio::task::yield_now().await;
        assert_eq!(said(&at_test_time(reader.read())), wanted);
        assert!(reader.results().take().contains_key(ERRORS));
        assert_eq!(reader.read(), []);
        sleep(every / 2).await;
        assert_eq!(reader.read(), []);
        // Its task says it again at the minute, just before this wakes.
        sleep(every / 2 + Duration::from_millis(1)).await;
        assert_eq!(said(&at_test_time(reader.read())), wanted);
        assert!(!reader.results().take().contains_key(ERRORS));

        // No longer read, so no longer said.
        reader.update(&[], every, &Handle::current(), |_| {
            Err(anyhow!("no database by that name"))
        });
        sleep(every * 2).await;
        assert_eq!(reader.read(), []);
        assert!(reader.metrics().is_empty());
    }

    /// Entries as of whenever they were read, moved to the time tests compare.
    fn at_test_time(entries: Vec<Entry>) -> Vec<Entry> {
        let at_test_time = |entry| Entry {
            time: time(),
            ..entry
        };
        entries.into_iter().map(at_test_time).collect()
    }

    /// Nothing can listen on port 0, so this database never answers.
    #[tokio::test]
    async fn a_database_that_does_not_answer_says_why_on_every_metric_every_try() {
        let database = Database {
            check: Check::new("main", CheckKind::Postgres, "127.0.0.1:0"),
            credentials: Credentials::default(),
        };
        let mut both = work("main");
        both.queries.push(QueryWork {
            key: "sessions".to_string(),
            sql: "SELECT count(*) AS sessions FROM pg_stat_activity".to_string(),
            rows: None,
            interval: Some(Duration::from_secs(3600)),
            labels: Vec::new(),
            columns: [("sessions".to_string(), "sessions".to_string())].into(),
            totals: Vec::new(),
            metrics: Vec::new(),
            omit: Vec::new(),
        });
        let reader = reading(&[both], Duration::from_secs(3600), &database);
        let results = reader.results();

        // Two tries, each saying it of both queries' metrics, whenever they're due.
        let tried = |entries: &[Entry], times: usize| {
            ["pg.up", "pg.commits", "pg.sessions"]
                .iter()
                .all(|metric| readings(entries, metric).len() >= times)
        };
        let mut sample = Map::new();
        let first = read_until(&reader, |entries| tried(entries, 1)).await;
        sample.extend(results.take());
        let mut all = read_until(&reader, |entries| tried(entries, 1)).await;
        sample.extend(results.take());
        all.splice(0..0, first);

        assert!(all.iter().all(|entry| entry.series == ["main"]), "{all:?}");
        for up in readings(&all, "pg.up") {
            assert_eq!(*up, Reading::Value(EntryValue::Bool(false)));
        }
        let Reading::Error(why) = readings(&all, "pg.commits")[0] else {
            panic!("{all:?}");
        };
        assert!(!why.trim().is_empty());
        for metric in ["pg.commits", "pg.sessions"] {
            let said = readings(&all, metric);
            assert!(said.len() >= 2, "{all:?}");
            for reading in said {
                assert_eq!(*reading, Reading::Error(why.clone()), "{metric}");
            }
        }
        // One try's entries have one time, which is when it was tried, not when
        // they were asked for.
        let times = |metric: &str| -> Vec<DateTime<Utc>> {
            let of = all.iter().filter(|entry| entry.metric == metric);
            of.map(|entry| entry.time).collect()
        };
        assert_eq!(times("pg.commits")[..2], times("pg.sessions")[..2]);
        assert!(all.iter().all(|entry| entry.time != time()), "{all:?}");
        // Its account was never read, so nothing is said of it.
        assert!(all.iter().all(|entry| entry.metric.starts_with("pg.")));
        // A sample is still told why once, however many tries there were.
        assert_eq!(
            sample[ERRORS],
            json!([{ "template": "pg", "database": "main", "errors": { "connecting": why } }])
        );
        for entry in &all {
            assert!(reader.metrics().contains(&entry.metric), "{entry:?}");
        }
    }

    /// Nothing can listen on port 0, so discovery never runs here, and the queries
    /// that wait for it are never sent to say why they aren't read.
    #[tokio::test]
    async fn what_waits_for_a_discovery_that_never_worked_says_why_every_try() {
        let database = Database {
            check: Check::new("main", CheckKind::Postgres, "127.0.0.1:0"),
            credentials: Credentials::default(),
        };
        let mut waiting = work("main");
        waiting.queries.clear();
        waiting.awaiting = vec!["lag".to_string(), "sent".to_string()];
        let mut reader = reading(
            std::slice::from_ref(&waiting),
            Duration::from_secs(3600),
            &database,
        );
        assert!(reader.metrics().contains(&"pg.lag".to_string()));

        // Two tries, each saying it of everything that waits.
        let tried = |entries: &[Entry]| {
            ["pg.lag", "pg.sent"]
                .iter()
                .all(|metric| readings(entries, metric).len() >= 2)
        };
        let all = read_until(&reader, tried).await;
        let Reading::Error(why) = readings(&all, "pg.lag")[0] else {
            panic!("{all:?}");
        };
        assert!(!why.trim().is_empty());
        for metric in ["pg.lag", "pg.sent"] {
            for reading in readings(&all, metric) {
                assert_eq!(*reading, Reading::Error(why.clone()), "{metric}");
            }
        }
        // Each try's entries have the time it was tried.
        let times = |metric: &str| -> Vec<DateTime<Utc>> {
            let of = all.iter().filter(|entry| entry.metric == metric);
            of.map(|entry| entry.time).collect()
        };
        assert_eq!(times("pg.lag"), times("pg.sent"));
        assert_ne!(times("pg.lag")[0], times("pg.lag")[1]);
        assert!(all.iter().all(|entry| entry.series == ["main"]), "{all:?}");

        // Told that nothing waits any more, as when discovery worked and its
        // queries were sent, it stops saying so, even of a try not handed over.
        waiting.awaiting.clear();
        reader.update(
            &[waiting],
            Duration::from_secs(3600),
            &Handle::current(),
            |_| Ok(database.clone()),
        );
        let later = read_until(&reader, |entries| !readings(entries, "pg.up").is_empty()).await;
        assert!(readings(&later, "pg.lag").is_empty(), "{later:?}");
        assert!(!reader.metrics().contains(&"pg.lag".to_string()));
    }

    /// A database that answers, where discovery's own statement fails: what waits
    /// for it says why, each time it's tried, until something is found.
    #[tokio::test]
    async fn a_real_database_whose_discovery_fails_says_why_on_what_waits_for_it() {
        let Some(database) = real(None) else {
            return;
        };
        let mut waiting = work("main");
        waiting.queries.clear();
        waiting.discover[0].sql = Some("SELECT nothing FROM nowhere".to_string());
        waiting.awaiting = vec!["lag".to_string()];
        let mut reader = reading(
            std::slice::from_ref(&waiting),
            Duration::from_millis(200),
            &database,
        );
        let all = read_until(&reader, |entries| readings(entries, "pg.lag").len() >= 2).await;
        for reading in readings(&all, "pg.lag") {
            let Reading::Error(why) = reading else {
                panic!("{all:?}");
            };
            assert!(why.contains("nowhere"), "{why}");
        }
        // It answers, so it's up, and only its discovery is wrong.
        assert!(
            readings(&all, "pg.up")
                .iter()
                .all(|up| **up == Reading::Value(EntryValue::Bool(true))),
            "{all:?}"
        );

        // Once discovery works, what waited says nothing, as of then, which is
        // what ends why it waited.
        waiting.discover = work("main").discover;
        reader.update(
            std::slice::from_ref(&waiting),
            Duration::from_millis(200),
            &Handle::current(),
            |_| Ok(database.clone()),
        );
        let worked = |entries: &[Entry]| {
            let said = readings(entries, "pg.lag");
            said.last().is_some_and(|last| **last == Reading::Nothing)
        };
        let after = read_until(&reader, worked).await;
        let newest = |entries: &[Entry]| -> DateTime<Utc> {
            let of = entries.iter().filter(|entry| entry.metric == "pg.lag");
            of.map(|entry| entry.time).max().unwrap()
        };
        assert!(newest(&after) > newest(&all), "{after:?}");
        assert_eq!(reader.found().len(), 1);

        // Told that nothing waits any more, as the server does once it has what
        // was found, and with no query that reads what waited, nothing more is
        // said of it.
        waiting.awaiting.clear();
        reader.update(
            &[waiting],
            Duration::from_millis(200),
            &Handle::current(),
            |_| Ok(database.clone()),
        );
        reader.read();
        let later = read_until(&reader, |entries| !readings(entries, "pg.up").is_empty()).await;
        assert!(readings(&later, "pg.lag").is_empty(), "{later:?}");
    }

    fn waiting_for(metrics: &[&str]) -> TemplateWork {
        let mut waiting = work("main");
        waiting.queries.clear();
        waiting.awaiting = metrics.iter().map(|metric| (*metric).to_string()).collect();
        waiting
    }

    #[test]
    fn what_waits_for_discovery_says_why_until_it_works_and_then_nothing() {
        let waiting = waiting_for(&["lag", "sent"]);
        let failed = ("permission denied".to_string(), time());
        let why = json!({ "error": "permission denied" });
        let errors = [
            ("pg.lag[main]".to_string(), why.clone()),
            ("pg.sent[main]".to_string(), why),
        ];
        let nothing = [
            ("pg.lag[main]".to_string(), Value::Null),
            ("pg.sent[main]".to_string(), Value::Null),
        ];
        let of = |found, worked, failed| {
            said_of_awaiting(&waiting, "main", found, worked, failed).map(|run| said(&run))
        };
        // A try that failed, with nothing ever found.
        assert_eq!(of(false, None, Some(&failed)), Some(errors.to_vec()));
        // A round that didn't try says nothing new, so what was last said stands.
        assert_eq!(of(false, None, None), None);
        // It worked: nothing, in place of the error, though another block failed
        // in the same round.
        assert_eq!(of(true, Some(time()), None), Some(nothing.to_vec()));
        assert_eq!(
            of(true, Some(time()), Some(&failed)),
            Some(nothing.to_vec())
        );
        // Something was found before, so a try that fails now holds nothing back.
        assert_eq!(of(true, None, Some(&failed)), None);
        // Nothing waits, so nothing is said of it either way.
        let none = waiting_for(&[]);
        assert_eq!(
            said_of_awaiting(&none, "main", false, None, Some(&failed)),
            None
        );
        assert_eq!(
            said_of_awaiting(&none, "main", true, Some(time()), None),
            None
        );
    }

    /// The server takes what discovery found and sends work with nothing waiting,
    /// which may come before the run that says discovery worked is handed over.
    /// That run is the only thing that ends the error of a metric no query sent
    /// now reads, so it's still handed over.
    #[tokio::test]
    async fn that_discovery_worked_is_still_said_once_nothing_waits_any_more() {
        let mut reader = Reader::new();
        let nowhere = |_: &str| Err(anyhow!("no database by that name"));
        let every = Duration::from_secs(1);
        let mut waiting = waiting_for(&["lag", "sent"]);
        reader.update(
            std::slice::from_ref(&waiting),
            every,
            &Handle::current(),
            nowhere,
        );
        let run = ("pg".to_string(), "main".to_string(), Part::Awaiting);
        let worked = entries::awaited(&waiting, "main", time());
        reader
            .results
            .lock()
            .runs
            .insert(run.clone(), worked.clone());

        waiting.awaiting.clear();
        reader.update(
            std::slice::from_ref(&waiting),
            every,
            &Handle::current(),
            nowhere,
        );
        let nothing = [
            ("pg.lag[main]".to_string(), Value::Null),
            ("pg.sent[main]".to_string(), Value::Null),
        ];
        let of_what_waited = |entries: Vec<Entry>| -> Vec<(String, Value)> {
            let said = said(&entries).into_iter();
            said.filter(|(name, _)| name != "pg.up[main]").collect()
        };
        assert_eq!(of_what_waited(reader.read()), nothing);
        // Once, as any run is.
        assert_eq!(of_what_waited(reader.read()), []);

        // Not once the template isn't read for that database at all, as nothing
        // is said of what's no longer read.
        reader.results.lock().runs.insert(run, worked);
        reader.update(&[], every, &Handle::current(), nowhere);
        assert_eq!(reader.read(), []);
    }

    /// A try that failed and wasn't handed over before the work changed is only
    /// said of what still waits: an error on a metric that no longer does would
    /// have no later run to end it.
    #[test]
    fn why_something_waits_is_only_said_of_what_still_waits() {
        let both = waiting_for(&["lag", "sent"]);
        let failed = entries::awaiting(&both, "main", "permission denied", time());
        let why = json!({ "error": "permission denied" });

        let mut run = failed.clone();
        assert!(Part::Awaiting.still_said(&both, &mut run));
        assert_eq!(run, failed);

        let mut run = failed.clone();
        assert!(Part::Awaiting.still_said(&waiting_for(&["lag"]), &mut run));
        assert_eq!(said(&run), [("pg.lag[main]".to_string(), why)]);

        let mut run = failed;
        assert!(!Part::Awaiting.still_said(&waiting_for(&[]), &mut run));
        assert!(run.is_empty());
    }

    #[tokio::test]
    async fn a_real_database_says_each_run_as_entries() {
        let Some(database) = real(None) else {
            return;
        };
        let every = Duration::from_millis(200);
        let mut pg = work("main");
        // One that fails every time, and one that never has rows.
        let query = |key: &str, sql: &str, labels: &[&str], totals: &[&str]| QueryWork {
            key: key.to_string(),
            sql: sql.to_string(),
            rows: None,
            interval: None,
            labels: labels.iter().map(|label| (*label).to_string()).collect(),
            columns: Default::default(),
            totals: totals.iter().map(|total| (*total).to_string()).collect(),
            metrics: Vec::new(),
            omit: Vec::new(),
        };
        pg.queries.push(query(
            "broken",
            "SELECT nope AS broken_total",
            &[],
            &["broken_total"],
        ));
        pg.queries.push(query(
            "empty",
            "SELECT 'a' AS slot, 1 AS retained_total, true AS active WHERE false",
            &["slot"],
            &["retained_total"],
        ));
        pg.queries.push(query(
            "flags",
            "SELECT true AS writable, NULL::int AS missing",
            &[],
            &[],
        ));
        let reader = reading(&[pg], every, &database);
        let of = |entries: &[Entry], metric: &str| -> Vec<Entry> {
            let of = entries.iter().filter(|entry| entry.metric == metric);
            of.cloned().collect()
        };
        // Two runs of everything.
        let all = read_until(&reader, |entries| {
            ["pg.commits", "pg.broken_total", "pg.retained_total"]
                .iter()
                .all(|metric| of(entries, metric).len() >= 2)
        })
        .await;

        // A row's columns under the database and its label, a running total as
        // the total it is from the first run on.
        let commits = of(&all, "pg.commits");
        assert_eq!(commits[0].series, ["main", "postgres"]);
        assert!(matches!(
            commits[0].reading,
            Reading::Value(EntryValue::Number(_))
        ));
        let backends = of(&all, "pg.backends");
        assert_eq!(backends[0].time, commits[0].time);
        // A yes or no is one, and a NULL is nothing for its series.
        assert_eq!(
            of(&all, "pg.writable")[0].reading,
            Reading::Value(EntryValue::Bool(true))
        );
        assert_eq!(of(&all, "pg.missing")[0].reading, Reading::Nothing);
        assert_eq!(of(&all, "pg.missing")[0].series, ["main"]);
        // A query that fails says so every run, on the database alone.
        for broken in of(&all, "pg.broken_total") {
            assert_eq!(broken.series, ["main"]);
            let Reading::Error(why) = &broken.reading else {
                panic!("{broken:?}");
            };
            assert!(why.contains("nope"), "{why}");
        }
        // One with no rows says nothing of what it's known to read.
        for empty in of(&all, "pg.retained_total") {
            assert_eq!(empty.series, ["main"]);
            assert_eq!(empty.reading, Reading::Nothing);
        }
        assert!(of(&all, "pg.active").is_empty());
        for up in of(&all, "pg.up") {
            assert_eq!(up.series, ["main"]);
            assert_eq!(up.reading, Reading::Value(EntryValue::Bool(true)));
        }
        // The tests sign in as the throwaway server's superuser.
        for metric in entries::ACCOUNT_METRICS {
            let said = of(&all, metric);
            assert_eq!(said.len(), 1, "{metric}");
            assert_eq!(said[0].series, ["main"]);
            assert_eq!(said[0].reading, Reading::Value(EntryValue::Bool(true)));
        }
        for entry in &all {
            assert!(reader.metrics().contains(&entry.metric), "{entry:?}");
        }
    }

    #[tokio::test]
    async fn what_goes_wrong_is_sent_as_it_changes_and_cleared_once_right() {
        let Some(database) = real(None) else {
            return;
        };
        let every = Duration::from_millis(200);
        let mut broken = work("main");
        broken.queries[0].key = "broken".to_string();
        broken.queries[0].sql = "SELECT nope AS commits".to_string();
        let mut reader = reading(&[broken], every, &database);
        let results = reader.results();
        // First that nothing's wrong yet, as nothing has run, then the query's error.
        let says_broken = |output: &Value| {
            output[ERRORS].as_array().is_some_and(|said| {
                said.iter()
                    .any(|one| one["errors"].get("query broken").is_some())
            })
        };
        let output = take_until(&results, says_broken).await;
        let said = output[ERRORS].as_array().unwrap().last().unwrap().clone();
        assert_eq!(
            (&said["template"], &said["database"]),
            (&json!("pg"), &json!("main"))
        );
        let error = said["errors"]["query broken"].as_str().unwrap_or_default();
        assert!(error.contains("nope"), "{output}");

        // Said once, not every round.
        sleep(every * 3).await;
        assert!(Value::from(results.take()).get(ERRORS).is_none());

        // Right again: all's well is said.
        reader.update(&[work("main")], every, &Handle::current(), |_| {
            Ok(database.clone())
        });
        let output = take_until(&results, |output| output.get(ERRORS).is_some()).await;
        assert_eq!(
            output[ERRORS],
            json!([{"template": "pg", "database": "main", "errors": {}}])
        );
    }

    /// Passes connections on to `to` once `forward` is set, and closes them until
    /// then, counting each one.
    async fn gate(to: String) -> (String, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let forward = Arc::new(AtomicBool::new(false));
        let tries = Arc::new(AtomicUsize::new(0));
        let (forwarding, counting) = (forward.clone(), tries.clone());
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                counting.fetch_add(1, Ordering::SeqCst);
                if !forwarding.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(mut server) = TcpStream::connect(&to).await else {
                    continue;
                };
                tokio::spawn(async move {
                    tokio::io::copy_bidirectional(&mut client, &mut server)
                        .await
                        .ok();
                });
            }
        });
        (address, forward, tries)
    }

    #[tokio::test]
    async fn a_database_down_at_the_start_is_retried_then_discovered_at_once() {
        let Some(real) = real(None) else {
            return;
        };
        let (address, forward, tries) = gate(real.check.target.clone()).await;
        let database = Database {
            check: Check::new("main", CheckKind::Postgres, &address),
            ..real
        };
        // Discovery is an hour apart, and the queries too, so only retrying and
        // the check every sample connect.
        let mut work = work("main");
        work.queries[0].interval = Some(Duration::from_secs(3600));
        let reader = reading(&[work], Duration::from_millis(200), &database);
        let results = reader.results();

        // Down: said so, and tried once a wait, not once a statement.
        let down = take_until(&results, |output| says_up(output, 0)).await;
        assert!(down.get(DISCOVERED).is_none(), "{down}");
        sleep(Duration::from_secs(1)).await;
        // 100, 200, 400, 400ms waits in a second, and the first try.
        assert!(tries.load(Ordering::SeqCst) <= 6, "{tries:?}");

        // Up again: discovered at once, not an hour later.
        forward.store(true, Ordering::SeqCst);
        let up = take_until(&results, |output| output.get(DISCOVERED).is_some()).await;
        assert!(up[DISCOVERED][0]["values"]["version"].is_string(), "{up}");
    }

    #[tokio::test]
    async fn a_database_with_nothing_to_run_still_says_whether_it_answers() {
        let Some(database) = real(None) else {
            return;
        };
        let nothing = TemplateWork {
            discover: Vec::new(),
            queries: Vec::new(),
            ..work("main")
        };
        let reader = reading(&[nothing], Duration::from_millis(200), &database);
        take_until(&reader.results(), |output| says_up(output, 1)).await;
    }

    #[tokio::test]
    async fn what_each_databases_account_may_do_is_sent_once_read() {
        let Some(database) = real(None) else {
            return;
        };
        let reader = reading(&[work("main")], Duration::from_millis(200), &database);
        let results = reader.results();
        let output = take_until(&results, |output| output.get(ACCOUNTS).is_some()).await;
        // The tests sign in as the throwaway server's superuser.
        assert_eq!(
            output[ACCOUNTS],
            json!([{
                "name": "main",
                "overprivileged": 1,
                "superuser": 1,
                "writes": 1,
                "manages": 1,
                "server_files": 1,
            }])
        );
        // It's given every time, not only when it's read.
        assert_eq!(Value::from(results.take())[ACCOUNTS], output[ACCOUNTS]);
    }

    #[tokio::test]
    async fn new_work_keeps_the_connection_what_was_found_and_running_totals() {
        let Some(database) = real(None) else {
            return;
        };
        let every = Duration::from_millis(200);
        let mut reader = reading(&[work("main")], every, &database);
        let results = reader.results();
        take_until(&results, |output| has(output, "commits")).await;

        // Discovery found a version, say, and the server sends a query more.
        let mut more = work("main");
        more.queries.push(QueryWork {
            key: "sessions".to_string(),
            sql: "SELECT count(*) AS sessions FROM pg_stat_activity".to_string(),
            rows: None,
            interval: None,
            labels: Vec::new(),
            columns: Default::default(),
            totals: Vec::new(),
            metrics: Vec::new(),
            omit: Vec::new(),
        });
        reader.update(&[more], every, &Handle::current(), |_| Ok(database.clone()));
        let after = take_until(&results, |output| has(output, "sessions")).await;
        let rows = after["template.pg"].as_array().unwrap();
        // The same query's totals carried on, so it's never without its change,
        // and nothing was discovered again, as the connection's the same.
        assert!(
            rows.iter()
                .filter(|row| row.get("backends").is_some())
                .all(|row| row.get("commits").is_some()),
            "{rows:?}"
        );
        assert!(after.get(DISCOVERED).is_none(), "{after}");

        // Work no longer wanted stops, and says nothing more.
        reader.update(&[], every, &Handle::current(), |_| Ok(database.clone()));
        sleep(Duration::from_millis(300)).await;
        results.take();
        assert!(results.take().is_empty());
    }

    /// What a discover block that's gone found goes with it, and what one that ran
    /// again found is what it finds now, not added to what it found before.
    #[tokio::test]
    async fn what_discovery_found_is_what_its_blocks_find_now() {
        let Some(database) = real(None) else {
            return;
        };
        let every = Duration::from_millis(200);
        let mut both = work("main");
        both.discover.push(DiscoverWork {
            key: "role".to_string(),
            interval: Duration::from_secs(3600),
            sql: Some("SELECT 'primary' AS role".to_string()),
            columns: Default::default(),
            registry: Vec::new(),
            counter_sets: Default::default(),
        });
        let mut reader = reading(std::slice::from_ref(&both), every, &database);
        let results = reader.results();
        let found = |output: &Value| output[DISCOVERED][0]["values"].clone();
        let first = take_until(&results, |output| output.get(DISCOVERED).is_some()).await;
        assert_eq!(found(&first)["role"], json!("primary"), "{first}");
        assert!(found(&first).get("version").is_some(), "{first}");

        // The role block goes, so what it found goes too, at once.
        reader.update(&[work("main")], every, &Handle::current(), |_| {
            Ok(database.clone())
        });
        let after = take_until(&results, |output| output.get(DISCOVERED).is_some()).await;
        assert!(found(&after).get("role").is_none(), "{after}");
        assert!(found(&after).get("version").is_some(), "{after}");

        // A changed block runs again, and what it finds now replaces what it found.
        let mut changed = work("main");
        changed.discover[0].sql = Some("SELECT 'replica' AS role".to_string());
        reader.update(&[changed], every, &Handle::current(), |_| {
            Ok(database.clone())
        });
        let again = take_until(&results, |output| output.get(DISCOVERED).is_some()).await;
        assert_eq!(found(&again), json!({ "role": "replica" }), "{again}");
    }

    #[tokio::test]
    async fn a_database_somewhere_else_now_is_read_afresh() {
        let Some(database) = real(None) else {
            return;
        };
        let every = Duration::from_millis(200);
        let mut reader = reading(&[work("main")], every, &database);
        let results = reader.results();
        take_until(&results, |output| output.get(DISCOVERED).is_some()).await;

        // The same server by another address, as a check's target changed: read
        // there from then on, and discovered again, as it may be another server.
        let (address, forward, tries) = gate(database.check.target.clone()).await;
        forward.store(true, Ordering::SeqCst);
        let moved = Database {
            check: Check::new("main", CheckKind::Postgres, &address),
            ..database.clone()
        };
        reader.update(&[work("main")], every, &Handle::current(), |_| {
            Ok(moved.clone())
        });
        take_until(&results, |output| output.get(DISCOVERED).is_some()).await;
        assert!(tries.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn a_real_database_is_discovered_and_read_with_totals_as_changes() {
        let Some(database) = real(None) else {
            return;
        };
        let reader = reading(&[work("main")], Duration::from_millis(200), &database);
        // Two reads of the query, so its running total has a change.
        let output = take_until(&reader.results(), |output| has(output, "commits")).await;
        let found = &output[DISCOVERED][0];
        assert_eq!(
            (&found["template"], &found["database"]),
            (&json!("pg"), &json!("main"))
        );
        assert!(found["values"]["version"].is_string(), "{found}");
        assert_eq!(found["values"]["replica"], false);
        let rows = output["template.pg"].as_array().unwrap();
        let read = rows
            .iter()
            .find(|row| row.get("commits").is_some())
            .unwrap();
        assert_eq!(
            read["labels"],
            json!({ "instance": "main", "name": "postgres" })
        );
        assert!(read["backends"].as_f64().unwrap() >= 1.0, "{read}");
        assert!(rows.iter().any(|row| row["up"] == 1), "{rows:?}");
        // The first read of a total has no change to give.
        let first = rows
            .iter()
            .find(|row| row.get("backends").is_some())
            .unwrap();
        assert!(first.get("commits").is_none(), "{first}");
    }
}

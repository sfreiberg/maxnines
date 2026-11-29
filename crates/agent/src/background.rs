//! Runs slow or unreliable work away from the agent's main loop, which also
//! answers the server and can't wait on a dead host or a stuck network drive.
//!
//! Every background collector shares one thread, running a small tokio runtime.
//! Each thing a collector watches is a task of its own there, on its own schedule,
//! and its newest result is kept as soon as it has one, so a slow one never holds up
//! the rest. Work that can only block goes to the runtime's blocking pool, whose
//! threads are limited, so blocking calls stuck on a dead network mount can't keep
//! adding threads. The files collector is the exception: each path gets a thread of
//! its own for each look, and never a second while one is stuck, so a dead mount
//! can't take the pool from everything else.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use maxnines_protocol::entries::Entry;
use serde_json::Value;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::AbortHandle;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at, timeout};
use tracing::error;

/// Why a round has nothing to publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missed {
    /// It ran past its limit.
    OutOfTime,
    /// It panicked, which the agent's log says.
    Panicked,
}

/// What's said of a round that panicked, as the error of whatever it reports.
pub const FAILED_UNEXPECTEDLY: &str =
    "it failed unexpectedly, which the agent's log says more about";

impl Missed {
    /// Why there's nothing from a round with this `limit`, as an error says it.
    pub fn why(self, limit: Duration) -> String {
        match self {
            Self::OutOfTime => format!("it didn't finish within {} seconds", limit.as_secs()),
            Self::Panicked => FAILED_UNEXPECTEDLY.to_string(),
        }
    }

    /// `late` for a round that ran out of time, or `broke` for one that panicked.
    pub fn pick<T: Clone>(self, late: &T, broke: &T) -> T {
        match self {
            Self::OutOfTime => late.clone(),
            Self::Panicked => broke.clone(),
        }
    }
}

/// How many blocking calls can be stuck at once. Anything beyond this waits.
const MAX_BLOCKING_THREADS: usize = 8;

/// How long an idle blocking thread hangs around. Work is seconds apart, so keeping
/// them longer only holds memory.
const BLOCKING_THREAD_KEEP_ALIVE: Duration = Duration::from_secs(1);

/// The runtime every background collector shares, once one has started.
static RUNTIME: Mutex<Option<Handle>> = Mutex::new(None);

/// Keeps work on the same schedule from all starting at once, whether that's in one
/// agent or across a fleet.
pub use maxnines_checks::jitter;

/// Every `every`, first at a random point in `first_within`. After running late, the
/// next goes at once, and the ones after it keep to the same schedule.
fn schedule(first_within: Duration, every: Duration) -> Interval {
    let mut schedule = interval_at(Instant::now() + jitter(first_within), every);
    schedule.set_missed_tick_behavior(MissedTickBehavior::Skip);
    schedule
}

fn build_runtime() -> std::io::Result<Runtime> {
    Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .thread_keep_alive(BLOCKING_THREAD_KEEP_ALIVE)
        .build()
}

/// The shared runtime, started on its own thread the first time it's needed. It
/// runs for as long as the agent does.
pub fn runtime() -> Result<Handle> {
    let mut shared = RUNTIME.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(handle) = &*shared {
        return Ok(handle.clone());
    }
    let runtime = build_runtime().context("starting the background collectors")?;
    let handle = runtime.handle().clone();
    thread::Builder::new()
        .name("background".to_string())
        .spawn(move || runtime.block_on(std::future::pending::<()>()))
        .context("starting the background collectors' thread")?;
    *shared = Some(handle.clone());
    Ok(handle)
}

/// An item's newest result.
struct Kept<T> {
    /// None until it has one.
    value: Option<T>,
    /// When it was finished.
    read: DateTime<Utc>,
    /// Whether it's still to be handed over as what was read then, which happens
    /// once.
    fresh: bool,
    /// Why the round it's from found nothing, when it ran out of time or panicked,
    /// whatever was published for it.
    missed: Option<Missed>,
    /// When publishing a round after that one panicked, until that's been handed
    /// over. It leaves everything else as the round before left it: the value is
    /// still what's known, and still to be handed over if it hadn't been.
    unpublished: Option<DateTime<Utc>>,
    /// What an item that's one among others says of a round that panicked, which
    /// is what's read of one that panicked as it was published.
    broke: Option<T>,
}

impl<T> Kept<T> {
    /// An item with no result yet, which says `broke` of a round that panicked as
    /// it was published, when it's one among others.
    fn waiting(broke: Option<T>) -> Self {
        Self {
            value: None,
            read: DateTime::UNIX_EPOCH,
            fresh: false,
            missed: None,
            unpublished: None,
            broke,
        }
    }

    fn now(value: T, missed: Option<Missed>) -> Self {
        Self {
            value: Some(value),
            read: maxnines_protocol::time::now(),
            fresh: true,
            ..Self::waiting(None)
        }
        .missing(missed)
    }

    fn missing(mut self, missed: Option<Missed>) -> Self {
        self.missed = missed;
        self
    }

    /// The newest round's result, which replaces whatever was kept of the rounds
    /// before it.
    fn published(&mut self, value: T, missed: Option<Missed>) {
        self.value = Some(value);
        self.read = maxnines_protocol::time::now();
        self.fresh = true;
        self.missed = missed;
        self.unpublished = None;
    }

    /// The newest round panicked as it was published, so there's nothing new to
    /// keep, only that it happened. What the round before left stays as it is.
    fn broke(&mut self) {
        self.unpublished = Some(maxnines_protocol::time::now());
    }
}

/// A round to hand over.
struct Round<T> {
    /// What was published for it, or for the round before when it couldn't be,
    /// which is none when no round before it was.
    result: Option<T>,
    time: DateTime<Utc>,
    missed: Option<Missed>,
    /// Whether it panicked as it was published.
    unpublished: bool,
    /// What its item says of a round that panicked, for one that panicked as it
    /// was published, when its item is one among others.
    broke: Option<T>,
}

/// Repeats work in the background, each item on its own schedule, and keeps each
/// one's newest result, which is whatever its collector makes of what a round
/// found. It stops when dropped, which happens whenever the agent's config
/// changes.
pub struct Background<T = Value> {
    results: Arc<Mutex<Vec<Kept<T>>>>,
    tasks: Vec<AbortHandle>,
}

impl<T: Clone + Send + 'static> Default for Background<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Send + 'static> Background<T> {
    pub fn new() -> Self {
        Self {
            results: Arc::new(Mutex::new(Vec::new())),
            tasks: Vec::new(),
        }
    }

    /// Adds an item whose result never changes, such as why one can't run. It's
    /// there at once, and said again every `every`, as read then, as an item that
    /// ran on that schedule would be: once each time, however often it's asked.
    pub fn constant(&mut self, value: T, every: Duration) -> Result<()> {
        let runtime = runtime()?;
        let slot = {
            let mut results = self.lock();
            results.push(Kept::now(value.clone(), None));
            results.len() - 1
        };
        let results = self.results.clone();
        let task = runtime.spawn(async move {
            let mut schedule = interval_at(Instant::now() + every, every);
            schedule.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                schedule.tick().await;
                let mut results = results.lock().unwrap_or_else(PoisonError::into_inner);
                results[slot].published(value.clone(), None);
            }
        });
        self.tasks.push(task.abort_handle());
        Ok(())
    }

    /// Adds an item that runs `round` every `every`, first at a random point in
    /// the first `every`. A round that takes longer than `every` is followed at
    /// once by the next, and the ones after keep to the schedule. `publish` turns
    /// what a round found into the item's result, and is told why there's nothing
    /// for a round that ran out of `limit` or panicked. It runs between rounds, so
    /// it can keep what it needs from one to the next.
    ///
    /// If it panics itself, nothing is published for that round: the result stays
    /// as it was, and is still handed over as what its own round read if it
    /// hadn't been yet. The round that couldn't be published is handed over after
    /// it as one that panicked. [`Self::read_or`] gives it to what it's told a
    /// missed round's entries are. [`Self::read`] has nothing to read it from, so
    /// it says nothing of it, unless the item was added with [`Self::repeat_one`].
    pub fn repeat<Found, Round, Work, Publish>(
        &mut self,
        every: Duration,
        limit: Option<Duration>,
        round: Round,
        publish: Publish,
    ) -> Result<()>
    where
        Round: FnMut() -> Work + Send + 'static,
        Work: Future<Output = Found> + Send + 'static,
        Found: Send + 'static,
        Publish: FnMut(Result<Found, Missed>) -> T + Send + 'static,
    {
        self.start(every, every, limit, round, publish, None)
    }

    /// As [`Self::repeat`], for an item that's one among others its collector
    /// reads, each apart from the rest and handed over by [`Self::read`]. `broke`
    /// is what the item says of a round that panicked, as `publish` would. A round
    /// that panicked as it was published is read from it, so the item still has an
    /// error for that round, on its own metrics and series. It isn't published:
    /// the item's result stays as the round before left it.
    pub fn repeat_one<Found, Round, Work, Publish>(
        &mut self,
        every: Duration,
        limit: Option<Duration>,
        round: Round,
        publish: Publish,
        broke: T,
    ) -> Result<()>
    where
        Round: FnMut() -> Work + Send + 'static,
        Work: Future<Output = Found> + Send + 'static,
        Found: Send + 'static,
        Publish: FnMut(Result<Found, Missed>) -> T + Send + 'static,
    {
        self.start(every, every, limit, round, publish, Some(broke))
    }

    /// As [`Self::repeat`], but the first round comes at a random point in
    /// `first_within` rather than in the first `every`, for work done so seldom
    /// that waiting a whole `every` for the first result would leave a new agent,
    /// or one whose config changed, with nothing to show for too long.
    pub fn repeat_from<Found, Round, Work, Publish>(
        &mut self,
        first_within: Duration,
        every: Duration,
        limit: Option<Duration>,
        round: Round,
        publish: Publish,
    ) -> Result<()>
    where
        Round: FnMut() -> Work + Send + 'static,
        Work: Future<Output = Found> + Send + 'static,
        Found: Send + 'static,
        Publish: FnMut(Result<Found, Missed>) -> T + Send + 'static,
    {
        self.start(first_within, every, limit, round, publish, None)
    }

    /// Adds an item and starts its rounds. `broke` is what it says of a round that
    /// panicked, when it's one among others.
    fn start<Found, Round, Work, Publish>(
        &mut self,
        first_within: Duration,
        every: Duration,
        limit: Option<Duration>,
        mut round: Round,
        mut publish: Publish,
        broke: Option<T>,
    ) -> Result<()>
    where
        Round: FnMut() -> Work + Send + 'static,
        Work: Future<Output = Found> + Send + 'static,
        Found: Send + 'static,
        Publish: FnMut(Result<Found, Missed>) -> T + Send + 'static,
    {
        let runtime = runtime()?;
        let slot = {
            let mut results = self.lock();
            results.push(Kept::waiting(broke));
            results.len() - 1
        };
        let results = self.results.clone();
        let task = runtime.spawn(async move {
            let mut schedule = schedule(first_within, every);
            loop {
                schedule.tick().await;
                let found = match catch_unwind(AssertUnwindSafe(&mut round)) {
                    Ok(work) => {
                        let work = AssertUnwindSafe(work).catch_unwind();
                        let finished = match limit {
                            Some(limit) => timeout(limit, work).await.ok(),
                            None => Some(work.await),
                        };
                        match finished {
                            Some(Ok(found)) => Ok(found),
                            Some(Err(_)) => Err(Missed::Panicked),
                            None => Err(Missed::OutOfTime),
                        }
                    }
                    Err(_) => Err(Missed::Panicked),
                };
                if matches!(found, Err(Missed::Panicked)) {
                    error!("a background collector panicked");
                }
                let missed = found.as_ref().err().copied();
                let published = catch_unwind(AssertUnwindSafe(|| publish(found)));
                let mut results = results.lock().unwrap_or_else(PoisonError::into_inner);
                match published {
                    Ok(value) => results[slot].published(value, missed),
                    Err(_) => {
                        error!("a background collector panicked publishing what it read");
                        results[slot].broke();
                    }
                }
            }
        });
        self.tasks.push(task.abort_handle());
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Kept<T>>> {
        self.results.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Each round finished since this was last asked, in the order the items were
    /// added: what was published for it, when it finished, and why it found
    /// nothing if it ran out of time or panicked. Each is handed over once. An
    /// item's newest result is one, and a round after it that panicked as it was
    /// published is another, which comes after it.
    fn finished(&self) -> Vec<Round<T>> {
        let mut rounds = Vec::new();
        for kept in self.lock().iter_mut() {
            if std::mem::take(&mut kept.fresh) {
                rounds.push(Round {
                    result: kept.value.clone(),
                    time: kept.read,
                    missed: kept.missed,
                    unpublished: false,
                    broke: None,
                });
            }
            if let Some(time) = kept.unpublished.take() {
                rounds.push(Round {
                    result: kept.value.clone(),
                    time,
                    missed: Some(Missed::Panicked),
                    unpublished: true,
                    broke: kept.broke.clone(),
                });
            }
        }
        rounds
    }

    /// Each result finished since this was last asked, with when it was finished,
    /// in the order the items were added. Each is handed over once, so an item
    /// that hasn't finished another round since has nothing here. A round that
    /// couldn't be published has no result of its own, as what its item holds is
    /// the round before's: it's handed over as what the item says of a round that
    /// panicked, when it was added with [`Self::repeat_one`], and has nothing here
    /// otherwise.
    pub fn fresh(&self) -> Vec<(T, DateTime<Utc>)> {
        self.finished()
            .into_iter()
            .filter_map(|round| {
                let result = match round.unpublished {
                    true => round.broke?,
                    false => round.result?,
                };
                Some((result, round.time))
            })
            .collect()
    }

    /// What a collector's [`Collector::read`] is: the entries of each fresh
    /// result, read when it was finished. A round that panicked as it was
    /// published is read as [`Self::fresh`] says.
    ///
    /// [`Collector::read`]: maxnines_collectors::Collector::read
    pub fn read(&self, entries: impl Fn(&T, DateTime<Utc>) -> Vec<Entry>) -> Vec<Entry> {
        self.fresh()
            .iter()
            .flat_map(|(result, time)| entries(result, *time))
            .collect()
    }

    /// As [`Self::read`], for a collector that publishes what it knew before for a
    /// round that ran out of time or panicked. That isn't a reading, so `missed`
    /// says what such a round's entries are instead, given what was published,
    /// which is none for a round that panicked as it was published before any
    /// round before it had been. A round that panicked as it was published is one
    /// of those too, with what was published for the round before, which is read
    /// first, as its own round's, if it hadn't been handed over yet.
    pub fn read_or(
        &self,
        entries: impl Fn(&T, DateTime<Utc>) -> Vec<Entry>,
        missed: impl Fn(Option<&T>, Missed, DateTime<Utc>) -> Vec<Entry>,
    ) -> Vec<Entry> {
        self.finished()
            .iter()
            .flat_map(|round| match (round.missed, &round.result) {
                (Some(why), result) => missed(result.as_ref(), why, round.time),
                (None, Some(result)) => entries(result, round.time),
                (None, None) => Vec::new(),
            })
            .collect()
    }
}

/// What only a collector that still collects asks of its items.
impl Background<Value> {
    /// Each item's newest result, in the order they were added, with null for one
    /// that has none yet. Only the containers collector, which only Linux runs,
    /// still asks.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn latest(&self) -> Vec<Value> {
        self.lock()
            .iter()
            .map(|kept| kept.value.clone().unwrap_or_default())
            .collect()
    }

    /// Every item's rows together, a list's items each a row of their own. Null
    /// until something has a result, unless there's nothing to wait for.
    pub fn rows(&self) -> Value {
        let results = self.lock();
        let values = || {
            results
                .iter()
                .map(|kept| kept.value.as_ref().unwrap_or(&Value::Null))
        };
        if !results.is_empty() && values().all(Value::is_null) {
            return Value::Null;
        }
        let mut rows = Vec::new();
        for value in values() {
            match value {
                Value::Null => {}
                Value::Array(items) => rows.extend(items.iter().cloned()),
                row => rows.push(row.clone()),
            }
        }
        Value::Array(rows)
    }
}

/// The rows of one result: a list's items, or the one row it is.
pub fn rows_of(result: &Value) -> &[Value] {
    match result {
        Value::Null => &[],
        Value::Array(rows) => rows,
        row => std::slice::from_ref(row),
    }
}

impl<T> Drop for Background<T> {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Marks something as busy until dropped. Blocking work can't be cancelled the
/// way a task can, so this is held by the blocking call itself, and stops a stuck
/// item from being started again on every round.
pub struct Busy(Arc<AtomicBool>);

impl Busy {
    /// `None` means it's still busy from before.
    pub fn try_start(flag: &Arc<AtomicBool>) -> Option<Self> {
        (!flag.swap(true, Ordering::Relaxed)).then(|| Self(flag.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// What the tests of collectors that read in the background share.
#[cfg(test)]
pub mod testing {
    use super::*;

    impl<T: Clone + Send + 'static> Background<T> {
        /// Each item's newest result, in the order they were added, with none for
        /// one that has none yet.
        pub fn newest(&self) -> Vec<Option<T>> {
            self.lock().iter().map(|kept| kept.value.clone()).collect()
        }

        /// Holding these results, each finished just now, and running nothing.
        pub fn holding(results: impl IntoIterator<Item = T>) -> Self {
            let background = Self::new();
            for result in results {
                background.lock().push(Kept::now(result, None));
            }
            background
        }

        /// Holding what was known before a round that panicked as it was
        /// published, and running nothing.
        pub fn unpublished(known: T) -> Self {
            let background = Self::new();
            let mut kept = Kept {
                fresh: false,
                ..Kept::now(known, None)
            };
            kept.broke();
            background.lock().push(kept);
            background
        }

        /// Holding the result of one item among others that hasn't been handed
        /// over yet, and a round after it that panicked as it was published, of
        /// which the item says `broke`. It runs nothing.
        pub fn unpublished_after(known: T, broke: T) -> Self {
            let background = Self::new();
            let mut kept = Kept {
                broke: Some(broke),
                ..Kept::now(known, None)
            };
            kept.broke();
            background.lock().push(kept);
            background
        }

        /// Holding what was published for a round that found nothing, and running
        /// nothing.
        pub fn missing(published: T, missed: Missed) -> Self {
            let background = Self::new();
            background.lock().push(Kept::now(published, Some(missed)));
            background
        }
    }

    /// What a collector reads of the results it holds, which it has to hand over
    /// once, each entry with when its result was finished rather than when it was
    /// asked.
    pub fn read_once(collector: &mut dyn maxnines_collectors::Collector) -> Vec<Entry> {
        let asked = DateTime::UNIX_EPOCH;
        let read = collector.read(asked).unwrap();
        assert!(read.iter().all(|entry| entry.time > asked));
        assert_eq!(collector.read(asked).unwrap(), []);
        read
    }

    /// What a collector reads of a round that panicked as it was published, for an
    /// item whose result it hadn't handed over yet: that result's entries first,
    /// which are what `known` says of it at the time it was read, as they'd be
    /// read of any round, then the entries of the round that broke, which are
    /// what's given. All of it is handed over once, and the round that broke
    /// speaks only for the item's own series.
    pub fn read_after_breaking(
        collector: &mut dyn maxnines_collectors::Collector,
        known: impl FnOnce(&dyn maxnines_collectors::Collector, DateTime<Utc>) -> Vec<Entry>,
    ) -> Vec<Entry> {
        let asked = DateTime::UNIX_EPOCH;
        let read = collector.read(asked).unwrap();
        assert_eq!(collector.read(asked).unwrap(), []);
        let before = known(collector, read[0].time);
        assert!(!before.is_empty());
        assert!(read.starts_with(&before), "{read:?}");
        let broke = read[before.len()..].to_vec();
        assert!(!broke.is_empty());
        assert!(broke.iter().all(|entry| entry.time >= read[0].time));
        each_is_for_a_series(&broke);
        broke
    }

    /// Why a metric and series has nothing, in what was read, when it has an error.
    pub fn error_of<'a>(read: &'a [Entry], metric: &str, series: &[&str]) -> Option<&'a str> {
        let entry = read
            .iter()
            .find(|entry| entry.metric == metric && entry.series == series)?;
        match &entry.reading {
            maxnines_protocol::entries::Reading::Error(why) => Some(why),
            _ => None,
        }
    }

    /// One item's reading speaks only for its own series, where an entry with no
    /// series would speak for every other item's too.
    pub fn each_is_for_a_series(entries: &[Entry]) {
        for entry in entries {
            assert!(!entry.series.is_empty(), "{}", entry.metric);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use maxnines_protocol::entries::{EntryValue, Reading};
    use serde_json::json;

    use super::*;

    const SHORT: Duration = Duration::from_millis(5);

    /// A collector's metrics say they're read an item at a time exactly when it
    /// gives each of its items a round of its own here, with `repeat_one`, rather
    /// than one round for everything. Found from the collectors' own source, so
    /// one that changes how it runs, or a new one, can't be left saying otherwise.
    #[test]
    fn the_collectors_that_run_each_item_on_its_own_are_those_whose_metrics_say_so() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // Each database's account is read by the task that reads that database,
        // in `maxnines_checks`, which nothing here runs.
        let mut apart = vec![maxnines_protocol::templates::work::ACCOUNTS];
        let mut together = Vec::new();
        for file in std::fs::read_dir(&folder).unwrap() {
            let path = file.unwrap().path();
            let name = path.file_stem().unwrap().to_str().unwrap().to_string();
            if name == "background" || path.extension().is_none_or(|kind| kind != "rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            let each = source.contains("background.repeat_one(");
            let all = ["background.repeat(", "background.repeat_from("]
                .iter()
                .any(|call| source.contains(call));
            if !each && !all {
                continue;
            }
            assert!(each != all, "{name} runs its items both ways");
            let collectors: Vec<&str> = match name.as_str() {
                "status_pages" => vec!["apache", "nginx", "php_fpm"],
                "system_collector" => vec!["system"],
                name => {
                    let known = maxnines_protocol::COLLECTORS.iter();
                    let found: Vec<&str> = known.filter(|one| **one == name).copied().collect();
                    assert_eq!(found.len(), 1, "{name} isn't a collector's name");
                    found
                }
            };
            match each {
                true => apart.extend(collectors),
                false => together.extend(collectors),
            }
        }
        assert!(apart.contains(&"checks") && together.contains(&"raid"));

        let tables = maxnines_collectors::descriptions::by_collector()
            .chain(maxnines_checks::descriptions::by_collector());
        let mut seen = 0;
        for (collector, table) in tables {
            let marked = table.iter().filter(|one| one.per_item).count();
            assert!(marked == 0 || marked == table.len(), "{collector}");
            assert_eq!(marked > 0, apart.contains(&collector), "{collector}");
            seen += usize::from(apart.contains(&collector) || together.contains(&collector));
        }
        // Every collector found above has a table that was looked at.
        assert_eq!(seen, apart.len() + together.len());
    }

    fn wait_until(condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "it never happened");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Counts its rounds, giving each one's number.
    fn counting(background: &mut Background<Value>, every: Duration) -> Arc<AtomicUsize> {
        let rounds = Arc::new(AtomicUsize::new(0));
        let counted = rounds.clone();
        background
            .repeat(
                every,
                None,
                move || {
                    let count = counted.fetch_add(1, Ordering::Relaxed) + 1;
                    async move { count }
                },
                |found| json!(found.ok()),
            )
            .unwrap();
        rounds
    }

    #[test]
    fn why_a_round_has_nothing_says_whether_it_was_late_or_broke() {
        let limit = Duration::from_secs(180);
        assert_eq!(
            Missed::OutOfTime.why(limit),
            "it didn't finish within 180 seconds"
        );
        assert_eq!(Missed::Panicked.why(limit), FAILED_UNEXPECTEDLY);
        assert_eq!(Missed::OutOfTime.pick(&"late", &"broke"), "late");
        assert_eq!(Missed::Panicked.pick(&"late", &"broke"), "broke");
    }

    #[test]
    fn work_repeats_and_keeps_the_newest_result() {
        let mut background = Background::new();
        counting(&mut background, SHORT);

        wait_until(|| {
            background.newest()[0]
                .as_ref()
                .and_then(Value::as_u64)
                .is_some_and(|count| count >= 3)
        });
    }

    #[test]
    fn nothing_is_reported_until_something_has_a_result() {
        let mut background = Background::new();
        background
            .repeat(SHORT, None, std::future::pending::<Value>, |found| {
                found.unwrap_or_default()
            })
            .unwrap();
        assert_eq!(background.newest(), [None]);
        assert_eq!(background.fresh(), []);
    }

    /// Rounds that each wait to be let through, giving their number, and what lets
    /// one through.
    fn gated(background: &mut Background<Value>) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (waited, rounds) = (gate.clone(), Arc::new(AtomicUsize::new(0)));
        background
            .repeat(
                SHORT,
                None,
                move || {
                    let (gate, rounds) = (waited.clone(), rounds.clone());
                    async move {
                        gate.acquire().await.unwrap().forget();
                        rounds.fetch_add(1, Ordering::Relaxed) + 1
                    }
                },
                |found| json!(found.unwrap()),
            )
            .unwrap();
        gate
    }

    #[test]
    fn a_result_is_handed_over_once_with_when_it_was_finished() {
        let mut background = Background::new();
        let gate = gated(&mut background);
        let before = maxnines_protocol::time::now();
        assert_eq!(background.fresh(), []);

        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(1)));
        let fresh = background.fresh();
        let after = maxnines_protocol::time::now();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].0, json!(1));
        assert!(before <= fresh[0].1 && fresh[0].1 <= after);
        // Nothing has finished since, though the newest result is still kept.
        assert_eq!(background.fresh(), []);
        assert_eq!(background.newest()[0], Some(json!(1)));

        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(2)));
        let next = background.fresh();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].0, json!(2));
        assert!(fresh[0].1 <= next[0].1);
    }

    /// Nothing runs for it, yet it's said as an item that ran on its interval
    /// would be: at once, then once each interval, however often it's asked.
    #[test]
    fn what_never_changes_is_said_once_each_interval() {
        let mut background = Background::new();
        let before = maxnines_protocol::time::now();
        background
            .constant(json!("can't run"), Duration::from_secs(3600))
            .unwrap();
        background.constant(json!("nor this"), SHORT).unwrap();
        let entries = |result: &Value, time: DateTime<Utc>| {
            let mut entries = maxnines_collectors::entries::Entries::undescribed(time);
            entries.read("round.said", &[], result);
            entries.done()
        };
        let read = background.read(entries);
        let said: Vec<&Reading> = read.iter().map(|entry| &entry.reading).collect();
        assert_eq!(said, [&text("can't run"), &text("nor this")]);
        assert!(read.iter().all(|entry| entry.time >= before));

        // Only the one whose interval has come round again is said again.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut again = Vec::new();
        while again.is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "it was never said again"
            );
            thread::sleep(SHORT);
            let never = |_: Option<&Value>, _: Missed, _: DateTime<Utc>| panic!("it wasn't missed");
            again = background.read_or(entries, never);
        }
        assert!(again.iter().all(|entry| entry.reading == text("nor this")));
        assert!(again[0].time >= read[1].time);
        assert_eq!(
            background.newest(),
            [Some(json!("can't run")), Some(json!("nor this"))]
        );
    }

    fn text(said: &str) -> Reading {
        Reading::Value(EntryValue::Text(said.to_string()))
    }

    /// Rounds that each wait to be let through, giving their number, where
    /// publishing the second panics. With `broke`, they're those of one item among
    /// others, which says that of a round that panicked.
    fn breaking_as_published(
        background: &mut Background<Value>,
        broke: Option<Value>,
    ) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (waited, rounds) = (gate.clone(), Arc::new(AtomicUsize::new(0)));
        let round = move || {
            let (gate, rounds) = (waited.clone(), rounds.clone());
            async move {
                gate.acquire().await.unwrap().forget();
                rounds.fetch_add(1, Ordering::Relaxed) + 1
            }
        };
        let publish = |found: Result<usize, Missed>| {
            let round = found.unwrap();
            assert!(round != 2, "deliberate test panic");
            json!(round)
        };
        match broke {
            Some(broke) => background.repeat_one(SHORT, None, round, publish, broke),
            None => background.repeat(SHORT, None, round, publish),
        }
        .unwrap();
        gate
    }

    fn unpublished(background: &Background<Value>) -> bool {
        background.lock()[0].unpublished.is_some()
    }

    #[test]
    fn a_round_that_panics_as_it_is_published_is_one_that_panicked() {
        let mut background = Background::new();
        let gate = breaking_as_published(&mut background, None);
        let entries = |result: &Value, time: DateTime<Utc>| {
            let mut entries = maxnines_collectors::entries::Entries::undescribed(time);
            entries.read("round.number", &[], result);
            entries.done()
        };
        let missed = |published: Option<&Value>, why: Missed, time: DateTime<Utc>| {
            // What the round before left, as nothing was published for this one.
            assert_eq!(published, Some(&json!(1)));
            assert_eq!(why, Missed::Panicked);
            maxnines_collectors::entries::failed(&[], &["round.number"], time, "broke")
        };
        let said = |read: &[Entry]| -> Vec<Reading> {
            read.iter().map(|entry| entry.reading.clone()).collect()
        };

        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(1)));
        let first = background.read_or(entries, missed);
        assert_eq!(said(&first), [Reading::Value(EntryValue::Number(1.into()))]);

        gate.add_permits(1);
        wait_until(|| unpublished(&background));
        // What's known is still what the round before found.
        assert_eq!(background.newest()[0], Some(json!(1)));
        let broke = background.read_or(entries, missed);
        assert_eq!(said(&broke), [Reading::Error("broke".to_string())]);
        assert!(first[0].time <= broke[0].time);
        // Which is said once, as any round is.
        assert_eq!(background.read_or(entries, missed), []);

        // The next round is published as usual.
        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(3)));
        let next = background.read_or(entries, missed);
        assert_eq!(said(&next), [Reading::Value(EntryValue::Number(3.into()))]);
    }

    /// What it holds is the round before's, which isn't what this round read, and
    /// is still handed over as its own round's when it hadn't been.
    #[test]
    fn a_round_that_panics_as_it_is_published_has_no_result_to_hand_over() {
        let mut background = Background::new();
        let gate = breaking_as_published(&mut background, None);
        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(1)));
        let finished = maxnines_protocol::time::now();
        gate.add_permits(1);
        wait_until(|| unpublished(&background));
        let fresh = background.fresh();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].0, json!(1));
        // When its own round finished, not when the next one broke.
        assert!(fresh[0].1 <= finished);
        // Neither is handed over again.
        assert_eq!(background.fresh(), []);
        assert!(!unpublished(&background));

        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(3)));
        let fresh = background.fresh();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].0, json!(3));
    }

    /// The result before it is its own round's reading, and the round that broke is
    /// one that panicked, after it.
    #[test]
    fn a_result_not_handed_over_yet_is_read_before_the_round_that_broke_after_it() {
        let mut background = Background::new();
        let gate = breaking_as_published(&mut background, None);
        let entries = |result: &Value, time: DateTime<Utc>| {
            let mut entries = maxnines_collectors::entries::Entries::undescribed(time);
            entries.read("round.number", &[], result);
            entries.done()
        };
        let missed = |published: Option<&Value>, why: Missed, time: DateTime<Utc>| {
            assert_eq!(published, Some(&json!(1)));
            assert_eq!(why, Missed::Panicked);
            maxnines_collectors::entries::failed(&[], &["round.number"], time, "broke")
        };

        gate.add_permits(2);
        wait_until(|| unpublished(&background));
        let read = background.read_or(entries, missed);
        let said: Vec<Reading> = read.iter().map(|entry| entry.reading.clone()).collect();
        assert_eq!(
            said,
            [
                Reading::Value(EntryValue::Number(1.into())),
                Reading::Error("broke".to_string()),
            ]
        );
        assert!(read[0].time <= read[1].time);
        assert_eq!(background.read_or(entries, missed), []);
    }

    /// One item among others has no entry that speaks for it but its own, so the
    /// round that broke is read from what the item says of a round that panicked.
    #[test]
    fn one_among_others_says_a_round_that_panics_as_it_is_published_panicked() {
        let mut background = Background::new();
        let gate = breaking_as_published(&mut background, Some(json!("broke")));
        let other = gated(&mut background);
        let entries = |result: &Value, time: DateTime<Utc>| {
            let mut entries = maxnines_collectors::entries::Entries::undescribed(time);
            entries.read("round.said", &["item"], result);
            entries.done()
        };
        let said = |read: &[Entry]| -> Vec<Reading> {
            read.iter().map(|entry| entry.reading.clone()).collect()
        };

        gate.add_permits(2);
        wait_until(|| unpublished(&background));
        // What's known, and so today's message, is still what the round before
        // found.
        assert_eq!(background.newest(), [Some(json!(1)), None]);
        let read = background.read(entries);
        assert_eq!(
            said(&read),
            [
                Reading::Value(EntryValue::Number(1.into())),
                Reading::Value(EntryValue::Text("broke".to_string())),
            ]
        );
        assert!(read[0].time <= read[1].time);
        assert_eq!(background.read(entries), []);
        assert_eq!(background.newest()[0], Some(json!(1)));

        // A round that breaks after its result was handed over is said alone, and
        // the others' rounds are their own.
        let mut background = Background::new();
        let gate = breaking_as_published(&mut background, Some(json!("broke")));
        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(1)));
        assert_eq!(background.read(entries).len(), 1);
        gate.add_permits(1);
        wait_until(|| unpublished(&background));
        let read = background.read(entries);
        assert_eq!(
            said(&read),
            [Reading::Value(EntryValue::Text("broke".to_string()))]
        );

        // The next round is published as usual, in place of both.
        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(3)));
        let read = background.read(entries);
        assert_eq!(said(&read), [Reading::Value(EntryValue::Number(3.into()))]);
        drop(other);
    }

    #[test]
    fn a_round_that_found_nothing_is_read_as_what_its_collector_says_of_that() {
        let mut background = Background::new();
        background
            .repeat(
                SHORT,
                Some(SHORT),
                std::future::pending::<Value>,
                |found| match found {
                    Ok(found) => found,
                    Err(_) => json!("what was known before"),
                },
            )
            .unwrap();
        wait_until(|| background.newest()[0].is_some());
        let entries = |_: &Value, _: DateTime<Utc>| panic!("it wasn't a reading");
        let missed = |published: Option<&Value>, why: Missed, time: DateTime<Utc>| {
            assert_eq!(published, Some(&json!("what was known before")));
            assert_eq!(why, Missed::OutOfTime);
            maxnines_collectors::entries::failed(&[], &["round.number"], time, "too slow")
        };
        // Every round runs out of time, so there may be another by the next read.
        let read = background.read_or(entries, missed);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].metric, "round.number");
    }

    #[test]
    fn reading_gives_each_fresh_results_entries_at_its_own_time() {
        let mut background = Background::new();
        let gate = gated(&mut background);
        let entries = |result: &Value, time: DateTime<Utc>| {
            let mut entries = maxnines_collectors::entries::Entries::undescribed(time);
            entries.read("round.number", &[], result);
            entries.done()
        };
        assert_eq!(background.read(entries), []);

        let started = maxnines_protocol::time::now();
        gate.add_permits(1);
        wait_until(|| background.newest()[0] == Some(json!(1)));
        let finished = maxnines_protocol::time::now();
        let read = background.read(entries);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].metric, "round.number");
        assert!(started <= read[0].time && read[0].time <= finished);
        assert_eq!(background.read(entries), []);
    }

    #[test]
    fn work_stops_when_dropped() {
        let mut background = Background::new();
        // Goes when the work does, which is when its task has ended.
        let (alive, gone) = std::sync::mpsc::channel::<()>();
        background
            .repeat(
                SHORT,
                None,
                move || {
                    let _ = &alive;
                    async { 1 }
                },
                |found| json!(found.ok()),
            )
            .unwrap();
        wait_until(|| background.newest()[0].is_some());

        drop(background);
        assert_eq!(
            gone.recv_timeout(Duration::from_secs(30)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn stopping_does_not_wait_for_a_round_to_finish() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let (started, dropped) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let mut background = Background::new();
        let (starting, flag) = (started.clone(), dropped.clone());
        background
            .repeat(
                SHORT,
                None,
                move || {
                    let (started, guard) = (starting.clone(), Flag(flag.clone()));
                    async move {
                        started.store(true, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        drop(guard);
                    }
                },
                |_| Value::Null,
            )
            .unwrap();
        wait_until(|| started.load(Ordering::Relaxed));

        drop(background);

        wait_until(|| dropped.load(Ordering::Relaxed));
    }

    #[test]
    fn a_panic_costs_one_round_and_keeps_going() {
        let mut background = Background::new();
        let rounds = Arc::new(AtomicUsize::new(0));
        let published = Arc::new(Mutex::new(Vec::new()));
        let (counted, kept) = (rounds.clone(), published.clone());
        background
            .repeat(
                SHORT,
                None,
                move || {
                    let count = counted.fetch_add(1, Ordering::Relaxed) + 1;
                    async move {
                        assert!(count != 2, "deliberate test panic");
                        count
                    }
                },
                move |found| {
                    kept.lock().unwrap().push(found);
                    Value::Null
                },
            )
            .unwrap();

        wait_until(|| published.lock().unwrap().len() >= 3);
        assert_eq!(
            published.lock().unwrap()[..3],
            [Ok(1), Err(Missed::Panicked), Ok(3)]
        );
    }

    #[test]
    fn a_round_that_runs_out_of_time_is_published_as_that() {
        let mut background = Background::new();
        background
            .repeat(SHORT, Some(SHORT), std::future::pending::<u8>, |found| {
                json!(found == Err(Missed::OutOfTime))
            })
            .unwrap();
        wait_until(|| background.newest()[0] == Some(json!(true)));
    }

    #[test]
    fn a_slow_item_does_not_hold_up_the_others() {
        let mut background = Background::new();
        background
            .repeat(SHORT, None, std::future::pending::<u8>, |_| json!("slow"))
            .unwrap();
        let fast = counting(&mut background, SHORT);

        wait_until(|| fast.load(Ordering::Relaxed) >= 3);
        assert_eq!(background.newest()[0], None);
        let fast = background.newest()[1].clone();
        assert!(fast.as_ref().and_then(Value::as_u64).unwrap() >= 1);
    }

    #[test]
    fn rows_from_every_item_go_together() {
        let mut background = Background::new();
        let every = Duration::from_secs(3600);
        background
            .constant(json!([{ "name": "a" }, { "name": "b" }]), every)
            .unwrap();
        background.constant(json!({ "name": "c" }), every).unwrap();
        background.constant(Value::Null, every).unwrap();
        assert_eq!(
            background.rows(),
            json!([{ "name": "a" }, { "name": "b" }, { "name": "c" }])
        );
    }

    /// On a paused clock, so a busy host can't change what's measured.
    #[tokio::test(start_paused = true)]
    async fn an_item_keeps_to_its_schedule_when_a_round_runs_late() {
        let every = Duration::from_secs(60);
        let started = Instant::now();
        let mut schedule = schedule(every, every);
        schedule.tick().await;
        let first = started.elapsed();
        assert!(first < every, "{first:?}");

        // A round that overruns is followed at once by the next, and the ones after
        // keep to the schedule rather than making up for what was missed.
        tokio::time::sleep(every + every / 2).await;
        let late = started.elapsed();
        schedule.tick().await;
        assert_eq!(started.elapsed(), late);
        schedule.tick().await;
        assert_eq!(started.elapsed(), first + every * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_round_can_come_sooner_than_the_interval() {
        let every = Duration::from_secs(900);
        let first_within = Duration::from_secs(60);
        let started = Instant::now();
        let mut schedule = schedule(first_within, every);
        schedule.tick().await;
        let first = started.elapsed();
        assert!(first < first_within, "{first:?}");
        schedule.tick().await;
        assert_eq!(started.elapsed(), first + every);
    }

    #[test]
    fn the_first_round_waits_for_a_random_part_of_its_interval() {
        let mut background = Background::new();
        let rounds = counting(&mut background, Duration::from_secs(36_000));

        thread::sleep(Duration::from_millis(100));

        assert_eq!(rounds.load(Ordering::Relaxed), 0);
        assert_eq!(background.newest()[0], None);
    }

    #[test]
    fn busy_items_cannot_start_twice_and_free_up_when_dropped() {
        let flag = Arc::new(AtomicBool::new(false));
        let first = Busy::try_start(&flag);
        assert!(first.is_some());
        assert!(Busy::try_start(&flag).is_none());

        drop(first);
        assert!(Busy::try_start(&flag).is_some());
    }

    #[test]
    fn the_blocking_pool_cannot_grow_past_its_limit() {
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let runtime = build_runtime().unwrap();

        runtime.block_on(async {
            let mut tasks = Vec::new();
            for _ in 0..(MAX_BLOCKING_THREADS * 3) {
                let (running, most) = (running.clone(), most.clone());
                tasks.push(tokio::task::spawn_blocking(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(20));
                    running.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        assert!(most.load(Ordering::SeqCst) <= MAX_BLOCKING_THREADS);
    }
}

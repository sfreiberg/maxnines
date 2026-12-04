//! Every collector a config turns on, each reading on its own schedule.
//!
//! A collector is anything that reads: one for the whole host, such as CPU, or one
//! item among others, such as one check. Each is read by a task of its own on the
//! background runtime, so a slow one never holds up the rest. What a reading finds
//! is kept until it's sent, every few seconds, with the time it was read. A reading
//! that fails, runs out of time or panics is an error on every metric the collector
//! reads, under its own series, so it speaks for that collector and no other.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Result;
use futures_util::FutureExt;
use maxnines_collectors::entries::failed_under;
use maxnines_collectors::{Collector, FAILED_UNEXPECTEDLY, Schedule, WARMUP};
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::Discovered;
use tokio::task::AbortHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};
use tracing::{error, warn};

use crate::background::{jitter, runtime};
use crate::collector::Made;

/// What collectors read, until it's sent.
#[derive(Debug, Default)]
pub struct Read {
    pub entries: Vec<Entry>,
    /// What templates' discovery found, which goes in a message of its own.
    pub found: Vec<Discovered>,
}

impl Read {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.found.is_empty()
    }

    pub fn append(&mut self, mut more: Read) {
        self.entries.append(&mut more.entries);
        self.found.append(&mut more.found);
    }
}

/// A collector, shared by the task that reads it and a new config, which can
/// change it in place between readings.
pub type Shared = Arc<tokio::sync::Mutex<Box<dyn Collector>>>;

/// One running collector.
struct Item {
    /// What it was made from, so a new config that says the same keeps it.
    made: Made,
    collector: Shared,
    /// What it has read and not handed over yet.
    said: Arc<Mutex<Read>>,
    /// Whether a reading panicked, which may have left it broken, so a new config
    /// builds it again rather than keeping it.
    broken: Arc<AtomicBool>,
    task: AbortHandle,
}

impl Drop for Item {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Every collector running, which is what the agent reads with. Dropping it stops
/// them all.
#[derive(Default)]
pub struct Running {
    items: Vec<Item>,
    /// The config's interval, for the collectors that read on it.
    interval: Duration,
}

impl Running {
    pub fn new(interval: Duration) -> Self {
        Self {
            items: Vec::new(),
            interval,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Starts reading with `collector`, made from `made`.
    pub fn start(&mut self, made: Made, collector: Box<dyn Collector>) -> Result<()> {
        let collector = Arc::new(tokio::sync::Mutex::new(collector));
        self.carry_on(made, collector, Arc::new(Mutex::new(Read::default())))
    }

    /// Reads with a collector that was running already, on this one's schedule,
    /// with whatever it had read and not handed over yet.
    fn carry_on(&mut self, made: Made, collector: Shared, said: Arc<Mutex<Read>>) -> Result<()> {
        let broken = Arc::new(AtomicBool::new(false));
        let task = runtime()?.spawn(reading(
            collector.clone(),
            said.clone(),
            broken.clone(),
            self.interval,
        ));
        self.items.push(Item {
            made,
            collector,
            said,
            broken,
            task: task.abort_handle(),
        });
        Ok(())
    }

    /// What each collector running was made from, but for those that panicked.
    pub fn keeping(&self) -> Vec<Made> {
        let mut keeping: Vec<Made> = Vec::new();
        for item in &self.items {
            if !item.broken.load(Ordering::Relaxed) && !keeping.contains(&item.made) {
                keeping.push(item.made.clone());
            }
        }
        // One that panicked is built again with everything made the same as it.
        keeping.retain(|made| {
            !self
                .items
                .iter()
                .any(|item| item.made == *made && item.broken.load(Ordering::Relaxed))
        });
        keeping
    }

    /// Takes the collectors made from `made` away from this, to run in another.
    /// None if none is running.
    pub fn take(&mut self, made: &Made) -> Option<Vec<(Shared, Arc<Mutex<Read>>)>> {
        let mut taken = Vec::new();
        let mut at = 0;
        while at < self.items.len() {
            if self.items[at].made == *made {
                let item = self.items.remove(at);
                item.task.abort();
                taken.push((item.collector.clone(), item.said.clone()));
            } else {
                at += 1;
            }
        }
        (!taken.is_empty()).then_some(taken)
    }

    /// Runs collectors taken from another, made from `made`, on this one's
    /// schedule.
    pub fn keep(&mut self, made: Made, taken: Vec<(Shared, Arc<Mutex<Read>>)>) -> Result<()> {
        for (collector, said) in taken {
            self.carry_on(made.clone(), collector, said)?;
        }
        Ok(())
    }

    /// The collectors made from `made`, to change in place.
    pub fn shared(&self, made: &Made) -> Vec<Shared> {
        self.items
            .iter()
            .filter(|item| item.made == *made)
            .map(|item| item.collector.clone())
            .collect()
    }

    /// Everything read since this was last asked, in the order the collectors
    /// were started. Each reading is handed over once.
    pub fn read(&self) -> Read {
        let mut read = Read::default();
        for item in &self.items {
            let mut said = item.said.lock().unwrap_or_else(PoisonError::into_inner);
            read.append(std::mem::take(&mut *said));
        }
        read
    }
}

/// When each reading of a collector on `schedule` falls due, the config's
/// interval being `interval`: every so often, the first at a random point after
/// [`WARMUP`], so agents a config reaches at once don't all read together.
fn when(schedule: Schedule, interval: Duration) -> (Duration, Duration, Duration) {
    let every = schedule.every.unwrap_or(interval);
    let first = WARMUP + jitter(schedule.first_within.unwrap_or(every));
    let limit = schedule.limit.unwrap_or(every);
    (first, every, limit)
}

/// Reads with a collector on its schedule until stopped, keeping what each
/// reading finds.
async fn reading(
    collector: Shared,
    said: Arc<Mutex<Read>>,
    broken: Arc<AtomicBool>,
    interval: Duration,
) {
    let schedule = collector.lock().await.schedule();
    let (first, every, limit) = when(schedule, interval);
    let mut ticks = interval_at(Instant::now() + first, every);
    // A reading that ran late is followed at once by the next, and the ones after
    // keep to the schedule.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let mut collector = collector.lock().await;
        let read = read_once(collector.as_mut(), limit, &broken).await;
        said.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .append(read);
    }
}

/// One reading, or why there's none, as the error of everything the collector
/// reads.
async fn read_once(collector: &mut dyn Collector, limit: Duration, broken: &AtomicBool) -> Read {
    let time = maxnines_protocol::time::now();
    // Inside a future of its own, so a panic in starting the reading is caught too.
    let reading = AssertUnwindSafe(async { collector.read(time).await }).catch_unwind();
    let why = match timeout(limit, reading).await {
        Ok(Ok(Ok(entries))) => {
            let found = std::panic::catch_unwind(AssertUnwindSafe(|| collector.found()));
            return Read {
                entries,
                found: found.unwrap_or_default(),
            };
        }
        Ok(Ok(Err(failed))) => {
            let why = format!("{failed:#}");
            warn!(collector = collector.name(), error = why, "reading failed");
            why
        }
        Ok(Err(_)) => panicked(collector, broken),
        Err(_) => format!("it didn't finish within {} seconds", limit.as_secs()),
    };
    // Asked of one that may have just panicked, so asking can panic too, and then
    // it says nothing.
    let entries = std::panic::catch_unwind(AssertUnwindSafe(|| {
        failed_under(
            collector.descriptions(),
            &collector.metrics(),
            &collector.series(),
            time,
            &why,
        )
    }));
    Read {
        entries: entries.unwrap_or_default(),
        found: Vec::new(),
    }
}

/// Notes that a reading panicked, which Rust's panic hook has already written to
/// stderr, and says so as the reading's error.
fn panicked(collector: &dyn Collector, broken: &AtomicBool) -> String {
    let name = std::panic::catch_unwind(AssertUnwindSafe(|| collector.name())).unwrap_or("?");
    error!(collector = name, "a reading panicked");
    broken.store(true, Ordering::Relaxed);
    FAILED_UNEXPECTEDLY.to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use chrono::{DateTime, Utc};
    use maxnines_collectors::Reading as Reading_;
    use maxnines_protocol::entries::{EntryValue, Reading};

    use super::*;

    const SOON: Duration = Duration::from_millis(5);

    /// What a fake collector read of one of its metrics, at `time`.
    fn entry(metric: &str, series: &[&str], value: u64, time: DateTime<Utc>) -> Entry {
        Entry {
            metric: metric.to_string(),
            series: series.iter().map(ToString::to_string).collect(),
            time,
            reading: Reading::Value(EntryValue::Number(value.into())),
            unit: None,
        }
    }

    /// A fake collector: what it does when read, every few milliseconds.
    struct Fake {
        name: &'static str,
        series: Vec<String>,
        limit: Option<Duration>,
        reads: Arc<AtomicU64>,
        then: fn(u64, DateTime<Utc>) -> Result<Vec<Entry>>,
        found: Vec<Discovered>,
    }

    impl Fake {
        fn new(name: &'static str, then: fn(u64, DateTime<Utc>) -> Result<Vec<Entry>>) -> Self {
            Self {
                name,
                series: Vec::new(),
                limit: None,
                reads: Arc::default(),
                then,
                found: Vec::new(),
            }
        }
    }

    impl Collector for Fake {
        fn name(&self) -> &'static str {
            self.name
        }

        fn metrics(&self) -> Vec<String> {
            vec![format!("{}.one", self.name), format!("{}.two", self.name)]
        }

        fn series(&self) -> Vec<String> {
            self.series.clone()
        }

        fn schedule(&self) -> Schedule {
            let schedule = Schedule::every(SOON).first_within(SOON);
            match self.limit {
                Some(limit) => schedule.limit(limit),
                None => schedule.limit(Duration::from_secs(30)),
            }
        }

        fn read(&mut self, time: DateTime<Utc>) -> Reading_<'_> {
            let count = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
            let then = self.then;
            Box::pin(async move {
                if count == u64::MAX {
                    std::future::pending::<()>().await;
                }
                then(count, time)
            })
        }

        fn found(&mut self) -> Vec<Discovered> {
            std::mem::take(&mut self.found)
        }
    }

    fn counting(count: u64, time: DateTime<Utc>) -> Result<Vec<Entry>> {
        Ok(vec![entry("fake.reads", &[], count, time)])
    }

    /// Reads until something is said, and returns it.
    fn next(running: &Running) -> Read {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let read = running.read();
            if !read.is_empty() {
                return read;
            }
            assert!(std::time::Instant::now() < deadline, "nothing was read");
            std::thread::sleep(SOON);
        }
    }

    fn running_with(collectors: Vec<Box<dyn Collector>>) -> Running {
        let mut running = Running::new(Duration::from_secs(3600));
        for collector in collectors {
            running.start(Made::OwnUsage, collector).unwrap();
        }
        running
    }

    #[test]
    fn each_reading_is_handed_over_once_as_read_then() {
        let before = maxnines_protocol::time::now();
        let running = running_with(vec![Box::new(Fake::new("fake", counting))]);
        let read = next(&running);
        assert_eq!(read.entries[0].metric, "fake.reads");
        assert!(read.entries[0].time >= before);
        // Each reading goes once: what comes next is a later one.
        let later = next(&running);
        assert!(later.entries[0].time >= read.entries.last().unwrap().time);
        assert!(
            !later
                .entries
                .iter()
                .any(|entry| read.entries.contains(entry))
        );
    }

    /// Under its own series, so one item's failure speaks for it alone.
    #[test]
    fn a_reading_that_fails_is_the_error_of_everything_it_reads() {
        let mut failing = Fake::new("failing", |_, _| anyhow::bail!("it can't be read"));
        failing.series = vec!["web".to_string()];
        let running = running_with(vec![Box::new(failing)]);
        let read = next(&running);
        let said: Vec<(&str, &[String], &Reading)> = read.entries[..2]
            .iter()
            .map(|entry| {
                (
                    entry.metric.as_str(),
                    entry.series.as_slice(),
                    &entry.reading,
                )
            })
            .collect();
        let web = ["web".to_string()];
        let why = Reading::Error("it can't be read".to_string());
        assert_eq!(
            said,
            [
                ("failing.one", &web[..], &why),
                ("failing.two", &web[..], &why)
            ]
        );
    }

    /// And it's built again by the next config rather than kept.
    #[test]
    fn a_reading_that_panics_is_an_error_and_the_others_carry_on() {
        let panicking = Fake::new("panicking", |_, _| panic!("deliberate test panic"));
        let working = Fake::new("working", counting);
        let running = running_with(vec![Box::new(panicking), Box::new(working)]);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut read = Read::default();
        while !(read
            .entries
            .iter()
            .any(|entry| entry.metric == "panicking.one")
            && read
                .entries
                .iter()
                .any(|entry| entry.metric == "fake.reads"))
        {
            assert!(std::time::Instant::now() < deadline, "{read:?}");
            read.append(running.read());
            std::thread::sleep(SOON);
        }
        let panicked = read
            .entries
            .iter()
            .find(|entry| entry.metric == "panicking.one")
            .unwrap();
        assert_eq!(
            panicked.reading,
            Reading::Error(FAILED_UNEXPECTEDLY.to_string())
        );
        assert!(running.keeping().is_empty());
    }

    /// One that's stuck is given up on at its limit, which is its error, and holds
    /// up nothing else meanwhile.
    #[test]
    fn a_reading_that_takes_too_long_is_given_up_on() {
        let mut stuck = Fake::new("stuck", counting);
        stuck.reads = Arc::new(AtomicU64::new(u64::MAX - 1));
        stuck.limit = Some(SOON);
        let running = running_with(vec![Box::new(stuck), Box::new(Fake::new("fake", counting))]);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut read = Read::default();
        while !(read.entries.iter().any(|entry| entry.metric == "stuck.one")
            && read
                .entries
                .iter()
                .any(|entry| entry.metric == "fake.reads"))
        {
            assert!(std::time::Instant::now() < deadline, "{read:?}");
            read.append(running.read());
            std::thread::sleep(SOON);
        }
        let stuck = read
            .entries
            .iter()
            .find(|entry| entry.metric == "stuck.one");
        let why = Reading::Error("it didn't finish within 0 seconds".to_string());
        assert_eq!(stuck.map(|entry| &entry.reading), Some(&why));
    }

    #[test]
    fn what_discovery_found_goes_with_the_reading() {
        let mut fake = Fake::new("fake", counting);
        fake.found = vec![Discovered {
            template: "pg".to_string(),
            database: None,
            values: serde_json::Map::new(),
        }];
        let running = running_with(vec![Box::new(fake)]);
        let read = next(&running);
        assert_eq!(read.found.len(), 1);
    }

    /// Taken to run under a new config, it carries on with what it holds.
    #[test]
    fn a_kept_collector_carries_on_where_it_was() {
        let fake = Fake::new("fake", counting);
        let reads = fake.reads.clone();
        let mut old = running_with(vec![Box::new(fake)]);
        next(&old);
        let taken = old.take(&Made::OwnUsage).unwrap();
        let before = reads.load(Ordering::Relaxed);
        let mut new = Running::new(Duration::from_secs(3600));
        new.keep(Made::OwnUsage, taken).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while reads.load(Ordering::Relaxed) <= before {
            assert!(std::time::Instant::now() < deadline, "it never read again");
            std::thread::sleep(SOON);
        }
        assert!(old.take(&Made::OwnUsage).is_none());
    }

    #[test]
    fn nothing_is_handed_over_before_anything_is_read() {
        let running = running_with(vec![Box::new(Fake::new("fake", |_, _| Ok(Vec::new())))]);
        std::thread::sleep(Duration::from_millis(50));
        assert!(running.read().is_empty());
    }
}

/// What the tests of collectors share.
#[cfg(test)]
pub mod testing {
    use maxnines_protocol::entries::Entry;

    /// One item's reading speaks only for its own series, where an entry with no
    /// series would speak for every other item's too.
    pub fn each_is_for_a_series(entries: &[Entry]) {
        for entry in entries {
            assert!(!entry.series.is_empty(), "{}", entry.metric);
        }
    }
}

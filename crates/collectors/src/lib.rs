//! Reading what a host is doing, for anything that runs on one.

pub mod counters;
pub mod descriptions;
pub mod disk_activity;
pub mod entries;
pub mod failed_services;
mod file_systems;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub use file_systems::is_disk_at;
#[cfg(target_os = "macos")]
pub mod gpu;
pub mod host;
pub mod host_templates;
pub mod interface_drops;
pub mod system;
pub mod tcp;
pub mod time_sync;
#[cfg(windows)]
mod windows_text;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::Discovered;

/// How long to wait after building collectors before the first reading.
/// CPU usage is measured between two refreshes, so it needs this gap.
pub const WARMUP: Duration = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL;

/// What's said of a reading that panicked, as the error of whatever it reads.
pub const FAILED_UNEXPECTEDLY: &str =
    "it failed unexpectedly, which the agent's log says more about";

/// One reading, as it's made: the entries it read, each with its own time.
pub type Reading<'a> = Pin<Box<dyn Future<Output = Result<Vec<Entry>>> + Send + 'a>>;

/// When a collector reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// How often. None for the config's interval.
    pub every: Option<Duration>,
    /// The first reading comes at a random point in this long. None for one
    /// interval.
    pub first_within: Option<Duration>,
    /// How long a reading may take before it's given up on, which is an error on
    /// everything it reads. None for one interval.
    pub limit: Option<Duration>,
}

impl Schedule {
    /// On the config's interval, which is how most collectors read.
    pub const INTERVAL: Self = Self {
        every: None,
        first_within: None,
        limit: None,
    };

    /// Every `every`, whatever the config's interval, for what's slow to change or
    /// costly to read.
    pub const fn every(every: Duration) -> Self {
        Self {
            every: Some(every),
            ..Self::INTERVAL
        }
    }

    /// The first reading at a random point in `first_within` rather than in the
    /// first interval, for what's read so seldom that a new agent would otherwise
    /// have nothing to show for too long.
    pub const fn first_within(self, first_within: Duration) -> Self {
        Self {
            first_within: Some(first_within),
            ..self
        }
    }

    /// Given up on after `limit`.
    pub const fn limit(self, limit: Duration) -> Self {
        Self {
            limit: Some(limit),
            ..self
        }
    }
}

/// When the collectors that read on a schedule of their own read, as what's slow to
/// change or costly to read, here so that what simulates an agent reads as one does.
/// How long each reading gets is the agent's own to say.
pub mod schedules {
    use std::time::Duration;

    use super::Schedule;

    /// SMART changes slowly, so drives are asked every 15 minutes, the first time
    /// within a minute so a new agent shows its drives soon.
    pub const SMART: Schedule =
        Schedule::every(Duration::from_secs(15 * 60)).first_within(Duration::from_secs(60));

    /// Updates arrive a few times a day at most, and asking is slow, so it's done
    /// hourly, the first time within 2 minutes so a new agent shows its updates soon.
    pub const UPDATES: Schedule =
        Schedule::every(Duration::from_secs(60 * 60)).first_within(Duration::from_secs(2 * 60));

    /// An array going wrong is worth knowing about within a minute or two, and the
    /// first look comes within 15 seconds so a new agent shows its arrays soon.
    pub const RAID: Schedule =
        Schedule::every(Duration::from_secs(60)).first_within(Duration::from_secs(15));

    /// On Windows, where starting PowerShell takes a second of CPU, too much to do
    /// every minute.
    pub const RAID_ON_WINDOWS: Schedule =
        Schedule::every(Duration::from_secs(5 * 60)).first_within(Duration::from_secs(15));
}

/// Anything that reads: a collector of the whole host, such as CPU, or one item a
/// collector watches, such as one check. Each is read on its own schedule, apart
/// from the rest, so a slow one never holds up the others. Implementations keep
/// state between readings because CPU usage, and the other rates they measure,
/// are measured against the reading before.
pub trait Collector: Send {
    /// The collector it is, or belongs to, such as `checks` for one check.
    fn name(&self) -> &'static str;

    /// What it says of each metric it can read, on any system: its collector's own
    /// table, kept beside what it reads them from. None for templates, whose
    /// metrics their templates describe.
    fn descriptions(&self) -> &'static [Description] {
        &[]
    }

    /// The metrics it reads here. Each has the error when reading failed, and what
    /// [`Collector::read`] says of it otherwise. Every one it describes and sends,
    /// unless it says otherwise: a collector that reads less on this system than on
    /// others names only those, and templates' are named by the config, so they
    /// aren't known until it's built. One the server works out when it's read is
    /// never sent, so it's never read here either.
    fn metrics(&self) -> Vec<String> {
        self.descriptions()
            .iter()
            .filter(|description| description.is_sent())
            .map(|description| description.name.to_string())
            .collect()
    }

    /// The series everything it reads is under: none for what reads the whole
    /// host, and the item's own for one item among others, such as `["web"]` for
    /// the check named web. A reading that fails is an error under it, so it
    /// speaks for this item and no other.
    fn series(&self) -> Vec<String> {
        Vec::new()
    }

    /// When it reads.
    fn schedule(&self) -> Schedule {
        Schedule::INTERVAL
    }

    /// One reading, at `time`: an entry for each metric and series it read, and
    /// one saying so for each it looked for and found nothing for. What only
    /// blocks goes to the blocking pool, with [`Blocking`], as every collector is
    /// read on one thread.
    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_>;

    /// What templates' discovery found in the last reading, and none twice. It
    /// isn't entries, as the server keeps it with the host to work out what's read
    /// next, so it's handed over on its own, with that reading. Only templates
    /// discover.
    fn found(&mut self) -> Vec<Discovered> {
        Vec::new()
    }

    /// It, as what it is, for a collector a new config changes in place rather than
    /// building again.
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
}

/// What a collector reads with calls that block, such as the system's own or a
/// program it runs, kept so each reading can run them on the blocking pool. A
/// reading that's still stuck, on a hung drive say, keeps it, and the next one
/// says so rather than waiting behind it.
pub struct Blocking<S>(Arc<Mutex<S>>);

impl<S: Send + 'static> Blocking<S> {
    pub fn new(state: S) -> Self {
        Self(Arc::new(Mutex::new(state)))
    }

    /// Runs `work` on the blocking pool, with the state.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut S) -> T + Send + 'static,
    ) -> Result<T> {
        let state = self.0.clone();
        let ran = tokio::task::spawn_blocking(move || {
            let mut state = match state.try_lock() {
                Ok(state) => state,
                // One that panicked left it as far as it got, which the next
                // reading measures from as it would from any.
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    return Err(anyhow!("the reading before it hasn't finished yet"));
                }
            };
            Ok(work(&mut state))
        });
        ran.await.map_err(|_| anyhow!(FAILED_UNEXPECTEDLY))?
    }
}

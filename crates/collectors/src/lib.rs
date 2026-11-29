//! Reading what a host is doing, for anything that runs on one.

pub mod counters;
pub mod descriptions;
pub mod disk_activity;
pub mod entries;
pub mod failed_services;
mod file_systems;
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

use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::Discovered;

/// How long to wait after building collectors before the first sample.
/// CPU usage is measured between two refreshes, so it needs this gap.
pub const WARMUP: Duration = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL;

/// A source of metrics. Implementations keep state between calls because CPU
/// usage, and the other rates they measure, are measured against the reading
/// before.
pub trait Collector {
    fn name(&self) -> &'static str;

    /// What it says of each metric it can read, on any system: its own table, kept
    /// beside what it reads them from. None for templates, whose metrics their
    /// templates describe.
    fn descriptions(&self) -> &'static [Description] {
        &[]
    }

    /// The metrics it reads here. Each has the error when reading failed, and what
    /// [`Collector::read`] says of it otherwise. Every one it describes, unless it
    /// says otherwise: a collector that reads less on this system than on others
    /// names only those, and templates' are named by the config, so they aren't
    /// known until it's built.
    fn metrics(&self) -> Vec<String> {
        self.descriptions()
            .iter()
            .map(|description| description.name.to_string())
            .collect()
    }

    /// What it has read since it was last asked, each entry with the time it was
    /// read, and none twice. A collector that reads when asked reads now, at
    /// `time`. One that reads on its own schedule hands over what it has finished
    /// since, with the time each was finished, and nothing when that's nothing. A
    /// metric a reading looked for and found nothing for has an entry saying so.
    fn read(&mut self, time: DateTime<Utc>) -> Result<Vec<Entry>>;

    /// What templates' discovery found for what the last [`Collector::read`]
    /// handed over, and none twice. It isn't entries, as the server keeps it with
    /// the host to work out what's read next, so it's handed over on its own,
    /// right after what was read, to go with it. Only templates discover.
    fn found(&mut self) -> Vec<Discovered> {
        Vec::new()
    }

    /// Whether it reads on a schedule of its own, so [`Collector::read`] only
    /// hands over what it has finished, and costs nothing when that's nothing. The
    /// agent asks one of these every time it sends, and the rest, which read when
    /// they're asked, only when the interval is due.
    fn reads_on_its_own(&self) -> bool {
        false
    }

    /// It, as what it is, for a collector a new config changes in place rather than
    /// building again.
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
}

//! A host's RAID arrays and ZFS pools, as its raid collector last read them.

use anyhow::Result;
use maxnines_collectors::descriptions::RAID;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;

use super::{Reader, Said};

/// One md array, ZFS pool, Storage Spaces virtual disk or AppleRAID set, from the
/// raid collector's newest reading.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Array {
    /// Its own name, which its series are called.
    pub name: String,
    /// `md`, `zfs`, `storage_spaces` or `appleraid`.
    pub kind: Option<String>,
    /// How it's laid out, in its system's words, such as `raid1` or `raidz2`.
    pub level: Option<String>,
    /// Its system's own word for how it is, such as `clean` or `DEGRADED`.
    pub state: Option<String>,
    /// Running without all its redundancy.
    pub degraded: bool,
    /// Unable to serve what's on it.
    pub failed: bool,
    /// Rebuilding its redundancy, and how far it has got, if its system says.
    pub rebuilding: bool,
    pub rebuild_percent: Option<f64>,
    /// How far a scrub has got, while one runs.
    pub scrub_percent: Option<f64>,
    /// How fast the rebuild or scrub goes.
    pub speed_bytes_per_sec: Option<f64>,
    /// The devices it's made of, leaving out spares and caches, and how many of
    /// them are working.
    pub devices: Option<u64>,
    pub working_devices: Option<u64>,
    /// Those that aren't, with what's wrong with each.
    pub not_working: Option<String>,
    /// What its system says is wrong with it.
    pub note: Option<String>,
    /// The rest is only for ZFS pools.
    pub size_bytes: Option<u64>,
    pub used_percent: Option<f64>,
    pub fragmentation_percent: Option<f64>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
    pub checksum_errors: Option<u64>,
    /// Files or metadata ZFS couldn't repair.
    pub data_errors: Option<u64>,
    /// How long since the last scrub finished, while the last scan was a scrub.
    pub scrub_age_secs: Option<u64>,
    pub scrub_repaired_bytes: Option<u64>,
    /// What the last scrub found and couldn't repair.
    pub scrub_errors: Option<u64>,
}

/// Each array and pool the raid collector last read, and what it couldn't read.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Arrays {
    pub arrays: Vec<Array>,
    /// Why some couldn't be read, with what to do about it, such as letting the
    /// agent run zpool.
    pub problems: Vec<String>,
}

impl Arrays {
    /// From what was last read of each array's metrics. An array is a series of
    /// them, and only a ZFS pool has any of ZFS's own. Whatever is going wrong
    /// reading any of them is a problem, whether it's why part of a pool is
    /// missing or why nothing could be asked, which is said of no array.
    fn said(said: &Said) -> Self {
        let array = |name: &str| {
            let series = [name];
            let text = |metric| said.text(metric, &series);
            let flag = |metric| said.flag(metric, &series) == Some(true);
            let number = |metric| said.number(metric, &series);
            let count = |metric| said.count(metric, &series);
            Array {
                name: name.to_string(),
                kind: text("raid.kind"),
                level: text("raid.level"),
                state: text("raid.state"),
                degraded: flag("raid.degraded"),
                failed: flag("raid.failed"),
                rebuilding: flag("raid.rebuilding"),
                rebuild_percent: number("raid.rebuild_progress"),
                scrub_percent: number("raid.scrub_progress"),
                speed_bytes_per_sec: number("raid.speed"),
                devices: count("raid.devices"),
                working_devices: count("raid.working_devices"),
                not_working: text("raid.not_working"),
                note: text("raid.note"),
                size_bytes: count("zfs.size"),
                used_percent: number("zfs.used"),
                fragmentation_percent: number("zfs.fragmentation"),
                read_errors: count("zfs.read_errors"),
                write_errors: count("zfs.write_errors"),
                checksum_errors: count("zfs.checksum_errors"),
                data_errors: count("zfs.data_errors"),
                scrub_age_secs: count("zfs.scrub_age"),
                scrub_repaired_bytes: count("zfs.scrub_repaired"),
                scrub_errors: count("zfs.scrub_errors"),
            }
        };
        Self {
            arrays: said.items().into_iter().map(array).collect(),
            problems: said.errors(),
        }
    }

    pub async fn load(reader: &Reader<'_>) -> Result<Self> {
        let said = reader.said(&RAID_METRICS).await?;
        Ok(said.as_ref().map(Self::said).unwrap_or_default())
    }
}

/// Every metric an array has, and then a pool's own.
const RAID_METRICS: [&str; 23] = names_of(&RAID);

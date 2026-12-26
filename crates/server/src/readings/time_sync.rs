//! Whether a host's clock is kept in sync, as its time_sync collector last read.

use anyhow::Result;
use maxnines_collectors::time_sync::TIME_SYNC_DESCRIPTIONS;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;

use super::{Reader, Said};

/// Whether a host's time service keeps its clock in sync, from the time_sync
/// collector's newest reading.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimeSync {
    /// Whether a time service has the clock in sync, if it could be told.
    pub synced: Option<bool>,
    /// The most the clock could be out, by the kernel's reckoning, on Linux, FreeBSD
    /// and macOS.
    pub max_error_secs: Option<f64>,
    /// How far the clock is from its time source, on Windows, while it has one.
    pub offset_secs: Option<f64>,
    /// How many time sources the Windows Time service is using.
    pub sources: Option<u64>,
    /// Why it couldn't be read, or why whether it's synced isn't known.
    pub problem: Option<String>,
}

impl TimeSync {
    /// From what was last read of each of the clock's metrics, of which a system
    /// reads only its own. The problem is what the time service's state says, or
    /// why they couldn't be read, which is what's going wrong reading them.
    fn said(said: &Said) -> Self {
        Self {
            synced: said.flag("time_sync.synced", &[]),
            max_error_secs: said.number("time_sync.max_error", &[]),
            offset_secs: said.number("time_sync.offset", &[]),
            sources: said.count("time_sync.sources", &[]),
            problem: said
                .text("time_sync.problem", &[])
                .or_else(|| said.error(&[])),
        }
    }

    pub async fn load(reader: &Reader<'_>) -> Result<Option<Self>> {
        let said = reader.said(&TIME_SYNC_METRICS).await?;
        Ok(said.as_ref().map(Self::said))
    }
}

const TIME_SYNC_METRICS: [&str; 5] = names_of(&TIME_SYNC_DESCRIPTIONS);

//! Whether a host's clock is kept in sync, as its time_sync collector last read.

use anyhow::Result;
use maxnines_collectors::time_sync::TIME_SYNC_DESCRIPTIONS;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;
use serde_json::Value;

use super::{Reader, Said, text};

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
    pub fn of(output: &Value) -> Option<Self> {
        if !output.is_object() {
            return None;
        }
        // The numbers are all from the newest reading, which always has one.
        let number = |name: &str| output[name].as_f64().filter(|value| value.is_finite());
        Some(Self {
            synced: number("synced").map(|synced| synced >= 1.0),
            max_error_secs: number("max_error_secs"),
            offset_secs: number("offset_secs"),
            sources: number("sources").map(|sources| sources as u64),
            problem: text(output, "problem"),
        })
    }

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
        if let Some(said) = reader.said(&TIME_SYNC_METRICS).await? {
            return Ok(Some(Self::said(&said)));
        }
        // Until every host says entries, one that hasn't is read from its
        // collectors' output.
        let output = reader.output("time_sync").await?;
        Ok(output.as_ref().and_then(Self::of))
    }
}

const TIME_SYNC_METRICS: [&str; 5] = names_of(&TIME_SYNC_DESCRIPTIONS);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn time_sync_says_what_the_kernel_or_windows_said() {
        let kernel = TimeSync::of(&json!({ "synced": 1, "max_error_secs": 0.25, "problem": "" }));
        assert_eq!(
            kernel,
            Some(TimeSync {
                synced: Some(true),
                max_error_secs: Some(0.25),
                offset_secs: None,
                sources: None,
                problem: None,
            })
        );
        let windows = TimeSync::of(&json!({
            "synced": 1, "sources": 1, "offset_secs": 0.000134, "problem": ""
        }))
        .unwrap();
        assert_eq!(
            (windows.synced, windows.sources, windows.offset_secs),
            (Some(true), Some(1), Some(0.000134))
        );
        assert_eq!(TimeSync::of(&Value::Null), None);
    }
}

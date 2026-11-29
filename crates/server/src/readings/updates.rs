//! Whether a host is up to date, as its updates collector last found.

use anyhow::Result;
use maxnines_collectors::descriptions::UPDATES;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;
use serde_json::Value;

use super::{Reader, Said, text};

/// Whether a host is up to date, from the updates collector's newest reading.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Updates {
    /// What was asked, such as apt.
    pub manager: Option<String>,
    /// How many updates are waiting.
    pub pending: Option<u64>,
    /// How many of them are for security, if the system says.
    pub security: Option<u64>,
    /// How many installed packages have known vulnerabilities, if the system says.
    pub vulnerable: Option<u64>,
    pub reboot_required: Option<bool>,
    /// How long since the package lists were refreshed.
    pub lists_age_secs: Option<u64>,
    /// Why nothing could be asked, with what to do about it. The numbers are all
    /// empty then.
    pub problem: Option<String>,
    /// What went wrong with part of it.
    pub note: Option<String>,
}

impl Updates {
    pub fn of(output: &Value) -> Option<Self> {
        if !output.is_object() {
            return None;
        }
        // The numbers are all from the newest reading, which always has one.
        let count = |name: &str| output[name].as_f64().map(|count| count as u64);
        Some(Self {
            manager: text(output, "manager"),
            pending: count("pending"),
            security: count("security"),
            vulnerable: count("vulnerable"),
            reboot_required: output["reboot_required"]
                .as_f64()
                .map(|reboot| reboot >= 1.0),
            lists_age_secs: count("lists_age_secs"),
            problem: text(output, "problem"),
            note: text(output, "note"),
        })
    }

    /// From what was last read of each of its metrics. Every package manager
    /// says how many updates are waiting, so why that couldn't be counted is why
    /// nothing could be asked. A number that couldn't be counted alone has none.
    fn said(said: &Said) -> Self {
        let count = |metric| said.count(metric, &[]);
        Self {
            manager: said.text("updates.manager", &[]),
            pending: count("updates.pending"),
            security: count("updates.security"),
            vulnerable: count("updates.vulnerable"),
            reboot_required: said.flag("updates.reboot_required", &[]),
            lists_age_secs: count("updates.lists_age"),
            problem: said.error_of("updates.pending", &[]),
            note: said.text("updates.note", &[]),
        }
    }

    pub async fn load(reader: &Reader<'_>) -> Result<Option<Self>> {
        if let Some(said) = reader.said(&UPDATES_METRICS).await? {
            return Ok(Some(Self::said(&said)));
        }
        // Until every host says entries, one that hasn't is read from its
        // collectors' output.
        let output = reader.output("updates").await?;
        Ok(output.as_ref().and_then(Self::of))
    }
}

const UPDATES_METRICS: [&str; 7] = names_of(&UPDATES);

//! A host's drives, as its smart collector last read them.

use anyhow::Result;
use maxnines_collectors::descriptions::SMART;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;
use serde_json::Value;

use super::{Reader, Said, text};

/// One drive, from the smart collector's newest reading.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Drive {
    /// Its model and serial number, which its series are called. Nothing for one
    /// smartctl couldn't read, which only has its device.
    pub name: Option<String>,
    pub device: String,
    /// Whether it passes its own assessment, if it says.
    pub healthy: Option<bool>,
    pub temperature_celsius: Option<f64>,
    /// Whether it was asleep, so wasn't asked, and this is what it last said.
    pub asleep: bool,
    /// What the agent noticed about it, such as a USB bridge it doesn't know.
    pub note: Option<String>,
}

/// Each drive the smart collector last read, and why it couldn't read any.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Drives {
    pub drives: Vec<Drive>,
    /// Why it couldn't read them, with what to do about it, such as installing
    /// smartctl.
    pub problem: Option<String>,
}

impl Drives {
    pub fn of(output: Option<&Value>) -> Self {
        let mut drives = Self::default();
        for item in output.and_then(Value::as_array).into_iter().flatten() {
            if let Some(said) = item["problem"].as_str() {
                drives.problem = Some(said.to_string());
                continue;
            }
            // A drive smartctl couldn't read is named by its device alone.
            let named = item["model"].is_string() || item["serial"].is_string();
            drives.drives.push(Drive {
                name: item["name"].as_str().filter(|_| named).map(str::to_string),
                device: item["device"].as_str().unwrap_or_default().to_string(),
                healthy: item["healthy"].as_f64().map(|healthy| healthy >= 1.0),
                temperature_celsius: item["temperature_celsius"].as_f64(),
                asleep: item["asleep"].as_f64().is_some_and(|asleep| asleep >= 1.0),
                note: text(item, "note"),
            });
        }
        drives
    }

    /// From what was last read of each drive's metrics. A drive is a series of
    /// them, and one that couldn't be read still says its device and whether it
    /// was asleep. Why it couldn't is its note, and what's going wrong for its
    /// series, and why none could be is what's going wrong for them all.
    fn said(said: &Said) -> Self {
        let drive = |name: &str| {
            let series = [name];
            let text = |metric| said.text(metric, &series);
            // One that couldn't be read is named by its device alone.
            let named = text("smart.model").is_some() || text("smart.serial").is_some();
            Drive {
                name: named.then(|| name.to_string()),
                device: text("smart.device").unwrap_or_default(),
                healthy: said.flag("smart.healthy", &series),
                temperature_celsius: said.number("smart.temperature", &series),
                asleep: said.flag("smart.asleep", &series) == Some(true),
                note: text("smart.note").or_else(|| said.error(&series)),
            }
        };
        let mut drives: Vec<Drive> = said.items().into_iter().map(drive).collect();
        // In order of device, as an agent lists them.
        drives.sort_by(|a, b| a.device.cmp(&b.device));
        Self {
            drives,
            problem: said.error(&[]),
        }
    }

    pub async fn load(reader: &Reader<'_>) -> Result<Self> {
        if let Some(said) = reader.said(&SMART_METRICS).await? {
            return Ok(Self::said(&said));
        }
        // Until every host says entries, one that hasn't is read from its
        // collectors' output.
        let output = reader.output("smart").await?;
        Ok(Self::of(output.as_ref()))
    }
}

/// Every metric a drive has, as what's going wrong reading any of them says why
/// a drive couldn't be read.
const SMART_METRICS: [&str; 20] = names_of(&SMART);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_drive_smartctl_could_not_read_goes_by_its_device() {
        let output = json!([
            { "name": "/dev/sdc", "device": "/dev/sdc", "asleep": 1, "note": "" },
            { "name": "WDC WD40EFRX WD-1", "device": "/dev/sda", "model": "WDC WD40EFRX",
              "healthy": 1, "temperature_celsius": 38.0, "asleep": 0, "note": "" },
        ]);
        let drives = Drives::of(Some(&output));
        assert_eq!(drives.problem, None);
        assert_eq!(drives.drives[0].name, None);
        assert!(drives.drives[0].asleep);
        assert_eq!(drives.drives[1].name.as_deref(), Some("WDC WD40EFRX WD-1"));
        assert_eq!(drives.drives[1].healthy, Some(true));
        assert_eq!(drives.drives[1].temperature_celsius, Some(38.0));
    }
}

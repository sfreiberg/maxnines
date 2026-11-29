//! Each drive's SMART health: whether its own assessment passes, its temperature,
//! how long it has been powered on, and the counts that say a drive is failing or
//! wearing out.
//!
//! On Linux, macOS and FreeBSD it's read with smartctl, from smartmontools 7.0 or
//! later, which prints JSON and knows how thousands of drive models report. On Linux
//! and FreeBSD smartctl needs root to open drives, so an agent that gave root up asks
//! for it through `sudo -n`, under a sudoers rule root wrote, as actions do. The
//! helper that keeps root never starts a program, so it isn't asked. macOS lets any
//! user read a drive's SMART health, so there it's run as the agent's own user.
//!
//! On Windows it's read from Windows' own storage counters, with nothing to install.
//!
//! Asking a sleeping disk wakes it, so a disk in standby isn't asked, and keeps what
//! it last said until it wakes.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_collectors::descriptions::SMART;
use maxnines_collectors::entries::{Entries, failed, values};
use maxnines_protocol::descriptions::{Description, names_of};
use maxnines_protocol::entries::{Entry, EntryValue};
use serde::Deserialize;
use serde_json::Value;

use crate::background::{Background, Missed};
use crate::collector::Collector;
use crate::programs::Ran;

/// SMART changes slowly, so drives are asked this often.
const EVERY: Duration = Duration::from_secs(15 * 60);
/// The first look comes within this, so a new agent shows its drives soon.
const FIRST_WITHIN: Duration = Duration::from_secs(60);
/// How long one look at every drive gets.
const ROUND_LIMIT: Duration = Duration::from_secs(5 * 60);
/// How long one program run gets.
const RUN_LIMIT: Duration = Duration::from_secs(60);

/// The smartctl that first prints JSON.
#[cfg_attr(windows, allow(dead_code))]
const OLDEST: (u32, u32) = (7, 0);

/// The attributes ATA drives report that are kept, by their numbers.
#[cfg_attr(windows, allow(dead_code))]
const REALLOCATED: u64 = 5;
#[cfg_attr(windows, allow(dead_code))]
const PENDING: u64 = 197;
#[cfg_attr(windows, allow(dead_code))]
const UNCORRECTABLE: u64 = 198;
#[cfg_attr(windows, allow(dead_code))]
const CRC_ERRORS: u64 = 199;

pub struct SmartCollector {
    background: Background<Look>,
}

impl SmartCollector {
    pub fn new() -> Result<Self> {
        let mut background = Background::new();
        let mut drives = Drives::default();
        background.repeat_from(FIRST_WITHIN, EVERY, Some(ROUND_LIMIT), read, move |found| {
            drives.publish(found)
        })?;
        Ok(Self { background })
    }
}

impl Collector for SmartCollector {
    fn name(&self) -> &'static str {
        "smart"
    }

    fn descriptions(&self) -> &'static [Description] {
        &SMART
    }

    fn reads_on_its_own(&self) -> bool {
        true
    }

    fn read(&mut self, _time: DateTime<Utc>) -> Result<Vec<Entry>> {
        // A look that didn't finish leaves what was known in place for the host's
        // page, which isn't a reading: every metric says why there's none.
        Ok(self.background.read_or(look_entries, |_, missed, time| {
            let why = format!("Drives couldn't be read: {}", missed.why(ROUND_LIMIT));
            failed(&SMART, &SMART_METRICS, time, &why)
        }))
    }
}

/// One look at every drive: a series for each.
fn look_entries(look: &Look, time: DateTime<Utc>) -> Vec<Entry> {
    let drives = match look {
        // Why no drive could be asked is the error of every metric.
        Look::Problem(problem) => return failed(&SMART, &SMART_METRICS, time, problem),
        Look::Drives(drives) => drives,
    };
    let mut entries = Entries::at(time, &SMART);
    // A drive that can't be read is named by its device, and keeps the series it
    // was last read as, which is the one that has nothing now. Unless this look
    // read that series: the same drive under another device, which is what's said
    // of it, and what couldn't be read is only its old device. Two devices that
    // can't be read can both have last been read as one drive, and a series has
    // one entry, so only the first keeps it and the other is its device too.
    fn last(drive: &Known) -> Option<&str> {
        Some(drive.series.as_str()).filter(|series| !series.trim().is_empty())
    }
    // The series spoken for: each drive that was read, then each one kept.
    let mut taken: HashSet<&str> = drives
        .iter()
        .filter(|drive| last(drive).is_none())
        .map(|drive| drive.said.name.as_str())
        .collect();
    for drive in drives {
        let series = last(drive).filter(|series| taken.insert(series));
        let series = [series.unwrap_or(&drive.said.name)];
        // Why a drive couldn't be read is its note, which is also the error of
        // whatever it has nothing for. Its device and whether it's asleep are still
        // known.
        let why = Some(drive.note.as_str()).filter(|note| !note.trim().is_empty());
        for (metric, value) in drive.values() {
            entries.value_or(metric, &series, value, why);
        }
    }
    // A host with no drives has nothing for each metric.
    entries.fill(&SMART_METRICS);
    entries.done()
}

const SMART_METRICS: [&str; 20] = names_of(&SMART);

/// What one look at every drive found.
#[derive(Debug, PartialEq)]
enum Round {
    /// Nothing could be asked, and why, with what to do about it.
    Problem(String),
    Drives(Vec<Drive>),
}

/// What one drive said.
#[derive(Debug, PartialEq)]
enum Drive {
    /// What it said of itself.
    Read { device: String, said: Box<Said> },
    /// It's asleep, so it wasn't asked.
    Asleep { device: String },
    /// It couldn't be read, and why.
    Unreadable { device: String, error: String },
}

/// What a drive says of itself when it's read: what it is, and what it counts.
/// Whatever it doesn't say is none.
#[derive(Debug, Default, Clone, PartialEq)]
struct Said {
    /// What its series are called, which stays the same when the system names its
    /// devices differently after a restart. See [`series_name`].
    name: String,
    device: String,
    model: String,
    serial: String,
    protocol: Option<String>,
    /// Whether its own assessment passes.
    healthy: Option<bool>,
    temperature_celsius: Option<f64>,
    power_on_secs: Option<f64>,
    power_cycles: Option<f64>,
    /// What ATA drives count.
    reallocated: Option<f64>,
    pending: Option<f64>,
    uncorrectable: Option<f64>,
    crc_errors: Option<f64>,
    /// What NVMe drives count.
    used_percent: Option<f64>,
    spare_percent: Option<f64>,
    spare_threshold_percent: Option<f64>,
    media_errors: Option<f64>,
    unsafe_shutdowns: Option<f64>,
    critical_warning: Option<f64>,
}

impl Said {
    /// What's known of a drive that has only been seen by its device.
    fn of_device(device: &str) -> Self {
        Self {
            name: device.to_string(),
            device: device.to_string(),
            ..Self::default()
        }
    }
}

/// A drive as the looks so far leave it.
#[derive(Debug, Default, Clone, PartialEq)]
struct Known {
    /// What it said when it was last read, which it keeps while it's asleep, or
    /// only its device.
    said: Said,
    asleep: bool,
    /// Why it couldn't be read, which the host's page shows beside it.
    note: String,
    /// The series it was when it was last read, for one that can't be read now,
    /// which is the one that says why it has nothing. Empty for one never read as
    /// anything but its device.
    series: String,
}

impl Known {
    /// What it says of each metric: what the drive counts, then what it is, where
    /// it is, whether it was asleep and what was noticed about it.
    fn values(&self) -> [(&'static str, Option<EntryValue>); 20] {
        let said = &self.said;
        let number = values::number;
        [
            ("smart.healthy", values::flag(said.healthy)),
            ("smart.temperature", number(said.temperature_celsius)),
            ("smart.power_on", number(said.power_on_secs)),
            ("smart.power_cycles", number(said.power_cycles)),
            ("smart.reallocated", number(said.reallocated)),
            ("smart.pending", number(said.pending)),
            ("smart.uncorrectable", number(said.uncorrectable)),
            ("smart.crc_errors", number(said.crc_errors)),
            ("smart.used", number(said.used_percent)),
            ("smart.spare", number(said.spare_percent)),
            (
                "smart.spare_threshold",
                number(said.spare_threshold_percent),
            ),
            ("smart.media_errors", number(said.media_errors)),
            ("smart.unsafe_shutdowns", number(said.unsafe_shutdowns)),
            ("smart.critical_warning", number(said.critical_warning)),
            ("smart.device", values::text(Some(&said.device))),
            ("smart.model", values::text(Some(&said.model))),
            ("smart.serial", values::text(Some(&said.serial))),
            ("smart.protocol", values::text(said.protocol.as_deref())),
            ("smart.asleep", values::flag(Some(self.asleep))),
            ("smart.note", values::text(Some(&self.note))),
        ]
    }
}

/// What a look published: why no drive could be asked, or each drive as it's
/// known.
#[derive(Debug, Clone, PartialEq)]
enum Look {
    Problem(String),
    Drives(Vec<Known>),
}

/// Each drive as it's known, by device, so one that's asleep keeps what it last
/// said.
#[derive(Default)]
struct Drives {
    known: BTreeMap<String, Known>,
}

impl Drives {
    fn publish(&mut self, found: Result<Round, Missed>) -> Look {
        match found {
            // Out of time, or panicked: what was known still stands.
            Err(_) => {}
            Ok(Round::Problem(problem)) => {
                self.known.clear();
                return Look::Problem(problem);
            }
            Ok(Round::Drives(drives)) => {
                let mut known = BTreeMap::new();
                for drive in drives {
                    let (device, drive) = match drive {
                        Drive::Read { device, said } => (
                            device,
                            Known {
                                said: *said,
                                ..Known::default()
                            },
                        ),
                        Drive::Asleep { device } => {
                            let mut drive = self.known.remove(&device).unwrap_or_else(|| Known {
                                said: Said::of_device(&device),
                                ..Known::default()
                            });
                            drive.asleep = true;
                            (device, drive)
                        }
                        Drive::Unreadable { device, error } => {
                            // The series it was when it was last read, which is
                            // the one that says why it has nothing now. Empty
                            // for one never read as anything but its device.
                            let series = self
                                .known
                                .get(&device)
                                .map(|last| match last.series.trim().is_empty() {
                                    true => last.said.name.clone(),
                                    false => last.series.clone(),
                                })
                                .filter(|series| *series != device)
                                .unwrap_or_default();
                            let drive = Known {
                                said: Said::of_device(&device),
                                asleep: false,
                                note: error,
                                series,
                            };
                            (device, drive)
                        }
                    };
                    known.insert(device, drive);
                }
                self.known = known;
            }
        }
        Look::Drives(self.known.values().cloned().collect())
    }
}

async fn read() -> Round {
    #[cfg(unix)]
    {
        smartctl::read().await
    }
    #[cfg(windows)]
    {
        windows::read().await
    }
}

/// Runs a program for what it prints, within [`RUN_LIMIT`].
async fn run(program: &str, arguments: &[&str]) -> std::result::Result<Ran, String> {
    crate::programs::run(program, arguments, RUN_LIMIT).await
}

#[cfg(unix)]
mod smartctl {
    use super::{Drive, Round, parse_drive, parse_scan, parse_version, run};
    use crate::programs::{first_of, refused_by_sudo};

    /// Where each system's packages put smartctl.
    #[cfg(target_os = "linux")]
    const PLACES: &[&str] = &["/usr/sbin/smartctl", "/usr/local/sbin/smartctl"];
    /// Homebrew's, on Apple silicon and on Intel Macs.
    #[cfg(target_os = "macos")]
    const PLACES: &[&str] = &["/opt/homebrew/bin/smartctl", "/usr/local/bin/smartctl"];

    /// Whether opening drives takes root, which macOS doesn't ask of SMART.
    const NEEDS_ROOT: bool = !cfg!(target_os = "macos");
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const PLACES: &[&str] = &["/usr/local/sbin/smartctl", "/usr/sbin/smartctl"];

    /// Where sudo is: the system's own, or the one packages add on FreeBSD.
    const SUDO: &[&str] = &["/usr/bin/sudo", "/usr/local/bin/sudo"];

    #[cfg(target_os = "linux")]
    const INSTALL: &str = "apt install smartmontools, or dnf install smartmontools";
    #[cfg(target_os = "macos")]
    const INSTALL: &str = "brew install smartmontools";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const INSTALL: &str = "pkg install smartmontools";

    pub async fn read() -> Round {
        let Some(smartctl) = first_of(PLACES) else {
            return Round::Problem(format!(
                "smartctl isn't installed. Install smartmontools 7.0 or later: {INSTALL}"
            ));
        };
        match run(smartctl, &["--version"]).await {
            Err(error) => return Round::Problem(error),
            Ok(ran) => match parse_version(&String::from_utf8_lossy(&ran.stdout)) {
                Some(version) if version >= super::OLDEST => {}
                Some((major, minor)) => {
                    return Round::Problem(format!(
                        "smartctl {major}.{minor} is too old to print JSON. Install smartmontools 7.0 or later: {INSTALL}"
                    ));
                }
                None => {
                    return Round::Problem(format!("{smartctl} --version didn't say its version"));
                }
            },
        }

        // Root, or anyone on macOS, reads drives itself; anyone else asks sudo, never
        // for a password.
        let itself = !NEEDS_ROOT || nix::unistd::geteuid().is_root();
        let sudo = if itself { None } else { first_of(SUDO) };
        if !itself && sudo.is_none() {
            return Round::Problem(needs_root(smartctl, "sudo isn't installed, so"));
        }
        let ask = move |arguments: Vec<String>| async move {
            let mut words: Vec<&str> = Vec::new();
            let program = match sudo {
                Some(sudo) => {
                    words.extend(["-n", smartctl]);
                    sudo
                }
                None => smartctl,
            };
            words.extend(arguments.iter().map(String::as_str));
            run(program, &words).await
        };

        let scanned = match ask(vec!["--scan-open".into(), "-j".into()]).await {
            Err(error) => return Round::Problem(error),
            Ok(ran) if refused_by_sudo(&ran) => {
                return Round::Problem(needs_root(smartctl, "sudo didn't allow it, so"));
            }
            Ok(ran) => match parse_scan(&ran.stdout) {
                Ok(devices) => devices,
                Err(error) => return Round::Problem(error),
            },
        };
        let mut drives = Vec::new();
        for device in scanned {
            let arguments = [
                "-j",
                "-a",
                "-n",
                "standby",
                "-d",
                &device.kind,
                &device.name,
            ];
            let drive = match ask(arguments.map(String::from).to_vec()).await {
                Err(error) => Drive::Unreadable {
                    device: device.name,
                    error,
                },
                Ok(ran) => parse_drive(&device.name, &ran.stdout),
            };
            drives.push(drive);
        }
        Round::Drives(drives)
    }

    fn needs_root(smartctl: &str, why: &str) -> String {
        format!(
            "smartctl needs root to read drives, and {why} the agent can't ask for it. \
             Let the agent's user run it with a sudoers rule such as: \
             maxnines ALL=(root) NOPASSWD: {smartctl} --scan-open -j, {smartctl} -j -a -n standby -d *"
        )
    }
}

#[cfg(windows)]
mod windows {
    use super::{Round, parse_windows, run};

    /// Each physical disk with its reliability counters, as JSON, always a list.
    const SCRIPT: &str = "$ErrorActionPreference = 'SilentlyContinue'; \
        ConvertTo-Json -Compress -InputObject @(Get-PhysicalDisk | ForEach-Object { \
        $c = $_ | Get-StorageReliabilityCounter; [pscustomobject]@{ \
        FriendlyName = $_.FriendlyName; SerialNumber = $_.SerialNumber; \
        DeviceId = $_.DeviceId; BusType = [string]$_.BusType; \
        HealthStatus = [string]$_.HealthStatus; Temperature = $c.Temperature; \
        Wear = $c.Wear; PowerOnHours = $c.PowerOnHours } })";

    pub async fn read() -> Round {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let powershell = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let arguments = ["-NoProfile", "-NonInteractive", "-Command", SCRIPT];
        match run(&powershell, &arguments).await {
            Err(error) => Round::Problem(error),
            Ok(ran) => match parse_windows(&ran.stdout) {
                Ok(drives) => Round::Drives(drives),
                Err(error) => Round::Problem(error),
            },
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
/// The version `smartctl --version` starts with: `smartctl 7.4 2023-08-01 r5530 …`.
fn parse_version(text: &str) -> Option<(u32, u32)> {
    let version = text.lines().next()?.strip_prefix("smartctl ")?;
    let version = version.split_whitespace().next()?;
    let (major, minor) = version.split_once('.')?;
    let minor: String = minor.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// A drive `smartctl --scan-open` found: where it is, and the kind smartctl took it
/// for, which reading it says again so smartctl doesn't have to guess twice.
#[cfg_attr(windows, allow(dead_code))]
#[derive(Debug, PartialEq)]
struct Scanned {
    name: String,
    kind: String,
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_scan(json: &[u8]) -> std::result::Result<Vec<Scanned>, String> {
    #[derive(Deserialize)]
    struct Scan {
        #[serde(default)]
        devices: Vec<Device>,
    }
    #[derive(Deserialize)]
    struct Device {
        name: String,
        #[serde(rename = "type")]
        kind: String,
        /// Set for one that couldn't be opened, such as a virtual disk.
        open_error: Option<String>,
    }
    let scan: Scan = serde_json::from_slice(json)
        .map_err(|_| "smartctl --scan-open didn't print JSON".to_string())?;
    Ok(scan
        .devices
        .into_iter()
        .filter(|device| device.open_error.is_none())
        .map(|device| Scanned {
            name: device.name,
            kind: device.kind,
        })
        .collect())
}

/// What `smartctl -j -a` printed about one drive.
#[cfg_attr(windows, allow(dead_code))]
fn parse_drive(device: &str, json: &[u8]) -> Drive {
    let Ok(read) = serde_json::from_slice::<Value>(json) else {
        return Drive::Unreadable {
            device: device.to_string(),
            error: "smartctl didn't print JSON".to_string(),
        };
    };
    let messages: Vec<&str> = read["smartctl"]["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|message| message["string"].as_str())
        .collect();
    // smartctl -n standby says `Device is in STANDBY mode, exit(2)`, or SLEEP.
    if messages
        .iter()
        .any(|message| message.starts_with("Device is in ") && message.contains(" mode, exit("))
    {
        return Drive::Asleep {
            device: device.to_string(),
        };
    }
    let model = text(&read["model_name"])
        .or_else(|| text(&read["scsi_model_name"]))
        .unwrap_or_default();
    let serial = text(&read["serial_number"]).unwrap_or_default();
    let health = read["smart_status"]["passed"].as_bool();
    let nvme = &read["nvme_smart_health_information_log"];
    let attributes = attributes(&read);
    if model.is_empty() && health.is_none() && nvme.is_null() && attributes.is_empty() {
        return Drive::Unreadable {
            device: device.to_string(),
            error: messages
                .first()
                .map_or("smartctl couldn't read it", |message| message)
                .to_string(),
        };
    }

    let finite = |value: Option<f64>| value.filter(|value| value.is_finite());
    let hours = read["power_on_time"]["hours"].as_f64();
    let minutes = read["power_on_time"]["minutes"].as_f64().unwrap_or(0.0);
    let attribute = |id| finite(attributes.get(&id).copied());
    // Only NVMe drives say these.
    let nvme_says = |key: &str| finite(nvme.get(key).and_then(Value::as_f64));
    Drive::Read {
        device: device.to_string(),
        said: Box::new(Said {
            name: series_name(&model, &serial, device),
            device: device.to_string(),
            protocol: text(&read["device"]["protocol"]),
            healthy: health,
            temperature_celsius: finite(read["temperature"]["current"].as_f64()),
            power_on_secs: finite(hours.map(|hours| hours * 3600.0 + minutes * 60.0)),
            power_cycles: finite(read["power_cycle_count"].as_f64()),
            reallocated: attribute(REALLOCATED),
            pending: attribute(PENDING),
            uncorrectable: attribute(UNCORRECTABLE),
            crc_errors: attribute(CRC_ERRORS),
            used_percent: nvme_says("percentage_used"),
            spare_percent: nvme_says("available_spare"),
            spare_threshold_percent: nvme_says("available_spare_threshold"),
            media_errors: nvme_says("media_errors"),
            unsafe_shutdowns: nvme_says("unsafe_shutdowns"),
            critical_warning: nvme_says("critical_warning"),
            model,
            serial,
        }),
    }
}

/// An ATA drive's attributes by number, each its raw count as smartctl reads it.
/// Some drives pack more into an attribute's raw value than the count, which
/// smartctl knows to take apart, so the start of what it writes is used.
#[cfg_attr(windows, allow(dead_code))]
fn attributes(read: &Value) -> BTreeMap<u64, f64> {
    read["ata_smart_attributes"]["table"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|attribute| {
            let id = attribute["id"].as_u64()?;
            let raw = &attribute["raw"];
            let written: String = raw["string"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            let count = written
                .parse::<f64>()
                .ok()
                .or_else(|| raw["value"].as_f64())?;
            Some((id, count))
        })
        .collect()
}

#[cfg_attr(windows, allow(dead_code))]
fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// What a drive's series are called, which stays the same when the system names
/// its devices differently after a restart: its model and serial number.
fn series_name(model: &str, serial: &str, device: &str) -> String {
    match (model.is_empty(), serial.is_empty()) {
        (false, false) => format!("{model} {serial}"),
        (false, true) => format!("{model} {device}"),
        (true, false) => serial.to_string(),
        (true, true) => device.to_string(),
    }
}

/// What Windows' storage counters said about each physical disk.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows(json: &[u8]) -> std::result::Result<Vec<Drive>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Disk {
        friendly_name: Option<String>,
        serial_number: Option<String>,
        device_id: Option<Value>,
        bus_type: Option<String>,
        health_status: Option<String>,
        temperature: Option<f64>,
        wear: Option<f64>,
        power_on_hours: Option<f64>,
    }
    let text = String::from_utf8_lossy(json);
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let disks: Vec<Disk> = serde_json::from_str(text)
        .map_err(|_| "Windows' storage counters weren't read as JSON".to_string())?;
    Ok(disks
        .into_iter()
        .map(|disk| {
            let number = match &disk.device_id {
                Some(Value::String(id)) => id.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            let device = format!(r"\\.\PhysicalDrive{number}");
            let model = disk
                .friendly_name
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_string();
            let serial = disk
                .serial_number
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_string();
            // Warning is how Windows says a drive predicts its own failure.
            let healthy = match disk.health_status.as_deref() {
                Some("Healthy") => Some(true),
                Some("Warning" | "Unhealthy") => Some(false),
                _ => None,
            };
            let finite = |value: Option<f64>| value.filter(|value| value.is_finite());
            let said = Said {
                name: series_name(&model, &serial, &device),
                device: device.clone(),
                model,
                serial,
                protocol: disk.bus_type,
                healthy,
                // Windows says 0 for a temperature it can't read.
                temperature_celsius: finite(disk.temperature.filter(|celsius| *celsius > 0.0)),
                power_on_secs: finite(disk.power_on_hours.map(|hours| hours * 3600.0)),
                used_percent: finite(disk.wear),
                ..Said::default()
            };
            Drive::Read {
                device,
                said: Box::new(said),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{every_metric_has_an_entry, said, time};
    use maxnines_protocol::entries::Reading;
    use serde_json::json;

    use super::*;
    use crate::background::testing::read_once;

    /// So none is described and never read, or read under a name nothing describes.
    #[test]
    fn every_value_of_a_drive_is_a_metric_it_describes() {
        let said = Known::default().values().map(|(metric, _)| metric);
        assert_eq!(said, SMART_METRICS);
    }

    /// A collector that never asks a drive anything.
    fn asking_nothing() -> SmartCollector {
        SmartCollector {
            background: Background::new(),
        }
    }

    /// The drives a look published.
    fn drives(look: &Look) -> &[Known] {
        match look {
            Look::Drives(drives) => drives,
            Look::Problem(problem) => panic!("{problem}"),
        }
    }

    #[test]
    fn smart_entries_have_a_series_for_each_drive() {
        let collector = asking_nothing();
        let look = Look::Drives(vec![
            Known {
                said: Said {
                    name: "Samsung SSD 870 EVO 1TB S6PT".into(),
                    device: "/dev/sda".into(),
                    model: "Samsung SSD 870 EVO 1TB".into(),
                    serial: "S6PT".into(),
                    protocol: Some("ATA".into()),
                    healthy: Some(true),
                    temperature_celsius: Some(31.0),
                    power_on_secs: Some(3600.0),
                    power_cycles: Some(412.0),
                    reallocated: Some(0.0),
                    pending: Some(0.0),
                    uncorrectable: Some(0.0),
                    crc_errors: Some(2.0),
                    ..Said::default()
                },
                ..Known::default()
            },
            // Asleep since the agent started, so it has never been asked.
            Known {
                said: Said::of_device("/dev/sdc"),
                asleep: true,
                ..Known::default()
            },
        ]);
        let entries = look_entries(&look, time());
        let sda = "Samsung SSD 870 EVO 1TB S6PT";
        let of = |metric: &str, drive: &str| format!("{metric}[{drive}]");
        assert_eq!(
            said(&entries),
            [
                (of("smart.healthy", sda), json!(true)),
                (of("smart.temperature", sda), json!(31.0)),
                (of("smart.power_on", sda), json!(3600.0)),
                (of("smart.power_cycles", sda), json!(412.0)),
                (of("smart.reallocated", sda), json!(0.0)),
                (of("smart.pending", sda), json!(0.0)),
                (of("smart.uncorrectable", sda), json!(0.0)),
                (of("smart.crc_errors", sda), json!(2.0)),
                // Only NVMe drives say these.
                (of("smart.used", sda), Value::Null),
                (of("smart.spare", sda), Value::Null),
                (of("smart.spare_threshold", sda), Value::Null),
                (of("smart.media_errors", sda), Value::Null),
                (of("smart.unsafe_shutdowns", sda), Value::Null),
                (of("smart.critical_warning", sda), Value::Null),
                (of("smart.device", sda), json!("/dev/sda")),
                (of("smart.model", sda), json!("Samsung SSD 870 EVO 1TB")),
                (of("smart.serial", sda), json!("S6PT")),
                (of("smart.protocol", sda), json!("ATA")),
                (of("smart.asleep", sda), json!(false)),
                (of("smart.note", sda), Value::Null),
                (of("smart.healthy", "/dev/sdc"), Value::Null),
                (of("smart.temperature", "/dev/sdc"), Value::Null),
                (of("smart.power_on", "/dev/sdc"), Value::Null),
                (of("smart.power_cycles", "/dev/sdc"), Value::Null),
                (of("smart.reallocated", "/dev/sdc"), Value::Null),
                (of("smart.pending", "/dev/sdc"), Value::Null),
                (of("smart.uncorrectable", "/dev/sdc"), Value::Null),
                (of("smart.crc_errors", "/dev/sdc"), Value::Null),
                (of("smart.used", "/dev/sdc"), Value::Null),
                (of("smart.spare", "/dev/sdc"), Value::Null),
                (of("smart.spare_threshold", "/dev/sdc"), Value::Null),
                (of("smart.media_errors", "/dev/sdc"), Value::Null),
                (of("smart.unsafe_shutdowns", "/dev/sdc"), Value::Null),
                (of("smart.critical_warning", "/dev/sdc"), Value::Null),
                (of("smart.device", "/dev/sdc"), json!("/dev/sdc")),
                (of("smart.model", "/dev/sdc"), Value::Null),
                (of("smart.serial", "/dev/sdc"), Value::Null),
                (of("smart.protocol", "/dev/sdc"), Value::Null),
                (of("smart.asleep", "/dev/sdc"), json!(true)),
                (of("smart.note", "/dev/sdc"), Value::Null),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);

        // A look that found no drives has nothing for each metric.
        let none = look_entries(&Look::Drives(Vec::new()), time());
        assert_eq!(none.len(), SMART_METRICS.len());
        assert!(
            said(&none)
                .iter()
                .all(|(name, value)| !name.contains('[') && value.is_null())
        );
        every_metric_has_an_entry(&collector, &none);
    }

    #[test]
    fn a_drive_that_stops_answering_keeps_the_name_it_was_read_under() {
        let mut known = Drives::default();
        let nvme = "Samsung SSD 980 PRO 1TB S5GXNF0R654321B";
        known.publish(Ok(Round::Drives(vec![parse_drive(
            "/dev/nvme0",
            NVME.as_bytes(),
        )])));
        let unreadable = || Drive::Unreadable {
            device: "/dev/nvme0".into(),
            error: "it stopped answering".into(),
        };
        // And keeps it for as long as it can't be read.
        for _ in 0..2 {
            let output = known.publish(Ok(Round::Drives(vec![unreadable()])));
            assert_eq!(
                output,
                Look::Drives(vec![Known {
                    said: Said::of_device("/dev/nvme0"),
                    asleep: false,
                    note: "it stopped answering".into(),
                    series: nvme.into(),
                }])
            );
            let said = said(&look_entries(&output, time()));
            assert_eq!(said.len(), SMART_METRICS.len());
            assert!(said.contains(&(
                format!("smart.healthy[{nvme}]"),
                json!({ "error": "it stopped answering" })
            )));
        }
    }

    /// The system gave the drive a new device and the old one no longer answers.
    /// The old device's row comes first and was last read as the same series, so
    /// it would be what's said of the drive, and it has nothing.
    #[test]
    fn a_drive_read_under_a_new_device_is_not_hidden_by_its_old_one() {
        let collector = asking_nothing();
        let mut known = Drives::default();
        let nvme = "Samsung SSD 980 PRO 1TB S5GXNF0R654321B";
        known.publish(Ok(Round::Drives(vec![parse_drive(
            "/dev/nvme0",
            NVME.as_bytes(),
        )])));
        let moved = || {
            Ok(Round::Drives(vec![
                Drive::Unreadable {
                    device: "/dev/nvme0".into(),
                    error: "it stopped answering".into(),
                },
                parse_drive("/dev/nvme1", NVME.as_bytes()),
            ]))
        };
        // And for as long as the old device is still listed.
        for _ in 0..2 {
            let output = known.publish(moved());
            assert_eq!(drives(&output)[0].said.name, "/dev/nvme0");
            assert_eq!(drives(&output)[0].series, nvme);
            assert_eq!(drives(&output)[1].said.name, nvme);
            let entries = look_entries(&output, time());
            every_metric_has_an_entry(&collector, &entries);
            let said = said(&entries);
            assert_eq!(said.len(), SMART_METRICS.len() * 2);
            let why = json!({ "error": "it stopped answering" });
            for (name, value) in [
                (format!("smart.healthy[{nvme}]"), json!(true)),
                (format!("smart.device[{nvme}]"), json!("/dev/nvme1")),
                ("smart.healthy[/dev/nvme0]".to_string(), why),
                ("smart.device[/dev/nvme0]".to_string(), json!("/dev/nvme0")),
            ] {
                assert!(said.contains(&(name.clone(), value)), "{name}: {said:?}");
            }
        }

        // Once the drive itself stops answering, the series it was read as is the
        // one that has nothing, as before.
        let output = known.publish(Ok(Round::Drives(vec![Drive::Unreadable {
            device: "/dev/nvme1".into(),
            error: "it stopped answering".into(),
        }])));
        let said = said(&look_entries(&output, time()));
        assert_eq!(said.len(), SMART_METRICS.len());
        assert!(said.contains(&(
            format!("smart.healthy[{nvme}]"),
            json!({ "error": "it stopped answering" })
        )));
    }

    /// The drive moved to a new device and then stopped answering while its old
    /// device was still listed, so both devices were last read as the one drive.
    /// A series has one entry, so the second would be left out.
    #[test]
    fn two_devices_last_read_as_one_drive_are_not_one_series() {
        let collector = asking_nothing();
        let mut known = Drives::default();
        let nvme = "Samsung SSD 980 PRO 1TB S5GXNF0R654321B";
        let unreadable = |device: &str| Drive::Unreadable {
            device: device.into(),
            error: format!("{device} stopped answering"),
        };
        known.publish(Ok(Round::Drives(vec![parse_drive(
            "/dev/nvme0",
            NVME.as_bytes(),
        )])));
        known.publish(Ok(Round::Drives(vec![
            unreadable("/dev/nvme0"),
            parse_drive("/dev/nvme1", NVME.as_bytes()),
        ])));
        let output = known.publish(Ok(Round::Drives(vec![
            unreadable("/dev/nvme0"),
            unreadable("/dev/nvme1"),
        ])));
        assert_eq!(drives(&output)[0].series, nvme);
        assert_eq!(drives(&output)[1].series, nvme);

        let entries = look_entries(&output, time());
        every_metric_has_an_entry(&collector, &entries);
        let said = said(&entries);
        assert_eq!(said.len(), SMART_METRICS.len() * 2);
        for (name, value) in [
            (
                format!("smart.healthy[{nvme}]"),
                json!({ "error": "/dev/nvme0 stopped answering" }),
            ),
            (format!("smart.device[{nvme}]"), json!("/dev/nvme0")),
            (
                "smart.healthy[/dev/nvme1]".to_string(),
                json!({ "error": "/dev/nvme1 stopped answering" }),
            ),
            ("smart.device[/dev/nvme1]".to_string(), json!("/dev/nvme1")),
        ] {
            assert!(said.contains(&(name.clone(), value)), "{name}: {said:?}");
        }
    }

    /// What was known stays for the host's page, but it isn't a reading of the
    /// drives now, and one that stopped answering may be why the look didn't end.
    #[test]
    fn a_look_that_did_not_finish_is_an_error_and_not_what_was_known() {
        let mut known = Drives::default();
        known.publish(Ok(Round::Drives(vec![parse_drive(
            "/dev/nvme0",
            NVME.as_bytes(),
        )])));
        let published = known.publish(Err(Missed::OutOfTime));
        assert_eq!(drives(&published).len(), 1);
        let mut collector = SmartCollector {
            background: Background::missing(published, Missed::OutOfTime),
        };
        let read = read_once(&mut collector);
        let why = format!(
            "Drives couldn't be read: it didn't finish within {} seconds",
            ROUND_LIMIT.as_secs()
        );
        for entry in &read {
            assert!(entry.series.is_empty(), "{}", entry.metric);
            assert_eq!(
                entry.reading,
                Reading::Error(why.clone()),
                "{}",
                entry.metric
            );
        }
        every_metric_has_an_entry(&collector, &read);
    }

    #[test]
    fn a_look_at_the_drives_is_handed_over_once() {
        let mut known = Drives::default();
        let look = known.publish(Ok(Round::Drives(vec![parse_drive(
            "/dev/nvme0",
            NVME.as_bytes(),
        )])));
        let mut collector = SmartCollector {
            background: Background::holding([look]),
        };
        assert_eq!(read_once(&mut collector).len(), SMART_METRICS.len());
    }

    #[test]
    fn why_a_drive_could_not_be_read_is_the_error_of_what_it_has_nothing_for() {
        let collector = asking_nothing();
        let mut known = Drives::default();
        let output = known.publish(Ok(Round::Drives(vec![
            parse_drive("/dev/nvme0", NVME.as_bytes()),
            parse_drive("/dev/sdd", UNREADABLE.as_bytes()),
        ])));
        let entries = look_entries(&output, time());
        every_metric_has_an_entry(&collector, &entries);
        let said = said(&entries);
        assert_eq!(said.len(), 2 * SMART_METRICS.len());
        let note = "/dev/sdd: Unknown USB bridge [0x152d:0x0578 (0x214)]";
        let why = json!({ "error": note });
        for (name, value) in &said {
            let Some(metric) = name.strip_suffix("[/dev/sdd]") else {
                // The drive that was read has no errors.
                assert!(value.get("error").is_none(), "{name}: {value}");
                continue;
            };
            let expected = match metric {
                "smart.device" => json!("/dev/sdd"),
                "smart.asleep" => json!(false),
                // Which the host's page shows beside it.
                "smart.note" => json!(note),
                _ => why.clone(),
            };
            assert_eq!(value, &expected, "{name}");
        }
        let nvme = "Samsung SSD 980 PRO 1TB S5GXNF0R654321B";
        for (metric, value) in [
            ("smart.healthy", json!(true)),
            ("smart.used", json!(3.0)),
            ("smart.spare", json!(100.0)),
            ("smart.spare_threshold", json!(10.0)),
            ("smart.unsafe_shutdowns", json!(57.0)),
            ("smart.protocol", json!("NVMe")),
            // Only ATA drives say this.
            ("smart.reallocated", Value::Null),
        ] {
            assert!(
                said.contains(&(format!("{metric}[{nvme}]"), value)),
                "{metric}: {said:?}"
            );
        }
    }

    #[test]
    fn why_no_drive_could_be_asked_is_the_error_of_every_metric() {
        let collector = asking_nothing();
        let mut known = Drives::default();
        let output = known.publish(Ok(Round::Problem("smartctl isn't installed".into())));
        let entries = look_entries(&output, time());
        let said = said(&entries);
        assert_eq!(said.len(), SMART_METRICS.len());
        for (name, value) in said {
            assert!(!name.contains('['), "{name}");
            assert_eq!(value, json!({ "error": "smartctl isn't installed" }));
        }
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn a_collector_that_has_not_looked_yet_has_no_entries() {
        let mut collector = SmartCollector::new().unwrap();
        assert_eq!(collector.read(time()).unwrap(), []);
    }

    /// A SATA SSD in good health, as smartctl 7.4 prints it.
    const SATA: &str = r#"{
      "json_format_version": [1, 0],
      "smartctl": { "version": [7, 4], "exit_status": 0 },
      "device": { "name": "/dev/sda", "info_name": "/dev/sda [SAT]", "type": "sat", "protocol": "ATA" },
      "model_name": "Samsung SSD 870 EVO 1TB",
      "serial_number": "S6PTNM0T123456A",
      "smart_support": { "available": true, "enabled": true },
      "smart_status": { "passed": true },
      "ata_smart_attributes": { "revision": 1, "table": [
        { "id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100, "thresh": 10, "raw": { "value": 0, "string": "0" } },
        { "id": 9, "name": "Power_On_Hours", "value": 98, "worst": 98, "thresh": 0, "raw": { "value": 8123, "string": "8123" } },
        { "id": 190, "name": "Airflow_Temperature_Cel", "value": 69, "worst": 52, "thresh": 0, "raw": { "value": 31, "string": "31" } },
        { "id": 194, "name": "Temperature_Celsius", "value": 69, "worst": 52, "thresh": 0, "raw": { "value": 197569855519, "string": "31 (Min/Max 18/48)" } },
        { "id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100, "thresh": 0, "raw": { "value": 0, "string": "0" } },
        { "id": 198, "name": "Offline_Uncorrectable", "value": 100, "worst": 100, "thresh": 0, "raw": { "value": 0, "string": "0" } },
        { "id": 199, "name": "UDMA_CRC_Error_Count", "value": 100, "worst": 100, "thresh": 0, "raw": { "value": 2, "string": "2" } }
      ] },
      "power_on_time": { "hours": 8123 },
      "power_cycle_count": 412,
      "temperature": { "current": 31 }
    }"#;

    /// A hard disk that's failing: its own assessment fails, with sectors moved and
    /// waiting, and smartctl exits with bit 3 set.
    const FAILING: &str = r#"{
      "smartctl": { "version": [7, 3], "exit_status": 8 },
      "device": { "name": "/dev/sdb", "info_name": "/dev/sdb [SAT]", "type": "sat", "protocol": "ATA" },
      "model_name": "WDC WD40EFRX-68N32N0",
      "serial_number": "WD-WCC7K1234567",
      "smart_status": { "passed": false },
      "ata_smart_attributes": { "revision": 16, "table": [
        { "id": 5, "name": "Reallocated_Sector_Ct", "value": 140, "worst": 140, "thresh": 140, "when_failed": "now", "raw": { "value": 1872, "string": "1872" } },
        { "id": 197, "name": "Current_Pending_Sector", "value": 200, "worst": 200, "thresh": 0, "raw": { "value": 24, "string": "24" } },
        { "id": 198, "name": "Offline_Uncorrectable", "value": 200, "worst": 200, "thresh": 0, "raw": { "value": 3, "string": "3" } }
      ] },
      "power_on_time": { "hours": 41234, "minutes": 30 },
      "power_cycle_count": 88,
      "temperature": { "current": 38 }
    }"#;

    /// An NVMe drive, as smartctl 7.4 prints it.
    const NVME: &str = r#"{
      "smartctl": { "version": [7, 4], "exit_status": 0 },
      "device": { "name": "/dev/nvme0", "info_name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe" },
      "model_name": "Samsung SSD 980 PRO 1TB",
      "serial_number": "S5GXNF0R654321B",
      "smart_status": { "passed": true, "nvme": { "value": 0 } },
      "nvme_smart_health_information_log": {
        "critical_warning": 0, "temperature": 41, "available_spare": 100,
        "available_spare_threshold": 10, "percentage_used": 3,
        "data_units_read": 12345678, "data_units_written": 23456789,
        "power_cycles": 1203, "power_on_hours": 5012, "unsafe_shutdowns": 57,
        "media_errors": 0, "num_err_log_entries": 0
      },
      "temperature": { "current": 41 },
      "power_cycle_count": 1203,
      "power_on_time": { "hours": 5012 }
    }"#;

    /// A disk in standby, which smartctl -n standby leaves asleep.
    const ASLEEP: &str = r#"{
      "smartctl": { "version": [7, 4], "exit_status": 2,
        "messages": [ { "string": "Device is in STANDBY mode, exit(2)", "severity": "information" } ] },
      "device": { "name": "/dev/sdc", "info_name": "/dev/sdc [SAT]", "type": "sat", "protocol": "ATA" }
    }"#;

    /// A USB enclosure smartctl can't see through.
    const UNREADABLE: &str = r#"{
      "smartctl": { "version": [7, 4], "exit_status": 1,
        "messages": [ { "string": "/dev/sdd: Unknown USB bridge [0x152d:0x0578 (0x214)]", "severity": "error" } ] }
    }"#;

    const SCAN: &str = r#"{
      "json_format_version": [1, 0],
      "smartctl": { "version": [7, 4], "exit_status": 0 },
      "devices": [
        { "name": "/dev/sda", "info_name": "/dev/sda [SAT]", "type": "sat", "protocol": "ATA" },
        { "name": "/dev/nvme0", "info_name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe" },
        { "name": "/dev/sdz", "info_name": "/dev/sdz", "type": "scsi", "protocol": "SCSI", "open_error": "/dev/sdz: Permission denied" }
      ]
    }"#;

    fn row(drive: Drive) -> Said {
        match drive {
            Drive::Read { said, .. } => *said,
            other => panic!("expected a reading, got {other:?}"),
        }
    }

    #[test]
    fn versions_are_read_from_the_first_line() {
        let seven = "smartctl 7.4 2023-08-01 r5530 [x86_64-linux-6.5.0] (local build)\nCopyright (C) 2002-23";
        assert_eq!(parse_version(seven), Some((7, 4)));
        assert_eq!(
            parse_version("smartctl 6.6 2017-11-05 r4594 [FreeBSD 11.2]"),
            Some((6, 6))
        );
        assert!(parse_version("smartctl 6.6 2017-11-05").unwrap() < OLDEST);
        assert_eq!(parse_version("usage: smartctl"), None);
    }

    #[test]
    fn a_scan_keeps_the_drives_that_could_be_opened() {
        let scanned = parse_scan(SCAN.as_bytes()).unwrap();
        let names: Vec<(&str, &str)> = scanned
            .iter()
            .map(|drive| (drive.name.as_str(), drive.kind.as_str()))
            .collect();
        assert_eq!(names, [("/dev/sda", "sat"), ("/dev/nvme0", "nvme")]);
        assert!(parse_scan(b"smartctl: invalid option -- 'j'").is_err());
        assert_eq!(parse_scan(br#"{ "smartctl": {} }"#).unwrap(), []);
    }

    #[test]
    fn a_sata_drive_gives_its_health_and_counts() {
        let row = row(parse_drive("/dev/sda", SATA.as_bytes()));
        assert_eq!(
            row,
            Said {
                name: "Samsung SSD 870 EVO 1TB S6PTNM0T123456A".into(),
                device: "/dev/sda".into(),
                model: "Samsung SSD 870 EVO 1TB".into(),
                serial: "S6PTNM0T123456A".into(),
                protocol: Some("ATA".into()),
                healthy: Some(true),
                temperature_celsius: Some(31.0),
                power_on_secs: Some(8123.0 * 3600.0),
                power_cycles: Some(412.0),
                reallocated: Some(0.0),
                pending: Some(0.0),
                uncorrectable: Some(0.0),
                crc_errors: Some(2.0),
                ..Said::default()
            }
        );
    }

    #[test]
    fn a_failing_drive_says_so() {
        let row = row(parse_drive("/dev/sdb", FAILING.as_bytes()));
        assert_eq!(row.healthy, Some(false));
        assert_eq!(row.reallocated, Some(1872.0));
        assert_eq!(row.pending, Some(24.0));
        assert_eq!(row.uncorrectable, Some(3.0));
        assert_eq!(row.power_on_secs, Some(41234.0 * 3600.0 + 30.0 * 60.0));
        assert_eq!(row.crc_errors, None);
    }

    #[test]
    fn an_nvme_drive_gives_its_wear_and_spare() {
        let row = row(parse_drive("/dev/nvme0", NVME.as_bytes()));
        assert_eq!(row.name, "Samsung SSD 980 PRO 1TB S5GXNF0R654321B");
        assert_eq!(row.healthy, Some(true));
        assert_eq!(row.used_percent, Some(3.0));
        assert_eq!(row.spare_percent, Some(100.0));
        assert_eq!(row.spare_threshold_percent, Some(10.0));
        assert_eq!(row.media_errors, Some(0.0));
        assert_eq!(row.unsafe_shutdowns, Some(57.0));
        assert_eq!(row.critical_warning, Some(0.0));
        assert_eq!(row.temperature_celsius, Some(41.0));
        assert_eq!(row.reallocated, None);
    }

    /// What smartctl 7.5 from Homebrew printed for a Mac's own SSD, run as an
    /// ordinary user, with its serial number replaced: it exits 4, as the SSD
    /// doesn't give its error log, but everything else is there.
    #[test]
    fn a_macs_own_ssd_is_read_without_root() {
        let json = include_bytes!("../fixtures/smart/macos-apple-ssd.json");
        let row = row(parse_drive("disk0", json));
        assert_eq!(row.name, "APPLE SSD AP1024Z 0ba0000000000001");
        assert_eq!(row.healthy, Some(true));
        assert_eq!(row.used_percent, Some(6.0));
        assert_eq!(row.media_errors, Some(0.0));
        assert_eq!(row.unsafe_shutdowns, Some(11.0));
        assert_eq!(row.temperature_celsius, Some(36.0));
    }

    #[test]
    fn a_sleeping_drive_is_left_asleep_and_keeps_what_it_said() {
        assert_eq!(
            parse_drive("/dev/sdc", ASLEEP.as_bytes()),
            Drive::Asleep {
                device: "/dev/sdc".into()
            }
        );
        let mut known = Drives::default();
        let awake = row(parse_drive("/dev/sdc", SATA.as_bytes()));
        known.publish(Ok(Round::Drives(vec![Drive::Read {
            device: "/dev/sdc".into(),
            said: Box::new(awake.clone()),
        }])));
        let published = known.publish(Ok(Round::Drives(vec![Drive::Asleep {
            device: "/dev/sdc".into(),
        }])));
        let asleep = Known {
            said: awake,
            asleep: true,
            ..Known::default()
        };
        assert_eq!(published, Look::Drives(vec![asleep]));
        // Never seen awake, it's listed with nothing to say.
        let mut fresh = Drives::default();
        assert_eq!(
            fresh.publish(Ok(Round::Drives(vec![Drive::Asleep {
                device: "/dev/sdc".into()
            }]))),
            Look::Drives(vec![Known {
                said: Said::of_device("/dev/sdc"),
                asleep: true,
                ..Known::default()
            }])
        );
    }

    #[test]
    fn a_drive_smartctl_cant_read_says_why() {
        assert_eq!(
            parse_drive("/dev/sdd", UNREADABLE.as_bytes()),
            Drive::Unreadable {
                device: "/dev/sdd".into(),
                error: "/dev/sdd: Unknown USB bridge [0x152d:0x0578 (0x214)]".into()
            }
        );
        assert!(matches!(
            parse_drive("/dev/sdd", b"sudo: a password is required"),
            Drive::Unreadable { .. }
        ));
    }

    #[test]
    fn a_problem_replaces_every_drive_and_running_out_of_time_keeps_them() {
        let mut known = Drives::default();
        let said = Said {
            name: "a".into(),
            ..Said::default()
        };
        let drive = Drive::Read {
            device: "/dev/sda".into(),
            said: Box::new(said.clone()),
        };
        let read = Look::Drives(vec![Known {
            said,
            ..Known::default()
        }]);
        assert_eq!(known.publish(Ok(Round::Drives(vec![drive]))), read);
        assert_eq!(known.publish(Err(Missed::OutOfTime)), read);
        let unreadable = Drive::Unreadable {
            device: "/dev/sdd".into(),
            error: "Unknown USB bridge".into(),
        };
        assert_eq!(
            known.publish(Ok(Round::Drives(vec![unreadable]))),
            // Never read as anything but its device, it has no other series.
            Look::Drives(vec![Known {
                said: Said::of_device("/dev/sdd"),
                asleep: false,
                note: "Unknown USB bridge".into(),
                series: String::new(),
            }])
        );
        let problem = Round::Problem("smartctl isn't installed".into());
        assert_eq!(
            known.publish(Ok(problem)),
            Look::Problem("smartctl isn't installed".into())
        );
        assert_eq!(
            known.publish(Err(Missed::OutOfTime)),
            Look::Drives(Vec::new())
        );
    }

    #[test]
    fn series_are_named_by_model_and_serial() {
        assert_eq!(series_name("Disk", "123", "/dev/sda"), "Disk 123");
        assert_eq!(series_name("Disk", "", "/dev/sda"), "Disk /dev/sda");
        assert_eq!(series_name("", "123", "/dev/sda"), "123");
        assert_eq!(series_name("", "", "/dev/sda"), "/dev/sda");
    }

    /// As PowerShell prints Get-PhysicalDisk with its reliability counters.
    const WINDOWS: &str = r#"[
      {"FriendlyName":"Samsung SSD 980 PRO 1TB","SerialNumber":"0025_3851_1234_5678.  ","DeviceId":"0","BusType":"NVMe","HealthStatus":"Healthy","Temperature":39,"Wear":2,"PowerOnHours":1234},
      {"FriendlyName":"WDC WD40EFRX-68N32N0","SerialNumber":"WD-WCC7K1234567","DeviceId":"1","BusType":"SATA","HealthStatus":"Warning","Temperature":0,"Wear":null,"PowerOnHours":null},
      {"FriendlyName":"Msft Virtual Disk","SerialNumber":null,"DeviceId":"2","BusType":"SAS","HealthStatus":"Unknown","Temperature":null,"Wear":null,"PowerOnHours":null}
    ]"#;

    #[test]
    fn windows_counters_give_what_they_have() {
        let drives = parse_windows(WINDOWS.as_bytes()).unwrap();
        let rows: Vec<Said> = drives.into_iter().map(row).collect();
        assert_eq!(
            rows[0],
            Said {
                name: "Samsung SSD 980 PRO 1TB 0025_3851_1234_5678.".into(),
                device: r"\\.\PhysicalDrive0".into(),
                model: "Samsung SSD 980 PRO 1TB".into(),
                serial: "0025_3851_1234_5678.".into(),
                protocol: Some("NVMe".into()),
                healthy: Some(true),
                temperature_celsius: Some(39.0),
                power_on_secs: Some(1234.0 * 3600.0),
                used_percent: Some(2.0),
                ..Said::default()
            }
        );
        // A drive predicting its own failure isn't healthy, and 0 isn't a temperature.
        assert_eq!(rows[1].healthy, Some(false));
        assert_eq!(rows[1].temperature_celsius, None);
        // Unknown health says nothing either way.
        assert_eq!(rows[2].healthy, None);
        assert_eq!(rows[2].name, "Msft Virtual Disk \\\\.\\PhysicalDrive2");
        assert_eq!(parse_windows(b"").unwrap(), []);
        assert!(parse_windows(b"Get-PhysicalDisk : Access denied").is_err());
    }
}

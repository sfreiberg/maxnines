//! UniFi checks: the server reads a UniFi console's devices and keeps each as a
//! host without an agent of its own, named after the device, so a switch that goes
//! offline is a host going offline, as for anything else.
//!
//! A device is known by the console's ID for it, never its name, so renaming it on
//! the console, or two devices with the same name, never muddles its history. A
//! device's host is made the first time the check finds it, already approved, as
//! adding the check was the decision to watch what the console has. Hosts are never
//! deleted for you: a device the console stops listing is offline until its host is
//! deleted.
//!
//! When the console can't be read, the check is down and its devices are left as
//! they were, as nothing new is known of them: why is the error of everything that
//! would have been read of each, until the console is read again.

use std::collections::BTreeSet;

use anyhow::Result;
use maxnines_checks::CheckResult;
use maxnines_checks::unifi::{self, Device};
use maxnines_collectors::entries::{Entries, NO_REASON, failed};
use maxnines_protocol::descriptions::{Description, Unit, names_of};
use maxnines_protocol::entries::Entry;
use serde_json::{Value, json};
use tracing::warn;

use crate::facts::flatten;
use crate::presence::Reached;
use crate::registration::HostRecord;
use crate::remote_checks::{RemoteCheck, Running};
use crate::store::{NewSample, WriterCommand};
use crate::times::{self, Timestamp};

/// What reads a device's metrics, as a collector's name would say.
pub const COLLECTOR: &str = "unifi";

/// What's kept of a device, described here as a collector describes its metrics,
/// as nothing an agent has reads them.
pub const DESCRIPTIONS: [Description; 10] = [
    Description::new("unifi.up", "UniFi device up", Unit::YesOrNo)
        .charted()
        .described("Whether the console says the device is connected"),
    Description::new("unifi.state", "UniFi device state", Unit::Text)
        .described("What the console says the device is doing, such as ONLINE or UPDATING"),
    Description::new("unifi.uptime", "UniFi device uptime", Unit::Seconds),
    Description::new("unifi.cpu", "UniFi device CPU usage", Unit::Percent),
    Description::new("unifi.memory", "UniFi device memory usage", Unit::Percent),
    Description::new("unifi.load", "UniFi device load average", Unit::Number)
        .series(&["1 minute", "5 minutes", "15 minutes"])
        .labels(&["period"]),
    Description::new(
        "unifi.uplink_received",
        "UniFi uplink received",
        Unit::BytesPerSecond,
    ),
    Description::new(
        "unifi.uplink_sent",
        "UniFi uplink sent",
        Unit::BytesPerSecond,
    ),
    Description::new("unifi.clients", "UniFi clients connected", Unit::Number),
    Description::new(
        "unifi.firmware_update",
        "UniFi firmware update available",
        Unit::YesOrNo,
    ),
];

/// Every metric a device has.
const METRICS: [&str; 10] = names_of(&DESCRIPTIONS);

/// The series of a device's load average, by the statistic each is.
const LOAD: [&str; 3] = ["1 minute", "5 minutes", "15 minutes"];

/// Reads a UniFi check's console, keeps what it found of each device, and gives the
/// check's own result.
pub async fn run(check: &RemoteCheck, to: &Running<'_>) -> CheckResult {
    // An API key named as an environment variable is read each time, so a changed
    // one is used without restarting.
    let console = match check.input.sign_in.api_key() {
        Ok(key) => unifi::read(&check.input.check, key.as_deref()).await,
        Err(why) => unifi::Console {
            result: CheckResult::failed(&check.input.check, &why),
            devices: None,
        },
    };
    let kept = match &console.devices {
        Some(devices) => keep_devices(check, devices, to).await,
        None => {
            let why = console.result.error.as_deref().unwrap_or(NO_REASON);
            say_unread(check, why, to).await
        }
    };
    if let Err(error) = kept {
        warn!(
            check = check.id,
            error = format!("{error:#}"),
            "keeping what a UniFi check found failed"
        );
    }
    console.result
}

/// Says of each device the check has a host for that nothing could be read of it,
/// as the console couldn't be read, and `why`. Whether each is there is left as
/// it was.
async fn say_unread(check: &RemoteCheck, why: &str, to: &Running<'_>) -> Result<()> {
    let known = to.database.unifi_device_hosts(check.id).await?;
    let time = times::now();
    for host_id in known.values() {
        let Some(host) = to.registry.read(|hosts| hosts.get(host_id).cloned()) else {
            continue;
        };
        save(to, &host, failed(&DESCRIPTIONS, &METRICS, time, why), time).await;
    }
    Ok(())
}

/// Keeps each device as a host: made for it if it has none, with its facts, a
/// sample of its numbers, and whether it's online. One the console has stopped
/// listing is offline.
async fn keep_devices(check: &RemoteCheck, devices: &[Device], to: &Running<'_>) -> Result<()> {
    let known = to.database.unifi_device_hosts(check.id).await?;
    let mut listed = BTreeSet::new();
    for device in devices {
        listed.insert(device.id.as_str());
        // One device that can't be kept says why, and the rest are kept anyway.
        if let Err(error) = keep_device(check, device, known.get(&device.id), to).await {
            warn!(
                check = check.id,
                device = device.id,
                error = format!("{error:#}"),
                "keeping a UniFi device failed"
            );
        }
    }
    for (device, host_id) in &known {
        if listed.contains(device.as_str()) {
            continue;
        }
        let Some(host) = to.registry.read(|hosts| hosts.get(host_id).cloned()) else {
            continue;
        };
        let time = times::now();
        save(to, &host, unlisted(time), time).await;
        to.presence
            .reached(&host.id, Reached::Device(check.id), false);
    }
    Ok(())
}

/// Keeps one device as its host, made for it if `host_id` is none.
async fn keep_device(
    check: &RemoteCheck,
    device: &Device,
    host_id: Option<&String>,
    to: &Running<'_>,
) -> Result<()> {
    let host = host_id.and_then(|id| to.registry.read(|hosts| hosts.get(id).cloned()));
    let host = match host {
        Some(host) => host,
        None => add_host(check, device, to).await?,
    };
    // Its numbers and whether it's there are kept even if its facts can't be.
    let facts = flatten(&facts(device));
    let time = times::now();
    save(to, &host, entries(device, time), time).await;
    to.presence
        .reached(&host.id, Reached::Device(check.id), device.is_online());
    to.database
        .record_facts(&host.id, &facts?, times::now())
        .await?;
    Ok(())
}

/// Makes a host for a device, named after it, approved by the check that found it.
async fn add_host(check: &RemoteCheck, device: &Device, to: &Running<'_>) -> Result<HostRecord> {
    let by = format!("check:{}", check.input.check.name);
    let database = to.database.clone();
    let (check_id, device_id) = (check.id, device.id.clone());
    let saving = async move |host: &HostRecord| {
        database
            .save_unifi_device_host(host, check_id, &device_id)
            .await
    };
    let (host, ()) = to
        .registry
        .add_agentless_with(&hostname(device), &by, saving)
        .await?;
    Ok(host)
}

/// What a device's host is called: its name on the console, or its model and
/// address for one with no name.
fn hostname(device: &Device) -> String {
    let name = device.name.trim();
    if !name.is_empty() && !name.chars().any(char::is_control) {
        // As long as a hostname can be, which is counted in bytes, cut between
        // characters.
        let mut end = name.len().min(crate::registration::MAX_HOSTNAME_LEN);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        return name[..end].to_string();
    }
    let model = device.model.trim();
    match (model.is_empty(), device.mac.is_empty()) {
        (false, false) => format!("{model} {}", device.mac),
        (false, true) => model.to_string(),
        _ => format!("UniFi {}", device.id),
    }
}

/// What's known of a device, kept as its host's facts under `unifi`, which the
/// built-in UniFi template's alerts look for.
fn facts(device: &Device) -> Value {
    let mut unifi = json!({
        "id": device.id,
        "model": device.model,
        "mac": device.mac,
        "ip": device.ip,
        "site": device.site,
        "features": device.features.join(", "),
    });
    if let Some(firmware) = &device.firmware {
        unifi["firmware"] = json!(firmware);
    }
    json!({ "unifi": unifi })
}

/// What the console says of a device, as read at `time`. It gives its uplink's
/// rates in bits a second, which are said in bytes, as every other rate is. What
/// it has no statistic for, as for a device that's offline, has nothing.
fn entries(device: &Device, time: Timestamp) -> Vec<Entry> {
    let mut entries = Entries::at(time, &DESCRIPTIONS);
    entries.read("unifi.up", &[], &json!(device.is_online()));
    entries.read("unifi.state", &[], &json!(device.state));
    entries.read(
        "unifi.firmware_update",
        &[],
        &json!(device.firmware_updatable),
    );
    entries.read("unifi.clients", &[], &json!(device.clients));
    if let Some(statistics) = &device.statistics {
        entries.read("unifi.uptime", &[], &json!(statistics.uptime_sec));
        entries.read("unifi.cpu", &[], &json!(statistics.cpu_utilization_pct));
        entries.read(
            "unifi.memory",
            &[],
            &json!(statistics.memory_utilization_pct),
        );
        let bytes = |bits: Option<u64>| bits.map(|bits| bits as f64 / 8.0);
        let uplink = &statistics.uplink;
        entries.number("unifi.uplink_received", &[], bytes(uplink.rx_rate_bps));
        entries.number("unifi.uplink_sent", &[], bytes(uplink.tx_rate_bps));
        let load = [
            statistics.load_average_1_min,
            statistics.load_average_5_min,
            statistics.load_average_15_min,
        ];
        for (period, average) in LOAD.into_iter().zip(load) {
            if average.is_some() {
                entries.number("unifi.load", &[period], average);
            }
        }
    }
    entries.fill(&METRICS);
    entries.done()
}

/// What's said of a device the console has stopped listing, as of `time`: it
/// isn't up, and there's nothing else to read of it.
fn unlisted(time: Timestamp) -> Vec<Entry> {
    let mut entries = Entries::at(time, &DESCRIPTIONS);
    entries.read("unifi.up", &[], &json!(false));
    entries.fill(&METRICS);
    entries.done()
}

/// Takes what was said of a device at `time`: what's going wrong is kept with its
/// host's, and what was read goes to the writer.
async fn save(to: &Running<'_>, host: &HostRecord, entries: Vec<Entry>, time: Timestamp) {
    if let Err(error) = to.errors.keep(&host.id, &entries).await {
        warn!(
            host_id = host.id,
            error = format!("{error:#}"),
            "saving what's going wrong reading a UniFi device failed"
        );
    }
    let command = WriterCommand::Save(NewSample {
        host_id: host.id.clone(),
        hostname: host.hostname.clone(),
        time,
        entries,
    });
    if to.writer.send(command).await.is_err() {
        warn!("the metrics writer has stopped, so a UniFi device's readings were dropped");
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time};

    use super::*;

    fn device() -> Device {
        Device {
            id: "4d8c3a1e-0000-4000-8000-000000000001".to_string(),
            mac: "74:ac:b9:00:00:01".to_string(),
            name: "Dream Machine".to_string(),
            model: "UDM Pro".to_string(),
            ip: "192.168.1.1".to_string(),
            firmware: Some("4.1.13".to_string()),
            state: "ONLINE".to_string(),
            firmware_updatable: true,
            features: vec!["gateway".to_string()],
            site: "Default".to_string(),
            clients: 4,
            statistics: Some(unifi::Statistics {
                uptime_sec: Some(60),
                cpu_utilization_pct: Some(12.5),
                memory_utilization_pct: None,
                load_average_1_min: Some(0.5),
                load_average_5_min: None,
                load_average_15_min: None,
                uplink: unifi::Uplink {
                    rx_rate_bps: Some(16_000),
                    tx_rate_bps: None,
                },
            }),
        }
    }

    #[test]
    fn a_long_name_is_cut_to_what_a_hostname_holds_between_characters() {
        let long = Device {
            name: "交換機".repeat(100),
            ..device()
        };
        let name = hostname(&long);
        assert!(name.len() <= crate::registration::MAX_HOSTNAME_LEN);
        assert!(crate::registration::checked_hostname(&name).is_ok());
        assert!(name.starts_with("交換機"));
    }

    #[test]
    fn a_device_says_what_the_console_gave_with_rates_in_bytes() {
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries(&device(), time())),
            [
                (of("unifi.up"), json!(true)),
                (of("unifi.state"), json!("ONLINE")),
                (of("unifi.firmware_update"), json!(true)),
                (of("unifi.clients"), json!(4)),
                (of("unifi.uptime"), json!(60)),
                (of("unifi.cpu"), json!(12.5)),
                // Nothing's made up for what the console left out.
                (of("unifi.memory"), Value::Null),
                (of("unifi.uplink_received"), json!(2000.0)),
                (of("unifi.uplink_sent"), Value::Null),
                (of("unifi.load[1 minute]"), json!(0.5)),
            ]
        );

        let mut offline = device();
        offline.state = "OFFLINE".to_string();
        offline.statistics = None;
        let read = said(&entries(&offline, time()));
        assert_eq!(read[0], (of("unifi.up"), json!(false)));
        assert_eq!(read[1], (of("unifi.state"), json!("OFFLINE")));
        // Every metric is said, those with nothing to read as having nothing.
        let mut names: Vec<&str> = read.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        let mut described = METRICS;
        described.sort_unstable();
        assert_eq!(names, described);
        for (name, value) in &read[4..] {
            assert_eq!(value, &Value::Null, "{name}");
        }
    }

    #[test]
    fn a_device_the_console_stopped_listing_is_not_up_and_has_nothing_else() {
        let read = said(&unlisted(time()));
        assert_eq!(read[0], ("unifi.up".to_string(), json!(false)));
        assert_eq!(read.len(), METRICS.len());
        for (name, value) in &read[1..] {
            assert_eq!(value, &Value::Null, "{name}");
        }
    }

    #[test]
    fn a_device_with_no_name_is_called_by_its_model_and_address() {
        let mut device = device();
        assert_eq!(hostname(&device), "Dream Machine");
        device.name = "  ".to_string();
        assert_eq!(hostname(&device), "UDM Pro 74:ac:b9:00:00:01");
        device.model.clear();
        device.mac.clear();
        assert_eq!(
            hostname(&device),
            "UniFi 4d8c3a1e-0000-4000-8000-000000000001"
        );
    }
}

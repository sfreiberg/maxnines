//! Made-up readings, as real agents send them: each collector read on an interval
//! of its own, and each reading an entry for every metric and series it has, dated
//! when it was read. Values change between readings like real ones, because
//! repeated data compresses better than real data does and would make the
//! database look smaller than it'll be.

use std::time::Duration;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use maxnines_protocol::COLLECTORS;
use maxnines_protocol::entries::{Entry, EntryValue, Reading};
use rand::random_range;
use serde_json::{Number, Value, json};

const GIB: u64 = 1024 * 1024 * 1024;

/// What's needed to make up an agent's readings.
#[derive(Clone, Copy)]
pub struct Shape {
    pub cores: usize,
    pub disks: usize,
    pub interfaces: usize,
}

/// The collectors a simulated agent runs, each read on an interval of its own as
/// a real agent's are: what changes quickly every few seconds, the rest less often.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collector {
    Cpu,
    Memory,
    Network,
    Disk,
    Host,
}

impl Collector {
    pub const ALL: [Self; 5] = [
        Self::Cpu,
        Self::Memory,
        Self::Network,
        Self::Disk,
        Self::Host,
    ];

    /// How often it's read.
    pub fn every(self) -> Duration {
        Duration::from_secs(match self {
            Self::Cpu | Self::Memory => 5,
            Self::Network => 15,
            Self::Disk => 60,
            Self::Host => 300,
        })
    }
}

/// One agent's readings, with running totals that only go up as real ones do.
pub struct Readings {
    shape: Shape,
    hot: bool,
    /// Where in its interval each collector is read, so that agents' readings are
    /// spread out as real ones are rather than all due at the same moment.
    offsets: [TimeDelta; Collector::ALL.len()],
    context_switches: u64,
    interrupts: u64,
    /// Pages swapped in and out.
    swapped: (u64, u64),
    disks: Vec<DiskTotals>,
    network_bytes: Vec<(u64, u64)>,
    used_memory_percent: f64,
    used_disk_percent: f64,
    booted_at: DateTime<Utc>,
}

/// A disk's running totals, as an agent sends them: bytes, operations, and the
/// seconds spent reading, writing, busy and queued.
#[derive(Debug, Clone, Copy, Default)]
struct DiskTotals {
    read: u64,
    written: u64,
    reads: u64,
    writes: u64,
    read_secs: f64,
    write_secs: f64,
    busy_secs: f64,
    queued_secs: f64,
}

fn percent_near(value: f64, spread: f64) -> f64 {
    (value + random_range(-spread..spread)).clamp(0.0, 100.0)
}

/// What a collector read for one metric and series.
fn entry(metric: &str, series: &[&str], time: DateTime<Utc>, value: EntryValue) -> Entry {
    Entry {
        metric: metric.to_string(),
        series: series.iter().map(|part| part.to_string()).collect(),
        time,
        reading: Reading::Value(value),
        unit: None,
    }
}

fn whole(value: u64) -> EntryValue {
    EntryValue::Number(value.into())
}

fn float(value: f64) -> EntryValue {
    EntryValue::Number(Number::from_f64(value).expect("made-up readings are finite"))
}

fn text(value: &str) -> EntryValue {
    EntryValue::Text(value.to_string())
}

impl Readings {
    pub fn new(shape: Shape, hot: bool) -> Self {
        let uptime = TimeDelta::seconds(random_range(3_600..10_000_000));
        let offsets = Collector::ALL.map(|collector| {
            let every = collector.every().as_millis() as i64;
            TimeDelta::milliseconds(random_range(0..every))
        });
        Self {
            shape,
            hot,
            offsets,
            context_switches: random_range(0..1_000_000_000),
            interrupts: random_range(0..1_000_000_000),
            swapped: (0, 0),
            disks: vec![DiskTotals::default(); shape.disks],
            network_bytes: vec![(0, 0); shape.interfaces],
            used_memory_percent: random_range(20.0..80.0),
            used_disk_percent: random_range(20.0..80.0),
            booted_at: maxnines_protocol::time::now() - uptime,
        }
    }

    /// Everything read after `after`, up to and including `until`: each collector
    /// whose interval came round in that time, as often as it did, dated when it
    /// was read. An agent sends this when it's read anything, and nothing when it
    /// hasn't.
    pub fn read_between(&mut self, after: DateTime<Utc>, until: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Vec::new();
        for (collector, offset) in Collector::ALL.into_iter().zip(self.offsets) {
            for time in read_times(collector.every(), offset, after, until) {
                entries.extend(self.read(collector, time));
            }
        }
        entries.sort_by_key(|entry| entry.time);
        entries
    }

    /// What one collector reads at `time`.
    pub fn read(&mut self, collector: Collector, time: DateTime<Utc>) -> Vec<Entry> {
        match collector {
            Collector::Cpu => self.cpu(time),
            Collector::Memory => self.memory(time),
            Collector::Network => self.network(time),
            Collector::Disk => self.disk(time),
            Collector::Host => self.host(time),
        }
    }

    fn cpu(&mut self, time: DateTime<Utc>) -> Vec<Entry> {
        let usage = if self.hot {
            99.0
        } else {
            random_range(2.0..60.0)
        };
        self.context_switches += random_range(1_000..50_000);
        self.interrupts += random_range(1_000..50_000);
        let mut entries = vec![entry("cpu.usage", &[], time, float(usage))];
        for core in 0..self.shape.cores {
            let used = float(percent_near(usage, 15.0));
            entries.push(entry("cpu.cores", &[&core.to_string()], time, used));
        }
        for (period, divisor) in [
            ("1 minute", 20.0),
            ("5 minutes", 22.0),
            ("15 minutes", 25.0),
        ] {
            entries.push(entry("cpu.load", &[period], time, float(usage / divisor)));
        }
        for (kind, percent) in [
            ("User", usage * 0.7),
            ("System", usage * 0.3),
            ("Nice", 0.0),
            ("Interrupt", 0.0),
            ("Idle", 100.0 - usage),
        ] {
            entries.push(entry("cpu.time", &[kind], time, float(percent)));
        }
        let context_switches = whole(self.context_switches);
        entries.push(entry("cpu.context_switches", &[], time, context_switches));
        entries.push(entry("cpu.interrupts", &[], time, whole(self.interrupts)));
        entries
    }

    fn memory(&mut self, time: DateTime<Utc>) -> Vec<Entry> {
        let total = 32 * GIB;
        let percent = percent_near(self.used_memory_percent, 3.0);
        let used = (total as f64 * percent / 100.0) as u64;
        let swap_total = 4 * GIB;
        let swap_used = random_range(0..GIB);
        let swap_percent = swap_used as f64 / swap_total as f64 * 100.0;
        self.swapped.0 += random_range(0..100);
        self.swapped.1 += random_range(0..100);
        let mut entries = vec![
            entry("memory.usage", &["Memory"], time, float(percent)),
            entry("memory.usage", &["Swap"], time, float(swap_percent)),
            entry("memory.total", &[], time, whole(total)),
            entry("memory.used", &[], time, whole(used)),
            entry("memory.available", &[], time, whole(total - used)),
            entry("memory.swap_total", &[], time, whole(swap_total)),
            entry("memory.swap_used", &[], time, whole(swap_used)),
            entry(
                "memory.swap_activity",
                &["Pages in"],
                time,
                whole(self.swapped.0),
            ),
            entry(
                "memory.swap_activity",
                &["Pages out"],
                time,
                whole(self.swapped.1),
            ),
        ];
        // What Linux breaks its memory down into.
        for (kind, share) in [
            ("Active", 0.5),
            ("Inactive", 0.3),
            ("Cached", 0.15),
            ("Buffers", 0.02),
            ("Slab", 0.02),
            ("Shared", 0.01),
        ] {
            let bytes = (used as f64 * share) as u64;
            entries.push(entry("memory.detail", &[kind], time, whole(bytes)));
        }
        entries.push(entry("memory.detail", &["Free"], time, whole(total - used)));
        entries
    }

    fn disk(&mut self, time: DateTime<Utc>) -> Vec<Entry> {
        let total = 500 * GIB;
        let used = (total as f64 * self.used_disk_percent / 100.0) as u64;
        let inodes_total = 30_000_000.0;
        let mut entries = Vec::new();
        for (index, disk) in self.disks.iter_mut().enumerate() {
            disk.read += random_range(0..50_000_000);
            disk.written += random_range(0..50_000_000);
            let (reads, writes) = (random_range(0..7_500), random_range(0..7_500));
            disk.reads += reads;
            disk.writes += writes;
            disk.read_secs += reads as f64 * random_range(0.0001..0.01);
            disk.write_secs += writes as f64 * random_range(0.0001..0.01);
            // Up to 40% of the time between two readings, and two at a time.
            disk.busy_secs += random_range(0.0..6.0);
            disk.queued_secs += random_range(0.0..30.0);
            let mount_point = match index {
                0 => "/".to_string(),
                other => format!("/data{other}"),
            };
            let device = format!("sd{}", char::from(b'a' + (index % 26) as u8));
            let inodes_used = random_range(100_000.0..2_000_000.0);
            let values = [
                ("disk.usage", float(self.used_disk_percent)),
                ("disk.inodes", float(inodes_used / inodes_total * 100.0)),
                ("disk.total", whole(total)),
                ("disk.used", whole(used)),
                ("disk.available", whole(total - used)),
                ("disk.read", whole(disk.read)),
                ("disk.written", whole(disk.written)),
                ("disk.read_ops", whole(disk.reads)),
                ("disk.write_ops", whole(disk.writes)),
                ("disk._read_secs", float(disk.read_secs)),
                ("disk._write_secs", float(disk.write_secs)),
                ("disk._busy_secs", float(disk.busy_secs)),
                ("disk._queued_secs", float(disk.queued_secs)),
                ("disk.device", text(&device)),
                ("disk.file_system", text("ext4")),
                ("disk.kind", text("SSD")),
                ("disk.removable", EntryValue::Bool(false)),
                ("disk.read_only", EntryValue::Bool(false)),
            ];
            for (metric, value) in values {
                entries.push(entry(metric, &[&mount_point], time, value));
            }
        }
        entries
    }

    fn network(&mut self, time: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Vec::new();
        for (index, (received, transmitted)) in self.network_bytes.iter_mut().enumerate() {
            *received += random_range(0..5_000_000);
            *transmitted += random_range(0..5_000_000);
            let values = [
                ("network.received", whole(*received)),
                ("network.transmitted", whole(*transmitted)),
                ("network.packets.received", whole(*received / 1000)),
                ("network.packets.transmitted", whole(*transmitted / 1000)),
                ("network.errors.received", whole(0)),
                ("network.errors.transmitted", whole(0)),
                ("network.drops.received", whole(0)),
                ("network.drops.transmitted", whole(0)),
                ("network.link", EntryValue::Bool(true)),
            ];
            let interface = format!("eth{index}");
            for (metric, value) in values {
                entries.push(entry(metric, &[&interface], time, value));
            }
        }
        entries
    }

    fn host(&self, time: DateTime<Utc>) -> Vec<Entry> {
        let uptime = (time - self.booted_at).num_seconds().max(0) as u64;
        let booted_at = self.booted_at.to_rfc3339_opts(SecondsFormat::AutoSi, true);
        vec![
            entry("host.uptime", &[], time, whole(uptime)),
            entry("host.booted_at", &[], time, text(&booted_at)),
        ]
    }
}

/// The moments after `after`, up to and including `until`, that are `offset` into
/// an interval of `every`, counting intervals from the epoch.
fn read_times(
    every: Duration,
    offset: TimeDelta,
    after: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
    let every = every.as_millis() as i64;
    let soonest = after.timestamp_millis() + 1;
    let first = soonest + (offset.num_milliseconds() - soonest).rem_euclid(every);
    (first..=until.timestamp_millis())
        .step_by(every as usize)
        .filter_map(DateTime::from_timestamp_millis)
        .collect()
}

/// Facts that differ between agents, so filters and rules have something to match.
pub fn facts(index: usize, hostname: &str, build: u64) -> Value {
    let (family, name, version) = match index % 10 {
        0 => ("windows", "Windows Server", "2022"),
        1 => ("freebsd", "FreeBSD", "14.1"),
        2..=4 => ("linux", "Debian GNU/Linux", "12"),
        _ => ("linux", "Ubuntu", "24.04"),
    };
    let role = ["web", "db", "cache", "worker"][index % 4];
    json!({
        "os": {
            "family": family,
            "name": name,
            "version": version,
            "long_version": format!("{name} {version}"),
        },
        "host": { "name": hostname, "arch": "x86_64" },
        "cpu": { "model": "Simulated CPU", "logical_cores": 8 },
        "memory": { "total_bytes": 32 * GIB },
        "agent": { "version": "loadtest", "collectors": COLLECTORS },
        "custom": { "role": role, "build": build, "tags": ["loadtest", role] },
    })
}

#[cfg(test)]
mod tests {
    use maxnines_protocol::descriptions::Unit;

    use super::*;

    const SHAPE: Shape = Shape {
        cores: 4,
        disks: 2,
        interfaces: 3,
    };

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    /// The series an entry of `metric` has among `entries`.
    fn series_of(entries: &[Entry], metric: &str) -> Vec<Vec<String>> {
        let of_metric = entries.iter().filter(|entry| entry.metric == metric);
        of_metric.map(|entry| entry.series.clone()).collect()
    }

    fn value_of(entries: &[Entry], metric: &str, series: &[&str]) -> f64 {
        let entry = entries
            .iter()
            .find(|entry| entry.metric == metric && entry.series == series)
            .unwrap();
        let Reading::Value(EntryValue::Number(number)) = &entry.reading else {
            panic!("{entry:?}");
        };
        number.as_f64().unwrap()
    }

    fn read(readings: &mut Readings, collector: Collector) -> Vec<Entry> {
        readings.read(collector, at(0))
    }

    #[test]
    fn readings_have_what_was_asked_for() {
        let mut readings = Readings::new(SHAPE, false);

        let cpu = read(&mut readings, Collector::Cpu);
        assert_eq!(series_of(&cpu, "cpu.cores").len(), 4);
        assert_eq!(series_of(&cpu, "cpu.usage"), [Vec::<String>::new()]);
        let disk = read(&mut readings, Collector::Disk);
        assert_eq!(series_of(&disk, "disk.usage"), [["/"], ["/data1"]]);
        let network = read(&mut readings, Collector::Network);
        assert_eq!(
            series_of(&network, "network.received"),
            [["eth0"], ["eth1"], ["eth2"]]
        );
        let memory = read(&mut readings, Collector::Memory);
        assert_eq!(series_of(&memory, "memory.usage"), [["Memory"], ["Swap"]]);
    }

    /// The server reads each as a real agent's collector describes it.
    #[test]
    fn every_entry_is_as_its_collector_describes_it() {
        let mut readings = Readings::new(SHAPE, false);
        for collector in Collector::ALL {
            let mut read_by = std::collections::BTreeSet::new();
            for entry in read(&mut readings, collector) {
                let (by, description) = maxnines_collectors::descriptions::by_collector()
                    .find_map(|(by, table)| {
                        let description = table.iter().find(|d| d.name == entry.metric)?;
                        Some((by, description))
                    })
                    .unwrap_or_else(|| panic!("nothing describes {}", entry.metric));
                read_by.insert(by);
                assert_eq!(entry.series.len(), description.labels.len(), "{entry:?}");
                let Reading::Value(value) = &entry.reading else {
                    panic!("{entry:?}");
                };
                let fits = match description.unit {
                    Unit::YesOrNo => matches!(value, EntryValue::Bool(_)),
                    Unit::Text | Unit::Time => matches!(value, EntryValue::Text(_)),
                    _ => matches!(value, EntryValue::Number(_)),
                };
                assert!(fits, "{entry:?}");
            }
            // All of it is what one collector an agent has reads.
            assert_eq!(read_by.len(), 1, "{collector:?}: {read_by:?}");
            assert!(
                read_by.iter().all(|by| COLLECTORS.contains(by)),
                "{read_by:?}"
            );
        }
    }

    #[test]
    fn running_totals_only_go_up() {
        let mut readings = Readings::new(SHAPE, false);
        let mut previous = 0.0;
        for _ in 0..20 {
            let network = read(&mut readings, Collector::Network);
            let total = value_of(&network, "network.received", &["eth0"]);
            assert!(total >= previous);
            previous = total;
        }
    }

    #[test]
    fn values_change_between_readings() {
        let mut readings = Readings::new(SHAPE, false);
        let usage =
            |readings: &mut Readings| value_of(&read(readings, Collector::Cpu), "cpu.usage", &[]);
        assert_ne!(usage(&mut readings), usage(&mut readings));
    }

    #[test]
    fn hot_agents_report_high_cpu() {
        let cpu = read(&mut Readings::new(SHAPE, true), Collector::Cpu);
        assert_eq!(value_of(&cpu, "cpu.usage", &[]), 99.0);
        for _ in 0..50 {
            let cpu = read(&mut Readings::new(SHAPE, false), Collector::Cpu);
            assert!(value_of(&cpu, "cpu.usage", &[]) < 90.0);
        }
    }

    #[test]
    fn percentages_stay_in_range() {
        for _ in 0..100 {
            let cpu = read(&mut Readings::new(SHAPE, true), Collector::Cpu);
            for core in 0..4 {
                let used = value_of(&cpu, "cpu.cores", &[&core.to_string()]);
                assert!((0.0..=100.0).contains(&used));
            }
        }
    }

    #[test]
    fn each_collector_is_read_on_its_own_interval() {
        let mut readings = Readings::new(SHAPE, false);

        let minute = readings.read_between(at(0), at(60));

        let count = |metric: &str, series: &[&str]| {
            let of = |entry: &&Entry| entry.metric == metric && entry.series == series;
            minute.iter().filter(of).count()
        };
        assert_eq!(count("cpu.usage", &[]), 12);
        assert_eq!(count("memory.usage", &["Memory"]), 12);
        assert_eq!(count("network.received", &["eth0"]), 4);
        assert_eq!(count("disk.usage", &["/"]), 1);
        assert!(count("host.uptime", &[]) <= 1);
        // Each dated when it was read, which is within the time asked about.
        assert!(minute.is_sorted_by_key(|entry| entry.time));
        assert!(
            minute
                .iter()
                .all(|entry| at(0) < entry.time && entry.time <= at(60))
        );
    }

    #[test]
    fn readings_one_after_another_leave_nothing_out_and_say_nothing_twice() {
        let every = Duration::from_secs(5);
        let offset = TimeDelta::milliseconds(2000);

        // Read at 2s, 7s, 12s and so on.
        assert_eq!(read_times(every, offset, at(0), at(7)), [at(2), at(7)]);
        assert_eq!(read_times(every, offset, at(7), at(12)), [at(12)]);
        assert!(read_times(every, offset, at(12), at(16)).is_empty());
        assert_eq!(read_times(every, offset, at(16), at(17)), [at(17)]);
    }

    #[test]
    fn facts_differ_between_agents() {
        let families: std::collections::BTreeSet<String> = (0..10)
            .map(|index| facts(index, "h", 0)["os"]["family"].to_string())
            .collect();
        assert_eq!(families.len(), 3);
    }

    #[test]
    fn a_new_build_changes_the_facts() {
        assert_ne!(facts(1, "h", 1), facts(1, "h", 2));
    }
}

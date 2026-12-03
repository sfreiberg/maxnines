//! Made-up readings, as real agents send them: the collectors their config turns
//! on, each read on the config's interval or, for what's slow to change, on an
//! interval of its own, and each reading an entry for every metric and series it
//! has, dated when it was read. Values change between readings like real ones,
//! because repeated data compresses better than real data does and would make the
//! database look smaller than it'll be. They're what a Linux host reads, as most
//! hosts are, whatever its facts say it is.

use std::time::Duration;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use maxnines_protocol::entries::{Entry, EntryValue, Reading};
use maxnines_protocol::{AgentConfig, COLLECTORS};
use rand::random_range;
use serde_json::{Number, Value, json};

const GIB: u64 = 1024 * 1024 * 1024;

/// The interval the built-in Host rule reads on, which every host gets.
const HOST_RULE_INTERVAL: Duration = Duration::from_secs(15);

/// What's needed to make up an agent's readings.
#[derive(Clone, Copy)]
pub struct Shape {
    pub cores: usize,
    pub disks: usize,
    pub interfaces: usize,
}

/// The collectors a simulated agent can run: what the built-in Host rule turns on
/// for every host, and the agent's own use of it, which every agent reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collector {
    Agent,
    Host,
    Cpu,
    Memory,
    Disk,
    Network,
    System,
    TimeSync,
    Smart,
    Raid,
    Updates,
}

impl Collector {
    pub const ALL: [Self; 11] = [
        Self::Agent,
        Self::Host,
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Network,
        Self::System,
        Self::TimeSync,
        Self::Smart,
        Self::Raid,
        Self::Updates,
    ];

    /// Its name in a config, and in what describes its metrics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Host => "host",
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Disk => "disk",
            Self::Network => "network",
            Self::System => "system",
            Self::TimeSync => "time_sync",
            Self::Smart => "smart",
            Self::Raid => "raid",
            Self::Updates => "updates",
        }
    }

    /// How often it's read with the config's `interval`: on it, but for what a real
    /// Linux agent reads on an interval of its own as slow to change or costly.
    pub fn every(self, interval: Duration) -> Duration {
        match self {
            Self::Smart => Duration::from_secs(15 * 60),
            Self::Raid => Duration::from_secs(60),
            Self::Updates => Duration::from_secs(60 * 60),
            _ => interval,
        }
    }

    /// Whether `config` has it read. The agent's own use is read whatever it says.
    fn is_on(self, config: &AgentConfig) -> bool {
        self == Self::Agent
            || config
                .collectors
                .get(self.name())
                .is_some_and(|settings| settings.enabled)
    }
}

/// What the built-in Host rule turns on for every host.
const HOST_RULE: [Collector; 10] = [
    Collector::Host,
    Collector::Cpu,
    Collector::Memory,
    Collector::Disk,
    Collector::Network,
    Collector::System,
    Collector::Smart,
    Collector::Raid,
    Collector::Updates,
    Collector::TimeSync,
];

/// Where in its interval a collector is first read, so that agents' readings are
/// spread out as real ones are rather than all due at the same moment.
fn offset_within(every: Duration) -> TimeDelta {
    TimeDelta::milliseconds(random_range(0..every.as_millis() as i64))
}

/// One agent's readings, with running totals that only go up as real ones do.
pub struct Readings {
    shape: Shape,
    hot: bool,
    /// The config's interval.
    interval: Duration,
    /// The collectors it reads, each with where in its interval it's read.
    reading: Vec<(Collector, TimeDelta)>,
    context_switches: u64,
    interrupts: u64,
    /// Pages swapped in and out.
    swapped: (u64, u64),
    disks: Vec<DiskTotals>,
    network_bytes: Vec<(u64, u64)>,
    used_memory_percent: f64,
    used_disk_percent: f64,
    booted_at: DateTime<Utc>,
    started_at: DateTime<Utc>,
    pending_updates: u64,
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

/// A reading that worked and had nothing for `metric`.
fn nothing(metric: &str, series: &[&str], time: DateTime<Utc>) -> Entry {
    Entry {
        reading: Reading::Nothing,
        ..entry(metric, series, time, EntryValue::Bool(false))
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
    /// Readings as the built-in Host rule has them taken, which is the config a
    /// real agent has kept from before until the server sends it another.
    pub fn new(shape: Shape, hot: bool) -> Self {
        let uptime = TimeDelta::seconds(random_range(3_600..10_000_000));
        let now = maxnines_protocol::time::now();
        let mut readings = Self {
            shape,
            hot,
            interval: HOST_RULE_INTERVAL,
            reading: Vec::new(),
            context_switches: random_range(0..1_000_000_000),
            interrupts: random_range(0..1_000_000_000),
            swapped: (0, 0),
            disks: vec![DiskTotals::default(); shape.disks],
            network_bytes: vec![(0, 0); shape.interfaces],
            used_memory_percent: random_range(20.0..80.0),
            used_disk_percent: random_range(20.0..80.0),
            booted_at: now - uptime,
            started_at: now - TimeDelta::seconds(random_range(60..uptime.num_seconds())),
            pending_updates: random_range(0..40),
        };
        readings.reading = Collector::ALL
            .into_iter()
            .filter(|collector| *collector == Collector::Agent || HOST_RULE.contains(collector))
            .map(|collector| {
                (
                    collector,
                    offset_within(collector.every(HOST_RULE_INTERVAL)),
                )
            })
            .collect();
        readings
    }

    /// Reads what `config` turns on, on its interval, from now on, as a real agent
    /// does when it's sent a config. A collector read as often as before keeps its
    /// place in its interval, as one a real agent keeps running does.
    pub fn follow(&mut self, config: &AgentConfig) {
        let before = std::mem::take(&mut self.reading);
        let was_every = |collector: Collector| collector.every(self.interval);
        let reading = Collector::ALL
            .into_iter()
            .filter(|collector| collector.is_on(config))
            .map(|collector| {
                let every = collector.every(config.interval);
                let kept = before
                    .iter()
                    .find(|(was, _)| *was == collector && was_every(collector) == every)
                    .map(|(_, offset)| *offset);
                (collector, kept.unwrap_or_else(|| offset_within(every)))
            })
            .collect();
        self.reading = reading;
        self.interval = config.interval;
    }

    /// Everything read after `after`, up to and including `until`: each collector
    /// whose interval came round in that time, as often as it did, dated when it
    /// was read. An agent sends this when it's read anything, and nothing when it
    /// hasn't.
    pub fn read_between(&mut self, after: DateTime<Utc>, until: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Vec::new();
        for (collector, offset) in self.reading.clone() {
            for time in read_times(collector.every(self.interval), offset, after, until) {
                entries.extend(self.read(collector, time));
            }
        }
        entries.sort_by_key(|entry| entry.time);
        entries
    }

    /// What one collector reads at `time`.
    pub fn read(&mut self, collector: Collector, time: DateTime<Utc>) -> Vec<Entry> {
        match collector {
            Collector::Agent => self.agent(time),
            Collector::Host => self.host(time),
            Collector::Cpu => self.cpu(time),
            Collector::Memory => self.memory(time),
            Collector::Disk => self.disk(time),
            Collector::Network => self.network(time),
            Collector::System => system(time),
            Collector::TimeSync => time_sync(time),
            Collector::Smart => self.smart(time),
            Collector::Raid => raid(time),
            Collector::Updates => self.updates(time),
        }
    }

    fn agent(&self, time: DateTime<Utc>) -> Vec<Entry> {
        let uptime = (time - self.started_at).num_seconds().max(0) as u64;
        vec![
            entry(
                "agent.memory",
                &[],
                time,
                whole(random_range(15..40) * 1024 * 1024),
            ),
            entry("agent.cpu", &[], time, float(random_range(0.0..1.5))),
            entry("agent.uptime", &[], time, whole(uptime)),
        ]
    }

    /// Each disk's drive, named as a real agent names a drive it's read.
    fn smart(&self, time: DateTime<Utc>) -> Vec<Entry> {
        let uptime = (time - self.booted_at).num_seconds().max(0) as u64;
        let mut entries = Vec::new();
        for index in 0..self.shape.disks {
            let serial = format!("SIM{index:05}");
            let drive = format!("Simulated SSD {serial}");
            let device = format!("/dev/sd{}", char::from(b'a' + (index % 26) as u8));
            let values = [
                ("smart.healthy", EntryValue::Bool(true)),
                ("smart.temperature", whole(random_range(30..45))),
                ("smart.power_on", whole(uptime + 20_000_000)),
                ("smart.power_cycles", whole(120)),
                ("smart.reallocated", whole(0)),
                ("smart.pending", whole(0)),
                ("smart.uncorrectable", whole(0)),
                ("smart.crc_errors", whole(0)),
                ("smart.used", whole(7)),
                ("smart.device", text(&device)),
                ("smart.model", text("Simulated SSD")),
                ("smart.serial", text(&serial)),
                ("smart.protocol", text("ATA")),
                ("smart.asleep", EntryValue::Bool(false)),
            ];
            for (metric, value) in values {
                entries.push(entry(metric, &[&drive], time, value));
            }
            // What only an NVMe drive says, and what the agent noticed of it.
            for metric in [
                "smart.spare",
                "smart.spare_threshold",
                "smart.media_errors",
                "smart.unsafe_shutdowns",
                "smart.critical_warning",
                "smart.note",
            ] {
                entries.push(nothing(metric, &[&drive], time));
            }
        }
        entries
    }

    fn updates(&mut self, time: DateTime<Utc>) -> Vec<Entry> {
        // Updates come out, and now and then they're installed.
        self.pending_updates = match random_range(0..10) {
            0 => 0,
            _ => self.pending_updates + random_range(0..3),
        };
        vec![
            entry("updates.pending", &[], time, whole(self.pending_updates)),
            entry(
                "updates.security",
                &[],
                time,
                whole(self.pending_updates / 4),
            ),
            nothing("updates.vulnerable", &[], time),
            entry(
                "updates.reboot_required",
                &[],
                time,
                EntryValue::Bool(false),
            ),
            entry(
                "updates.lists_age",
                &[],
                time,
                whole(random_range(60..86_400)),
            ),
            entry("updates.manager", &[], time, text("apt")),
            nothing("updates.note", &[], time),
        ]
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

/// What a Linux host's limits and connections are.
fn system(time: DateTime<Utc>) -> Vec<Entry> {
    let open_files = random_range(2_000..20_000);
    let processes = random_range(150..600);
    let threads = processes * random_range(2..6);
    let tracked = random_range(100..5_000);
    let (open_limit, process_limit, thread_limit, tracked_limit) =
        (9_223_372_036_854_775_807_u64, 4_194_304, 252_000, 262_144);
    let established = random_range(10..400);
    let tcp = [
        ("Established", established),
        ("Listening", 12),
        ("Time wait", random_range(0..200)),
        ("Close wait", random_range(0..5)),
    ];
    let mut entries = vec![
        entry("system.open_files", &["Open"], time, whole(open_files)),
        entry("system.open_files", &["Limit"], time, whole(open_limit)),
        entry(
            "system.open_files_used",
            &[],
            time,
            float(open_files as f64 / open_limit as f64 * 100.0),
        ),
        entry("system.processes", &["Running"], time, whole(processes)),
        entry("system.processes", &["Limit"], time, whole(process_limit)),
        entry(
            "system.processes_used",
            &[],
            time,
            float(processes as f64 / process_limit as f64 * 100.0),
        ),
        entry("system.threads", &["Running"], time, whole(threads)),
        entry("system.threads", &["Limit"], time, whole(thread_limit)),
        entry(
            "system.threads_used",
            &[],
            time,
            float(threads as f64 / thread_limit as f64 * 100.0),
        ),
        entry("system.conntrack", &["Tracked"], time, whole(tracked)),
        entry("system.conntrack", &["Limit"], time, whole(tracked_limit)),
        entry(
            "system.conntrack_used",
            &[],
            time,
            float(tracked as f64 / tracked_limit as f64 * 100.0),
        ),
        entry("system.sessions", &[], time, whole(random_range(0..4))),
        entry("system.failed_services", &[], time, whole(0)),
        nothing("system.failed_service_names", &[], time),
    ];
    for (state, count) in tcp {
        entries.push(entry("system.tcp", &[state], time, whole(count)));
    }
    let total = tcp.iter().map(|(_, count)| count).sum::<u64>();
    entries.push(entry("system.tcp_total", &[], time, whole(total)));
    entries
}

/// A Linux clock kept in sync, which says nothing of what only Windows reads.
fn time_sync(time: DateTime<Utc>) -> Vec<Entry> {
    vec![
        entry("time_sync.synced", &[], time, EntryValue::Bool(true)),
        entry(
            "time_sync.max_error",
            &[],
            time,
            float(random_range(0.001..0.05)),
        ),
        nothing("time_sync.offset", &[], time),
        nothing("time_sync.sources", &[], time),
        nothing("time_sync.problem", &[], time),
    ]
}

/// A host with no arrays, as most are: a look that found none says nothing of
/// any of them.
fn raid(time: DateTime<Utc>) -> Vec<Entry> {
    maxnines_collectors::descriptions::RAID
        .iter()
        .map(|description| nothing(description.name, &[], time))
        .collect()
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
    use maxnines_collectors::descriptions::AGENT_COLLECTOR;
    use maxnines_protocol::descriptions::{Description, Unit};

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

    /// What describes the metrics of the real collector `collector` stands for.
    fn described(collector: Collector) -> &'static [Description] {
        maxnines_collectors::descriptions::by_collector()
            .find(|(name, _)| *name == collector.name())
            .map(|(_, table)| table)
            .unwrap_or_else(|| panic!("no collector is called {}", collector.name()))
    }

    /// The server reads each as the real collector describes it.
    #[test]
    fn every_entry_is_as_its_collector_describes_it() {
        let mut readings = Readings::new(SHAPE, false);
        for collector in Collector::ALL {
            let name = collector.name();
            assert!(
                COLLECTORS.contains(&name) || name == AGENT_COLLECTOR,
                "{name}"
            );
            for entry in read(&mut readings, collector) {
                let description = described(collector)
                    .iter()
                    .find(|description| description.name == entry.metric)
                    .unwrap_or_else(|| panic!("{name} doesn't describe {}", entry.metric));
                assert!(description.is_sent(), "{entry:?}");
                assert!(entry.series.len() <= description.labels.len(), "{entry:?}");
                let value = match &entry.reading {
                    Reading::Value(value) => value,
                    Reading::Nothing => continue,
                    Reading::Error(_) => panic!("{entry:?}"),
                };
                assert_eq!(entry.series.len(), description.labels.len(), "{entry:?}");
                let fits = match description.unit {
                    Unit::YesOrNo => matches!(value, EntryValue::Bool(_)),
                    Unit::Text | Unit::Time => matches!(value, EntryValue::Text(_)),
                    _ => matches!(value, EntryValue::Number(_)),
                };
                assert!(fits, "{entry:?}");
            }
        }
    }

    /// As a real collector's reading has an entry for every metric it sends.
    #[test]
    fn every_reading_has_an_entry_for_every_metric_its_collector_sends() {
        let mut readings = Readings::new(SHAPE, false);
        for collector in Collector::ALL {
            let entries = read(&mut readings, collector);
            for description in described(collector).iter().filter(|d| d.is_sent()) {
                assert!(
                    entries.iter().any(|entry| entry.metric == description.name),
                    "{collector:?} has nothing for {}",
                    description.name
                );
            }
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

    fn count(entries: &[Entry], metric: &str, series: &[&str]) -> usize {
        let of = |entry: &&Entry| entry.metric == metric && entry.series == series;
        entries.iter().filter(of).count()
    }

    fn config(settings: Value) -> AgentConfig {
        serde_json::from_value(settings).unwrap()
    }

    /// Until it's sent a config, what it read with before: the built-in Host rule's.
    #[test]
    fn collectors_are_read_as_the_host_rule_has_them_at_first() {
        let mut readings = Readings::new(SHAPE, false);

        let minute = readings.read_between(at(0), at(60));

        // On the rule's interval of 15 seconds.
        for (metric, series) in [
            ("cpu.usage", &[][..]),
            ("memory.usage", &["Memory"]),
            ("network.received", &["eth0"]),
            ("disk.usage", &["/"]),
            ("host.uptime", &[]),
            ("system.processes_used", &[]),
            ("time_sync.synced", &[]),
            ("agent.memory", &[]),
        ] {
            assert_eq!(count(&minute, metric, series), 4, "{metric}");
        }
        // And what's slow to change on intervals of its own.
        assert_eq!(count(&minute, "raid.degraded", &[]), 1);
        assert!(count(&minute, "smart.healthy", &["Simulated SSD SIM00000"]) <= 1);
        assert!(count(&minute, "updates.pending", &[]) <= 1);
        // Each dated when it was read, which is within the time asked about.
        assert!(minute.is_sorted_by_key(|entry| entry.time));
        assert!(
            minute
                .iter()
                .all(|entry| at(0) < entry.time && entry.time <= at(60))
        );
    }

    #[test]
    fn a_config_says_what_is_read_and_how_often() {
        let mut readings = Readings::new(SHAPE, false);

        readings.follow(&config(json!({
            "interval_secs": 30,
            "collectors": { "cpu": { "enabled": true }, "disk": { "enabled": false } },
        })));
        let minute = readings.read_between(at(0), at(60));

        assert_eq!(count(&minute, "cpu.usage", &[]), 2);
        // The agent's own use, which every agent reads.
        assert_eq!(count(&minute, "agent.memory", &[]), 2);
        assert_eq!(count(&minute, "disk.usage", &["/"]), 0);
        assert_eq!(count(&minute, "memory.usage", &["Memory"]), 0);
    }

    #[test]
    fn a_collector_read_as_often_as_before_keeps_its_place() {
        let mut readings = Readings::new(SHAPE, false);
        let place = |readings: &Readings, collector| {
            let found = readings.reading.iter().find(|(c, _)| *c == collector);
            found.map(|(_, offset)| *offset)
        };
        let (cpu, raid) = (
            place(&readings, Collector::Cpu),
            place(&readings, Collector::Raid),
        );

        readings.follow(&config(json!({
            "interval_secs": 15,
            "collectors": { "cpu": { "enabled": true }, "raid": { "enabled": true } },
        })));
        assert_eq!(place(&readings, Collector::Cpu), cpu);
        assert_eq!(place(&readings, Collector::Raid), raid);

        readings.follow(&config(json!({
            "interval_secs": 60,
            "collectors": { "cpu": { "enabled": true }, "raid": { "enabled": true } },
        })));
        // RAID is read every minute whatever the interval.
        assert_eq!(place(&readings, Collector::Raid), raid);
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

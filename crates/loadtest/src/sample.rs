//! Made-up readings, as real agents send them: the collectors their config turns
//! on, each read on the config's interval or on the schedule of its own a real
//! agent reads it on, and each reading an entry for every metric and series it
//! has, dated when it was read. Values change between readings like real ones,
//! because repeated data compresses better than real data does and would make the
//! database look smaller than it'll be. They're what a Linux host reads, as most
//! hosts are, whatever its facts say it is.
//!
//! What's read at a moment is what the config of that moment had read, and a
//! running total is what it had come to by then, however late the reading's made
//! up and in whatever order: a sample saved from before and sent after live ones
//! holds what was read when it was taken, as a real agent's does.

use std::f64::consts::TAU;
use std::ops::Range;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use maxnines_collectors::entries::Entries;
use maxnines_collectors::{Schedule, descriptions, schedules};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::{Entry, EntryValue};
use maxnines_protocol::{AgentConfig, COLLECTORS};
use rand::random_range;
use serde_json::{Number, Value, json};

const GIB: u64 = 1024 * 1024 * 1024;

/// The template the built-in Host rule, which every host gets, ships in.
const HOST_TEMPLATE: &str = include_str!("../../server/templates/host.hcl");

/// The built-in Host rule's config, which is what a real agent has kept from
/// before until the server sends it another.
pub fn host_rule() -> Result<AgentConfig> {
    let template = maxnines_protocol::templates::parse(HOST_TEMPLATE)
        .context("reading the built-in Host template")?;
    let config = template
        .config
        .context("the built-in Host template has no config")?;
    serde_json::from_value(Value::Object(config)).context("reading the Host rule's config")
}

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
            Self::Agent => descriptions::AGENT_COLLECTOR,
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

    /// When a real Linux agent reads it.
    fn schedule(self) -> Schedule {
        match self {
            Self::Smart => schedules::SMART,
            Self::Raid => schedules::RAID,
            Self::Updates => schedules::UPDATES,
            _ => Schedule::INTERVAL,
        }
    }

    /// How often it's read with the config's `interval`.
    pub fn every(self, interval: Duration) -> Duration {
        self.schedule().every.unwrap_or(interval)
    }

    /// What describes its metrics.
    fn described(self) -> &'static [Description] {
        descriptions::by_collector()
            .find(|(name, _)| *name == self.name())
            .map_or(&[], |(_, table)| table)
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

/// Where in its interval a collector that starts at `start` is read: the first
/// time within as long as its schedule gives a first reading, which is one
/// interval for most, so agents' readings are spread out as real ones are.
fn place(collector: Collector, every: Duration, start: DateTime<Utc>) -> TimeDelta {
    let first_within = collector.schedule().first_within.unwrap_or(every);
    let first = start.timestamp_millis() + random_range(1..=first_within.as_millis() as i64);
    TimeDelta::milliseconds(first.rem_euclid(every.as_millis() as i64))
}

/// What a config has read, from just after it came until the next one did.
#[derive(Clone)]
struct Config {
    after: DateTime<Utc>,
    interval: Duration,
    /// The collectors it has read, each with where in its interval it's read.
    reading: Vec<(Collector, TimeDelta)>,
}

/// A running total that only goes up, at a rate that wanders between half and one
/// and a half times its average, as what it had come to any number of seconds
/// after the host started.
#[derive(Debug, Clone, Copy)]
struct Total {
    per_sec: f64,
    /// How long the rate takes to wander there and back, over 2π.
    swing: f64,
    phase: f64,
}

impl Total {
    fn new(per_sec: Range<f64>) -> Self {
        Self {
            per_sec: random_range(per_sec),
            swing: random_range(300.0..3_600.0) / TAU,
            phase: random_range(0.0..TAU),
        }
    }

    /// What it had come to `secs` after the host started: the sum of a rate of
    /// `per_sec * (1 + sin(s / swing + phase) / 2)` over that time.
    fn at(self, secs: f64) -> f64 {
        let secs = secs.max(0.0);
        let wandered = (secs / self.swing + self.phase).cos() - self.phase.cos();
        self.per_sec * (secs - self.swing / 2.0 * wandered)
    }

    fn whole_at(self, secs: f64) -> EntryValue {
        whole(self.at(secs) as u64)
    }
}

/// A disk's running totals, as an agent sends them: bytes, operations, and the
/// seconds spent reading, writing, busy and queued.
#[derive(Debug, Clone, Copy)]
struct DiskTotals {
    read: Total,
    written: Total,
    reads: Total,
    writes: Total,
    read_secs: Total,
    write_secs: Total,
    busy_secs: Total,
    queued_secs: Total,
}

impl DiskTotals {
    fn new() -> Self {
        Self {
            read: Total::new(10_000.0..10_000_000.0),
            written: Total::new(10_000.0..10_000_000.0),
            reads: Total::new(1.0..1_500.0),
            writes: Total::new(1.0..1_500.0),
            read_secs: Total::new(0.001..0.5),
            write_secs: Total::new(0.001..0.5),
            // At most 60% busy, and at most three queued at a time.
            busy_secs: Total::new(0.001..0.4),
            queued_secs: Total::new(0.001..2.0),
        }
    }
}

/// One agent's readings.
pub struct Readings {
    shape: Shape,
    hot: bool,
    /// Each config it's had, oldest first.
    configs: Vec<Config>,
    context_switches: Total,
    interrupts: Total,
    /// Pages swapped in and out.
    swapped: (Total, Total),
    disks: Vec<DiskTotals>,
    /// Bytes received and sent by each interface.
    network: Vec<(Total, Total)>,
    used_memory_percent: f64,
    used_disk_percent: f64,
    booted_at: DateTime<Utc>,
    started_at: DateTime<Utc>,
    pending_updates: u64,
}

fn percent_near(value: f64, spread: f64) -> f64 {
    (value + random_range(-spread..spread)).clamp(0.0, 100.0)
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

/// Says each of `values` for its metric under `series`.
fn say<'a>(
    entries: &mut Entries,
    series: &[&str],
    values: impl IntoIterator<Item = (&'a str, EntryValue)>,
) {
    for (metric, value) in values {
        entries.value(metric, series, Some(value));
    }
}

impl Readings {
    /// Readings taken as `config` has them from the start.
    pub fn new(shape: Shape, hot: bool, config: &AgentConfig) -> Self {
        let uptime = TimeDelta::seconds(random_range(3_600..10_000_000));
        let now = maxnines_protocol::time::now();
        let mut readings = Self {
            shape,
            hot,
            configs: Vec::new(),
            context_switches: Total::new(200.0..10_000.0),
            interrupts: Total::new(200.0..10_000.0),
            swapped: (Total::new(0.001..20.0), Total::new(0.001..20.0)),
            disks: (0..shape.disks).map(|_| DiskTotals::new()).collect(),
            network: (0..shape.interfaces)
                .map(|_| {
                    (
                        Total::new(1_000.0..1_000_000.0),
                        Total::new(1_000.0..1_000_000.0),
                    )
                })
                .collect(),
            used_memory_percent: random_range(20.0..80.0),
            used_disk_percent: random_range(20.0..80.0),
            booted_at: now - uptime,
            started_at: now - TimeDelta::seconds(random_range(60..uptime.num_seconds())),
            pending_updates: random_range(0..40),
        };
        readings.follow_from(DateTime::<Utc>::MIN_UTC, now, config);
        readings
    }

    /// Reads what `config` turns on, on its interval, from now on, as a real agent
    /// does when it's sent a config. Gives the collectors it turns on that a
    /// simulated agent can't read, which are left unread.
    pub fn follow(&mut self, config: &AgentConfig) -> Vec<String> {
        let now = maxnines_protocol::time::now();
        self.follow_from(now, now, config);
        config
            .collectors
            .iter()
            .filter(|(name, settings)| {
                settings.enabled && !Collector::ALL.iter().any(|known| known.name() == *name)
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Reads as `config` says after `after`, with a collector it starts read the
    /// first time as soon after `now` as a real one is. One read as often as
    /// before keeps its place in its interval, as one a real agent keeps running
    /// does, and a config that changes nothing changes nothing.
    fn follow_from(&mut self, after: DateTime<Utc>, now: DateTime<Utc>, config: &AgentConfig) {
        let before = self.configs.last();
        let reading: Vec<(Collector, TimeDelta)> = Collector::ALL
            .into_iter()
            .filter(|collector| collector.is_on(config))
            .map(|collector| {
                let every = collector.every(config.interval);
                let kept = before.and_then(|before| {
                    let was = before.reading.iter().find(|(was, _)| *was == collector)?;
                    (collector.every(before.interval) == every).then_some(was.1)
                });
                (
                    collector,
                    kept.unwrap_or_else(|| place(collector, every, now)),
                )
            })
            .collect();
        if before
            .is_some_and(|before| before.interval == config.interval && before.reading == reading)
        {
            return;
        }
        self.configs.push(Config {
            after,
            interval: config.interval,
            reading,
        });
    }

    /// Everything read after `after`, up to and including `until`: each collector
    /// whose interval came round in that time, as often as it did, as the config of
    /// the time had it read, and dated when it was read. An agent sends this when
    /// it's read anything, and nothing when it hasn't.
    pub fn read_between(&mut self, after: DateTime<Utc>, until: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Vec::new();
        for index in 0..self.configs.len() {
            let Config {
                after: from,
                interval,
                ..
            } = self.configs[index];
            let to = self.configs.get(index + 1).map_or(until, |next| next.after);
            let (after, until) = (after.max(from), until.min(to));
            if after >= until {
                continue;
            }
            for place in 0..self.configs[index].reading.len() {
                let (collector, offset) = self.configs[index].reading[place];
                for time in read_times(collector.every(interval), offset, after, until) {
                    entries.extend(self.read(collector, time));
                }
            }
        }
        entries.sort_by_key(|entry| entry.time);
        entries
    }

    /// What one collector reads at `time`: an entry for every metric it sends.
    pub fn read(&mut self, collector: Collector, time: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Entries::at(time, collector.described());
        let secs = (time - self.booted_at).as_seconds_f64();
        match collector {
            Collector::Agent => self.agent(&mut entries, time),
            Collector::Host => self.host(&mut entries, time),
            Collector::Cpu => self.cpu(&mut entries, secs),
            Collector::Memory => self.memory(&mut entries, secs),
            Collector::Disk => self.disk(&mut entries, secs),
            Collector::Network => self.network(&mut entries, secs),
            Collector::System => system(&mut entries),
            Collector::TimeSync => time_sync(&mut entries),
            Collector::Smart => self.smart(&mut entries, secs),
            Collector::Raid => raid(&mut entries),
            Collector::Updates => self.updates(&mut entries),
        }
        entries.done()
    }

    fn agent(&self, entries: &mut Entries, time: DateTime<Utc>) {
        let uptime = (time - self.started_at).num_seconds().max(0) as u64;
        say(
            entries,
            &[],
            [
                ("agent.memory", whole(random_range(15..40) * 1024 * 1024)),
                ("agent.cpu", float(random_range(0.0..1.5))),
                ("agent.uptime", whole(uptime)),
            ],
        );
    }

    fn host(&self, entries: &mut Entries, time: DateTime<Utc>) {
        let uptime = (time - self.booted_at).num_seconds().max(0) as u64;
        let booted_at = self.booted_at.to_rfc3339_opts(SecondsFormat::AutoSi, true);
        say(
            entries,
            &[],
            [
                ("host.uptime", whole(uptime)),
                ("host.booted_at", text(&booted_at)),
            ],
        );
    }

    fn cpu(&self, entries: &mut Entries, secs: f64) {
        let usage = if self.hot {
            99.0
        } else {
            random_range(2.0..60.0)
        };
        say(
            entries,
            &[],
            [
                ("cpu.usage", float(usage)),
                ("cpu.context_switches", self.context_switches.whole_at(secs)),
                ("cpu.interrupts", self.interrupts.whole_at(secs)),
            ],
        );
        for core in 0..self.shape.cores {
            let used = float(percent_near(usage, 15.0));
            say(entries, &[&core.to_string()], [("cpu.cores", used)]);
        }
        for (period, divisor) in [
            ("1 minute", 20.0),
            ("5 minutes", 22.0),
            ("15 minutes", 25.0),
        ] {
            say(entries, &[period], [("cpu.load", float(usage / divisor))]);
        }
        for (kind, percent) in [
            ("User", usage * 0.7),
            ("System", usage * 0.3),
            ("Nice", 0.0),
            ("Interrupt", 0.0),
            ("Idle", 100.0 - usage),
        ] {
            say(entries, &[kind], [("cpu.time", float(percent))]);
        }
    }

    fn memory(&self, entries: &mut Entries, secs: f64) {
        let total = 32 * GIB;
        let percent = percent_near(self.used_memory_percent, 3.0);
        let used = (total as f64 * percent / 100.0) as u64;
        let swap_total = 4 * GIB;
        let swap_used = random_range(0..GIB);
        let swap_percent = swap_used as f64 / swap_total as f64 * 100.0;
        say(entries, &["Memory"], [("memory.usage", float(percent))]);
        say(entries, &["Swap"], [("memory.usage", float(swap_percent))]);
        say(
            entries,
            &[],
            [
                ("memory.total", whole(total)),
                ("memory.used", whole(used)),
                ("memory.available", whole(total - used)),
                ("memory.swap_total", whole(swap_total)),
                ("memory.swap_used", whole(swap_used)),
            ],
        );
        let (swapped_in, swapped_out) = self.swapped;
        say(
            entries,
            &["Pages in"],
            [("memory.swap_activity", swapped_in.whole_at(secs))],
        );
        say(
            entries,
            &["Pages out"],
            [("memory.swap_activity", swapped_out.whole_at(secs))],
        );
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
            say(entries, &[kind], [("memory.detail", whole(bytes))]);
        }
        say(entries, &["Free"], [("memory.detail", whole(total - used))]);
    }

    fn disk(&self, entries: &mut Entries, secs: f64) {
        let total = 500 * GIB;
        let used = (total as f64 * self.used_disk_percent / 100.0) as u64;
        let inodes_total = 30_000_000.0;
        for (index, disk) in self.disks.iter().enumerate() {
            let mount_point = match index {
                0 => "/".to_string(),
                other => format!("/data{other}"),
            };
            let device = format!("sd{}", char::from(b'a' + (index % 26) as u8));
            let inodes_used = random_range(100_000.0..2_000_000.0);
            say(
                entries,
                &[&mount_point],
                [
                    ("disk.usage", float(self.used_disk_percent)),
                    ("disk.inodes", float(inodes_used / inodes_total * 100.0)),
                    ("disk.total", whole(total)),
                    ("disk.used", whole(used)),
                    ("disk.available", whole(total - used)),
                    ("disk.read", disk.read.whole_at(secs)),
                    ("disk.written", disk.written.whole_at(secs)),
                    ("disk.read_ops", disk.reads.whole_at(secs)),
                    ("disk.write_ops", disk.writes.whole_at(secs)),
                    ("disk._read_secs", float(disk.read_secs.at(secs))),
                    ("disk._write_secs", float(disk.write_secs.at(secs))),
                    ("disk._busy_secs", float(disk.busy_secs.at(secs))),
                    ("disk._queued_secs", float(disk.queued_secs.at(secs))),
                    ("disk.device", text(&device)),
                    ("disk.file_system", text("ext4")),
                    ("disk.kind", text("SSD")),
                    ("disk.removable", EntryValue::Bool(false)),
                    ("disk.read_only", EntryValue::Bool(false)),
                ],
            );
        }
    }

    fn network(&self, entries: &mut Entries, secs: f64) {
        for (index, (received, transmitted)) in self.network.iter().enumerate() {
            let (received, transmitted) = (received.at(secs) as u64, transmitted.at(secs) as u64);
            let interface = format!("eth{index}");
            say(
                entries,
                &[&interface],
                [
                    ("network.received", whole(received)),
                    ("network.transmitted", whole(transmitted)),
                    ("network.packets.received", whole(received / 1000)),
                    ("network.packets.transmitted", whole(transmitted / 1000)),
                    ("network.errors.received", whole(0)),
                    ("network.errors.transmitted", whole(0)),
                    ("network.drops.received", whole(0)),
                    ("network.drops.transmitted", whole(0)),
                    ("network.link", EntryValue::Bool(true)),
                ],
            );
        }
    }

    /// Each disk's drive, named as a real agent names a drive it's read, which
    /// says nothing of what only an NVMe drive says.
    fn smart(&self, entries: &mut Entries, secs: f64) {
        for index in 0..self.shape.disks {
            let serial = format!("SIM{index:05}");
            let drive = format!("Simulated SSD {serial}");
            let device = format!("/dev/sd{}", char::from(b'a' + (index % 26) as u8));
            let values = [
                ("smart.healthy", EntryValue::Bool(true)),
                ("smart.temperature", whole(random_range(30..45))),
                ("smart.power_on", whole(secs.max(0.0) as u64 + 20_000_000)),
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
            // Each drive says nothing of the rest, which only an NVMe drive says.
            for metric in sent(Collector::Smart) {
                if !values.iter().any(|(said, _)| *said == metric) {
                    entries.nothing(metric, &[&drive]);
                }
            }
            say(entries, &[&drive], values);
        }
    }

    fn updates(&mut self, entries: &mut Entries) {
        // Updates come out, and now and then they're installed.
        self.pending_updates = match random_range(0..10) {
            0 => 0,
            _ => self.pending_updates + random_range(0..3),
        };
        say(
            entries,
            &[],
            [
                ("updates.pending", whole(self.pending_updates)),
                ("updates.security", whole(self.pending_updates / 4)),
                ("updates.reboot_required", EntryValue::Bool(false)),
                ("updates.lists_age", whole(random_range(60..86_400))),
                ("updates.manager", text("apt")),
            ],
        );
        // What only `pkg audit` says, and nothing went wrong.
        entries.fill(&sent(Collector::Updates));
    }
}

/// The metrics a collector sends, leaving out what's worked out from them.
fn sent(collector: Collector) -> Vec<&'static str> {
    let described = collector.described().iter();
    described
        .filter(|description| description.is_sent())
        .map(|description| description.name)
        .collect()
}

/// What a Linux host's limits and connections are.
fn system(entries: &mut Entries) {
    let open_files = random_range(2_000..20_000);
    let processes = random_range(150..600);
    let threads = processes * random_range(2..6);
    let tracked = random_range(100..5_000);
    let (open_limit, process_limit, thread_limit, tracked_limit) =
        (9_223_372_036_854_775_807_u64, 4_194_304, 252_000, 262_144);
    let share = |part: u64, whole: u64| float(part as f64 / whole as f64 * 100.0);
    for (metric, kind, now, limit) in [
        ("system.open_files", "Open", open_files, open_limit),
        ("system.processes", "Running", processes, process_limit),
        ("system.threads", "Running", threads, thread_limit),
        ("system.conntrack", "Tracked", tracked, tracked_limit),
    ] {
        say(entries, &[kind], [(metric, whole(now))]);
        say(entries, &["Limit"], [(metric, whole(limit))]);
    }
    let tcp = [
        ("Established", random_range(10..400)),
        ("Listening", 12),
        ("Time wait", random_range(0..200)),
        ("Close wait", random_range(0..5)),
    ];
    for (state, count) in tcp {
        say(entries, &[state], [("system.tcp", whole(count))]);
    }
    let tcp_total = tcp.iter().map(|(_, count)| count).sum::<u64>();
    say(
        entries,
        &[],
        [
            ("system.open_files_used", share(open_files, open_limit)),
            ("system.processes_used", share(processes, process_limit)),
            ("system.threads_used", share(threads, thread_limit)),
            ("system.conntrack_used", share(tracked, tracked_limit)),
            ("system.sessions", whole(random_range(0..4))),
            ("system.tcp_total", whole(tcp_total)),
            ("system.failed_services", whole(0)),
        ],
    );
    // No service has failed, so none is named.
    entries.nothing("system.failed_service_names", &[]);
}

/// A Linux clock kept in sync, which is all a Linux agent reads of it: the rest
/// is what only Windows says.
fn time_sync(entries: &mut Entries) {
    say(
        entries,
        &[],
        [
            ("time_sync.synced", EntryValue::Bool(true)),
            ("time_sync.max_error", float(random_range(0.001..0.05))),
        ],
    );
}

/// A host with no arrays, as most are: a look that found none says nothing of
/// any of them.
fn raid(entries: &mut Entries) {
    entries.fill(&sent(Collector::Raid));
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
    use maxnines_protocol::entries::Reading;

    use super::*;

    const SHAPE: Shape = Shape {
        cores: 4,
        disks: 2,
        interfaces: 3,
    };

    /// What a Linux agent's time sync collector doesn't send, as only Windows
    /// reads it.
    const ONLY_ON_WINDOWS: [&str; 3] =
        ["time_sync.offset", "time_sync.sources", "time_sync.problem"];

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn readings() -> Readings {
        Readings::new(SHAPE, false, &host_rule().unwrap())
    }

    fn config(settings: Value) -> AgentConfig {
        serde_json::from_value(settings).unwrap()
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

    fn count(entries: &[Entry], metric: &str, series: &[&str]) -> usize {
        let of = |entry: &&Entry| entry.metric == metric && entry.series == series;
        entries.iter().filter(of).count()
    }

    fn read(readings: &mut Readings, collector: Collector) -> Vec<Entry> {
        readings.read(collector, at(0))
    }

    #[test]
    fn readings_have_what_was_asked_for() {
        let mut readings = readings();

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

    /// The server reads each as the real collector describes it.
    #[test]
    fn every_entry_is_as_its_collector_describes_it() {
        let mut readings = readings();
        for collector in Collector::ALL {
            let name = collector.name();
            assert!(
                COLLECTORS.contains(&name) || name == descriptions::AGENT_COLLECTOR,
                "{name}"
            );
            for entry in read(&mut readings, collector) {
                let description = collector
                    .described()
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

    #[test]
    fn every_drive_says_something_of_every_smart_metric() {
        let smart = read(&mut readings(), Collector::Smart);
        for metric in sent(Collector::Smart) {
            for drive in ["Simulated SSD SIM00000", "Simulated SSD SIM00001"] {
                assert_eq!(count(&smart, metric, &[drive]), 1, "{metric} {drive}");
            }
        }
    }

    /// As a real Linux collector's reading has an entry for every metric it sends,
    /// and none for what it doesn't.
    #[test]
    fn every_reading_has_an_entry_for_every_metric_a_linux_agent_sends() {
        let mut readings = readings();
        for collector in Collector::ALL {
            let entries = read(&mut readings, collector);
            for metric in sent(collector) {
                let has = entries.iter().any(|entry| entry.metric == metric);
                assert_eq!(has, !ONLY_ON_WINDOWS.contains(&metric), "{metric}");
            }
        }
    }

    /// So a change to the rule that every host gets is either read or fails here.
    #[test]
    fn the_host_rule_turns_on_all_a_simulated_agent_reads_and_nothing_else() {
        let rule = host_rule().unwrap();
        for collector in Collector::ALL {
            assert!(collector.is_on(&rule), "{collector:?}");
        }
        assert!(readings().follow(&rule).is_empty());
    }

    #[test]
    fn running_totals_go_up_with_time_whatever_order_they_are_read_in() {
        let mut readings = readings();
        let total = |readings: &mut Readings, secs| {
            let disk = readings.read(Collector::Disk, at(secs));
            value_of(&disk, "disk.read_ops", &["/"])
        };

        let later = total(&mut readings, 600);
        let earlier = total(&mut readings, 300);
        let between = total(&mut readings, 450);

        assert!(earlier < between && between < later);
        // And read again, the same.
        assert_eq!(total(&mut readings, 450), between);
    }

    #[test]
    fn a_running_total_wanders_but_never_goes_down() {
        let total = Total::new(1.0..1_000.0);
        let mut previous = total.at(0.0);
        let mut rates = Vec::new();
        for secs in 1..20_000 {
            let now = total.at(secs as f64);
            assert!(now > previous);
            rates.push(now - previous);
            previous = now;
        }
        let (least, most) = rates
            .iter()
            .fold((f64::MAX, 0.0_f64), |(least, most), rate| {
                (least.min(*rate), most.max(*rate))
            });
        assert!(most > least * 2.0, "{least} to {most}");
    }

    #[test]
    fn values_change_between_readings() {
        let mut readings = readings();
        let usage =
            |readings: &mut Readings| value_of(&read(readings, Collector::Cpu), "cpu.usage", &[]);
        assert_ne!(usage(&mut readings), usage(&mut readings));
    }

    #[test]
    fn hot_agents_report_high_cpu() {
        let rule = host_rule().unwrap();
        let cpu = read(&mut Readings::new(SHAPE, true, &rule), Collector::Cpu);
        assert_eq!(value_of(&cpu, "cpu.usage", &[]), 99.0);
        for _ in 0..50 {
            let cpu = read(&mut Readings::new(SHAPE, false, &rule), Collector::Cpu);
            assert!(value_of(&cpu, "cpu.usage", &[]) < 90.0);
        }
    }

    #[test]
    fn percentages_stay_in_range() {
        let rule = host_rule().unwrap();
        for _ in 0..100 {
            let cpu = read(&mut Readings::new(SHAPE, true, &rule), Collector::Cpu);
            for core in 0..4 {
                let used = value_of(&cpu, "cpu.cores", &[&core.to_string()]);
                assert!((0.0..=100.0).contains(&used));
            }
        }
    }

    #[test]
    fn collectors_are_read_as_the_host_rule_has_them_at_first() {
        let mut readings = readings();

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
        // And what's slow to change on schedules of its own.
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

    /// As a real agent's saved samples hold what was read when they were taken.
    #[test]
    fn a_config_says_what_is_read_and_how_often_from_when_it_came() {
        let mut readings = readings();

        let skipped = readings.follow(&config(json!({
            "interval_secs": 30,
            "collectors": {
                "cpu": { "enabled": true },
                "disk": { "enabled": false },
                "processes": { "enabled": true },
                "sensors": { "enabled": false },
            },
        })));
        let came = readings.configs.last().unwrap().after;
        let minute = TimeDelta::minutes(1);
        let before = readings.read_between(came - minute, came);
        let after = readings.read_between(came, came + minute);

        assert_eq!(skipped, ["processes"]);
        assert_eq!(count(&before, "cpu.usage", &[]), 4);
        assert_eq!(count(&before, "disk.usage", &["/"]), 4);
        assert_eq!(count(&after, "cpu.usage", &[]), 2);
        // The agent's own use, which every agent reads.
        assert_eq!(count(&after, "agent.memory", &[]), 2);
        assert_eq!(count(&after, "disk.usage", &["/"]), 0);
        assert_eq!(count(&after, "memory.usage", &["Memory"]), 0);
    }

    #[test]
    fn the_same_config_again_changes_nothing() {
        let mut readings = readings();

        readings.follow(&host_rule().unwrap());

        assert_eq!(readings.configs.len(), 1);
    }

    #[test]
    fn a_collector_read_as_often_as_before_keeps_its_place() {
        let mut readings = readings();
        let place = |readings: &Readings, collector| {
            let reading = &readings.configs.last().unwrap().reading;
            let found = reading.iter().find(|(c, _)| *c == collector);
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

    /// As a real agent reads what's slow soon after it starts, so its first
    /// readings come in together when a fleet does.
    #[test]
    fn a_collector_is_first_read_as_soon_as_a_real_one_is() {
        let start = at(0);
        for (collector, within) in [
            (Collector::Smart, 60),
            (Collector::Raid, 15),
            (Collector::Updates, 120),
            (Collector::Cpu, 15),
        ] {
            let every = collector.every(Duration::from_secs(15));
            for _ in 0..100 {
                let offset = place(collector, every, start);
                let first = read_times(every, offset, start, start + TimeDelta::seconds(within));
                assert_eq!(first.len(), 1, "{collector:?}");
            }
        }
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

//! What can be read about a host from inside it, which needs nothing installed.
//! Agents report these, and so does the server about the host it's on.

use std::net::IpAddr;
use std::path::Path;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_protocol::descriptions::{Description, Unit, names_of};
use maxnines_protocol::entries::Entry;
use sysinfo::{Disk, Disks, InterfaceOperationalState, Networks, System};
use systemstat::Platform;

use crate::disk_activity::{self, Totals};
use crate::entries::{Entries, share};
use crate::file_systems;
use crate::interface_drops;
use crate::system::{self, CpuShares, CpuTime, MemoryDetail};
use crate::{Blocking, Collector, Reading};

pub struct HostCollector;

impl Collector for HostCollector {
    fn name(&self) -> &'static str {
        "host"
    }

    fn descriptions(&self) -> &'static [Description] {
        &HOST_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move {
            let booted_at = System::boot_time()
                .ok()
                .and_then(|seconds| DateTime::from_timestamp(i64::try_from(seconds).ok()?, 0));
            Ok(host_entries(System::uptime().ok(), booted_at, time))
        })
    }
}

/// How long the host has been up, in seconds, and when it started, as entries.
fn host_entries(
    uptime: Option<u64>,
    booted_at: Option<DateTime<Utc>>,
    time: DateTime<Utc>,
) -> Vec<Entry> {
    let mut entries = Entries::at(time, &HOST_DESCRIPTIONS);
    entries.count("host.uptime", &[], uptime);
    entries.moment("host.booted_at", &[], booted_at);
    entries.done()
}

/// The host's metrics.
pub const HOST_DESCRIPTIONS: [Description; 2] = [
    Description::new("host.uptime", "Uptime", Unit::Seconds)
        .not_charted()
        .described("How long since the host started"),
    Description::new("host.booted_at", "Booted at", Unit::Time).described("When the host started"),
];

struct Cpu {
    system: System,
    time: CpuTime,
}

impl Cpu {
    fn new() -> Result<Self> {
        let mut system = System::new()?;
        system.refresh_cpu_usage();
        Ok(Self {
            system,
            time: CpuTime::new(),
        })
    }

    /// How busy the processors have been since the last look.
    fn measure(&mut self) -> CpuReading {
        self.system.refresh_cpu_usage();
        let (context_switches, interrupts) = system::cpu_counters();
        CpuReading {
            usage: Some(f64::from(self.system.global_cpu_usage())),
            cores: self
                .system
                .cpus()
                .iter()
                .map(|core| f64::from(core.usage()))
                .collect(),
            load: System::load_average()
                .ok()
                .map(|load| [load.one, load.five, load.fifteen]),
            time: self.time.measure(),
            context_switches,
            interrupts,
        }
    }
}

/// One look at the processors.
#[derive(Debug, Default, Clone, PartialEq)]
struct CpuReading {
    usage: Option<f64>,
    /// Each core's usage, by its number.
    cores: Vec<f64>,
    /// Over the last 1, 5 and 15 minutes. Windows has none.
    load: Option<[f64; 3]>,
    /// None on a first look, which has nothing to measure from.
    time: Option<CpuShares>,
    /// Running totals since the host started.
    context_switches: Option<u64>,
    interrupts: Option<u64>,
}

/// How busy the processors are, read on the blocking pool.
pub struct CpuCollector(Blocking<Cpu>);

impl CpuCollector {
    pub fn new() -> Result<Self> {
        Ok(Self(Blocking::new(Cpu::new()?)))
    }
}

impl Collector for CpuCollector {
    fn name(&self) -> &'static str {
        "cpu"
    }

    fn descriptions(&self) -> &'static [Description] {
        &CPU_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move { Ok(cpu_entries(&self.0.run(Cpu::measure).await?, time)) })
    }
}

fn cpu_entries(cpu: &CpuReading, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &CPU_DESCRIPTIONS);
    entries.number("cpu.usage", &[], cpu.usage);
    if cpu.cores.is_empty() {
        entries.nothing("cpu.cores", &[]);
    }
    for (index, core) in cpu.cores.iter().enumerate() {
        entries.number("cpu.cores", &[&index.to_string()], Some(*core));
    }
    for (at, series) in ["1 minute", "5 minutes", "15 minutes"]
        .into_iter()
        .enumerate()
    {
        entries.number("cpu.load", &[series], cpu.load.map(|load| load[at]));
    }
    let shares = cpu.time.unwrap_or_default();
    for (series, share) in CPU_TIMES {
        entries.number("cpu.time", &[series], share(&shares));
    }
    entries.count("cpu.context_switches", &[], cpu.context_switches);
    entries.count("cpu.interrupts", &[], cpu.interrupts);
    entries.done()
}

/// The processors' metrics.
pub const CPU_DESCRIPTIONS: [Description; 6] = [
    Description::new("cpu.usage", "CPU usage", Unit::Percent)
        .always_charted()
        .described("How busy the processors are, all cores together"),
    Description::new("cpu.cores", "CPU usage by core", Unit::Percent)
        .labels(&["core"])
        .described("How busy each core is, each named by its number, from 0"),
    Description::new("cpu.load", "Load average", Unit::Number)
        .series(&["1 minute", "5 minutes", "15 minutes"])
        .labels(&["period"])
        .described(
            "The load average: how many programs were running or waiting to. Not on Windows, \
             which has none",
        ),
    Description::new("cpu.time", "CPU time", Unit::Percent)
        .series(&[
            "User",
            "System",
            "Nice",
            "Interrupt",
            "I/O wait",
            "Steal",
            "Idle",
        ])
        .labels(&["kind"])
        .described("What the processors' time went on"),
    Description::new("cpu.context_switches", "Context switches", Unit::Number)
        .total()
        .described(
            "How often the processors switched between programs, counted since the host \
             started. Linux and FreeBSD",
        ),
    Description::new("cpu.interrupts", "Interrupts", Unit::Number)
        .total()
        .described("Hardware interrupts, counted since the host started. Linux and FreeBSD"),
];

/// One kind of processor time's share of it all.
type Share = fn(&CpuShares) -> Option<f64>;

/// The kinds of processor time, as a series is called, and each one's share.
const CPU_TIMES: [(&str, Share); 7] = [
    ("User", |time| time.user),
    ("System", |time| time.system),
    ("Nice", |time| time.nice),
    ("Interrupt", |time| time.interrupt),
    ("I/O wait", |time| time.iowait),
    ("Steal", |time| time.steal),
    ("Idle", |time| time.idle),
];

struct Memory {
    system: System,
    stats: systemstat::System,
}

impl Memory {
    fn new() -> Result<Self> {
        Ok(Self {
            system: System::new()?,
            stats: systemstat::System::new(),
        })
    }

    fn measure(&mut self) -> MemoryReading {
        self.system.refresh_memory();
        let (swap_in, swap_out) = system::swap_counters();
        MemoryReading {
            total: self.system.total_memory(),
            used: self.system.used_memory(),
            available: self.system.available_memory(),
            swap_total: self.system.total_swap(),
            swap_used: self.system.used_swap(),
            detail: system::memory_detail(&self.stats),
            swap_in,
            swap_out,
        }
    }
}

/// One look at memory, in bytes.
#[derive(Debug, Default, Clone, PartialEq)]
struct MemoryReading {
    total: u64,
    used: u64,
    available: u64,
    swap_total: u64,
    swap_used: u64,
    detail: Option<MemoryDetail>,
    /// Pages swapped in and out, counted since the host started.
    swap_in: Option<u64>,
    swap_out: Option<u64>,
}

/// How memory is used, read on the blocking pool.
pub struct MemoryCollector(Blocking<Memory>);

impl MemoryCollector {
    pub fn new() -> Result<Self> {
        Ok(Self(Blocking::new(Memory::new()?)))
    }
}

impl Collector for MemoryCollector {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn descriptions(&self) -> &'static [Description] {
        &MEMORY_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move { Ok(memory_entries(&self.0.run(Memory::measure).await?, time)) })
    }
}

fn memory_entries(memory: &MemoryReading, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &MEMORY_DESCRIPTIONS);
    entries.number(
        "memory.usage",
        &["Memory"],
        share(memory.used, memory.total),
    );
    // A host with no swap has no share of it in use.
    let swap = share(memory.swap_used, memory.swap_total);
    entries.number("memory.usage", &["Swap"], swap);
    entries.count("memory.total", &[], Some(memory.total));
    entries.count("memory.used", &[], Some(memory.used));
    entries.count("memory.available", &[], Some(memory.available));
    entries.count("memory.swap_total", &[], Some(memory.swap_total));
    entries.count("memory.swap_used", &[], Some(memory.swap_used));
    // Each system has its own kinds, so the others have nothing.
    let detail = memory.detail.unwrap_or_default();
    for (series, bytes) in MEMORY_KINDS {
        entries.count("memory.detail", &[series], bytes(&detail));
    }
    entries.count("memory.swap_activity", &["Pages in"], memory.swap_in);
    entries.count("memory.swap_activity", &["Pages out"], memory.swap_out);
    entries.done()
}

/// Memory's metrics.
pub const MEMORY_DESCRIPTIONS: [Description; 8] = [
    Description::new("memory.usage", "Memory usage", Unit::Percent)
        .always_charted()
        .series(&["Memory", "Swap"])
        .labels(&["kind"])
        .described(
            "How much is in use. Memory the system can give back at once, such as its file \
             cache, doesn't count",
        ),
    Description::new("memory.total", "Memory installed", Unit::Bytes)
        .described("All the memory the host has"),
    Description::new("memory.used", "Memory used", Unit::Bytes)
        .described("Memory in use, without what the system can give back at once"),
    Description::new("memory.available", "Memory available", Unit::Bytes)
        .described("Memory a program could have now, with what the system can give back at once"),
    Description::new("memory.swap_total", "Swap size", Unit::Bytes)
        .described("All the swap the host has"),
    Description::new("memory.swap_used", "Swap used", Unit::Bytes).described("Swap in use"),
    Description::new("memory.detail", "Memory breakdown", Unit::Bytes)
        .series(&[
            "Active",
            "Inactive",
            "Wired",
            "Cached",
            "Buffers",
            "Slab",
            "Shared",
            "Compressed",
            "Speculative",
            "Purgeable",
            "ZFS cache",
            "Page file",
            "Free",
        ])
        .labels(&["kind"])
        .described("Where the memory went"),
    Description::new("memory.swap_activity", "Swap activity", Unit::Number)
        .series(&["Pages in", "Pages out"])
        .labels(&["direction"])
        .total()
        .described(
            "Pages moved between memory and swap, counted since the host started. Linux and \
             FreeBSD",
        ),
];

/// How much memory one kind of use has.
type Used = fn(&MemoryDetail) -> Option<u64>;

/// The kinds of memory use, as a series is called, and how much each has.
const MEMORY_KINDS: [(&str, Used); 13] = [
    ("Active", |detail| detail.active),
    ("Inactive", |detail| detail.inactive),
    ("Wired", |detail| detail.wired),
    ("Cached", |detail| detail.cached),
    ("Buffers", |detail| detail.buffers),
    ("Slab", |detail| detail.slab),
    ("Shared", |detail| detail.shared),
    ("Compressed", |detail| detail.compressed),
    ("Speculative", |detail| detail.speculative),
    ("Purgeable", |detail| detail.purgeable),
    ("ZFS cache", |detail| detail.zfs_arc),
    ("Page file", |detail| detail.page_file),
    ("Free", |detail| detail.free),
];

struct FileSystems {
    disks: Disks,
    mount_points: Option<Vec<String>>,
}

impl FileSystems {
    fn new(mount_points: Option<Vec<String>>) -> Result<Self> {
        Ok(Self {
            disks: Disks::new_with_refreshed_list()?,
            mount_points,
        })
    }

    /// Every real file system, unless some are named, which are reported whatever
    /// they are.
    fn wanted(&self, disk: &Disk) -> bool {
        match &self.mount_points {
            Some(wanted) => wanted.iter().any(|m| Path::new(m) == disk.mount_point()),
            None => file_systems::is_real(disk),
        }
    }

    fn measure(&mut self) -> Vec<DiskReading> {
        self.disks.refresh(true);

        let wanted: Vec<&Disk> = self.disks.iter().filter(|disk| self.wanted(disk)).collect();
        let disks = match self.mount_points {
            Some(_) => wanted,
            None => file_systems::one_per_space(
                wanted,
                |disk| disk.mount_point(),
                |disk| file_systems::shared_space(disk),
            ),
        };
        let activity = disk_activity::totals(&disks);
        disks
            .into_iter()
            .map(|disk| {
                let mount_point = disk.mount_point().to_string_lossy().into_owned();
                let (total, available) = (disk.total_space(), disk.available_space());
                let usage = disk.usage();
                DiskReading {
                    device: disk.name().to_string_lossy().into_owned(),
                    file_system: disk.file_system().to_string_lossy().into_owned(),
                    kind: disk.kind().to_string(),
                    total,
                    available,
                    used: total.saturating_sub(available),
                    removable: disk.is_removable(),
                    read_only: disk.is_read_only(),
                    read: usage.total_read_bytes,
                    written: usage.total_written_bytes,
                    inodes: inodes(disk.mount_point())
                        .map(|(total, free)| (total, total.saturating_sub(free))),
                    activity: activity.get(&mount_point).copied(),
                    mount_point,
                }
            })
            .collect()
    }
}

/// One look at a disk. Sizes are in bytes.
#[derive(Debug, Default, Clone, PartialEq)]
struct DiskReading {
    mount_point: String,
    /// The device it's on, as the system names it.
    device: String,
    file_system: String,
    /// An SSD or a hard disk, where the system says.
    kind: String,
    total: u64,
    available: u64,
    used: u64,
    removable: bool,
    read_only: bool,
    /// Read and written, counted since the disk appeared.
    read: u64,
    written: u64,
    /// How many inodes it has, and how many are used, where it has them.
    inodes: Option<(u64, u64)>,
    /// How hard it's worked, as running totals, where the system keeps them.
    activity: Option<Totals>,
}

/// How full and busy each disk is, read on the blocking pool.
pub struct DiskCollector(Blocking<FileSystems>);

impl DiskCollector {
    pub fn new(mount_points: Option<Vec<String>>) -> Result<Self> {
        Ok(Self(Blocking::new(FileSystems::new(mount_points)?)))
    }
}

impl Collector for DiskCollector {
    fn name(&self) -> &'static str {
        "disk"
    }

    fn descriptions(&self) -> &'static [Description] {
        &DISK_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move { Ok(disk_entries(&self.0.run(FileSystems::measure).await?, time)) })
    }
}

fn disk_entries(disks: &[DiskReading], time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &DISK_DESCRIPTIONS);
    for disk in disks {
        let series = [disk.mount_point.as_str()];
        entries.number("disk.usage", &series, share(disk.used, disk.total));
        let inodes = disk.inodes.and_then(|(total, used)| share(used, total));
        entries.number("disk.inodes", &series, inodes);
        entries.count("disk.total", &series, Some(disk.total));
        entries.count("disk.used", &series, Some(disk.used));
        entries.count("disk.available", &series, Some(disk.available));
        entries.count("disk.read", &series, Some(disk.read));
        entries.count("disk.written", &series, Some(disk.written));
        let activity = disk.activity.as_ref();
        entries.count("disk.read_ops", &series, activity.map(|done| done.reads));
        entries.count("disk.write_ops", &series, activity.map(|done| done.writes));
        let read_secs = activity.map(|done| done.read_secs);
        entries.number("disk._read_secs", &series, read_secs);
        let write_secs = activity.map(|done| done.write_secs);
        entries.number("disk._write_secs", &series, write_secs);
        let busy_secs = activity.and_then(|done| done.busy_secs);
        entries.number("disk._busy_secs", &series, busy_secs);
        let queued_secs = activity.and_then(|done| done.queued_secs);
        entries.number("disk._queued_secs", &series, queued_secs);
        entries.text("disk.device", &series, Some(&disk.device));
        entries.text("disk.file_system", &series, Some(&disk.file_system));
        entries.text("disk.kind", &series, Some(&disk.kind));
        entries.flag("disk.removable", &series, Some(disk.removable));
        entries.flag("disk.read_only", &series, Some(disk.read_only));
    }
    let sent = DISK_DESCRIPTIONS
        .iter()
        .filter(|description| description.is_sent());
    let sent: Vec<&str> = sent.map(|description| description.name).collect();
    entries.fill(&sent);
    entries.done()
}

/// A disk's metrics, each with a series for every mount point. How hard it's
/// working is sent as running totals, those only there to work others out from
/// named with a `_`, and the server works out latency, busy and queue length from
/// them when they're read.
pub const DISK_DESCRIPTIONS: [Description; 22] = [
    Description::new("disk.usage", "Disk usage", Unit::Percent)
        .always_charted()
        .labels(&["mount"])
        .described("How full it is"),
    Description::new("disk.inodes", "Inode usage", Unit::Percent)
        .labels(&["mount"])
        .described("How many of its inodes are used. Not on Windows, whose file systems have none"),
    Description::new("disk.total", "Disk size", Unit::Bytes)
        .labels(&["mount"])
        .described("How much it holds"),
    Description::new("disk.used", "Disk space used", Unit::Bytes)
        .labels(&["mount"])
        .described("How much of it is used"),
    Description::new("disk.available", "Disk space available", Unit::Bytes)
        .labels(&["mount"])
        .described("How much of it is left to use"),
    Description::new("disk.read", "Disk reads", Unit::Bytes)
        .labels(&["mount"])
        .total()
        .described("Read from it, counted since the disk appeared"),
    Description::new("disk.written", "Disk writes", Unit::Bytes)
        .labels(&["mount"])
        .total()
        .described("Written to it, counted since the disk appeared"),
    Description::new("disk.busy", "Disk busy", Unit::Percent)
        .labels(&["mount"])
        // A total can run a moment ahead of the time between two readings.
        .value("rate(_busy_secs) < 1.0 ? rate(_busy_secs) * 100.0 : 100.0")
        .described("The share of the time it was doing something. Linux and Windows"),
    Description::new("disk.read_ops", "Disk read operations", Unit::Number)
        .labels(&["mount"])
        .total()
        .described("Reads, counted since the disk appeared"),
    Description::new("disk.write_ops", "Disk write operations", Unit::Number)
        .labels(&["mount"])
        .total()
        .described("Writes, counted since the disk appeared"),
    Description::new("disk.read_latency", "Disk read latency", Unit::Seconds)
        .labels(&["mount"])
        // With no reads, none waited.
        .value("read_ops > 0.0 ? _read_secs / read_ops : 0.0")
        .described("How long each read took, on average"),
    Description::new("disk.write_latency", "Disk write latency", Unit::Seconds)
        .labels(&["mount"])
        .value("write_ops > 0.0 ? _write_secs / write_ops : 0.0")
        .described("How long each write took, on average"),
    Description::new("disk.queue", "Disk queue length", Unit::Number)
        .labels(&["mount"])
        .value("rate(_queued_secs)")
        .described("How many operations were waiting or under way, on average"),
    Description::new("disk._read_secs", "Disk time reading", Unit::Seconds)
        .labels(&["mount"])
        .total()
        .described("The time each read took, added up"),
    Description::new("disk._write_secs", "Disk time writing", Unit::Seconds)
        .labels(&["mount"])
        .total()
        .described("The time each write took, added up"),
    Description::new("disk._busy_secs", "Disk time busy", Unit::Seconds)
        .labels(&["mount"])
        .total()
        .described(
            "The time anything was under way. On Windows, which counts idle time, its own \
             clock less that",
        ),
    Description::new("disk._queued_secs", "Disk time queued", Unit::Seconds)
        .labels(&["mount"])
        .total()
        .described(
            "The time each operation spent waiting or under way, added up. Where the system \
             keeps no total of its own for it, the time reading and writing added up",
        ),
    Description::new("disk.device", "Disk device", Unit::Text)
        .labels(&["mount"])
        .described("The device it's on, as the system names it"),
    Description::new("disk.file_system", "File system", Unit::Text)
        .labels(&["mount"])
        .described("The kind of file system on it"),
    Description::new("disk.kind", "Disk kind", Unit::Text)
        .labels(&["mount"])
        .described("Whether it's an SSD or a hard disk, where the system says"),
    Description::new("disk.removable", "Disk removable", Unit::YesOrNo)
        .labels(&["mount"])
        .described("Whether it can be taken out"),
    Description::new("disk.read_only", "Disk read-only", Unit::YesOrNo)
        .labels(&["mount"])
        .described("Whether it's mounted so nothing can be written"),
];

/// Total and free inodes. A disk can run out of these with plenty of space left.
/// Windows file systems don't have them, and some Unix ones report none.
#[cfg(unix)]
fn inodes(mount_point: &Path) -> Option<(u64, u64)> {
    let stats = rustix::fs::statvfs(mount_point).ok()?;
    (stats.f_files > 0).then_some((stats.f_files, stats.f_ffree))
}

#[cfg(not(unix))]
fn inodes(_mount_point: &Path) -> Option<(u64, u64)> {
    None
}

/// Whether an interface is worth reporting, from its addresses. Two kinds aren't:
///
/// - Loopback, which only ever talks to the host itself.
/// - On macOS, one whose only addresses are link-local, which is what it makes
///   for itself for AirDrop and the like. Elsewhere those are kept, as a network
///   card that only carries VLANs or belongs to a bond often has no other.
///
/// One that's idle, or has nothing plugged in, is reported: it may carry traffic
/// later, and one that's missing looks like one that isn't being watched.
fn is_reported(addresses: &[IpAddr], macos: bool) -> bool {
    if addresses.iter().any(IpAddr::is_loopback) {
        return false;
    }
    let link_local = |address: &IpAddr| match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    };
    !(macos && !addresses.is_empty() && addresses.iter().all(link_local))
}

struct Network {
    networks: Networks,
}

impl Network {
    fn new() -> Result<Self> {
        Ok(Self {
            networks: Networks::new_with_refreshed_list()?,
        })
    }

    fn measure(&mut self) -> Vec<InterfaceReading> {
        self.networks.refresh(true);
        let drops = interface_drops::totals();
        self.networks
            .iter()
            .filter(|(_, data)| {
                let addresses: Vec<IpAddr> = data
                    .ip_networks()
                    .iter()
                    .map(|network| network.addr)
                    .collect();
                is_reported(&addresses, cfg!(target_os = "macos"))
            })
            .map(|(name, data)| {
                let name = name.to_string_lossy().into_owned();
                let dropped = drops.get(&name);
                InterfaceReading {
                    received: data.total_received(),
                    transmitted: data.total_transmitted(),
                    packets_received: data.total_packets_received(),
                    packets_transmitted: data.total_packets_transmitted(),
                    receive_errors: data.total_errors_on_received(),
                    transmit_errors: data.total_errors_on_transmitted(),
                    receive_drops: dropped.and_then(|drops| drops.received),
                    transmit_drops: dropped.and_then(|drops| drops.transmitted),
                    link: link_up(data.operational_state()),
                    name,
                }
            })
            .collect()
    }
}

/// One look at an interface: running totals since it appeared, and whether its
/// link is up.
#[derive(Debug, Default, Clone, PartialEq)]
struct InterfaceReading {
    name: String,
    /// Bytes.
    received: u64,
    transmitted: u64,
    packets_received: u64,
    packets_transmitted: u64,
    receive_errors: u64,
    transmit_errors: u64,
    /// Not every system counts both.
    receive_drops: Option<u64>,
    transmit_drops: Option<u64>,
    /// Where the system says.
    link: Option<bool>,
}

/// What each network interface has sent and received, read on the blocking pool.
pub struct NetworkCollector(Blocking<Network>);

impl NetworkCollector {
    pub fn new() -> Result<Self> {
        Ok(Self(Blocking::new(Network::new()?)))
    }
}

impl Collector for NetworkCollector {
    fn name(&self) -> &'static str {
        "network"
    }

    fn descriptions(&self) -> &'static [Description] {
        &NETWORK_DESCRIPTIONS
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move { Ok(network_entries(&self.0.run(Network::measure).await?, time)) })
    }
}

fn network_entries(interfaces: &[InterfaceReading], time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &NETWORK_DESCRIPTIONS);
    for interface in interfaces {
        let series = [interface.name.as_str()];
        let totals = [
            ("network.received", Some(interface.received)),
            ("network.transmitted", Some(interface.transmitted)),
            ("network.packets.received", Some(interface.packets_received)),
            (
                "network.packets.transmitted",
                Some(interface.packets_transmitted),
            ),
            ("network.errors.received", Some(interface.receive_errors)),
            (
                "network.errors.transmitted",
                Some(interface.transmit_errors),
            ),
            ("network.drops.received", interface.receive_drops),
            ("network.drops.transmitted", interface.transmit_drops),
        ];
        for (metric, total) in totals {
            entries.count(metric, &series, total);
        }
        entries.flag("network.link", &series, interface.link);
    }
    entries.fill(&NETWORK_METRICS);
    entries.done()
}

/// An interface's metrics, each with a series for every interface.
pub const NETWORK_DESCRIPTIONS: [Description; 9] = [
    Description::new("network.received", "Network received", Unit::Bytes)
        .always_charted()
        .labels(&["interface"])
        .total()
        .described("Received, counted since the interface appeared"),
    Description::new("network.transmitted", "Network sent", Unit::Bytes)
        .always_charted()
        .labels(&["interface"])
        .total()
        .described("Sent, counted since the interface appeared"),
    Description::new("network.packets.received", "Packets received", Unit::Number)
        .labels(&["interface"])
        .total(),
    Description::new("network.packets.transmitted", "Packets sent", Unit::Number)
        .labels(&["interface"])
        .total(),
    Description::new("network.errors.received", "Receive errors", Unit::Number)
        .labels(&["interface"])
        .total()
        .described("Damaged packets received"),
    Description::new("network.errors.transmitted", "Send errors", Unit::Number)
        .labels(&["interface"])
        .total()
        .described("Packets that failed to send"),
    Description::new(
        "network.drops.received",
        "Received packets dropped",
        Unit::Number,
    )
    .labels(&["interface"])
    .total()
    .described("Packets that arrived with nowhere to wait, because the host wasn't keeping up"),
    Description::new(
        "network.drops.transmitted",
        "Sent packets dropped",
        Unit::Number,
    )
    .labels(&["interface"])
    .total()
    .described("Packets ready to go with nowhere to wait"),
    Description::new("network.link", "Network link up", Unit::YesOrNo)
        .labels(&["interface"])
        .described("Whether its link is up, where the system says"),
];

const NETWORK_METRICS: [&str; 9] = names_of(&NETWORK_DESCRIPTIONS);

/// Whether the link is up where the system says, and nothing where it doesn't, so
/// that an interface with no known state can't set off an alert.
fn link_up(state: InterfaceOperationalState) -> Option<bool> {
    match state {
        InterfaceOperationalState::Up => Some(true),
        InterfaceOperationalState::Down | InterfaceOperationalState::LowerLayerDown => Some(false),
        _ => None,
    }
}

/// Everything here that needs no settings, for reporting on the host as a whole.
pub fn all() -> Result<Vec<Box<dyn Collector + Send>>> {
    Ok(vec![
        Box::new(HostCollector),
        Box::new(CpuCollector::new()?),
        Box::new(MemoryCollector::new()?),
        Box::new(DiskCollector::new(None)?),
        Box::new(NetworkCollector::new()?),
    ])
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::*;
    use crate::entries::testing::{every_metric_has_an_entry, read_now, said, time};

    #[test]
    fn cpu_time_adds_up_to_the_whole_of_the_time_measured() {
        let mut collector = Cpu::new().unwrap();
        std::thread::sleep(Duration::from_millis(250));
        // Linux also reports iowait and steal, so every part counts.
        let time = collector.measure().time.unwrap();
        let parts = [
            time.user,
            time.nice,
            time.system,
            time.interrupt,
            time.iowait,
            time.steal,
            time.idle,
        ];
        let total: f64 = parts.into_iter().flatten().sum();
        assert!((99.0..=101.0).contains(&total), "{time:?}");
    }

    #[test]
    fn each_sample_measures_cpu_time_from_the_one_before() {
        let mut time = CpuTime::new();
        std::thread::sleep(Duration::from_millis(50));
        assert!(time.measure().is_some());
        std::thread::sleep(Duration::from_millis(50));
        assert!(time.measure().is_some());
    }

    #[test]
    fn memory_reports_what_it_is_used_for() {
        let detail = Memory::new().unwrap().measure().detail.unwrap();
        // Windows has no figure for truly free memory, only for its page files.
        let reported = if cfg!(windows) {
            detail.page_file
        } else {
            detail.free
        };
        assert!(reported.is_some(), "{detail:?}");
    }

    #[test]
    fn cpu_entries_are_its_metrics_with_a_series_for_each_part() {
        let cpu = CpuReading {
            usage: Some(12.5),
            cores: vec![10.0, 15.0],
            time: Some(CpuShares {
                user: Some(8.0),
                system: Some(4.5),
                idle: Some(87.5),
                ..CpuShares::default()
            }),
            context_switches: Some(9000),
            interrupts: Some(800),
            load: Some([1.5, 1.0, 0.5]),
        };
        let collector = CpuCollector::new().unwrap();
        let entries = cpu_entries(&cpu, time());
        assert_eq!(
            said(&entries),
            [
                ("cpu.usage".to_string(), json!(12.5)),
                ("cpu.cores[0]".to_string(), json!(10.0)),
                ("cpu.cores[1]".to_string(), json!(15.0)),
                ("cpu.load[1 minute]".to_string(), json!(1.5)),
                ("cpu.load[5 minutes]".to_string(), json!(1.0)),
                ("cpu.load[15 minutes]".to_string(), json!(0.5)),
                ("cpu.time[User]".to_string(), json!(8.0)),
                ("cpu.time[System]".to_string(), json!(4.5)),
                // The kinds this system doesn't tell apart have nothing.
                ("cpu.time[Nice]".to_string(), Value::Null),
                ("cpu.time[Interrupt]".to_string(), Value::Null),
                ("cpu.time[I/O wait]".to_string(), Value::Null),
                ("cpu.time[Steal]".to_string(), Value::Null),
                ("cpu.time[Idle]".to_string(), json!(87.5)),
                // The running totals, not the change since the last sample.
                ("cpu.context_switches".to_string(), json!(9000)),
                ("cpu.interrupts".to_string(), json!(800)),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);

        // Windows has no load average, and a first sample no times.
        let bare = CpuReading {
            usage: Some(3.0),
            ..CpuReading::default()
        };
        let bare = said(&cpu_entries(&bare, time()));
        assert!(bare.contains(&("cpu.cores".to_string(), Value::Null)));
        assert!(bare.contains(&("cpu.load[1 minute]".to_string(), Value::Null)));
        assert!(bare.contains(&("cpu.interrupts".to_string(), Value::Null)));
    }

    #[test]
    fn memory_entries_work_out_how_much_is_used() {
        let memory = MemoryReading {
            total: 1000,
            used: 250,
            available: 700,
            swap_total: 0,
            swap_used: 0,
            detail: Some(MemoryDetail {
                active: Some(100),
                free: Some(600),
                ..MemoryDetail::default()
            }),
            swap_in: Some(50),
            swap_out: Some(60),
        };
        let collector = MemoryCollector::new().unwrap();
        let entries = memory_entries(&memory, time());
        let said = said(&entries);
        assert_eq!(said[0], ("memory.usage[Memory]".to_string(), json!(25.0)));
        // With no swap there's no share of it in use.
        assert_eq!(said[1], ("memory.usage[Swap]".to_string(), Value::Null));
        for (name, value) in [
            ("memory.total", json!(1000)),
            ("memory.used", json!(250)),
            ("memory.available", json!(700)),
            ("memory.swap_total", json!(0)),
            ("memory.detail[Active]", json!(100)),
            ("memory.detail[Free]", json!(600)),
            ("memory.detail[Wired]", Value::Null),
            ("memory.swap_activity[Pages in]", json!(50)),
            ("memory.swap_activity[Pages out]", json!(60)),
        ] {
            assert!(
                said.contains(&(name.to_string(), value.clone())),
                "{name}: {said:?}"
            );
        }
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn what_disks_interfaces_and_the_host_really_say_becomes_entries_for_their_metrics() {
        let mut disk = DiskCollector::new(None).unwrap();
        let entries = read_now(&mut disk, time());
        every_metric_has_an_entry(&disk, &entries);
        let mut network = NetworkCollector::new().unwrap();
        let entries = read_now(&mut network, time());
        every_metric_has_an_entry(&network, &entries);
        let mut host = HostCollector;
        let entries = read_now(&mut host, time());
        every_metric_has_an_entry(&host, &entries);
        assert!(said(&entries)[0].1.is_number());
    }

    #[test]
    fn disk_entries_have_a_series_for_each_mount_point() {
        let disks = [
            DiskReading {
                device: "/dev/sda1".to_string(),
                mount_point: "/".to_string(),
                file_system: "ext4".to_string(),
                kind: "SSD".to_string(),
                total: 1000,
                available: 400,
                used: 600,
                removable: false,
                read_only: false,
                read: 5000,
                written: 6000,
                inodes: Some((200, 50)),
                activity: Some(Totals {
                    reads: 30,
                    writes: 20,
                    read_secs: 0.25,
                    write_secs: 0.5,
                    busy_secs: None,
                    queued_secs: Some(0.75),
                }),
            },
            DiskReading {
                device: "C:".to_string(),
                mount_point: "C:\\".to_string(),
                file_system: "NTFS".to_string(),
                kind: "HDD".to_string(),
                removable: true,
                read_only: true,
                ..DiskReading::default()
            },
        ];
        let collector = DiskCollector::new(None).unwrap();
        let entries = disk_entries(&disks, time());
        let said = said(&entries);
        for (name, value) in [
            ("disk.usage[/]", json!(60.0)),
            ("disk.inodes[/]", json!(25.0)),
            ("disk.total[/]", json!(1000)),
            ("disk.used[/]", json!(600)),
            ("disk.available[/]", json!(400)),
            // The running totals, not the change since the last sample.
            ("disk.read[/]", json!(5000)),
            ("disk.written[/]", json!(6000)),
            ("disk.read_ops[/]", json!(30)),
            ("disk.write_ops[/]", json!(20)),
            ("disk._read_secs[/]", json!(0.25)),
            ("disk._write_secs[/]", json!(0.5)),
            ("disk._queued_secs[/]", json!(0.75)),
            // Not kept on this system.
            ("disk._busy_secs[/]", Value::Null),
            ("disk.device[/]", json!("/dev/sda1")),
            ("disk.file_system[/]", json!("ext4")),
            ("disk.kind[/]", json!("SSD")),
            ("disk.removable[/]", json!(false)),
            ("disk.read_only[/]", json!(false)),
            // A disk of no size has no share in use, and Windows has no inodes.
            ("disk.usage[C:\\]", Value::Null),
            ("disk.inodes[C:\\]", Value::Null),
            ("disk.read_only[C:\\]", json!(true)),
            // Nor where nothing says how hard the disk has worked.
            ("disk.read_ops[C:\\]", Value::Null),
        ] {
            assert!(
                said.contains(&(name.to_string(), value.clone())),
                "{name}: {said:?}"
            );
        }
        // Nothing is sent for what the server works out when it's read.
        assert_eq!(said.len(), 2 * 18);
        let worked_out = ["disk.busy", "disk.read_latency", "disk.queue"];
        assert!(
            entries
                .iter()
                .all(|entry| !worked_out.contains(&&*entry.metric))
        );
        every_metric_has_an_entry(&collector, &entries);

        // With no disks, each metric that's sent says it has nothing.
        let none = disk_entries(&[], time());
        assert_eq!(none.len(), 18);
        assert!(none.iter().all(|entry| entry.series.is_empty()));
        every_metric_has_an_entry(&collector, &none);
    }

    #[test]
    fn network_entries_have_a_series_for_each_interface() {
        let interfaces = [
            InterfaceReading {
                name: "en0".to_string(),
                received: 1000,
                transmitted: 2000,
                packets_received: 30,
                packets_transmitted: 40,
                receive_errors: 1,
                transmit_errors: 0,
                receive_drops: Some(7),
                transmit_drops: None,
                link: Some(true),
            },
            InterfaceReading {
                name: "en1".to_string(),
                received: 5,
                ..InterfaceReading::default()
            },
        ];
        let collector = NetworkCollector::new().unwrap();
        let entries = network_entries(&interfaces, time());
        let said = said(&entries);
        for (name, value) in [
            ("network.received[en0]", json!(1000)),
            ("network.transmitted[en0]", json!(2000)),
            ("network.packets.received[en0]", json!(30)),
            ("network.packets.transmitted[en0]", json!(40)),
            ("network.errors.received[en0]", json!(1)),
            ("network.errors.transmitted[en0]", json!(0)),
            ("network.drops.received[en0]", json!(7)),
            // Not every system counts both.
            ("network.drops.transmitted[en0]", Value::Null),
            ("network.link[en0]", json!(true)),
            ("network.received[en1]", json!(5)),
            ("network.link[en1]", Value::Null),
        ] {
            assert!(
                said.contains(&(name.to_string(), value.clone())),
                "{name}: {said:?}"
            );
        }
        assert_eq!(said.len(), 2 * 9);
        every_metric_has_an_entry(&collector, &entries);

        let none = network_entries(&[], time());
        assert_eq!(none.len(), 9);
        every_metric_has_an_entry(&collector, &none);
    }

    #[test]
    fn host_entries_are_how_long_it_has_been_up_and_since_when() {
        let collector = HostCollector;
        let booted_at = "2026-11-28T08:00:00Z".parse().unwrap();
        let entries = host_entries(Some(3600), Some(booted_at), time());
        assert_eq!(
            said(&entries),
            [
                ("host.uptime".to_string(), json!(3600)),
                ("host.booted_at".to_string(), json!("2026-11-28T08:00:00Z")),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    /// What a real collection says is entries for exactly the collector's metrics.
    #[test]
    fn what_cpu_and_memory_really_collect_becomes_entries_for_their_metrics() {
        let mut cpu = CpuCollector::new().unwrap();
        let entries = read_now(&mut cpu, time());
        every_metric_has_an_entry(&cpu, &entries);
        assert!(
            said(&entries)
                .iter()
                .any(|(name, value)| name == "cpu.usage" && value.is_number())
        );

        let mut memory = MemoryCollector::new().unwrap();
        let entries = read_now(&mut memory, time());
        every_metric_has_an_entry(&memory, &entries);
        let said = said(&entries);
        assert!(
            said.iter()
                .any(|(name, value)| name == "memory.usage[Memory]" && value.is_number())
        );
        assert!(
            said.iter()
                .any(|(name, value)| name == "memory.total" && value.as_u64() > Some(0))
        );
    }

    #[test]
    fn link_state_is_only_reported_when_known() {
        assert_eq!(link_up(InterfaceOperationalState::Up), Some(true));
        assert_eq!(link_up(InterfaceOperationalState::Down), Some(false));
        assert_eq!(link_up(InterfaceOperationalState::Unknown), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_reports_its_start_up_disk_once_as_root() {
        let disks = FileSystems::new(None).unwrap().measure();
        let mount_points: Vec<&str> = disks.iter().map(|disk| &*disk.mount_point).collect();
        assert!(mount_points.contains(&"/"), "{mount_points:?}");
        assert!(
            !mount_points.contains(&"/System/Volumes/Data"),
            "{mount_points:?}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn disks_say_how_hard_they_have_worked_from_the_first_sample() {
        let disks = FileSystems::new(None).unwrap().measure();
        assert!(
            disks.iter().any(|disk| disk.activity.is_some()),
            "{disks:?}"
        );
    }

    #[test]
    fn disks_report_their_activity_and_inodes() {
        let disks = FileSystems::new(None).unwrap().measure();
        assert!(!disks.is_empty());
        if cfg!(unix) {
            assert!(disks.iter().any(|disk| disk.inodes.is_some()), "{disks:?}");
        }
    }

    #[test]
    fn only_interfaces_worth_watching_are_reported() {
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        let lan = [address("192.168.0.155"), address("fe80::1")];
        let link_local = [address("fe80::1"), address("169.254.3.4")];
        let loopback = [address("127.0.0.1"), address("::1")];
        for macos in [false, true] {
            assert!(is_reported(&lan, macos));
            // A bond's or bridge's member, or a port with nothing plugged in yet,
            // has no address of its own.
            assert!(is_reported(&[], macos));
            assert!(!is_reported(&loopback, macos));
        }
        // What macOS makes for AirDrop, and a card that only carries VLANs.
        assert!(!is_reported(&link_local, true));
        assert!(is_reported(&link_local, false));
    }

    #[test]
    fn interfaces_report_packets_and_errors() {
        let interfaces = Network::new().unwrap().measure();
        assert!(!interfaces.is_empty());
        let names: Vec<&str> = interfaces.iter().map(|one| &*one.name).collect();
        assert!(!names.contains(&"lo") && !names.contains(&"lo0"));
    }

    #[test]
    fn everything_on_a_host_can_be_read() {
        for mut collector in all().unwrap() {
            read_now(collector.as_mut(), time());
        }
    }
}

//! What only the operating system can say about itself, which differs by
//! platform. `systemstat` covers memory, and CPU time everywhere but Linux, where
//! `/proc/stat` also gives steal time. The rest comes from `/proc` on Linux and
//! `sysctl` on macOS and FreeBSD.
//!
//! Anything a platform doesn't have is left out rather than reported as zero.

use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
#[cfg(not(windows))]
use systemstat::Platform;
use systemstat::System;
use tokio::process::Command;
use tokio::time::timeout;

use crate::failed_services::Failed;
use crate::tcp::TcpStates;

/// How long a system tool, like `who`, gets to answer. They're quick when the host is
/// healthy.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Limits {
    max_open_files: Option<u64>,
    open_files: Option<u64>,
    max_processes: Option<u64>,
    processes: Option<u64>,
    /// Only Linux, whose limit is on threads rather than processes.
    max_threads: Option<u64>,
    threads: Option<u64>,
    /// Only Linux, while its firewall tracks connections: when the table is full, new
    /// connections are dropped without a word.
    max_conntrack: Option<u64>,
    conntrack: Option<u64>,
}

/// How the processors' time was spent between two looks, as percentages of all of
/// it. A part a system doesn't tell apart from the others is none.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuShares {
    pub user: Option<f64>,
    pub nice: Option<f64>,
    pub system: Option<f64>,
    pub interrupt: Option<f64>,
    pub iowait: Option<f64>,
    pub steal: Option<f64>,
    pub idle: Option<f64>,
}

/// Measures how CPU time is spent between one call and the next.
#[cfg(not(any(target_os = "linux", windows)))]
pub struct CpuTime {
    stats: System,
    /// Has a fixed start, so each sample needs a new one.
    started: Option<systemstat::DelayedMeasurement<systemstat::CPULoad>>,
}

#[cfg(not(any(target_os = "linux", windows)))]
impl CpuTime {
    pub fn new() -> Self {
        let stats = System::new();
        let started = stats.cpu_load_aggregate().ok();
        Self { stats, started }
    }

    pub fn measure(&mut self) -> Option<CpuShares> {
        let load = self.started.as_ref()?.done().ok();
        self.started = self.stats.cpu_load_aggregate().ok();
        let percent = |fraction: f32| Some(f64::from(fraction * 100.0));
        load.map(|load| CpuShares {
            user: percent(load.user),
            nice: percent(load.nice),
            system: percent(load.system),
            interrupt: percent(load.interrupt),
            idle: percent(load.idle),
            ..CpuShares::default()
        })
    }
}

/// CPU time since boot: `/proc/stat`'s first line on Linux, in clock ticks, and
/// `GetSystemTimes` on Windows, in 100 ns units.
#[cfg(any(target_os = "linux", windows, test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CpuTicks {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    interrupt: u64,
    steal: u64,
}

#[cfg(any(target_os = "linux", windows, test))]
impl CpuTicks {
    #[cfg(any(target_os = "linux", test))]
    fn parse(text: &str) -> Option<Self> {
        let line = text.lines().find(|line| line.starts_with("cpu "))?;
        let mut numbers = line.split_whitespace().skip(1).map(str::parse::<u64>);
        let mut next = || numbers.next()?.ok();
        let (user, nice, system, idle) = (next()?, next()?, next()?, next()?);
        let (iowait, irq, softirq) = (next()?, next()?, next()?);
        Some(Self {
            user,
            nice,
            system,
            idle,
            iowait,
            interrupt: irq + softirq,
            // Kernels before 2.6.11 don't have it, and neither do some containers.
            steal: next().unwrap_or(0),
        })
    }

    /// Percentages of the time between two readings. Nothing can be said if no
    /// time passed, or if the counters went backwards.
    /// Linux's iowait can go backwards, as time waiting is moved to idle when the task
    /// wakes on another CPU, so a part that went down counts as none rather than
    /// losing the whole reading.
    fn percent_since(&self, old: &Self) -> Option<CpuShares> {
        let spent = |new: u64, old: u64| new.saturating_sub(old);
        let parts = [
            spent(self.user, old.user),
            spent(self.nice, old.nice),
            spent(self.system, old.system),
            spent(self.idle, old.idle),
            spent(self.iowait, old.iowait),
            spent(self.interrupt, old.interrupt),
            spent(self.steal, old.steal),
        ];
        let total: u64 = parts.iter().sum();
        if total == 0 {
            return None;
        }
        let percent = |part: u64| Some(part as f64 * 100.0 / total as f64);
        Some(CpuShares {
            user: percent(parts[0]),
            nice: percent(parts[1]),
            system: percent(parts[2]),
            idle: percent(parts[3]),
            iowait: percent(parts[4]),
            interrupt: percent(parts[5]),
            steal: percent(parts[6]),
        })
    }
}

/// Measures how CPU time is spent between one call and the next, from counters
/// that always add up to the whole of the time.
#[cfg(any(target_os = "linux", windows))]
pub struct CpuTime {
    previous: Option<CpuTicks>,
}

#[cfg(any(target_os = "linux", windows))]
impl CpuTime {
    pub fn new() -> Self {
        Self {
            previous: Self::read(),
        }
    }

    #[cfg(target_os = "linux")]
    fn read() -> Option<CpuTicks> {
        CpuTicks::parse(&std::fs::read_to_string("/proc/stat").ok()?)
    }

    /// Windows' performance counters for user, privileged and idle time are each
    /// read at a slightly different moment, and privileged time includes interrupts,
    /// so they don't add up. These three totals do.
    #[cfg(windows)]
    fn read() -> Option<CpuTicks> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetSystemTimes;

        let mut idle = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut kernel, mut user) = (idle, idle);
        // SAFETY: each pointer is to a FILETIME of ours, which is all it writes.
        let read = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } != 0;
        let total =
            |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
        read.then(|| CpuTicks {
            user: total(user),
            // Kernel time includes the time spent idle.
            system: total(kernel).saturating_sub(total(idle)),
            idle: total(idle),
            ..CpuTicks::default()
        })
    }

    pub fn measure(&mut self) -> Option<CpuShares> {
        let now = Self::read();
        let time = now
            .zip(self.previous)
            .and_then(|(new, old)| new.percent_since(&old));
        self.previous = now;
        time.map(only_what_is_measured)
    }
}

/// Linux measures every part of CPU time.
#[cfg(target_os = "linux")]
fn only_what_is_measured(time: CpuShares) -> CpuShares {
    time
}

/// Windows only tells user, system and idle time apart, so the parts Linux has
/// are left out rather than reported as none.
#[cfg(windows)]
fn only_what_is_measured(time: CpuShares) -> CpuShares {
    CpuShares {
        user: time.user,
        system: time.system,
        idle: time.idle,
        ..CpuShares::default()
    }
}

impl Default for CpuTime {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads `/proc/stat`'s `ctxt` and `intr` lines. The first number on `intr` is
/// the total, and the rest are per interrupt.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(text: &str) -> (Option<u64>, Option<u64>) {
    let total = |wanted: &str| {
        text.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(wanted)).then(|| words.next()?.parse().ok())?
        })
    };
    (total("ctxt"), total("intr"))
}

/// Reads `/proc/vmstat`'s swap lines, as pages swapped in and out.
#[cfg(any(target_os = "linux", test))]
fn parse_vmstat(text: &str) -> (Option<u64>, Option<u64>) {
    let total = |wanted: &str| {
        text.lines().find_map(|line| {
            let (name, value) = line.split_once(' ')?;
            (name == wanted).then(|| value.trim().parse().ok())?
        })
    };
    (total("pswpin"), total("pswpout"))
}

/// Each process has a directory in `/proc` named by its number. Threads don't, as
/// they're under their process's `task` directory.
#[cfg(any(target_os = "linux", test))]
fn count_process_entries<N: AsRef<std::ffi::OsStr>>(names: impl Iterator<Item = N>) -> u64 {
    names
        .filter(|name| {
            name.as_ref()
                .to_str()
                .is_some_and(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        })
        .count() as u64
}

#[cfg(target_os = "linux")]
fn process_count() -> Option<u64> {
    let entries = std::fs::read_dir("/proc").ok()?;
    Some(count_process_entries(entries.filter_map(|entry| {
        entry.ok().map(|entry| entry.file_name())
    })))
}

/// Reads `/proc/loadavg`, whose fourth field is `running/total`. Linux counts every
/// thread here, and it's threads that its limits apply to.
#[cfg(any(target_os = "linux", test))]
fn parse_thread_count(text: &str) -> Option<u64> {
    text.split_whitespace()
        .nth(3)?
        .split_once('/')?
        .1
        .parse()
        .ok()
}

/// Reads `/proc/sys/fs/file-nr`, which holds what's allocated, how much of that
/// is unused, and the limit.
#[cfg(any(target_os = "linux", test))]
fn parse_file_nr(text: &str) -> Option<u64> {
    let mut numbers = text.split_whitespace().map(str::parse::<u64>);
    let allocated = numbers.next()?.ok()?;
    let unused = numbers.next()?.ok()?;
    Some(allocated.saturating_sub(unused))
}

/// Context switches and interrupts since the host started, which only ever go up.
#[cfg(target_os = "linux")]
pub fn cpu_counters() -> (Option<u64>, Option<u64>) {
    parse_proc_stat(&std::fs::read_to_string("/proc/stat").unwrap_or_default())
}

/// Pages swapped in and out since the host started, which only ever go up.
#[cfg(target_os = "linux")]
pub fn swap_counters() -> (Option<u64>, Option<u64>) {
    parse_vmstat(&std::fs::read_to_string("/proc/vmstat").unwrap_or_default())
}

#[cfg(target_os = "linux")]
pub fn limits() -> Limits {
    let number = |path: &str| std::fs::read_to_string(path).ok()?.trim().parse().ok();
    Limits {
        max_open_files: number("/proc/sys/fs/file-max"),
        open_files: std::fs::read_to_string("/proc/sys/fs/file-nr")
            .ok()
            .and_then(|text| parse_file_nr(&text)),
        // Every thread takes a process ID, so both limits apply to threads, and
        // whichever runs out first is the one that matters. Processes have no limit
        // of their own.
        max_processes: None,
        processes: process_count(),
        max_threads: [
            number("/proc/sys/kernel/pid_max"),
            number("/proc/sys/kernel/threads-max"),
        ]
        .into_iter()
        .flatten()
        .min(),
        threads: std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|text| parse_thread_count(&text)),
        max_conntrack: number("/proc/sys/net/netfilter/nf_conntrack_max"),
        conntrack: number("/proc/sys/net/netfilter/nf_conntrack_count"),
    }
}

/// The process IDs the kernel lists, without asking about each process.
#[cfg(target_os = "macos")]
fn process_count() -> Option<u64> {
    // SAFETY: with nowhere to put them, this only says about how many there are.
    let about = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    // With room for a few started since.
    let mut ids: Vec<libc::pid_t> = vec![0; usize::try_from(about).ok()? + 64];
    let room = libc::c_int::try_from(std::mem::size_of_val(ids.as_slice())).ok()?;
    // SAFETY: the buffer holds `room` bytes.
    let count = unsafe { libc::proc_listallpids(ids.as_mut_ptr().cast(), room) };
    u64::try_from(count).ok()
}

/// The kernel's table of processes, whose entries each start with their own size,
/// without asking about each process.
#[cfg(target_os = "freebsd")]
fn process_count() -> Option<u64> {
    use sysctl::{Ctl, CtlValue, Sysctl};

    let table = match Ctl::new("kern.proc.proc").ok()?.value().ok()? {
        CtlValue::Struct(table) | CtlValue::Node(table) => table,
        _ => return None,
    };
    let entry = usize::try_from(i32::from_ne_bytes(table.get(..4)?.try_into().ok()?)).ok()?;
    (entry > 0).then(|| (table.len() / entry) as u64)
}

/// What Windows keeps of its memory and processes as a whole.
#[cfg(windows)]
fn performance() -> Option<windows_sys::Win32::System::ProcessStatus::PERFORMANCE_INFORMATION> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetPerformanceInfo, PERFORMANCE_INFORMATION,
    };

    // SAFETY: all zeroes is a valid value for this plain struct.
    let mut information: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
    let size = u32::try_from(std::mem::size_of::<PERFORMANCE_INFORMATION>()).ok()?;
    information.cb = size;
    // SAFETY: the struct is as big as Windows is told.
    let read = unsafe { K32GetPerformanceInfo(&mut information, size) };
    (read != 0).then_some(information)
}

#[cfg(windows)]
fn process_count() -> Option<u64> {
    Some(u64::from(performance()?.ProcessCount))
}

/// Reads a whole number, whichever size the kernel declares it as.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn sysctl_number(name: &str) -> Option<u64> {
    use sysctl::{Ctl, CtlValue, Sysctl};

    match Ctl::new(name).ok()?.value().ok()? {
        CtlValue::Int(value) | CtlValue::S32(value) => value.try_into().ok(),
        CtlValue::Long(value) | CtlValue::S64(value) => value.try_into().ok(),
        CtlValue::Uint(value) | CtlValue::U32(value) => Some(value.into()),
        CtlValue::Ulong(value) | CtlValue::U64(value) => Some(value),
        _ => None,
    }
}

#[cfg(target_os = "freebsd")]
pub fn cpu_counters() -> (Option<u64>, Option<u64>) {
    (
        sysctl_number("vm.stats.sys.v_swtch"),
        sysctl_number("vm.stats.sys.v_intr"),
    )
}

#[cfg(target_os = "freebsd")]
pub fn swap_counters() -> (Option<u64>, Option<u64>) {
    (
        sysctl_number("vm.stats.vm.v_swappgsin"),
        sysctl_number("vm.stats.vm.v_swappgsout"),
    )
}

#[cfg(target_os = "freebsd")]
pub fn limits() -> Limits {
    Limits {
        max_open_files: sysctl_number("kern.maxfiles"),
        open_files: sysctl_number("kern.openfiles"),
        max_processes: sysctl_number("kern.maxproc"),
        processes: process_count(),
        ..Limits::default()
    }
}

#[cfg(target_os = "macos")]
pub fn limits() -> Limits {
    Limits {
        max_open_files: sysctl_number("kern.maxfiles"),
        open_files: sysctl_number("kern.num_files"),
        max_processes: sysctl_number("kern.maxproc"),
        processes: process_count(),
        ..Limits::default()
    }
}

/// macOS has no system-wide count of these, and Windows only has them as
/// performance counters.
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn cpu_counters() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn swap_counters() -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// Windows has no system-wide limits like these.
#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
pub fn limits() -> Limits {
    Limits {
        processes: process_count(),
        ..Limits::default()
    }
}

/// What memory is being used for, in bytes, in the categories each system keeps.
/// One a system doesn't keep is none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryDetail {
    pub active: Option<u64>,
    pub inactive: Option<u64>,
    pub wired: Option<u64>,
    pub cached: Option<u64>,
    pub buffers: Option<u64>,
    pub slab: Option<u64>,
    pub shared: Option<u64>,
    pub compressed: Option<u64>,
    pub speculative: Option<u64>,
    pub purgeable: Option<u64>,
    pub zfs_arc: Option<u64>,
    pub page_file: Option<u64>,
    pub free: Option<u64>,
}

/// What memory is being used for, in the categories each system keeps.
#[cfg(not(windows))]
pub fn memory_detail(stats: &System) -> Option<MemoryDetail> {
    Some(describe_memory(&stats.memory().ok()?.platform_memory))
}

/// Windows says how much of its page files is in use. It has no figure for memory
/// that's truly free, only what's available, which is reported already.
#[cfg(windows)]
pub fn memory_detail(_stats: &System) -> Option<MemoryDetail> {
    Some(MemoryDetail {
        page_file: page_file_in_use(),
        ..MemoryDetail::default()
    })
}

/// How much of every page file is in use. What Windows calls its page file total
/// elsewhere is the commit limit, memory and page files together.
#[cfg(windows)]
fn page_file_in_use() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        ENUM_PAGE_FILE_INFORMATION, K32EnumPageFilesW,
    };
    use windows_sys::core::{BOOL, PCWSTR};

    unsafe extern "system" fn add(
        pages: *mut std::ffi::c_void,
        file: *mut ENUM_PAGE_FILE_INFORMATION,
        _name: PCWSTR,
    ) -> BOOL {
        // SAFETY: `pages` is the count given below, and Windows filled in `file`.
        unsafe { *pages.cast::<usize>() += (*file).TotalInUse };
        // Carry on to the next.
        1
    }

    let mut pages: usize = 0;
    // SAFETY: the callback only adds to the count, which outlives the call.
    let listed = unsafe { K32EnumPageFilesW(Some(add), (&raw mut pages).cast()) };
    if listed == 0 {
        return None;
    }
    let page_size = u64::try_from(performance()?.PageSize).ok()?;
    Some(u64::try_from(pages).ok()? * page_size)
}

#[cfg(target_os = "linux")]
fn describe_memory(memory: &systemstat::PlatformMemory) -> MemoryDetail {
    let bytes = |name: &str| memory.meminfo.get(name).map(|size| size.as_u64());
    MemoryDetail {
        active: bytes("Active"),
        inactive: bytes("Inactive"),
        free: bytes("MemFree"),
        cached: bytes("Cached"),
        buffers: bytes("Buffers"),
        slab: bytes("Slab"),
        shared: bytes("Shmem"),
        ..MemoryDetail::default()
    }
}

#[cfg(target_os = "macos")]
fn describe_memory(memory: &systemstat::PlatformMemory) -> MemoryDetail {
    MemoryDetail {
        active: Some(memory.active.as_u64()),
        inactive: Some(memory.inactive.as_u64()),
        wired: Some(memory.wired.as_u64()),
        free: Some(memory.free.as_u64()),
        compressed: Some(memory.compressor.as_u64()),
        speculative: Some(memory.speculative.as_u64()),
        purgeable: Some(memory.purgeable.as_u64()),
        ..MemoryDetail::default()
    }
}

#[cfg(target_os = "freebsd")]
fn describe_memory(memory: &systemstat::PlatformMemory) -> MemoryDetail {
    MemoryDetail {
        active: Some(memory.active.as_u64()),
        inactive: Some(memory.inactive.as_u64()),
        wired: Some(memory.wired.as_u64()),
        free: Some(memory.free.as_u64()),
        cached: Some(memory.cache.as_u64()),
        zfs_arc: Some(memory.zfs_arc.as_u64()),
        ..MemoryDetail::default()
    }
}

/// `who` prints one line per session, so one person with two terminals counts
/// twice.
#[cfg(any(unix, test))]
fn count_who(output: &str) -> u64 {
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count() as u64
}

/// `quser` prints a heading and then one line per session, in the system's
/// language. With nobody logged in it prints nothing to standard output.
#[cfg(any(windows, test))]
fn count_quser(output: &str) -> u64 {
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .skip(1)
        .count() as u64
}

/// Runs a system tool for what it prints, giving up if it takes too long.
pub(crate) async fn run_quietly(program: &str, args: &[&str]) -> Option<std::process::Output> {
    let run = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    timeout(COMMAND_TIMEOUT, run).await.ok()?.ok()
}

#[cfg(unix)]
pub async fn login_sessions() -> Option<u64> {
    let output = run_quietly("who", &[]).await?;
    output
        .status
        .success()
        .then(|| count_who(&String::from_utf8_lossy(&output.stdout)))
}

/// Home editions don't have `quser`, which leaves this out. It also exits with
/// an error when nobody is logged in, so its exit code says nothing.
#[cfg(windows)]
pub async fn login_sessions() -> Option<u64> {
    let output = run_quietly("quser", &[]).await?;
    Some(count_quser(&String::from_utf8_lossy(&output.stdout)))
}

pub fn report(
    limits: &Limits,
    sessions: Option<u64>,
    tcp: Option<TcpStates>,
    failed: Option<Failed>,
) -> Value {
    let mut report = json!({
        "max_open_files": limits.max_open_files,
        "open_files": limits.open_files,
        "max_processes": limits.max_processes,
        "processes": limits.processes,
        "max_threads": limits.max_threads,
        "threads": limits.threads,
        "max_conntrack": limits.max_conntrack,
        "conntrack": limits.conntrack,
        "login_sessions": sessions,
    });
    for (name, value) in TcpStates::report(tcp) {
        report[name] = value;
    }
    if let Some(failed) = failed {
        report["failed_services"] = json!(failed.count());
        report["failed_service_names"] = json!(failed.listed());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_STAT: &str = "\
cpu  6168 11 2935 217451 351 0 96 0 0 0
cpu0 3047 5 1461 108790 175 0 53 0 0 0
intr 1234567 19 0 0 0 0 0
ctxt 7654321
btime 1762300000
processes 4242
procs_running 1
";

    const VMSTAT: &str = "\
nr_free_pages 123456
pswpin 42
pswpout 77
pgpgin 900
";

    #[test]
    fn proc_stat_gives_context_switches_and_the_interrupt_total() {
        assert_eq!(
            parse_proc_stat(PROC_STAT),
            (Some(7_654_321), Some(1_234_567))
        );
    }

    #[test]
    fn missing_or_broken_proc_stat_lines_are_left_out() {
        assert_eq!(parse_proc_stat(""), (None, None));
        assert_eq!(parse_proc_stat("ctxt nonsense\nintr"), (None, None));
    }

    #[test]
    fn vmstat_gives_pages_swapped_in_and_out() {
        assert_eq!(parse_vmstat(VMSTAT), (Some(42), Some(77)));
        assert_eq!(parse_vmstat("nr_free_pages 1"), (None, None));
    }

    #[test]
    fn similar_names_in_vmstat_are_not_confused() {
        assert_eq!(parse_vmstat("pswpin_extra 5\npswpin 6\n").0, Some(6));
    }

    #[test]
    fn cpu_ticks_are_read_from_the_whole_host_line() {
        let ticks = CpuTicks::parse(PROC_STAT).unwrap();
        assert_eq!(ticks.user, 6168);
        assert_eq!(ticks.idle, 217_451);
        assert_eq!(ticks.iowait, 351);
        assert_eq!(ticks.interrupt, 96);
        assert_eq!(ticks.steal, 0);
        assert_eq!(CpuTicks::parse("cpu0 1 2 3 4 5 6 7 8"), None);
        assert_eq!(CpuTicks::parse("cpu  1 2 x"), None);
    }

    #[test]
    fn steal_is_the_eighth_number() {
        let ticks = CpuTicks::parse("cpu  1 2 3 4 5 6 7 8 9 10\n").unwrap();
        assert_eq!(ticks.steal, 8);
    }

    #[test]
    fn older_kernels_without_steal_still_work() {
        let ticks = CpuTicks::parse("cpu  1 2 3 4 5 6 7\n").unwrap();
        assert_eq!(ticks.interrupt, 13);
        assert_eq!(ticks.steal, 0);
    }

    #[test]
    fn cpu_time_includes_what_a_hypervisor_took() {
        let old = CpuTicks::default();
        let new = CpuTicks {
            user: 40,
            system: 10,
            idle: 20,
            iowait: 5,
            interrupt: 5,
            steal: 20,
            nice: 0,
        };
        let time = new.percent_since(&old).unwrap();
        assert_eq!(time.steal, Some(20.0));
        assert_eq!(time.user, Some(40.0));
        assert_eq!(time.iowait, Some(5.0));
    }

    #[test]
    fn a_counter_going_backwards_loses_only_its_own_part() {
        let old = CpuTicks {
            user: 10,
            idle: 10,
            iowait: 5,
            ..CpuTicks::default()
        };
        let new = CpuTicks {
            user: 20,
            idle: 30,
            iowait: 3,
            ..CpuTicks::default()
        };
        let time = new.percent_since(&old).unwrap();
        assert_eq!(time.iowait, Some(0.0));
        assert_eq!(time.idle, Some(200.0 / 3.0));
    }

    #[test]
    fn cpu_time_needs_time_to_have_passed_forwards() {
        let ticks = CpuTicks {
            user: 10,
            ..CpuTicks::default()
        };
        assert_eq!(ticks.percent_since(&ticks), None);
        assert_eq!(CpuTicks::default().percent_since(&ticks), None);
    }

    #[test]
    fn loadavg_gives_the_number_of_threads() {
        assert_eq!(parse_thread_count("0.20 0.18 0.12 1/80 11206\n"), Some(80));
        assert_eq!(parse_thread_count("0.20 0.18 0.12"), None);
        assert_eq!(parse_thread_count(""), None);
    }

    #[test]
    fn only_numbered_proc_entries_are_processes() {
        let names = [
            "1",
            "42",
            "self",
            "thread-self",
            "cpuinfo",
            "sys",
            "",
            "12a",
        ];
        assert_eq!(count_process_entries(names.iter()), 2);
    }

    #[test]
    fn open_files_are_those_allocated_and_in_use() {
        assert_eq!(parse_file_nr("3168\t100\t1620200\n"), Some(3068));
        assert_eq!(parse_file_nr("5\t9\t100"), Some(0));
        assert_eq!(parse_file_nr("nonsense"), None);
        assert_eq!(parse_file_nr(""), None);
    }

    #[test]
    fn who_prints_a_line_per_login() {
        assert_eq!(count_who(""), 0);
        let output = "sam console Nov  4 09:00\nsam ttys001 Nov  4 09:30\n\n";
        assert_eq!(count_who(output), 2);
    }

    #[test]
    fn quser_prints_a_heading_first() {
        assert_eq!(count_quser(""), 0);
        let output = " USERNAME  SESSIONNAME  ID  STATE\n>sam  console  1  Active\n";
        assert_eq!(count_quser(output), 1);
    }

    #[test]
    fn nothing_is_reported_as_zero_when_a_platform_lacks_it() {
        let report = report(&Limits::default(), None, None, None);
        assert_eq!(report["max_open_files"], Value::Null);
        assert_eq!(report["login_sessions"], Value::Null);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_reports_real_limits() {
        let limits = limits();
        let open = limits.open_files.unwrap();
        assert!(
            open > 0 && open < limits.max_open_files.unwrap(),
            "{limits:?}"
        );
        let processes = limits.processes.unwrap();
        assert!(
            processes > 1 && processes < limits.max_processes.unwrap(),
            "{limits:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_linux_host_counts_processes_and_threads_apart() {
        let limits = limits();
        let processes = limits.processes.unwrap();
        let threads = limits.threads.unwrap();
        assert!(processes > 1 && processes <= threads, "{limits:?}");
        assert!(threads < limits.max_threads.unwrap(), "{limits:?}");
        assert_eq!(limits.max_processes, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn connection_tracking_is_reported_while_the_firewall_does_it() {
        let limits = limits();
        let tracking = std::path::Path::new("/proc/sys/net/netfilter/nf_conntrack_max").exists();
        assert_eq!(limits.max_conntrack.is_some(), tracking, "{limits:?}");
        if let (Some(count), Some(max)) = (limits.conntrack, limits.max_conntrack) {
            assert!(count <= max, "{limits:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_macs_memory_categories_fit_inside_its_memory() {
        let detail = memory_detail(&System::new()).unwrap();
        let total = sysctl_number("hw.memsize").unwrap();
        let parts = [
            detail.active,
            detail.inactive,
            detail.wired,
            detail.free,
            detail.compressed,
        ];
        let counted: u64 = parts.into_iter().map(Option::unwrap).sum();
        assert!(counted > total / 2 && counted <= total, "{detail:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn this_host_can_count_its_login_sessions() {
        assert!(login_sessions().await.is_some());
    }
}

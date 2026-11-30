//! How the server itself is doing: what the Server page and admin API report.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::TimeDelta;
use maxnines_collectors::entries::{Entries, failed};
use maxnines_collectors::{Collector, WARMUP, host};
use maxnines_protocol::descriptions::{Description, Unit};
use maxnines_protocol::entries::Entry;
use serde::Serialize;
use serde_json::json;
use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, Pid, ProcessRefreshKind, ProcessesToUpdate, System,
};
use tokio::time::MissedTickBehavior;
use tracing::{error, warn};

use crate::app_state::AppState;
use crate::models::DatabaseStats;
use crate::presence::Reach;
use crate::registration::{HostRecord, HostState};
use crate::remote_checks::{LOCAL_HOST_ID, LOCAL_HOSTNAME};
use crate::store::{NewSample, StoreStats, WriteCounts, WriterCommand};
use crate::times::{self, Timestamp};

const HOUR: TimeDelta = TimeDelta::hours(1);

/// What's kept between requests, and what background work reports back.
pub struct ServerStatus {
    pub started_at: Timestamp,
    pub writes: Arc<WriteCounts>,
    /// How many alerts are firing, for the navigation on every page.
    pub firing: AtomicUsize,
    /// When alert rules were last checked, if they have been.
    last_alert_pass: Mutex<Option<Timestamp>>,
    /// Where metrics are kept, to report the space left there.
    data_path: Option<PathBuf>,
    pid: Pid,
    /// CPU use is measured between two looks, so this is kept for the next one.
    system: Mutex<(System, Option<Instant>)>,
}

impl ServerStatus {
    pub fn new(data_path: Option<PathBuf>) -> Result<Self> {
        let mut system = System::new().context("reading system information")?;
        system.refresh_cpu_list(CpuRefreshKind::nothing());
        Ok(Self {
            started_at: times::now(),
            writes: Arc::default(),
            firing: AtomicUsize::new(0),
            last_alert_pass: Mutex::new(None),
            data_path,
            pid: sysinfo::get_current_pid()
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("finding this process")?,
            system: Mutex::new((system, None)),
        })
    }

    /// Notes that alert rules were checked at `now`.
    pub fn alert_pass_finished(&self, now: Timestamp) {
        let mut last = self
            .last_alert_pass
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *last = Some(now);
    }

    /// When alert rules were last checked, if they have been.
    pub fn last_alert_pass(&self) -> Option<Timestamp> {
        *self
            .last_alert_pass
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the server's own numbers are kept under.
pub const COLLECTOR: &str = "server";

/// The server's own numbers, described here as a collector describes its
/// metrics, as nothing an agent has reads them.
pub const DESCRIPTIONS: [Description; 11] = [
    Description::new("server.metrics", "Metrics per second", Unit::Number)
        .total()
        .described("Readings stored"),
    Description::new("server.memory", "Server memory", Unit::Bytes),
    Description::new("server.cpu", "Server CPU", Unit::Percent),
    Description::new("server.samples", "Samples per second", Unit::Number)
        .series(&["Saved", "Failed"])
        .labels(&["result"])
        .total()
        .described("Samples stored, and those that couldn't be"),
    Description::new("server.write_queue", "Write queue", Unit::Number)
        .described("Samples waiting to be stored"),
    Description::new("server.write_time", "Slowest write", Unit::Seconds),
    Description::new("server.series", "Series stored", Unit::Number),
    Description::new("server.hosts", "Hosts", Unit::Number)
        .series(&["Online", "Approved", "Waiting"])
        .labels(&["state"]),
    Description::new("server.alerts", "Open alerts", Unit::Number),
    Description::new("server.database_size", "Database size", Unit::Bytes)
        .series(&["Metrics", "Write-ahead log", "Main"])
        .labels(&["database"]),
    Description::new("server.open_files", "Server open files", Unit::Number),
];

/// How often the server records its own numbers, as agents do by default.
const RECORD_EVERY: Duration = Duration::from_secs(15);

fn file_size(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|file| file.len())
}

impl ServerStatus {
    /// The size of the metrics database and its write-ahead log, read from the files
    /// because asking the database what it holds is far slower.
    fn metrics_files(&self) -> (Option<u64>, Option<u64>) {
        let Some(path) = &self.data_path else {
            return (None, None);
        };
        let mut wal = path.clone().into_os_string();
        wal.push(".wal");
        (file_size(path), file_size(Path::new(&wal)))
    }
}

/// What recording the server's numbers keeps between one time and the next.
#[derive(Default)]
pub struct Recorded {
    /// What's read about the host, as an agent would. Nothing needs installing, as
    /// that makes no sense everywhere a server can run, and each keeps state between
    /// reads, which is why these stay here.
    collectors: Vec<Box<dyn Collector + Send>>,
}

impl Recorded {
    /// Also reads the host, rather than only the server.
    pub fn with_host() -> Self {
        match host::all() {
            Ok(collectors) => Self { collectors },
            Err(error) => {
                let error = format!("{error:#}");
                warn!(
                    error,
                    "can't read the server's own host, so its charts will be empty"
                );
                Self::default()
            }
        }
    }
}

/// Why what a collector reads of the server's own host wasn't read, when it broke
/// rather than saying why.
pub const BROKE: &str = "it failed unexpectedly, which the server's log says more about";

/// Reads the host at `time`, off the async threads as it can be slow. One that
/// fails says why on each metric it would have read, and costs the others nothing.
async fn read_host(recorded: &mut Recorded, time: Timestamp) -> Vec<Entry> {
    let mut collectors = std::mem::take(&mut recorded.collectors);
    let read = tokio::task::spawn_blocking(move || {
        let mut entries = Vec::new();
        for collector in &mut collectors {
            let why = match catch_unwind(AssertUnwindSafe(|| collector.read(time))) {
                Ok(Ok(read)) => {
                    entries.extend(read);
                    continue;
                }
                Ok(Err(error)) => {
                    let error = format!("{error:#}");
                    warn!(
                        collector = collector.name(),
                        error, "reading the server's own host failed"
                    );
                    error
                }
                Err(_) => {
                    error!(collector = collector.name(), "collector panicked");
                    BROKE.to_string()
                }
            };
            let metrics = collector.metrics();
            entries.extend(failed(collector.descriptions(), &metrics, time, &why));
        }
        (collectors, entries)
    });
    let (collectors, entries) = read.await.unwrap_or_default();
    recorded.collectors = collectors;
    entries
}

/// Why what the server's own process uses couldn't be read.
pub const NO_PROCESS: &str = "the server couldn't read its own process";

/// The server's own numbers as they were read, before they're said.
struct OwnNumbers {
    /// What its process uses, unless that couldn't be read.
    process: Option<ProcessStats>,
    /// Samples and readings stored, and samples that couldn't be, since the
    /// server started.
    written: u64,
    failed: u64,
    values: u64,
    slowest_write_secs: f64,
    /// How many series are stored, or why they couldn't be counted.
    series: Result<u64, String>,
    write_queue: usize,
    online: usize,
    approved: usize,
    waiting: usize,
    alerts: usize,
    metrics_bytes: Option<u64>,
    wal_bytes: Option<u64>,
    main_bytes: Option<i64>,
}

impl OwnNumbers {
    /// What they say, as read at `time`. What's counted since the server started
    /// is said as that running total, which is read as how fast it's changing.
    /// What couldn't be read is why, on what it would have said, and what there's
    /// nothing of here, such as a database with no file, says so.
    fn entries(&self, time: Timestamp) -> Vec<Entry> {
        let mut entries = Entries::at(time, &DESCRIPTIONS);
        entries.read("server.metrics", &[], &json!(self.values));
        match &self.process {
            Some(process) => {
                entries.read("server.memory", &[], &json!(process.memory_bytes));
                entries.read("server.cpu", &[], &json!(process.cpu_percent));
                entries.read("server.open_files", &[], &json!(process.open_files));
            }
            None => {
                for metric in ["server.memory", "server.cpu", "server.open_files"] {
                    entries.error(metric, &[], NO_PROCESS);
                }
            }
        }
        entries.read("server.samples", &["Saved"], &json!(self.written));
        entries.read("server.samples", &["Failed"], &json!(self.failed));
        entries.read("server.write_queue", &[], &json!(self.write_queue));
        entries.read("server.write_time", &[], &json!(self.slowest_write_secs));
        match &self.series {
            Ok(series) => entries.read("server.series", &[], &json!(series)),
            Err(error) => entries.error("server.series", &[], error),
        }
        entries.read("server.hosts", &["Online"], &json!(self.online));
        entries.read("server.hosts", &["Approved"], &json!(self.approved));
        entries.read("server.hosts", &["Waiting"], &json!(self.waiting));
        entries.read("server.alerts", &[], &json!(self.alerts));
        for (database, bytes) in [
            ("Metrics", json!(self.metrics_bytes)),
            ("Write-ahead log", json!(self.wal_bytes)),
            ("Main", json!(self.main_bytes)),
        ] {
            entries.read("server.database_size", &[database], &bytes);
        }
        entries.done()
    }
}

/// Reads what the server reports about itself. These are the numbers that are
/// cheap to read, so that watching the server adds little to it.
async fn own_numbers(state: &AppState) -> OwnNumbers {
    let status = state.status.clone();
    let (process, (metrics_bytes, wal_bytes)) =
        tokio::task::spawn_blocking(move || (process_stats(&status), status.metrics_files()))
            .await
            .unwrap_or((None, (None, None)));

    let status = &state.status;
    let (online, approved, waiting) = state.registry.read(|hosts| {
        let real = || hosts.values().filter(|host| !host.is_local());
        let reach = |host: &HostRecord| state.presence.reach(host);
        (
            real().filter(|host| reach(host) == Reach::Online).count(),
            // One with nothing read for it couldn't be online, so isn't counted with
            // those that could.
            real()
                .filter(|host| host.state == HostState::Approved && reach(host) != Reach::NotRead)
                .count(),
            real()
                .filter(|host| host.state == HostState::Pending)
                .count(),
        )
    });
    let series = state.metrics.series_count().await;
    OwnNumbers {
        process,
        written: status.writes.written.load(Ordering::Relaxed),
        failed: status.writes.failed.load(Ordering::Relaxed),
        values: status.writes.values.load(Ordering::Relaxed),
        slowest_write_secs: slowest_write_secs(&status.writes),
        series: series.map_err(|error| format!("{error:#}")),
        write_queue: state.writer.max_capacity() - state.writer.capacity(),
        online,
        approved,
        waiting,
        alerts: status.firing.load(Ordering::Relaxed),
        metrics_bytes,
        wal_bytes,
        main_bytes: state.database.size().await,
    }
}

/// The longest write since the last look, in seconds, starting again for the next look.
fn slowest_write_secs(writes: &WriteCounts) -> f64 {
    let micros = writes.slowest_write_micros.swap(0, Ordering::Relaxed);
    Duration::from_micros(micros).as_secs_f64()
}

pub async fn record_once(state: &AppState, recorded: &mut Recorded) {
    let time = times::now();
    let mut entries = read_host(recorded, time).await;
    entries.extend(own_numbers(state).await.entries(time));
    save(state, entries, time).await;
}

/// Records what these collectors read of the server's own host, as the ones it
/// reads its host with, for a test of what's kept as going wrong.
#[cfg(test)]
pub async fn record_host_with(state: &AppState, collectors: Vec<Box<dyn Collector + Send>>) {
    let time = times::now();
    let mut recorded = Recorded { collectors };
    save(state, read_host(&mut recorded, time).await, time).await;
}

/// Records the server's own numbers as they'd be if its series were counted as
/// `series`, or couldn't be, for a test of what's kept as going wrong.
#[cfg(test)]
pub async fn record_with_series(state: &AppState, series: Result<u64, String>) {
    let time = times::now();
    let numbers = OwnNumbers {
        series,
        ..own_numbers(state).await
    };
    save(state, numbers.entries(time), time).await;
}

/// Takes what the server said of itself or its host: what's going wrong is kept
/// with its host's, and what was read goes to the writer.
async fn save(state: &AppState, entries: Vec<Entry>, time: Timestamp) {
    if let Err(error) = state.metric_errors.keep(LOCAL_HOST_ID, &entries).await {
        warn!(
            error = format!("{error:#}"),
            "saving what's going wrong reading the server's own numbers failed"
        );
    }
    let command = WriterCommand::Save(NewSample {
        host_id: LOCAL_HOST_ID.to_string(),
        hostname: LOCAL_HOSTNAME.to_string(),
        time,
        entries,
    });
    if state.writer.send(command).await.is_err() {
        warn!("the metrics writer has stopped, so the server's own numbers were dropped");
    }
}

/// Records the server's own numbers the same way an agent's are, so they get history,
/// charts and alert rules like everything else.
pub fn spawn_recorder(state: AppState) {
    tokio::spawn(async move {
        let mut recorded = tokio::task::spawn_blocking(Recorded::with_host)
            .await
            .unwrap_or_default();
        tokio::time::sleep(WARMUP).await;

        let mut every = tokio::time::interval(RECORD_EVERY);
        every.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            record_once(&state, &mut recorded).await;
        }
    });
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessStats {
    pub memory_bytes: u64,
    /// As a share of the whole host. Empty on the first look since a start.
    pub cpu_percent: Option<f64>,
    pub open_files: Option<usize>,
    pub host_memory_total_bytes: u64,
    pub host_memory_used_bytes: u64,
    pub cores: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiskStats {
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Activity {
    pub hosts_online: usize,
    pub hosts_approved: usize,
    pub hosts_waiting: usize,
    pub samples_written: u64,
    pub samples_failed: u64,
    pub samples_queued: usize,
    pub queue_capacity: usize,
    pub alerts_open: usize,
    pub last_alert_pass_at: Option<Timestamp>,
}

/// Each part is read on its own, because this matters most when something is
/// failing, and one database being down mustn't hide the rest.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServerStats {
    pub version: String,
    pub commit: String,
    pub built_at: Option<Timestamp>,
    pub rust_version: String,
    pub started_at: Timestamp,
    pub uptime_secs: u64,
    pub os: Option<String>,
    pub process: Option<ProcessStats>,
    pub disk: Option<DiskStats>,
    pub metrics: Option<StoreStats>,
    pub database: Option<DatabaseStats>,
    pub activity: Activity,
}

fn process_stats(status: &ServerStatus) -> Option<ProcessStats> {
    let mut guard = status.system.lock().unwrap_or_else(PoisonError::into_inner);
    let (system, last_look) = &mut *guard;

    system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
    let elapsed = last_look.map(|time| time.elapsed());
    // Looking again too soon gives nonsense, so the last figure stands until then.
    let fresh = elapsed.is_none_or(|time| time >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    if fresh {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[status.pid]),
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        *last_look = Some(Instant::now());
    }

    let process = system.process(status.pid)?;
    let cores = system.cpus().len().max(1);
    Some(ProcessStats {
        memory_bytes: process.memory(),
        cpu_percent: elapsed.map(|_| f64::from(process.cpu_usage()) / cores as f64),
        open_files: process.open_files(),
        host_memory_total_bytes: system.total_memory(),
        host_memory_used_bytes: system.used_memory(),
        cores,
    })
}

/// The disk holding `path`, which is the one with the longest matching mount
/// point. A new database's file may not exist yet, so its folder can stand in.
fn disk_stats(path: &Path) -> Option<DiskStats> {
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty());
    // Windows' canonical paths start \\?\, which no mount point does.
    let full = dunce::canonicalize(path)
        .or_else(|_| dunce::canonicalize(folder.unwrap_or(Path::new("."))))
        .ok()?;
    let disks = Disks::new_with_refreshed_list().ok()?;
    let disk = disks
        .iter()
        .filter(|disk| full.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())?;
    Some(DiskStats {
        mount_point: disk.mount_point().to_string_lossy().into_owned(),
        total_bytes: disk.total_space(),
        available_bytes: disk.available_space(),
    })
}

fn os_name() -> Option<String> {
    System::long_os_version()
        .ok()
        .or_else(|| System::name().ok())
}

pub async fn gather(state: &AppState) -> ServerStats {
    let status = state.status.clone();
    let now = times::now();
    let build = maxnines_protocol::build_info!();

    let looked = status.clone();
    let (process, disk) = tokio::task::spawn_blocking(move || {
        let disk = looked.data_path.as_deref().and_then(disk_stats);
        (process_stats(&looked), disk)
    })
    .await
    .unwrap_or((None, None));

    let metrics = state.metrics.stats(now - HOUR).await;
    let database = state.database.stats().await;
    for error in [metrics.as_ref().err(), database.as_ref().err()]
        .into_iter()
        .flatten()
    {
        error!(error = format!("{error:#}"), "reading server stats failed");
    }

    let hosts = state.registry.list().await;
    let real = || hosts.iter().filter(|host| !host.is_local());
    let capacity = state.writer.max_capacity();

    ServerStats {
        version: build.version.to_string(),
        commit: build.commit.to_string(),
        built_at: build.built_at,
        rust_version: build.rust_version.to_string(),
        started_at: status.started_at,
        uptime_secs: u64::try_from((now - status.started_at).num_seconds()).unwrap_or(0),
        os: os_name(),
        process,
        disk,
        metrics: metrics.ok(),
        database: database.ok(),
        activity: Activity {
            hosts_online: real()
                .filter(|host| state.presence.reach(host) == Reach::Online)
                .count(),
            hosts_approved: real()
                .filter(|host| {
                    host.state == HostState::Approved
                        && state.presence.reach(host) != Reach::NotRead
                })
                .count(),
            hosts_waiting: real()
                .filter(|host| host.state == HostState::Pending)
                .count(),
            samples_written: status.writes.written.load(Ordering::Relaxed),
            samples_failed: status.writes.failed.load(Ordering::Relaxed),
            samples_queued: capacity - state.writer.capacity(),
            queue_capacity: capacity,
            alerts_open: status.firing.load(Ordering::Relaxed),
            last_alert_pass_at: status.last_alert_pass(),
        },
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time};
    use serde_json::Value;

    use super::*;

    fn numbers() -> OwnNumbers {
        OwnNumbers {
            process: Some(ProcessStats {
                memory_bytes: 2048,
                cpu_percent: None,
                open_files: Some(12),
                host_memory_total_bytes: 0,
                host_memory_used_bytes: 0,
                cores: 4,
            }),
            written: 40,
            failed: 2,
            values: 9000,
            slowest_write_secs: 0.25,
            series: Ok(310),
            write_queue: 3,
            online: 5,
            approved: 6,
            waiting: 1,
            alerts: 2,
            metrics_bytes: Some(1_000_000),
            wal_bytes: None,
            main_bytes: Some(4096),
        }
    }

    #[test]
    fn the_servers_numbers_are_said_under_their_metrics_names_as_running_totals() {
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&numbers().entries(time())),
            [
                // Since the server started, not since they were last said.
                (of("server.metrics"), json!(9000)),
                (of("server.memory"), json!(2048)),
                // Nothing to compare on the first look, which isn't an error.
                (of("server.cpu"), Value::Null),
                (of("server.open_files"), json!(12)),
                (of("server.samples[Saved]"), json!(40)),
                (of("server.samples[Failed]"), json!(2)),
                (of("server.write_queue"), json!(3)),
                (of("server.write_time"), json!(0.25)),
                (of("server.series"), json!(310)),
                (of("server.hosts[Online]"), json!(5)),
                (of("server.hosts[Approved]"), json!(6)),
                (of("server.hosts[Waiting]"), json!(1)),
                (of("server.alerts"), json!(2)),
                (of("server.database_size[Metrics]"), json!(1_000_000)),
                // A metrics database with no log beside it has none to size.
                (of("server.database_size[Write-ahead log]"), Value::Null),
                (of("server.database_size[Main]"), json!(4096)),
            ]
        );
    }

    #[test]
    fn what_the_server_could_not_read_of_itself_is_why_on_what_it_would_have_said() {
        let unread = OwnNumbers {
            process: None,
            series: Err("the store is closed".to_string()),
            ..numbers()
        };
        let entries = unread.entries(time());
        let errors: Vec<(String, Value)> = said(&entries)
            .into_iter()
            .filter(|(_, value)| value.get("error").is_some())
            .collect();
        let of = |name: &str| name.to_string();
        assert_eq!(
            errors,
            [
                (of("server.memory"), json!({ "error": NO_PROCESS })),
                (of("server.cpu"), json!({ "error": NO_PROCESS })),
                (of("server.open_files"), json!({ "error": NO_PROCESS })),
                (
                    of("server.series"),
                    json!({ "error": "the store is closed" })
                ),
            ]
        );
        // Every metric described is said one way or another, and no other.
        let mut metrics: Vec<&str> = entries.iter().map(|one| one.metric.as_str()).collect();
        let mut described: Vec<&str> = DESCRIPTIONS.iter().map(|one| one.name).collect();
        metrics.sort_unstable();
        metrics.dedup();
        described.sort_unstable();
        assert_eq!(metrics, described);
    }

    #[test]
    fn the_process_can_read_its_own_memory() {
        let status = ServerStatus::new(None).unwrap();
        let stats = process_stats(&status).unwrap();

        assert!(stats.memory_bytes > 0);
        assert!(stats.host_memory_total_bytes >= stats.host_memory_used_bytes);
        assert_eq!(
            stats.cpu_percent, None,
            "the first look has nothing to compare"
        );

        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        assert!(process_stats(&status).unwrap().cpu_percent.is_some());
    }

    #[test]
    fn the_disk_is_found_for_a_file_that_does_not_exist_yet() {
        let folder = tempfile::tempdir().unwrap();
        let disk = disk_stats(&folder.path().join("new.duckdb")).unwrap();
        assert!(disk.total_bytes >= disk.available_bytes);
        assert!(disk.total_bytes > 0);
    }
}

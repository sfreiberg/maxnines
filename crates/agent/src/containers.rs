//! Containers on the host, through Docker's API, which Podman offers too. Reading
//! it needs the agent's user to be allowed Docker's socket, which is as good as root,
//! so the collector is off until a rule turns it on.
//!
//! Each container is named as Docker names it, so one recreated by Compose keeps its
//! history. Its `up` says whether it's doing its job: running and not unhealthy. One
//! that exited cleanly, such as a job that finished or a service stopped on purpose,
//! has no `up`, so stopping something deliberately doesn't alert.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bollard::models::{
    ContainerInspectResponse, ContainerStateStatusEnum, ContainerStatsResponse, ContainerSummary,
    HealthStatusEnum,
};
use bollard::query_parameters::{ListContainersOptionsBuilder, StatsOptionsBuilder};
use bollard::{API_DEFAULT_VERSION, Docker};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use futures_util::future::join_all;
use maxnines_collectors::descriptions::CONTAINER;
use maxnines_collectors::entries::{Entries, failed, share};
use maxnines_protocol::descriptions::{Description, names_of};
use maxnines_protocol::entries::Entry;
use tracing::warn;

use crate::background::{Background, Missed};
use crate::collector::Collector;

/// No host needs more than this many charted, and each one is its own series.
const MAX_CONTAINERS: usize = 64;

/// How long one call to Docker can take, in seconds.
const TIMEOUT_SECS: u64 = 10;

/// How long a whole round can take: listing, then reading each container at once,
/// which is inspecting it and then reading its use, so three calls one after another.
/// A Docker that stalls past it gives no containers, rather than the last ones.
const ROUND_LIMIT: Duration = Duration::from_secs(3 * TIMEOUT_SECS);

/// Where Docker and Podman listen, in the order they're tried. `DOCKER_HOST` comes
/// first when it names a socket.
const SOCKETS: [&str; 2] = ["/var/run/docker.sock", "/run/podman/podman.sock"];

pub struct ContainerCollector {
    /// What each round read, or why it couldn't.
    background: Background<Round>,
}

/// What one round read: each container, or why none could be read.
type Round = Result<Vec<Container>, String>;

/// One container, as Docker says it is. What it doesn't say is none.
#[derive(Debug, Default, Clone, PartialEq)]
struct Container {
    name: String,
    image: String,
    state: String,
    health: Option<String>,
    /// Whether it's doing its job. See [`up`].
    up: Option<bool>,
    /// How one that exited ended.
    exit_code: Option<i64>,
    restarts: i64,
    /// Its CPU time and the host's, as Docker counts them, which the next round
    /// measures its use from.
    cpu_totals: Option<(u64, u64)>,
    /// Its share of the whole host since the round before.
    cpu_percent: Option<f64>,
    memory_bytes: Option<u64>,
    memory_limit_bytes: Option<u64>,
    /// Docker's own running totals since it started.
    received_bytes: Option<u64>,
    sent_bytes: Option<u64>,
    read_bytes: Option<u64>,
    written_bytes: Option<u64>,
    processes: Option<u64>,
}

impl ContainerCollector {
    pub fn new(interval: Duration) -> Result<Self> {
        let socket = find_socket(std::env::var("DOCKER_HOST").ok().as_deref());
        let complained = Arc::new(Mutex::new(None::<String>));
        // Each container's CPU time and the host's when last read, to measure use
        // from one read to the next.
        let mut cpu = HashMap::new();
        let mut background = Background::new();
        let told = complained.clone();
        let round = move || {
            let socket = socket.clone();
            let complained = complained.clone();
            async move {
                let read = match &socket {
                    Some(socket) => read_all(socket).await,
                    None => Err(anyhow!(
                        "found no Docker or Podman socket at {}",
                        SOCKETS.join(" or ")
                    )),
                };
                match read {
                    Ok(containers) => {
                        *complained.lock().unwrap_or_else(PoisonError::into_inner) = None;
                        Ok(containers)
                    }
                    Err(error) => {
                        let error = format!("{error:#}");
                        complain(&complained, error.clone());
                        Err(error)
                    }
                }
            }
        };
        let settle = move |read: Result<Round, Missed>| {
            let read = read.unwrap_or_else(|missed| {
                let error = missed.why(ROUND_LIMIT);
                // A panic is in the log already.
                if missed == Missed::OutOfTime {
                    complain(&told, error.clone());
                }
                Err(error)
            });
            let mut seen = HashMap::new();
            let settled = match read {
                Ok(mut containers) => {
                    for container in &mut containers {
                        settle_cpu(container, &cpu, &mut seen);
                    }
                    Ok(containers)
                }
                Err(error) => Err(unreadable(&error)),
            };
            cpu = seen;
            settled
        };
        background.repeat(interval, Some(ROUND_LIMIT), round, settle)?;
        Ok(Self { background })
    }
}

impl Collector for ContainerCollector {
    fn name(&self) -> &'static str {
        "containers"
    }

    fn descriptions(&self) -> &'static [Description] {
        &CONTAINER
    }

    fn reads_on_its_own(&self) -> bool {
        true
    }

    fn read(&mut self, _time: DateTime<Utc>) -> Result<Vec<Entry>> {
        // A round that ran out of time or panicked is published as why, which is
        // also what's said of one that panicked as it was settled, when nothing
        // was published.
        Ok(self
            .background
            .read_or(container_entries, |_, missed, time| {
                container_entries(&Err(unreadable(&missed.why(ROUND_LIMIT))), time)
            }))
    }
}

/// Why a round couldn't read containers, as it's said.
fn unreadable(error: &str) -> String {
    format!("Containers couldn't be read: {error}")
}

/// What one round read, as entries: each container, or why none could be read,
/// which is the error of every metric. It's apart from the collector so it can be
/// tried without one, which would look for Docker.
fn container_entries(round: &Round, time: DateTime<Utc>) -> Vec<Entry> {
    let containers = match round {
        Ok(containers) => containers,
        Err(why) => return failed(&CONTAINER, &CONTAINER_METRICS, time, why),
    };
    let mut entries = Entries::at(time, &CONTAINER);
    for container in containers {
        let series = [container.name.as_str()];
        let of_limit = container
            .memory_bytes
            .zip(container.memory_limit_bytes)
            .and_then(|(used, limit)| share(used, limit));
        entries.number("container.memory_usage", &series, of_limit);
        // One that isn't running has only what it is and how it ended.
        entries.flag("container.up", &series, container.up);
        entries.number("container.cpu", &series, container.cpu_percent);
        entries.count("container.memory", &series, container.memory_bytes);
        let limit = container.memory_limit_bytes;
        entries.count("container.memory_limit", &series, limit);
        entries.count("container.received", &series, container.received_bytes);
        entries.count("container.sent", &series, container.sent_bytes);
        entries.count("container.read", &series, container.read_bytes);
        entries.count("container.written", &series, container.written_bytes);
        entries.count("container.restarts", &series, Some(container.restarts));
        entries.count("container.processes", &series, container.processes);
        entries.text("container.image", &series, Some(&container.image));
        entries.text("container.state", &series, Some(&container.state));
        entries.text("container.health", &series, container.health.as_deref());
        entries.count("container.exit_code", &series, container.exit_code);
    }
    // A host with no containers has nothing for each metric.
    entries.fill(&CONTAINER_METRICS);
    entries.done()
}

/// Every metric a container has.
const CONTAINER_METRICS: [&str; 15] = names_of(&CONTAINER);

/// Logs why containers can't be read, once for each new reason, as they're read
/// every interval.
fn complain(complained: &Mutex<Option<String>>, error: String) {
    let mut said = complained.lock().unwrap_or_else(PoisonError::into_inner);
    if said.as_deref() != Some(&error) {
        warn!(error, "can't read containers");
        *said = Some(error);
    }
}

/// The socket to use: `DOCKER_HOST` when it names one, else the first that's there.
fn find_socket(docker_host: Option<&str>) -> Option<String> {
    if let Some(path) = docker_host.and_then(|host| host.strip_prefix("unix://")) {
        return Some(path.to_string());
    }
    SOCKETS
        .into_iter()
        .find(|path| Path::new(path).exists())
        .map(str::to_string)
}

async fn read_all(socket: &str) -> Result<Vec<Container>> {
    let docker = Docker::connect_with_unix(socket, TIMEOUT_SECS, API_DEFAULT_VERSION)
        .with_context(|| format!("connecting to {socket}"))?;
    let options = ListContainersOptionsBuilder::new().all(true).build();
    let mut listed = docker
        .list_containers(Some(options))
        .await
        .with_context(|| format!("listing containers through {socket}"))?;
    listed.sort_by_key(name_of);
    listed.truncate(MAX_CONTAINERS);
    let read = listed.iter().map(|summary| read_one(&docker, summary));
    Ok(join_all(read).await.into_iter().flatten().collect())
}

/// What's known about one container. One removed while it was being read is left out.
async fn read_one(docker: &Docker, summary: &ContainerSummary) -> Option<Container> {
    let id = summary.id.as_deref()?;
    let inspected = docker.inspect_container(id, None).await.ok()?;
    let running = inspected.state.as_ref().and_then(|state| state.running) == Some(true);
    let stats = if running {
        let options = StatsOptionsBuilder::new()
            .stream(false)
            .one_shot(true)
            .build();
        docker.stats(id, Some(options)).next().await?.ok()
    } else {
        None
    };
    Some(describe(summary, &inspected, stats.as_ref()))
}

/// Docker gives names with a leading slash.
fn name_of(summary: &ContainerSummary) -> String {
    summary
        .names
        .as_ref()
        .and_then(|names| names.first())
        .map(|name| name.trim_start_matches('/').to_string())
        .or_else(|| {
            summary
                .id
                .as_deref()
                .map(|id| id.chars().take(12).collect())
        })
        .unwrap_or_default()
}

/// Whether it's doing its job. Nothing for one that's never run or exited cleanly,
/// as that's a job finishing or a service stopped on purpose.
fn up(state: &str, exit_code: Option<i64>, health: Option<&str>) -> Option<bool> {
    match state {
        "running" => Some(health != Some("unhealthy")),
        "exited" if exit_code == Some(0) => None,
        "created" | "removing" => None,
        _ => Some(false),
    }
}

/// What it uses, without the files it has cached, as `docker stats` counts it.
fn memory_used(stats: &ContainerStatsResponse) -> Option<u64> {
    let memory = stats.memory_stats.as_ref()?;
    let usage = memory.usage?;
    let cached = memory.stats.as_ref().and_then(|detail| {
        detail
            .get("inactive_file")
            .or_else(|| detail.get("total_inactive_file"))
            .copied()
    });
    Some(usage.saturating_sub(cached.unwrap_or(0)))
}

/// Bytes read and written, across its devices.
fn disk_bytes(stats: &ContainerStatsResponse) -> (u64, u64) {
    let entries = stats
        .blkio_stats
        .as_ref()
        .and_then(|blkio| blkio.io_service_bytes_recursive.as_ref());
    let mut read = 0;
    let mut written = 0;
    for entry in entries.into_iter().flatten() {
        let value = entry.value.unwrap_or(0);
        match entry.op.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("read") => read += value,
            Some("write") => written += value,
            _ => {}
        }
    }
    (read, written)
}

fn describe(
    summary: &ContainerSummary,
    inspected: &ContainerInspectResponse,
    stats: Option<&ContainerStatsResponse>,
) -> Container {
    let state = inspected.state.as_ref();
    let status = state
        .and_then(|state| state.status)
        .unwrap_or(ContainerStateStatusEnum::EMPTY)
        .to_string();
    let health = state
        .and_then(|state| state.health.as_ref())
        .and_then(|health| health.status)
        .filter(|status| !matches!(status, HealthStatusEnum::EMPTY | HealthStatusEnum::NONE))
        .map(|status| status.to_string());
    let exit_code = state.and_then(|state| state.exit_code);

    let mut container = Container {
        name: name_of(summary),
        image: summary.image.clone().unwrap_or_default(),
        up: up(&status, exit_code, health.as_deref()),
        exit_code: exit_code.filter(|_| status == "exited"),
        restarts: inspected.restart_count.unwrap_or(0),
        state: status,
        health,
        ..Container::default()
    };
    let Some(stats) = stats else {
        return container;
    };
    if let Some(cpu) = &stats.cpu_stats {
        let total = cpu.cpu_usage.as_ref().and_then(|usage| usage.total_usage);
        container.cpu_totals = total.zip(cpu.system_cpu_usage);
    }
    if let Some(used) = memory_used(stats) {
        container.memory_bytes = Some(used);
        let limit = stats.memory_stats.as_ref().and_then(|memory| memory.limit);
        container.memory_limit_bytes = limit.filter(|limit| *limit > 0);
    }
    if let Some(networks) = &stats.networks {
        container.received_bytes = Some(networks.values().filter_map(|n| n.rx_bytes).sum());
        container.sent_bytes = Some(networks.values().filter_map(|n| n.tx_bytes).sum());
    }
    let (read, written) = disk_bytes(stats);
    container.read_bytes = Some(read);
    container.written_bytes = Some(written);
    container.processes = stats.pids_stats.as_ref().and_then(|pids| pids.current);
    container
}

/// Works out the share of the whole host a container used since the last read,
/// from its CPU totals, as other CPU figures are, so one busy core of eight is
/// 12.5%. Docker's host total counts every CPU. The first sample has nothing to
/// compare with.
fn settle_cpu(
    container: &mut Container,
    before: &HashMap<String, (u64, u64)>,
    seen: &mut HashMap<String, (u64, u64)>,
) {
    let Some((total, system)) = container.cpu_totals else {
        return;
    };
    if let Some((total_before, system_before)) = before.get(&container.name) {
        let used = total.checked_sub(*total_before);
        let passed = system
            .checked_sub(*system_before)
            .filter(|passed| *passed > 0);
        if let (Some(used), Some(passed)) = (used, passed) {
            container.cpu_percent = Some(used as f64 / passed as f64 * 100.0);
        }
    }
    seen.insert(container.name.clone(), (total, system));
}

#[cfg(test)]
mod tests {
    use bollard::models::{
        ContainerBlkioStatEntry, ContainerBlkioStats, ContainerCpuStats, ContainerCpuUsage,
        ContainerMemoryStats, ContainerNetworkStats, ContainerState, Health,
    };

    use maxnines_collectors::entries::testing::{every_metric_has_an_entry, said, time};
    use serde_json::{Value, json};

    use super::*;
    use crate::background::FAILED_UNEXPECTEDLY;
    use crate::background::testing::read_once;

    /// So none is described and never read, or read under a name nothing describes.
    #[test]
    fn every_value_of_a_container_is_a_metric_it_describes() {
        let one = Container {
            name: "web".to_string(),
            ..Container::default()
        };
        let said: Vec<String> = container_entries(&Ok(vec![one]), time())
            .into_iter()
            .map(|entry| entry.metric)
            .collect();
        assert_eq!(said, CONTAINER_METRICS);
    }

    fn summary(name: &str) -> ContainerSummary {
        ContainerSummary {
            id: Some(format!("{name}-id")),
            names: Some(vec![format!("/{name}")]),
            image: Some("nginx:1.27".to_string()),
            ..ContainerSummary::default()
        }
    }

    fn inspected(
        status: ContainerStateStatusEnum,
        exit_code: i64,
        health: Option<HealthStatusEnum>,
    ) -> ContainerInspectResponse {
        ContainerInspectResponse {
            state: Some(ContainerState {
                status: Some(status),
                running: Some(status == ContainerStateStatusEnum::RUNNING),
                exit_code: Some(exit_code),
                health: health.map(|status| Health {
                    status: Some(status),
                    ..Health::default()
                }),
                ..ContainerState::default()
            }),
            restart_count: Some(3),
            ..ContainerInspectResponse::default()
        }
    }

    fn stats(total: u64, system: u64) -> ContainerStatsResponse {
        ContainerStatsResponse {
            cpu_stats: Some(ContainerCpuStats {
                cpu_usage: Some(ContainerCpuUsage {
                    total_usage: Some(total),
                    ..ContainerCpuUsage::default()
                }),
                system_cpu_usage: Some(system),
                online_cpus: Some(4),
                ..ContainerCpuStats::default()
            }),
            memory_stats: Some(ContainerMemoryStats {
                usage: Some(300),
                limit: Some(1000),
                stats: Some(HashMap::from([("inactive_file".to_string(), 100)])),
                ..ContainerMemoryStats::default()
            }),
            networks: Some(HashMap::from([
                (
                    "eth0".to_string(),
                    ContainerNetworkStats {
                        rx_bytes: Some(10),
                        tx_bytes: Some(20),
                        ..ContainerNetworkStats::default()
                    },
                ),
                (
                    "eth1".to_string(),
                    ContainerNetworkStats {
                        rx_bytes: Some(1),
                        tx_bytes: Some(2),
                        ..ContainerNetworkStats::default()
                    },
                ),
            ])),
            blkio_stats: Some(ContainerBlkioStats {
                io_service_bytes_recursive: Some(vec![
                    ContainerBlkioStatEntry {
                        op: Some("read".to_string()),
                        value: Some(5),
                        ..ContainerBlkioStatEntry::default()
                    },
                    ContainerBlkioStatEntry {
                        op: Some("Write".to_string()),
                        value: Some(7),
                        ..ContainerBlkioStatEntry::default()
                    },
                ]),
                ..ContainerBlkioStats::default()
            }),
            ..ContainerStatsResponse::default()
        }
    }

    #[test]
    fn a_container_is_up_while_it_runs_and_isnt_unhealthy() {
        assert_eq!(up("running", Some(0), None), Some(true));
        assert_eq!(up("running", Some(0), Some("healthy")), Some(true));
        assert_eq!(up("running", Some(0), Some("starting")), Some(true));
        assert_eq!(up("running", Some(0), Some("unhealthy")), Some(false));
        assert_eq!(up("restarting", Some(1), None), Some(false));
        assert_eq!(up("exited", Some(137), None), Some(false));
        assert_eq!(up("dead", None, None), Some(false));
        assert_eq!(up("paused", Some(0), None), Some(false));
        // Done, or stopped on purpose.
        assert_eq!(up("exited", Some(0), None), None);
        assert_eq!(up("created", None, None), None);
    }

    #[test]
    fn a_running_container_reports_what_it_uses() {
        let row = describe(
            &summary("web"),
            &inspected(
                ContainerStateStatusEnum::RUNNING,
                0,
                Some(HealthStatusEnum::HEALTHY),
            ),
            Some(&stats(500, 10_000)),
        );
        assert_eq!(row.name, "web");
        assert_eq!(row.image, "nginx:1.27");
        assert_eq!(row.state, "running");
        assert_eq!(row.health.as_deref(), Some("healthy"));
        assert_eq!(row.up, Some(true));
        assert_eq!(row.restarts, 3);
        assert_eq!(row.memory_bytes, Some(200));
        assert_eq!(row.memory_limit_bytes, Some(1000));
        assert_eq!(row.received_bytes, Some(11));
        assert_eq!(row.sent_bytes, Some(22));
        assert_eq!(row.read_bytes, Some(5));
        assert_eq!(row.written_bytes, Some(7));
        assert_eq!(row.exit_code, None);
    }

    #[test]
    fn a_container_that_failed_says_how() {
        let row = describe(
            &summary("worker"),
            &inspected(ContainerStateStatusEnum::EXITED, 1, None),
            None,
        );
        assert_eq!(row.up, Some(false));
        assert_eq!(row.exit_code, Some(1));
        assert_eq!(row.health, None);
        assert_eq!(row.memory_bytes, None);

        let finished = describe(
            &summary("migrate"),
            &inspected(ContainerStateStatusEnum::EXITED, 0, None),
            None,
        );
        assert_eq!(finished.up, None, "{finished:?}");
    }

    #[test]
    fn cpu_use_is_measured_from_one_sample_to_the_next() {
        let mut before = HashMap::new();
        let mut row = describe(
            &summary("web"),
            &inspected(ContainerStateStatusEnum::RUNNING, 0, None),
            Some(&stats(1_000, 100_000)),
        );
        let mut seen = HashMap::new();
        settle_cpu(&mut row, &before, &mut seen);
        assert_eq!(row.cpu_percent, None);
        before = seen;

        let mut row = describe(
            &summary("web"),
            &inspected(ContainerStateStatusEnum::RUNNING, 0, None),
            Some(&stats(3_000, 110_000)),
        );
        let mut seen = HashMap::new();
        settle_cpu(&mut row, &before, &mut seen);
        // 2,000 of the host's 10,000, whatever its number of CPUs.
        assert_eq!(row.cpu_percent, Some(20.0));
    }

    /// Only says which metrics the collector has, as a real one looks for Docker.
    struct Metrics;

    impl Collector for Metrics {
        fn name(&self) -> &'static str {
            "containers"
        }

        fn descriptions(&self) -> &'static [Description] {
            &CONTAINER
        }

        fn read(&mut self, _: DateTime<Utc>) -> Result<Vec<Entry>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn container_entries_have_a_series_for_each_container() {
        let web = Container {
            name: "web".to_string(),
            image: "nginx:1.27".to_string(),
            state: "running".to_string(),
            health: Some("healthy".to_string()),
            up: Some(true),
            restarts: 3,
            cpu_percent: Some(12.5),
            memory_bytes: Some(200),
            memory_limit_bytes: Some(1000),
            received_bytes: Some(11000),
            sent_bytes: Some(22000),
            read_bytes: Some(5000),
            written_bytes: Some(7000),
            processes: Some(4),
            ..Container::default()
        };
        let worker = Container {
            name: "worker".to_string(),
            image: "app".to_string(),
            state: "exited".to_string(),
            exit_code: Some(1),
            up: Some(false),
            restarts: 4,
            ..Container::default()
        };
        let entries = container_entries(&Ok(vec![web, worker]), time());
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of("container.memory_usage[web]"), json!(20.0)),
                (of("container.up[web]"), json!(true)),
                (of("container.cpu[web]"), json!(12.5)),
                (of("container.memory[web]"), json!(200)),
                (of("container.memory_limit[web]"), json!(1000)),
                // The running totals, as Docker counts them.
                (of("container.received[web]"), json!(11000)),
                (of("container.sent[web]"), json!(22000)),
                (of("container.read[web]"), json!(5000)),
                (of("container.written[web]"), json!(7000)),
                (of("container.restarts[web]"), json!(3)),
                (of("container.processes[web]"), json!(4)),
                (of("container.image[web]"), json!("nginx:1.27")),
                (of("container.state[web]"), json!("running")),
                (of("container.health[web]"), json!("healthy")),
                (of("container.exit_code[web]"), Value::Null),
                // One that isn't running uses nothing.
                (of("container.memory_usage[worker]"), Value::Null),
                (of("container.up[worker]"), json!(false)),
                (of("container.cpu[worker]"), Value::Null),
                (of("container.memory[worker]"), Value::Null),
                (of("container.memory_limit[worker]"), Value::Null),
                (of("container.received[worker]"), Value::Null),
                (of("container.sent[worker]"), Value::Null),
                (of("container.read[worker]"), Value::Null),
                (of("container.written[worker]"), Value::Null),
                (of("container.restarts[worker]"), json!(4)),
                (of("container.processes[worker]"), Value::Null),
                (of("container.image[worker]"), json!("app")),
                (of("container.state[worker]"), json!("exited")),
                (of("container.health[worker]"), Value::Null),
                (of("container.exit_code[worker]"), json!(1)),
            ]
        );
        every_metric_has_an_entry(&Metrics, &entries);

        // A host with no containers has nothing for each.
        let none = container_entries(&Ok(Vec::new()), time());
        assert_eq!(none.len(), CONTAINER_METRICS.len());
        assert!(
            said(&none)
                .iter()
                .all(|(name, value)| !name.contains('[') && value.is_null())
        );
        every_metric_has_an_entry(&Metrics, &none);
    }

    #[test]
    fn why_containers_could_not_be_read_is_the_error_of_every_metric() {
        let round = Err(unreadable("found no Docker or Podman socket"));
        let entries = container_entries(&round, time());
        every_metric_has_an_entry(&Metrics, &entries);
        let why = "Containers couldn't be read: found no Docker or Podman socket";
        for (name, value) in said(&entries) {
            assert!(!name.contains('['), "{name}");
            assert_eq!(value, json!({ "error": why }), "{name}");
        }

        // Which is handed over once.
        let mut collector = ContainerCollector {
            background: Background::holding([round]),
        };
        assert_eq!(read_once(&mut collector).len(), CONTAINER_METRICS.len());
    }

    /// Nothing was published for it, so what's kept is the round before's, which
    /// isn't said again as if it had been read.
    #[test]
    fn a_round_that_panicked_as_it_was_settled_is_the_error_of_every_metric() {
        let before = Ok(vec![Container {
            name: "web".to_string(),
            up: Some(true),
            ..Container::default()
        }]);
        let mut collector = ContainerCollector {
            background: Background::unpublished(before.clone()),
        };
        assert_eq!(collector.background.newest(), [Some(before)]);
        let read = read_once(&mut collector);
        every_metric_has_an_entry(&collector, &read);
        let why = format!("Containers couldn't be read: {FAILED_UNEXPECTEDLY}");
        for entry in &read {
            assert_eq!(entry.series, [""; 0], "{}", entry.metric);
            assert_eq!(
                entry.reading,
                maxnines_protocol::entries::Reading::Error(why.clone()),
                "{}",
                entry.metric
            );
        }
    }

    #[test]
    fn a_round_of_containers_is_handed_over_once() {
        let round = Ok(vec![Container {
            name: "web".to_string(),
            up: Some(true),
            ..Container::default()
        }]);
        let mut collector = ContainerCollector {
            background: Background::holding([round]),
        };
        assert_eq!(read_once(&mut collector).len(), CONTAINER_METRICS.len());
    }

    #[test]
    fn what_docker_says_of_a_container_becomes_entries() {
        let mut running = describe(
            &summary("web"),
            &inspected(
                ContainerStateStatusEnum::RUNNING,
                0,
                Some(HealthStatusEnum::HEALTHY),
            ),
            Some(&stats(500, 10_000)),
        );
        // A first sample has no CPU use yet.
        settle_cpu(&mut running, &HashMap::new(), &mut HashMap::new());
        let finished = describe(
            &summary("migrate"),
            &inspected(ContainerStateStatusEnum::EXITED, 0, None),
            None,
        );
        let entries = container_entries(&Ok(vec![running, finished]), time());
        every_metric_has_an_entry(&Metrics, &entries);
        let said = said(&entries);
        assert_eq!(said.len(), 2 * CONTAINER_METRICS.len());
        for (name, value) in [
            ("container.up[web]", json!(true)),
            ("container.cpu[web]", Value::Null),
            ("container.memory[web]", json!(200)),
            ("container.memory_usage[web]", json!(20.0)),
            ("container.memory_limit[web]", json!(1000)),
            ("container.received[web]", json!(11)),
            ("container.sent[web]", json!(22)),
            ("container.read[web]", json!(5)),
            ("container.written[web]", json!(7)),
            ("container.health[web]", json!("healthy")),
            // One that finished cleanly isn't up or down.
            ("container.up[migrate]", Value::Null),
            ("container.state[migrate]", json!("exited")),
            ("container.exit_code[migrate]", json!(0)),
            ("container.restarts[migrate]", json!(3)),
        ] {
            assert!(
                said.contains(&(name.to_string(), value)),
                "{name}: {said:?}"
            );
        }
    }

    #[test]
    fn nothing_is_reported_until_containers_have_been_read() {
        let mut collector = ContainerCollector::new(Duration::from_secs(3600)).unwrap();
        assert_eq!(collector.name(), "containers");
        assert_eq!(collector.read(time()).unwrap(), []);
    }

    #[test]
    fn the_socket_comes_from_docker_host_first() {
        assert_eq!(
            find_socket(Some("unix:///run/user/1000/docker.sock")).as_deref(),
            Some("/run/user/1000/docker.sock")
        );
    }

    /// A stand-in for Docker's API on a socket, answering each request with the body
    /// for the first path it starts with.
    async fn fake_docker(answers: Vec<(&'static str, Value)>) -> (tempfile::TempDir, String) {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(size) => request.extend_from_slice(&buffer[..size]),
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let path = text.split_whitespace().nth(1).unwrap_or_default();
                    let path = path
                        .split_once("/containers")
                        .map_or(path, |(_, rest)| rest);
                    let body = answers
                        .iter()
                        .find(|(start, _)| path.starts_with(start))
                        .map_or(Value::Null, |(_, body)| body.clone())
                        .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let socket = path.display().to_string();
        (folder, socket)
    }

    #[tokio::test]
    async fn containers_are_read_through_the_socket() {
        let (_folder, socket) = fake_docker(vec![
            (
                "/json",
                json!([
                    { "Id": "b", "Names": ["/web"], "Image": "nginx", "State": "running" },
                    { "Id": "a", "Names": ["/job"], "Image": "busybox", "State": "exited" },
                ]),
            ),
            (
                "/b/json",
                json!({ "RestartCount": 2, "State": { "Status": "running", "Running": true,
                        "ExitCode": 0, "Health": { "Status": "unhealthy" } } }),
            ),
            (
                "/a/json",
                json!({ "RestartCount": 0, "State": { "Status": "exited", "Running": false,
                        "ExitCode": 2 } }),
            ),
            (
                "/b/stats",
                json!({ "memory_stats": { "usage": 50, "limit": 100 },
                        "cpu_stats": { "cpu_usage": { "total_usage": 1 },
                                       "system_cpu_usage": 10, "online_cpus": 1 } }),
            ),
        ])
        .await;

        let containers = read_all(&socket).await.unwrap();
        let names: Vec<&str> = containers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["job", "web"]);
        assert_eq!(containers[0].up, Some(false));
        assert_eq!(containers[0].exit_code, Some(2));
        assert_eq!(
            containers[1].up,
            Some(false),
            "unhealthy: {:?}",
            containers[1]
        );
        assert_eq!(containers[1].restarts, 2);
        assert_eq!(containers[1].memory_bytes, Some(50));
        assert_eq!(containers[1].memory_limit_bytes, Some(100));
    }

    #[tokio::test]
    async fn a_missing_socket_says_where_it_looked() {
        let error = read_all("/no/such/docker.sock").await.unwrap_err();
        assert!(
            format!("{error:#}").contains("/no/such/docker.sock"),
            "{error:#}"
        );
    }
}

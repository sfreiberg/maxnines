use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_collectors::descriptions::SYSTEM;
use maxnines_collectors::entries::{Entries, share};
use maxnines_collectors::failed_services::{Failed, failed_services};
use maxnines_collectors::system::{Limits, limits, login_sessions};
use maxnines_collectors::tcp::{TcpStates, tcp_states};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::Entry;

use crate::collector::Collector;
use maxnines_collectors::Reading;

/// How close the host is to its limits, how many people are on it, its TCP
/// connections and services that failed. Updates and a restart waiting are the
/// `updates` collector's.
/// Limits, sessions, TCP states and failed services, read on the interval.
pub struct SystemCollector;

/// One look at the host. Whatever a system can't say is none.
#[derive(Debug, Default, Clone, PartialEq)]
struct Look {
    limits: Limits,
    sessions: Option<u64>,
    tcp: Option<TcpStates>,
    /// Only Linux and Windows say which services failed.
    failed: Option<Failed>,
}

impl SystemCollector {
    pub fn new() -> Result<Self> {
        Ok(Self)
    }
}

impl Collector for SystemCollector {
    fn name(&self) -> &'static str {
        "system"
    }

    fn descriptions(&self) -> &'static [Description] {
        &SYSTEM
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move {
            // Each is asked at once, and reading limits blocks, so it's done on the
            // blocking pool.
            let (limits, sessions, tcp, failed) = tokio::join!(
                tokio::task::spawn_blocking(limits),
                login_sessions(),
                tcp_states(),
                failed_services(),
            );
            let look = Look {
                limits: limits.unwrap_or_default(),
                sessions,
                tcp,
                failed,
            };
            Ok(look_entries(&look, time))
        })
    }
}

/// What one look at the host says of each metric.
fn look_entries(look: &Look, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &SYSTEM);
    // Each system has its own limits, so the others have nothing.
    for (metric, used_of_it, series, count) in LIMITS {
        let (used, most) = count(&look.limits);
        entries.count(metric, &[series], used);
        entries.count(metric, &["Limit"], most);
        let shared = used.zip(most).and_then(|(used, most)| share(used, most));
        entries.number(used_of_it, &[], shared);
    }
    entries.count("system.sessions", &[], look.sessions);
    let tcp = look.tcp.as_ref();
    for (series, state) in TCP_STATES {
        entries.count("system.tcp", &[series], tcp.map(state));
    }
    entries.count("system.tcp_total", &[], tcp.map(|tcp| tcp.total));
    let failed = look.failed.as_ref();
    entries.count("system.failed_services", &[], failed.map(Failed::count));
    let names = failed.map(Failed::listed);
    entries.text("system.failed_service_names", &[], names.as_deref());
    entries.done()
}

/// How much of one limit is used, and the limit, where the system has it.
type Count = fn(&Limits) -> (Option<u64>, Option<u64>);

/// What the host has a limit on: the metric counting it, the metric of how much of
/// the limit is used, what the count's series is called, and the count and its
/// limit.
const LIMITS: [(&str, &str, &str, Count); 4] = [
    (
        "system.open_files",
        "system.open_files_used",
        "Open",
        |limits| (limits.open_files, limits.max_open_files),
    ),
    (
        "system.processes",
        "system.processes_used",
        "Running",
        |limits| (limits.processes, limits.max_processes),
    ),
    (
        "system.threads",
        "system.threads_used",
        "Running",
        |limits| (limits.threads, limits.max_threads),
    ),
    (
        "system.conntrack",
        "system.conntrack_used",
        "Tracked",
        |limits| (limits.conntrack, limits.max_conntrack),
    ),
];

/// How many connections are in one state.
type InState = fn(&TcpStates) -> u64;

/// The states TCP connections are counted in, as a series is called, and how many
/// are in each.
const TCP_STATES: [(&str, InState); 4] = [
    ("Established", |tcp| tcp.established),
    ("Listening", |tcp| tcp.listening),
    ("Time wait", |tcp| tcp.time_wait),
    ("Close wait", |tcp| tcp.close_wait),
];

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use maxnines_collectors::entries::testing::{every_metric_has_an_entry, read_now, said, time};

    use super::*;

    fn collector() -> SystemCollector {
        SystemCollector::new().unwrap()
    }

    #[test]
    fn system_entries_are_each_count_its_limit_and_how_much_of_it_is_used() {
        let collector = collector();
        let look = Look {
            limits: Limits {
                max_open_files: Some(1000),
                open_files: Some(250),
                max_processes: Some(400),
                processes: Some(100),
                max_threads: None,
                threads: None,
                max_conntrack: Some(0),
                conntrack: Some(0),
            },
            sessions: Some(2),
            tcp: Some(TcpStates {
                established: 12,
                listening: 5,
                time_wait: 1,
                close_wait: 0,
                total: 20,
            }),
            failed: Some(Failed {
                names: vec!["cron.service".to_string(), "nginx.service".to_string()],
            }),
        };
        let entries = look_entries(&look, time());
        assert_eq!(
            said(&entries),
            [
                ("system.open_files[Open]".to_string(), json!(250)),
                ("system.open_files[Limit]".to_string(), json!(1000)),
                ("system.open_files_used".to_string(), json!(25.0)),
                ("system.processes[Running]".to_string(), json!(100)),
                ("system.processes[Limit]".to_string(), json!(400)),
                ("system.processes_used".to_string(), json!(25.0)),
                // Only Linux has a limit on threads.
                ("system.threads[Running]".to_string(), Value::Null),
                ("system.threads[Limit]".to_string(), Value::Null),
                ("system.threads_used".to_string(), Value::Null),
                // A limit of none has no share of it used.
                ("system.conntrack[Tracked]".to_string(), json!(0)),
                ("system.conntrack[Limit]".to_string(), json!(0)),
                ("system.conntrack_used".to_string(), Value::Null),
                ("system.sessions".to_string(), json!(2)),
                ("system.tcp[Established]".to_string(), json!(12)),
                ("system.tcp[Listening]".to_string(), json!(5)),
                ("system.tcp[Time wait]".to_string(), json!(1)),
                ("system.tcp[Close wait]".to_string(), json!(0)),
                ("system.tcp_total".to_string(), json!(20)),
                ("system.failed_services".to_string(), json!(2)),
                (
                    "system.failed_service_names".to_string(),
                    json!("cron.service, nginx.service")
                ),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn a_system_that_says_nothing_has_nothing_for_each_metric() {
        let collector = collector();
        // A host that could be asked nothing.
        let entries = look_entries(&Look::default(), time());
        assert_eq!(entries.len(), 20);
        assert!(said(&entries).iter().all(|(_, value)| value.is_null()));
        every_metric_has_an_entry(&collector, &entries);
    }

    /// What this host says of itself is an entry for every metric.
    #[test]
    fn this_host_can_be_looked_at() {
        let mut collector = collector();
        let read = read_now(&mut collector, time());
        every_metric_has_an_entry(&collector, &read);
    }
}

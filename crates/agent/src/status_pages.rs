//! Web servers' own status pages: Apache's `mod_status`, nginx's `stub_status`
//! and PHP-FPM's pool status. Each collector reads the pages it's told to, or the
//! usual address when it isn't told, and reports what they say as numbers. One
//! request gives everything a page has, however many numbers that is.
//!
//! Running totals, such as requests served, are said as the page gave them, and the
//! server works out how fast they change.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use maxnines_checks::fetch_page;
use maxnines_collectors::descriptions::{APACHE, NGINX, PHP_FPM};
use maxnines_collectors::entries::{Entries, values};
use maxnines_protocol::default_status_page;
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::{Entry, EntryValue};
use serde_json::{Map, Value};

use crate::background::{Background, FAILED_UNEXPECTEDLY, Missed};
use crate::collector::Collector;

/// A status page is a few lines served by the host itself, so anything slower
/// than this is a server in trouble.
const TIMEOUT: Duration = Duration::from_secs(10);

const TIMED_OUT: &str = "timed out";
const NOT_APACHE: &str = "the page isn't Apache's machine-readable status page";
const NOT_NGINX: &str = "the page isn't nginx's stub_status page";
const NOT_PHP_FPM: &str = "the page isn't PHP-FPM's status page";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Software {
    Apache,
    Nginx,
    PhpFpm,
}

/// What a page said, by metric: levels, and running totals as the page gave them.
#[derive(Debug, Default, Clone, PartialEq)]
struct Reading {
    levels: BTreeMap<&'static str, f64>,
    totals: BTreeMap<&'static str, u64>,
}

impl Software {
    fn collector(self) -> &'static str {
        match self {
            Self::Apache => "apache",
            Self::Nginx => "nginx",
            Self::PhpFpm => "php_fpm",
        }
    }

    /// Apache only gives the version meant for programs when asked with `?auto`,
    /// which is easy to leave off, so it's added.
    fn request_url(self, url: &str) -> String {
        if self != Self::Apache {
            return url.to_string();
        }
        let (page, fragment) = url.split_once('#').unwrap_or((url, ""));
        let asked = page
            .split_once('?')
            .is_some_and(|(_, query)| query.split('&').any(|part| part == "auto"));
        let mut request = if asked {
            page.to_string()
        } else if page.contains('?') {
            format!("{page}&auto")
        } else {
            format!("{page}?auto")
        };
        if !fragment.is_empty() {
            request = format!("{request}#{fragment}");
        }
        request
    }

    fn read(self, text: &str) -> Result<Reading, &'static str> {
        match self {
            Self::Apache => read_apache(text),
            Self::Nginx => read_nginx(text),
            Self::PhpFpm => read_php_fpm(text),
        }
    }

    /// Whether a page answered, which every page says.
    fn up(self) -> &'static str {
        match self {
            Self::Apache => "apache.up",
            Self::Nginx => "nginx.up",
            Self::PhpFpm => "php_fpm.up",
        }
    }

    /// What's said of every metric a page has.
    fn descriptions(self) -> &'static [Description] {
        match self {
            Self::Apache => &APACHE,
            Self::Nginx => &NGINX,
            Self::PhpFpm => &PHP_FPM,
        }
    }

    /// One read of a page, as entries under the page's own name only, as each is
    /// read apart from the others: whether it's up, then each of its metrics, in
    /// the order they're described. A running total is said as the page gave it.
    fn entries(self, read: &PageRead, time: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Entries::at(time, self.descriptions());
        let series = [read.label.as_str()];
        // A page that didn't answer is a value of whether it's up, and why is the
        // error of everything it would have said.
        let (reading, why) = match &read.read {
            Ok(reading) => (Some(reading), None),
            Err(why) => (
                None,
                Some(why.as_str()).filter(|why| !why.trim().is_empty()),
            ),
        };
        for description in self.descriptions() {
            let metric = description.name;
            let value = match metric {
                _ if metric == self.up() => values::flag(Some(reading.is_some())),
                "apache.worker_usage" => values::number(reading.and_then(Reading::worker_usage)),
                _ => reading.and_then(|reading| reading.value(metric)),
            };
            entries.value_or(metric, &series, value, why);
        }
        entries.done()
    }
}

/// What a page is called on charts: its address without the query, which is
/// only ever options such as `?auto` or `?json`.
fn label(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or(url).to_string()
}

/// `Name: value` lines, by name in lower case.
fn named_values(text: &str) -> BTreeMap<String, &str> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_lowercase(), value.trim()))
        .collect()
}

fn number(values: &BTreeMap<String, &str>, name: &str) -> Option<f64> {
    values
        .get(name)?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

fn total(values: &BTreeMap<String, &str>, name: &str) -> Option<u64> {
    values.get(name)?.parse().ok()
}

impl Reading {
    fn level(&mut self, name: &'static str, value: Option<f64>) {
        if let Some(value) = value {
            self.levels.insert(name, value);
        }
    }

    fn total(&mut self, name: &'static str, value: Option<u64>) {
        if let Some(value) = value {
            self.totals.insert(name, value);
        }
    }

    /// What it said of a metric.
    fn value(&self, metric: &str) -> Option<EntryValue> {
        match self.levels.get(metric) {
            Some(level) => values::number(Some(*level)),
            None => values::count(self.totals.get(metric).copied()),
        }
    }

    /// How many of Apache's worker slots are busy, as a percentage.
    fn worker_usage(&self) -> Option<f64> {
        let busy = self.levels.get("apache.busy_workers")?;
        let slots = self.levels.get("apache.worker_slots")?;
        (*slots > 0.0).then(|| busy / slots * 100.0)
    }
}

/// The page `mod_status` gives with `?auto`. Totals need `ExtendedStatus`, which
/// is on by default, and connections only come from the event MPM.
fn read_apache(text: &str) -> Result<Reading, &'static str> {
    let values = named_values(text);
    let busy = number(&values, "busyworkers").ok_or(NOT_APACHE)?;
    let mut reading = Reading::default();
    reading.level("apache.busy_workers", Some(busy));
    reading.level("apache.idle_workers", number(&values, "idleworkers"));
    // One character per worker slot, whatever it's doing.
    let slots = values
        .get("scoreboard")
        .map(|board| board.chars().count() as f64);
    reading.level("apache.worker_slots", slots.filter(|slots| *slots > 0.0));
    reading.level("apache.connections", number(&values, "connstotal"));
    reading.level("apache.cpu_load", number(&values, "cpuload"));
    let uptime = number(&values, "serveruptimeseconds").or_else(|| number(&values, "uptime"));
    reading.level("apache.uptime", uptime);
    reading.total("apache.requests", total(&values, "total accesses"));
    let bytes = total(&values, "total kbytes").map(|kilobytes| kilobytes.saturating_mul(1024));
    reading.total("apache.traffic", bytes);
    Ok(reading)
}

/// `stub_status`, which looks like this:
///
/// ```text
/// Active connections: 291
/// server accepts handled requests
///  16630948 16630948 31070465
/// Reading: 6 Writing: 179 Waiting: 106
/// ```
fn read_nginx(text: &str) -> Result<Reading, &'static str> {
    let mut reading = Reading::default();
    let mut lines = text.lines().map(str::trim);
    let mut counted = false;
    while let Some(line) = lines.next() {
        if let Some(active) = line.strip_prefix("Active connections:") {
            reading.level("nginx.connections", active.trim().parse().ok());
        } else if line == "server accepts handled requests" {
            let counts: Vec<u64> = lines
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|count| count.parse().ok())
                .collect();
            if let [accepted, handled, requests] = counts[..] {
                reading.total("nginx.accepted", Some(accepted));
                // Accepted and never handled means nginx ran out of connections.
                reading.total("nginx.dropped", Some(accepted.saturating_sub(handled)));
                reading.total("nginx.requests", Some(requests));
                counted = true;
            }
        } else if line.starts_with("Reading:") {
            let words: Vec<&str> = line.split_whitespace().collect();
            for pair in words.chunks(2) {
                let [name, value] = pair else { continue };
                let name = match *name {
                    "Reading:" => "nginx.reading",
                    "Writing:" => "nginx.writing",
                    "Waiting:" => "nginx.waiting",
                    _ => continue,
                };
                reading.level(name, value.parse().ok());
            }
        }
    }
    if !counted || !reading.levels.contains_key("nginx.connections") {
        return Err(NOT_NGINX);
    }
    Ok(reading)
}

/// A pool's status, as plain text or as JSON with `?json`. Both use the same
/// names, such as `accepted conn`.
fn read_php_fpm(text: &str) -> Result<Reading, &'static str> {
    // JSON's numbers are written out again, so both forms are read the same way.
    let numbers: BTreeMap<String, String>;
    let values: BTreeMap<String, &str> = if text.trim_start().starts_with('{') {
        let json: Map<String, Value> = serde_json::from_str(text).map_err(|_| NOT_PHP_FPM)?;
        numbers = json
            .into_iter()
            .filter(|(_, value)| value.is_number())
            .map(|(name, value)| (name, value.to_string()))
            .collect();
        numbers
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str()))
            .collect()
    } else {
        named_values(text)
    };
    let level = |name: &str| number(&values, name);
    let count = |name: &str| total(&values, name);

    let requests = count("accepted conn").ok_or(NOT_PHP_FPM)?;
    let mut reading = Reading::default();
    reading.total("php_fpm.requests", Some(requests));
    reading.total(
        "php_fpm.max_children_reached",
        count("max children reached"),
    );
    reading.total("php_fpm.slow_requests", count("slow requests"));
    reading.level("php_fpm.listen_queue", level("listen queue"));
    reading.level("php_fpm.idle_processes", level("idle processes"));
    reading.level("php_fpm.active_processes", level("active processes"));
    reading.level("php_fpm.total_processes", level("total processes"));
    reading.level("php_fpm.uptime", level("start since"));
    Ok(reading)
}

struct Page {
    software: Software,
    url: String,
    label: String,
}

async fn read_page(page: Arc<Page>) -> Result<Reading, String> {
    match fetch_page(&page.software.request_url(&page.url), TIMEOUT, None).await {
        Ok(text) => page.software.read(&text).map_err(str::to_string),
        Err(error) => Err(format!("{error:#}")),
    }
}

/// One read of a page, by what it's called on charts: what it said, or why it
/// said nothing.
#[derive(Debug, Clone, PartialEq)]
struct PageRead {
    label: String,
    read: Result<Reading, String>,
}

fn failed(label: &str, error: &str) -> PageRead {
    PageRead {
        label: label.to_string(),
        read: Err(error.to_string()),
    }
}

pub struct StatusPageCollector {
    software: Software,
    background: Background<PageRead>,
}

impl StatusPageCollector {
    pub fn new(software: Software, urls: Vec<String>, interval: Duration) -> Result<Self> {
        let urls = if urls.is_empty() {
            default_status_page(software.collector())
                .map(str::to_string)
                .into_iter()
                .collect()
        } else {
            urls
        };
        let mut background = Background::new();
        for url in urls {
            let page = Arc::new(Page {
                software,
                label: label(&url),
                url,
            });
            let label = page.label.clone();
            let panicked = failed(&label, FAILED_UNEXPECTEDLY);
            background.repeat_one(
                interval,
                Some(TIMEOUT),
                move || read_page(page.clone()),
                move |read| {
                    let missed = |missed: Missed| missed.pick(&TIMED_OUT, &FAILED_UNEXPECTEDLY);
                    PageRead {
                        label: label.clone(),
                        read: read.unwrap_or_else(|why| Err(missed(why).to_string())),
                    }
                },
                panicked,
            )?;
        }
        Ok(Self {
            software,
            background,
        })
    }
}

impl Collector for StatusPageCollector {
    fn name(&self) -> &'static str {
        self.software.collector()
    }

    fn descriptions(&self) -> &'static [Description] {
        self.software.descriptions()
    }

    fn reads_on_its_own(&self) -> bool {
        true
    }

    fn read(&mut self, _time: DateTime<Utc>) -> Result<Vec<Entry>> {
        let software = self.software;
        Ok(self
            .background
            .read(|read, time| software.entries(read, time)))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    use maxnines_collectors::entries::testing::{
        every_entry_is_for_its_metrics, every_metric_has_an_entry, said, time,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::background::testing::{
        each_is_for_a_series, error_of, read_after_breaking, read_once,
    };

    /// A collector of one software's pages that reads none, so nothing is asked
    /// for. Made with no addresses, it would ask for the usual one.
    fn reading_nothing(software: Software) -> StatusPageCollector {
        StatusPageCollector {
            software,
            background: Background::new(),
        }
    }

    /// What a page said, or why it said nothing.
    fn page(label: &str, read: Result<Reading, &str>) -> PageRead {
        PageRead {
            label: label.to_string(),
            read: read.map_err(str::to_string),
        }
    }

    /// What each of these reads of one software's pages says.
    fn entries_of(software: Software, reads: &[PageRead]) -> Vec<Entry> {
        reads
            .iter()
            .flat_map(|read| software.entries(read, time()))
            .collect()
    }

    /// Whatever a page says is read under a metric its software describes.
    #[test]
    fn every_page_reads_only_what_it_describes() {
        for (software, text) in [
            (Software::Apache, APACHE),
            (Software::Nginx, NGINX),
            (Software::PhpFpm, PHP_FPM),
        ] {
            let reading = software.read(text).unwrap();
            let described: Vec<&str> = software
                .descriptions()
                .iter()
                .map(|description| description.name)
                .collect();
            for metric in reading.levels.keys().chain(reading.totals.keys()) {
                assert!(described.contains(metric), "{metric}");
            }
        }
    }

    #[test]
    fn apache_entries_have_a_series_for_each_page() {
        let collector = reading_nothing(Software::Apache);
        let full = reading(
            &[
                ("apache.busy_workers", 3.0),
                ("apache.idle_workers", 72.0),
                ("apache.worker_slots", 15.0),
                ("apache.connections", 4.0),
                ("apache.cpu_load", 0.0234),
                ("apache.uptime", 86400.0),
            ],
            &[("apache.requests", 12000), ("apache.traffic", 2097152)],
        );
        let entries = entries_of(
            Software::Apache,
            &[
                page("http://localhost/server-status", Ok(full)),
                // Without ExtendedStatus.
                page(
                    "http://web2/server-status",
                    Ok(reading(&[("apache.busy_workers", 1.0)], &[])),
                ),
                page("http://web3/server-status", Err("timed out")),
            ],
        );
        let of = |name: &str| name.to_string();
        let timed_out = || json!({ "error": "timed out" });
        assert_eq!(
            said(&entries),
            [
                (of("apache.up[http://localhost/server-status]"), json!(true)),
                (
                    of("apache.worker_usage[http://localhost/server-status]"),
                    json!(20.0)
                ),
                // The running totals, not their changes.
                (
                    of("apache.requests[http://localhost/server-status]"),
                    json!(12000)
                ),
                (
                    of("apache.traffic[http://localhost/server-status]"),
                    json!(2097152)
                ),
                (
                    of("apache.busy_workers[http://localhost/server-status]"),
                    json!(3.0)
                ),
                (
                    of("apache.idle_workers[http://localhost/server-status]"),
                    json!(72.0)
                ),
                (
                    of("apache.worker_slots[http://localhost/server-status]"),
                    json!(15.0)
                ),
                (
                    of("apache.connections[http://localhost/server-status]"),
                    json!(4.0)
                ),
                (
                    of("apache.cpu_load[http://localhost/server-status]"),
                    json!(0.0234)
                ),
                (
                    of("apache.uptime[http://localhost/server-status]"),
                    json!(86400.0)
                ),
                (of("apache.up[http://web2/server-status]"), json!(true)),
                (
                    of("apache.worker_usage[http://web2/server-status]"),
                    Value::Null
                ),
                (
                    of("apache.requests[http://web2/server-status]"),
                    Value::Null
                ),
                (of("apache.traffic[http://web2/server-status]"), Value::Null),
                (
                    of("apache.busy_workers[http://web2/server-status]"),
                    json!(1.0)
                ),
                (
                    of("apache.idle_workers[http://web2/server-status]"),
                    Value::Null
                ),
                (
                    of("apache.worker_slots[http://web2/server-status]"),
                    Value::Null
                ),
                (
                    of("apache.connections[http://web2/server-status]"),
                    Value::Null
                ),
                (
                    of("apache.cpu_load[http://web2/server-status]"),
                    Value::Null
                ),
                (of("apache.uptime[http://web2/server-status]"), Value::Null),
                // Not answering is what was found, and why is the error of
                // everything the page would have said.
                (of("apache.up[http://web3/server-status]"), json!(false)),
                (
                    of("apache.worker_usage[http://web3/server-status]"),
                    timed_out()
                ),
                (
                    of("apache.requests[http://web3/server-status]"),
                    timed_out()
                ),
                (of("apache.traffic[http://web3/server-status]"), timed_out()),
                (
                    of("apache.busy_workers[http://web3/server-status]"),
                    timed_out()
                ),
                (
                    of("apache.idle_workers[http://web3/server-status]"),
                    timed_out()
                ),
                (
                    of("apache.worker_slots[http://web3/server-status]"),
                    timed_out()
                ),
                (
                    of("apache.connections[http://web3/server-status]"),
                    timed_out()
                ),
                (
                    of("apache.cpu_load[http://web3/server-status]"),
                    timed_out()
                ),
                (of("apache.uptime[http://web3/server-status]"), timed_out()),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn nginx_entries_have_a_series_for_each_page() {
        let collector = reading_nothing(Software::Nginx);
        let entries = entries_of(
            Software::Nginx,
            &[page("a", read_nginx(NGINX)), page("b", Err(NOT_NGINX))],
        );
        let of = |name: &str| name.to_string();
        let not_nginx = || json!({ "error": NOT_NGINX });
        assert_eq!(
            said(&entries),
            [
                (of("nginx.up[a]"), json!(true)),
                (of("nginx.connections[a]"), json!(291.0)),
                (of("nginx.requests[a]"), json!(31070465)),
                (of("nginx.accepted[a]"), json!(16630948)),
                (of("nginx.dropped[a]"), json!(8)),
                (of("nginx.reading[a]"), json!(6.0)),
                (of("nginx.writing[a]"), json!(179.0)),
                (of("nginx.waiting[a]"), json!(106.0)),
                (of("nginx.up[b]"), json!(false)),
                (of("nginx.connections[b]"), not_nginx()),
                (of("nginx.requests[b]"), not_nginx()),
                (of("nginx.accepted[b]"), not_nginx()),
                (of("nginx.dropped[b]"), not_nginx()),
                (of("nginx.reading[b]"), not_nginx()),
                (of("nginx.writing[b]"), not_nginx()),
                (of("nginx.waiting[b]"), not_nginx()),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn php_fpm_entries_have_a_series_for_each_pool() {
        let collector = reading_nothing(Software::PhpFpm);
        let entries = entries_of(
            Software::PhpFpm,
            &[
                page("a", read_php_fpm(PHP_FPM)),
                page("b", Err("timed out")),
            ],
        );
        let of = |name: &str| name.to_string();
        let timed_out = || json!({ "error": "timed out" });
        assert_eq!(
            said(&entries),
            [
                (of("php_fpm.up[a]"), json!(true)),
                (of("php_fpm.requests[a]"), json!(5000)),
                (of("php_fpm.active_processes[a]"), json!(1.0)),
                (of("php_fpm.idle_processes[a]"), json!(4.0)),
                (of("php_fpm.total_processes[a]"), json!(5.0)),
                (of("php_fpm.listen_queue[a]"), json!(2.0)),
                (of("php_fpm.max_children_reached[a]"), json!(1)),
                (of("php_fpm.slow_requests[a]"), json!(7)),
                (of("php_fpm.uptime[a]"), json!(3600.0)),
                (of("php_fpm.up[b]"), json!(false)),
                (of("php_fpm.requests[b]"), timed_out()),
                (of("php_fpm.active_processes[b]"), timed_out()),
                (of("php_fpm.idle_processes[b]"), timed_out()),
                (of("php_fpm.total_processes[b]"), timed_out()),
                (of("php_fpm.listen_queue[b]"), timed_out()),
                (of("php_fpm.max_children_reached[b]"), timed_out()),
                (of("php_fpm.slow_requests[b]"), timed_out()),
                (of("php_fpm.uptime[b]"), timed_out()),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
    }

    #[test]
    fn with_no_pages_or_none_read_yet_nothing_is_said() {
        for software in [Software::Apache, Software::Nginx, Software::PhpFpm] {
            let mut collector = reading_nothing(software);
            assert_eq!(collector.read(time()).unwrap(), []);
        }
    }

    #[test]
    fn each_pages_read_is_its_own_and_handed_over_once() {
        let up = page("a", read_nginx(NGINX));
        let down = page("b", Err(TIMED_OUT));
        let mut collector = StatusPageCollector {
            software: Software::Nginx,
            background: Background::holding([up, down]),
        };
        let read = read_once(&mut collector);
        assert_eq!(read.len(), 2 * Software::Nginx.descriptions().len());
        each_is_for_a_series(&read);
        every_entry_is_for_its_metrics(&collector, &read);
    }

    /// Nothing was published for it, so the page's row is still the read before's,
    /// which is handed over too if it hadn't been.
    #[test]
    fn a_read_that_panics_as_it_is_published_is_an_error_on_what_the_page_says() {
        let known = page("a", read_nginx(NGINX));
        let mut collector = StatusPageCollector {
            software: Software::Nginx,
            background: Background::unpublished_after(
                known.clone(),
                failed("a", FAILED_UNEXPECTEDLY),
            ),
        };
        assert_eq!(collector.background.newest(), [Some(known.clone())]);
        let broke = read_after_breaking(&mut collector, |_, time| {
            Software::Nginx.entries(&known, time)
        });
        every_metric_has_an_entry(&collector, &broke);
        assert_eq!(
            broke[0].reading,
            maxnines_protocol::entries::Reading::Value(
                maxnines_protocol::entries::EntryValue::Bool(false)
            )
        );
        for description in &Software::Nginx.descriptions()[1..] {
            let metric = description.name;
            assert_eq!(
                error_of(&broke, metric, &["a"]),
                Some(FAILED_UNEXPECTEDLY),
                "{metric}"
            );
        }
    }

    #[test]
    fn what_a_page_says_becomes_entries_of_its_running_totals() {
        let collector = reading_nothing(Software::Nginx);
        // The first read has its totals, as the page gave them.
        let entries = Software::Nginx.entries(&page("p", read_nginx(NGINX)), time());
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of("nginx.up[p]"), json!(true)),
                (of("nginx.connections[p]"), json!(291.0)),
                (of("nginx.requests[p]"), json!(31070465)),
                (of("nginx.accepted[p]"), json!(16630948)),
                (of("nginx.dropped[p]"), json!(8)),
                (of("nginx.reading[p]"), json!(6.0)),
                (of("nginx.writing[p]"), json!(179.0)),
                (of("nginx.waiting[p]"), json!(106.0)),
            ]
        );

        let entries = Software::Nginx.entries(&page("p", Err(TIMED_OUT)), time());
        assert_eq!(said(&entries)[0], (of("nginx.up[p]"), json!(false)));
        assert_eq!(
            said(&entries)[1],
            (of("nginx.connections[p]"), json!({ "error": TIMED_OUT }))
        );
        every_metric_has_an_entry(&collector, &entries);

        for (software, page) in [(Software::Apache, APACHE), (Software::PhpFpm, PHP_FPM)] {
            let collector = reading_nothing(software);
            let entries = software.entries(&self::page("p", software.read(page)), time());
            every_metric_has_an_entry(&collector, &entries);
            // Everything these pages say is there, so every metric has a value.
            assert!(
                said(&entries).iter().all(|(_, value)| !value.is_null()),
                "{entries:?}"
            );
        }
    }

    const APACHE: &str = "localhost
ServerVersion: Apache/2.4.62 (Debian)
ServerMPM: event
ServerUptimeSeconds: 86400
Uptime: 86400
Load1: 0.10
Total Accesses: 12000
Total kBytes: 2048
Total Duration: 5000
CPULoad: .0234
ReqPerSec: .138889
BusyWorkers: 3
GracefulWorkers: 0
IdleWorkers: 72
ConnsTotal: 4
ConnsAsyncWriting: 0
ConnsAsyncKeepAlive: 1
ConnsAsyncClosing: 0
Scoreboard: __W_K___.......
";

    const NGINX: &str = "Active connections: 291
server accepts handled requests
 16630948 16630940 31070465
Reading: 6 Writing: 179 Waiting: 106
";

    const PHP_FPM: &str = "pool:                 www
process manager:      dynamic
start time:           08/Nov/2026:09:00:00 +0000
start since:          3600
accepted conn:        5000
listen queue:         2
max listen queue:     9
listen queue len:     511
idle processes:       4
active processes:     1
total processes:      5
max active processes: 5
max children reached: 1
slow requests:        7
";

    fn reading(levels: &[(&'static str, f64)], totals: &[(&'static str, u64)]) -> Reading {
        Reading {
            levels: levels.iter().copied().collect(),
            totals: totals.iter().copied().collect(),
        }
    }

    #[test]
    fn apache_says_how_busy_its_workers_are() {
        assert_eq!(
            read_apache(APACHE).unwrap(),
            reading(
                &[
                    ("apache.busy_workers", 3.0),
                    ("apache.idle_workers", 72.0),
                    ("apache.worker_slots", 15.0),
                    ("apache.connections", 4.0),
                    ("apache.cpu_load", 0.0234),
                    ("apache.uptime", 86400.0),
                ],
                &[("apache.requests", 12000), ("apache.traffic", 2048 * 1024)],
            )
        );
    }

    #[test]
    fn apache_without_extended_status_still_counts_workers() {
        let plain = "BusyWorkers: 1\nIdleWorkers: 9\nScoreboard: W_________\n";
        assert_eq!(
            read_apache(plain).unwrap(),
            reading(
                &[
                    ("apache.busy_workers", 1.0),
                    ("apache.idle_workers", 9.0),
                    ("apache.worker_slots", 10.0)
                ],
                &[],
            )
        );
    }

    #[test]
    fn apache_asked_without_auto_is_asked_with_it() {
        let apache = Software::Apache;
        let asked = |url| apache.request_url(url);
        assert_eq!(
            asked("http://localhost/server-status"),
            "http://localhost/server-status?auto"
        );
        assert_eq!(
            asked("http://localhost/server-status?auto"),
            "http://localhost/server-status?auto"
        );
        assert_eq!(
            asked("http://localhost/server-status?refresh=5"),
            "http://localhost/server-status?refresh=5&auto"
        );
        assert_eq!(
            asked("http://localhost/status?automatic"),
            "http://localhost/status?automatic&auto"
        );
        assert_eq!(
            Software::Nginx.request_url("http://localhost/nginx_status"),
            "http://localhost/nginx_status"
        );
    }

    #[test]
    fn the_page_for_people_is_not_mistaken_for_numbers() {
        let html = "<html><body><h1>Apache Server Status</h1></body></html>";
        assert_eq!(read_apache(html), Err(NOT_APACHE));
        assert_eq!(read_nginx(html), Err(NOT_NGINX));
        assert_eq!(read_php_fpm(html), Err(NOT_PHP_FPM));
        assert_eq!(read_nginx(APACHE), Err(NOT_NGINX));
        assert_eq!(read_php_fpm(NGINX), Err(NOT_PHP_FPM));
    }

    #[test]
    fn nginx_counts_connections_and_what_it_dropped() {
        assert_eq!(
            read_nginx(NGINX).unwrap(),
            reading(
                &[
                    ("nginx.connections", 291.0),
                    ("nginx.reading", 6.0),
                    ("nginx.writing", 179.0),
                    ("nginx.waiting", 106.0),
                ],
                &[
                    ("nginx.accepted", 16630948),
                    ("nginx.dropped", 8),
                    ("nginx.requests", 31070465)
                ],
            )
        );
    }

    #[test]
    fn php_fpm_reads_the_same_from_text_and_json() {
        let expected = reading(
            &[
                ("php_fpm.listen_queue", 2.0),
                ("php_fpm.idle_processes", 4.0),
                ("php_fpm.active_processes", 1.0),
                ("php_fpm.total_processes", 5.0),
                ("php_fpm.uptime", 3600.0),
            ],
            &[
                ("php_fpm.requests", 5000),
                ("php_fpm.max_children_reached", 1),
                ("php_fpm.slow_requests", 7),
            ],
        );
        assert_eq!(read_php_fpm(PHP_FPM).unwrap(), expected);
        let json = r#"{"pool":"www","process manager":"dynamic","start time":1762592400,
            "start since":3600,"accepted conn":5000,"listen queue":2,"max listen queue":9,
            "listen queue len":511,"idle processes":4,"active processes":1,
            "total processes":5,"max active processes":5,"max children reached":1,
            "slow requests":7}"#;
        assert_eq!(read_php_fpm(json).unwrap(), expected);
        assert_eq!(read_php_fpm("{ not json"), Err(NOT_PHP_FPM));
    }

    #[test]
    fn pages_are_named_without_their_options() {
        assert_eq!(
            label("http://localhost/server-status?auto"),
            "http://localhost/server-status"
        );
        assert_eq!(
            label("http://127.0.0.1:8080/fpm#x"),
            "http://127.0.0.1:8080/fpm"
        );
    }

    /// A page that answers every request with the body the test has moved it on to.
    struct Served {
        address: String,
        showing: Arc<AtomicUsize>,
    }

    impl Served {
        fn show(&self, body: usize) {
            self.showing.store(body, Ordering::Relaxed);
        }
    }

    /// Serves the first of `bodies`, or nothing if there are none, until told to
    /// move on, so what the collector reads doesn't depend on how fast it reads.
    fn serve(bodies: Vec<&'static str>) -> Served {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let showing = Arc::new(AtomicUsize::new(0));
        let shown = Arc::clone(&showing);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                // The whole request goes first: closing with some of it unread makes
                // Windows reset the connection, losing the answer.
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(size) => request.extend_from_slice(&buffer[..size]),
                    }
                }
                let body = bodies
                    .get(shown.load(Ordering::Relaxed))
                    .or(bodies.last())
                    .copied()
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Served { address, showing }
    }

    /// What the collector's one page last said, once `done` says it's what's
    /// waited for.
    fn read_until(collector: &StatusPageCollector, done: impl Fn(&PageRead) -> bool) -> PageRead {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let newest = collector.background.newest();
            if let Some(read) = newest[0].as_ref().filter(|read| done(read)) {
                return read.clone();
            }
            assert!(Instant::now() < deadline, "gave up waiting: {newest:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// What a page's newest read said of a metric.
    fn said_of(read: &PageRead, metric: &str) -> Option<EntryValue> {
        read.read.as_ref().ok()?.value(metric)
    }

    #[test]
    fn totals_are_read_as_the_page_gives_them() {
        let first = "Active connections: 1\nserver accepts handled requests\n 10 10 100\nReading: 0 Writing: 1 Waiting: 0\n";
        let second = "Active connections: 2\nserver accepts handled requests\n 15 14 130\nReading: 0 Writing: 1 Waiting: 1\n";
        let served = serve(vec![first, second]);
        let address = &served.address;
        let url = format!("http://{address}/nginx_status");
        let collector =
            StatusPageCollector::new(Software::Nginx, vec![url], Duration::from_millis(200))
                .unwrap();
        let connections = |count: f64| {
            move |read: &PageRead| said_of(read, "nginx.connections") == values::number(Some(count))
        };

        let read = read_until(&collector, connections(1.0));
        assert_eq!(read.label, format!("http://{address}/nginx_status"));
        assert_eq!(
            said_of(&read, "nginx.requests"),
            values::count(Some(100u64))
        );

        served.show(1);
        let read = read_until(&collector, connections(2.0));
        assert_eq!(
            said_of(&read, "nginx.requests"),
            values::count(Some(130u64))
        );
        assert_eq!(said_of(&read, "nginx.accepted"), values::count(Some(15u64)));
        assert_eq!(said_of(&read, "nginx.dropped"), values::count(Some(1u64)));
    }

    #[test]
    fn a_page_that_cannot_be_read_says_why() {
        let address = serve(vec!["<html>It works!</html>"]).address;
        let url = format!("http://{address}/server-status");
        let collector =
            StatusPageCollector::new(Software::Apache, vec![url], Duration::from_millis(200))
                .unwrap();
        let read = read_until(&collector, |_| true);
        assert_eq!(read.read, Err(NOT_APACHE.to_string()));
    }
}

//! Metrics pages in the Prometheus and OpenMetrics text format, which most
//! software that can be monitored either serves itself or has an exporter for.
//! Each line of a page is a series: a metric, its labels and a number. Agents
//! read these pages on their own hosts, and the server reads them for hosts that
//! have no agent.
//!
//! Every series is reported under its page's name and the line as the page wrote
//! it, such as `localhost:9100` and `http_requests_total{code="200"}`. Running
//! totals, which is what counters are, are sent as the page gave them, and how
//! fast one is rising is worked out when it's read. Histograms' buckets are left
//! out, which leaves their sum and count, enough for an average.
//!
//! A page can be any size, so what's kept of it is bounded: it's read in one pass
//! into a short list of lines, and nothing of it is held between reads.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use maxnines_collectors::descriptions::OPENMETRICS;
use maxnines_collectors::entries::Entries;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::metrics_page_name;
use wildmatch::WildMatch;

use crate::{Login, fetch_page};

/// How long a page gets to answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// How many series an agent reports, shared equally between its pages. A sample
/// has to fit in one message to the server, and an exporter can list tens of
/// thousands.
pub const MAX_SERIES: usize = 2_000;

/// The longest name an alert rule can pick a series by.
const MAX_NAME_BYTES: usize = 255;

pub const NO_METRICS: &str = "the page has no metrics in the OpenMetrics format";

/// What a page's `# TYPE` line says a metric is, for the kinds that are read
/// differently from a plain number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counter,
    Histogram,
    Summary,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reported {
    /// A number as it is.
    Level,
    /// A running total, which only goes up until whatever counts it starts again.
    Total,
}

/// What one read of a page found: the page's name, and what was kept of it or why
/// it couldn't be read.
#[derive(Debug, Clone, PartialEq)]
pub struct PageRead {
    pub name: String,
    pub result: Result<Kept, String>,
}

/// What was kept of a page that answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Kept {
    /// How many of its series weren't kept, as they were past the limit or had too
    /// long a name.
    pub dropped: u64,
    pub lines: Vec<Line>,
}

/// One series of a page.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    /// The line as the page wrote it, metric and labels, such as
    /// `http_requests_total{code="200"}`.
    pub name: String,
    pub number: f64,
    /// Whether it's a running total, such as a counter, rather than a level.
    pub total: bool,
}

/// A page to read, and what to keep of it.
pub struct Page {
    url: String,
    name: String,
    /// The metrics to keep, or all of them when there are none.
    wanted: Vec<WildMatch>,
    /// The metrics to leave out, whatever is wanted.
    unwanted: Vec<WildMatch>,
    max_series: usize,
    /// Sent with every request, for a page that asks who's reading.
    login: Option<Login>,
}

impl Page {
    /// `wanted` are metric names, with `*` and `?` for anything. One starting with
    /// `!` is left out instead of kept.
    pub fn new(url: String, wanted: &[String], max_series: usize, login: Option<Login>) -> Self {
        let name = metrics_page_name(&url).to_string();
        Self::named(name, url, wanted, max_series, login)
    }

    /// As [`new`](Self::new), with its series named by `name` rather than by
    /// where it is.
    pub fn named(
        name: String,
        url: String,
        wanted: &[String],
        max_series: usize,
        login: Option<Login>,
    ) -> Self {
        let (unwanted, wanted): (Vec<&String>, Vec<&String>) =
            wanted.iter().partition(|name| name.starts_with('!'));
        Self {
            name,
            url,
            wanted: wanted.iter().map(|name| WildMatch::new(name)).collect(),
            unwanted: unwanted
                .iter()
                .map(|name| WildMatch::new(&name[1..]))
                .collect(),
            max_series,
            login,
        }
    }

    /// What the page is called, which each of its series' names starts with.
    pub fn name(&self) -> &str {
        &self.name
    }

    fn wants(&self, metric: &str) -> bool {
        let matches = |patterns: &[WildMatch]| patterns.iter().any(|p| p.matches(metric));
        !matches(&self.unwanted) && (self.wanted.is_empty() || matches(&self.wanted))
    }

    /// Fetches the page and gives what's kept of it, or why it couldn't be read.
    pub async fn read(&self) -> PageRead {
        let result = match fetch_page(&self.url, TIMEOUT, self.login.as_ref()).await {
            Ok(text) => read(&text, self).map_err(str::to_string),
            Err(error) => Err(format!("{error:#}")),
        };
        PageRead {
            name: self.name.clone(),
            result,
        }
    }
}

fn is_metric_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':';
    name.chars().all(plain) && !name.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty()
}

/// Splits a line into its metric, its labels and what follows. A label's value
/// can hold anything in its quotes, a closing brace included.
fn split_sample(line: &str) -> Option<(&str, &str, &str)> {
    let name_end = line.find(|c: char| c == '{' || c.is_whitespace())?;
    let (metric, rest) = line.split_at(name_end);
    if !is_metric_name(metric) {
        return None;
    }
    if !rest.starts_with('{') {
        return Some((metric, "", rest.trim_start()));
    }
    let (mut quoted, mut escaped) = (false, false);
    for (index, c) in rest.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '}' if !quoted => {
                return Some((metric, &rest[1..index], rest[index + 1..].trim_start()));
            }
            _ => {}
        }
    }
    None
}

/// How a line is reported, or `None` for one that isn't: a histogram's buckets,
/// and the time a metric was created.
fn reported(metric: &str, kinds: &HashMap<&str, Kind>) -> Option<Reported> {
    // Prometheus gives a counter's type under its whole name.
    if let Some(kind) = kinds.get(metric) {
        return Some(match kind {
            Kind::Counter => Reported::Total,
            _ => Reported::Level,
        });
    }
    let Some((family, suffix)) = metric.rsplit_once('_') else {
        return Some(Reported::Level);
    };
    match (kinds.get(family), suffix) {
        (Some(Kind::Counter), "total") => Some(Reported::Total),
        (Some(Kind::Histogram | Kind::Summary), "sum" | "count") => Some(Reported::Total),
        (Some(Kind::Histogram), "bucket") => None,
        (Some(Kind::Counter | Kind::Histogram | Kind::Summary), "created") => None,
        _ => Some(Reported::Level),
    }
}

/// What's kept of a page: each series as its line, its number and whether that's
/// a running total, and how many weren't kept.
fn read(text: &str, page: &Page) -> Result<Kept, &'static str> {
    // Names are borrowed from the page, which outlives this.
    let mut kinds: HashMap<&str, Kind> = HashMap::new();
    let mut kept = Kept::default();
    let mut found = false;

    for line in text.lines().map(str::trim) {
        if let Some(comment) = line.strip_prefix('#') {
            let mut words = comment.split_whitespace();
            if words.next() == Some("TYPE")
                && let (Some(metric), Some(kind)) = (words.next(), words.next())
            {
                let kind = match kind {
                    "counter" => Kind::Counter,
                    "histogram" | "gaugehistogram" => Kind::Histogram,
                    "summary" => Kind::Summary,
                    _ => Kind::Other,
                };
                kinds.insert(metric, kind);
            }
            continue;
        }
        let Some((metric, labels, rest)) = split_sample(line) else {
            continue;
        };
        // A time can follow the number, and isn't used.
        let number = rest.split_whitespace().next().map(str::parse::<f64>);
        let Some(Ok(number)) = number else {
            continue;
        };
        found = true;
        let Some(reported) = reported(metric, &kinds) else {
            continue;
        };
        // An entry's number can't be infinite.
        if !number.is_finite() || !page.wants(metric) {
            continue;
        }
        let name = if labels.is_empty() {
            metric.to_string()
        } else {
            format!("{metric}{{{labels}}}")
        };
        // An alert rule picks a series by the page's name and the line's together.
        let too_long = page.name.len() + 1 + name.len() > MAX_NAME_BYTES;
        if kept.lines.len() >= page.max_series || too_long {
            kept.dropped += 1;
            continue;
        }
        kept.lines.push(Line {
            name,
            number,
            total: reported == Reported::Total,
        });
    }

    if !found {
        return Err(NO_METRICS);
    }
    Ok(kept)
}

impl PageRead {
    /// What the read says, as entries read at `time`, for whoever read it: the
    /// agent or the server. Whether the page is up is under the page's name, and
    /// each of its lines under the page's name, then the line, labels and all.
    pub fn entries(&self, time: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Entries::at(time, &OPENMETRICS);
        let page = self.name.as_str();
        entries.flag("openmetrics.up", &[page], Some(self.result.is_ok()));
        let kept = match &self.result {
            Ok(kept) => kept,
            // Why it didn't answer is the error of everything it would have said,
            // which the page's own series speaks for.
            Err(why) => {
                let metrics = [
                    "openmetrics.dropped",
                    "openmetrics.value",
                    "openmetrics.total",
                ];
                for metric in metrics {
                    entries.error(metric, &[page], why);
                }
                return entries.done();
            }
        };
        entries.count("openmetrics.dropped", &[page], Some(kept.dropped));
        // A page with no lines of a kind has nothing of that kind, which also ends
        // the error it had while it wasn't answering.
        for (metric, total) in [("openmetrics.value", false), ("openmetrics.total", true)] {
            if !kept.lines.iter().any(|line| line.total == total) {
                entries.nothing(metric, &[page]);
            }
        }
        for line in &kept.lines {
            let metric = match line.total {
                true => "openmetrics.total",
                false => "openmetrics.value",
            };
            entries.number(metric, &[page, &line.name], Some(line.number));
        }
        entries.done()
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time};
    use serde_json::{Value, json};

    use super::*;

    fn line(name: &str, number: f64, total: bool) -> Line {
        Line {
            name: name.to_string(),
            number,
            total,
        }
    }

    fn answered(name: &str, dropped: u64, lines: Vec<Line>) -> PageRead {
        PageRead {
            name: name.to_string(),
            result: Ok(Kept { dropped, lines }),
        }
    }

    #[test]
    fn a_pages_read_is_entries_under_the_page_and_each_of_its_lines() {
        let of = |name: &str| name.to_string();
        let read = |jobs: f64| {
            let lines = vec![
                line("queue", 1.5, false),
                line("jobs_total", jobs, true),
                // Listed twice, which keeps its first.
                line("jobs_total", 999.0, true),
            ];
            answered("app:9100", 2, lines)
        };
        // The running total as the page gave it, from the first read on, as how fast
        // it's rising is worked out when it's read.
        for jobs in [100.0, 130.0] {
            assert_eq!(
                said(&read(jobs).entries(time())),
                [
                    (of("openmetrics.up[app:9100]"), json!(true)),
                    (of("openmetrics.dropped[app:9100]"), json!(2)),
                    (of("openmetrics.value[app:9100, queue]"), json!(1.5)),
                    (of("openmetrics.total[app:9100, jobs_total]"), json!(jobs)),
                ]
            );
        }
    }

    #[test]
    fn a_page_that_failed_says_why_of_everything_and_one_with_no_lines_has_nothing() {
        let of = |name: &str| name.to_string();
        // One that didn't answer is down, and why is the error of everything it
        // would have said, with nothing said of its lines.
        let failed = PageRead {
            name: "node".to_string(),
            result: Err("timed out".to_string()),
        };
        let why = json!({ "error": "timed out" });
        assert_eq!(
            said(&failed.entries(time())),
            [
                (of("openmetrics.up[node]"), json!(false)),
                (of("openmetrics.dropped[node]"), why.clone()),
                (of("openmetrics.value[node]"), why.clone()),
                (of("openmetrics.total[node]"), why),
            ]
        );
        // One that answered with no lines of a kind has nothing of that kind.
        assert_eq!(
            said(&answered("idle", 0, Vec::new()).entries(time())),
            [
                (of("openmetrics.up[idle]"), json!(true)),
                (of("openmetrics.dropped[idle]"), json!(0)),
                (of("openmetrics.value[idle]"), Value::Null),
                (of("openmetrics.total[idle]"), Value::Null),
            ]
        );
        let levels = answered("db", 0, vec![line("queue", 2.0, false)]);
        assert_eq!(
            said(&levels.entries(time())),
            [
                (of("openmetrics.up[db]"), json!(true)),
                (of("openmetrics.dropped[db]"), json!(0)),
                (of("openmetrics.total[db]"), Value::Null),
                (of("openmetrics.value[db, queue]"), json!(2.0)),
            ]
        );
        // A page without a name can't be told from the others, nor can its lines.
        let unnamed = answered("", 0, vec![line("queue", 2.0, false)]);
        assert_eq!(unnamed.entries(time()), []);
    }

    const PAGE: &str = r#"# HELP http_requests_total Requests served.
# TYPE http_requests_total counter
http_requests_total{method="GET",code="200"} 1027 1395066363000
http_requests_total{method="POST",path="/a}b \"c\""} 3
# TYPE temperature_celsius gauge
temperature_celsius 21.5
# TYPE request_seconds histogram
request_seconds_bucket{le="0.1"} 5
request_seconds_bucket{le="+Inf"} 9
request_seconds_sum 1.5
request_seconds_count 9
request_seconds_created 1700000000
# TYPE rpc_seconds summary
rpc_seconds{quantile="0.99"} 0.25
rpc_seconds_count 40
# TYPE queue_depth gauge
queue_depth NaN
queue_limit +Inf
untyped_thing 4
# EOF
"#;

    /// OpenMetrics names a counter's family, and its line adds `_total`.
    const OPENMETRICS: &str = "# TYPE jobs counter
jobs_total 12
jobs_created 1700000000
";

    #[test]
    fn a_page_becomes_each_series_as_its_line_number_and_whether_it_is_a_total() {
        assert_eq!(
            read(PAGE, &page(&[], 100)),
            Ok(Kept {
                dropped: 0,
                lines: vec![
                    line(
                        r#"http_requests_total{method="GET",code="200"}"#,
                        1027.0,
                        true
                    ),
                    line(
                        r#"http_requests_total{method="POST",path="/a}b \"c\""}"#,
                        3.0,
                        true
                    ),
                    line("temperature_celsius", 21.5, false),
                    line("request_seconds_sum", 1.5, true),
                    line("request_seconds_count", 9.0, true),
                    line(r#"rpc_seconds{quantile="0.99"}"#, 0.25, false),
                    line("rpc_seconds_count", 40.0, true),
                    line("untyped_thing", 4.0, false),
                ],
            })
        );
    }

    #[test]
    fn a_counter_is_a_total_however_its_type_is_given() {
        let kept = read(OPENMETRICS, &page(&[], 100)).unwrap();
        assert_eq!(kept.lines, [line("jobs_total", 12.0, true)]);
    }

    /// The names of the lines kept of [`PAGE`] when these are wanted.
    fn names(wanted: &[&str]) -> Vec<String> {
        let kept = read(PAGE, &page(wanted, 100)).unwrap();
        kept.lines.into_iter().map(|line| line.name).collect()
    }

    #[test]
    fn only_wanted_metrics_are_kept() {
        assert_eq!(
            names(&["http_*", "temperature_celsius"]),
            [
                r#"http_requests_total{method="GET",code="200"}"#,
                r#"http_requests_total{method="POST",path="/a}b \"c\""}"#,
                "temperature_celsius",
            ]
        );
        let kept = read(PAGE, &page(&["http_*"], 100)).unwrap();
        assert_eq!(kept.dropped, 0);
    }

    #[test]
    fn unwanted_metrics_are_left_out_of_what_is_kept() {
        let everything = names(&[]);
        // On its own, it leaves everything else.
        let without = names(&["!http_*"]);
        assert_eq!(without.len(), everything.len() - 2);
        assert!(!without.iter().any(|name| name.contains("http_")));
        // With names to keep, it takes away from those.
        assert_eq!(
            names(&["http_*", "temperature_celsius", "!temp*"]),
            names(&["http_*"])
        );
    }

    #[test]
    fn series_past_the_limit_are_counted_not_kept() {
        let kept = read(PAGE, &page(&[], 3)).unwrap();
        assert_eq!(kept.lines.len(), 3);
        assert_eq!(kept.dropped, 5);

        // A name too long to pick in an alert rule is dropped too, counting the
        // page's name it's picked by.
        let long = format!("thing{{label=\"{}\"}} 1\nthing 2\n", "x".repeat(300));
        let kept = read(&long, &page(&[], 100)).unwrap();
        assert_eq!(kept.lines, [line("thing", 2.0, false)]);
        assert_eq!(kept.dropped, 1);
        let longest = "x".repeat(MAX_NAME_BYTES - "app:9100 ".len());
        let kept = read(&format!("{longest} 1\nx{longest} 2\n"), &page(&[], 100)).unwrap();
        assert_eq!(kept.lines, [line(&longest, 1.0, false)]);
        assert_eq!(kept.dropped, 1);
    }

    #[test]
    fn a_page_of_something_else_has_no_metrics() {
        for other in [
            "<html><body><h1>It works!</h1></body></html>",
            "Active connections: 291\nserver accepts handled requests\n 16630948 16630948 31070465\n",
            "",
        ] {
            assert_eq!(read(other, &page(&[], 100)), Err(NO_METRICS), "{other}");
        }
    }

    fn page(wanted: &[&str], max_series: usize) -> Page {
        let wanted: Vec<String> = wanted.iter().map(|name| name.to_string()).collect();
        Page::new(
            "http://app:9100/metrics".to_string(),
            &wanted,
            max_series,
            None,
        )
    }
}

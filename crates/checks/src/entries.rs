//! What a check's result says, as entries, for whoever ran it: the agent, of the
//! checks it runs, and the server, of the checks it runs itself. A check's metrics
//! are described in [`crate::descriptions`].

use chrono::{DateTime, Utc};
use maxnines_collectors::entries::values::{count, flag, moment, number, text};
use maxnines_collectors::entries::{Entries, share};
use maxnines_protocol::CheckKind;
use maxnines_protocol::entries::{Entry, EntryValue};

use crate::CheckResult;
use crate::descriptions::CHECK;

impl CheckResult {
    /// What this result says, read at `time`: under the check's own name only, and
    /// with the metrics of its kind and whatever else it found, as each check runs
    /// apart from the others. A result without a name can't be told from the
    /// others, so it says nothing.
    pub fn entries(&self, time: DateTime<Utc>) -> Vec<Entry> {
        let mut entries = Entries::at(time, &CHECK);
        let series = [self.name.as_str()];
        // Why the domain's registration couldn't be looked up, which is the error
        // of what the lookup would have said.
        let no_domain = self.findings.domain_error.as_deref();
        for (metric, value) in self.values() {
            let why = no_domain.filter(|_| DOMAIN_METRICS.contains(&metric));
            // What it found is said whatever its kind.
            if kinds_of(metric).is_none_or(|kinds| kinds.has(self.kind))
                || value.is_some()
                || why.is_some()
            {
                entries.value_or(metric, &series, value, why);
            }
        }
        entries.done()
    }

    /// Each of a check's metrics, in the order they're described, with what this
    /// result has for it.
    fn values(&self) -> [(&'static str, Option<EntryValue>); 41] {
        let found = &self.findings;
        // Worked out, as Memcached says what it uses and what it may, not the share.
        let memory_usage = found
            .memory_used_bytes
            .zip(found.memory_limit_bytes)
            .and_then(|(used, limit)| share(used, limit));
        [
            ("check.up", flag(Some(self.up))),
            ("check.kind", text(Some(self.kind.as_str()))),
            ("check.error", text(self.error.as_deref())),
            ("check.response", number(found.response_secs)),
            ("check.dns", number(found.dns_secs)),
            ("check.connect", number(found.connect_secs)),
            ("check.tls", number(found.tls_secs)),
            ("check.tls_version", text(found.tls_version.as_deref())),
            ("check.cert_valid", flag(found.cert_valid)),
            ("check.hostname_valid", flag(found.hostname_valid)),
            ("check.cert_valid_from", moment(found.cert_valid_from)),
            ("check.cert_valid_until", moment(found.cert_valid_until)),
            ("check.cert_days", count(found.cert_days_left)),
            ("check.tls_offered", flag(found.tls_offered)),
            (
                "check.server_version",
                text(found.server_version.as_deref()),
            ),
            ("check.signed_in", flag(found.signed_in)),
            ("check.first_byte", number(found.first_byte_secs)),
            ("check.download", number(found.download_secs)),
            ("check.status", count(found.status)),
            ("check.protocol", text(found.protocol.as_deref())),
            ("check.size", count(found.content_length)),
            ("check.compressed", flag(found.compressed)),
            ("check.regex_matched", flag(found.regex_matched)),
            ("check.domain_days", count(found.domain_days_left)),
            ("check.domain_expires_at", moment(found.domain_expires_at)),
            ("check.records", count(found.records)),
            ("check.packet_loss", number(found.packet_loss_percent)),
            ("check.rtt_min", number(found.rtt_min_secs)),
            ("check.rtt_max", number(found.rtt_max_secs)),
            ("check.rtt_stddev", number(found.rtt_stddev_secs)),
            ("check.host_key", text(found.host_key.as_deref())),
            (
                "check.sign_in_methods",
                text(found.sign_in_methods.as_deref()),
            ),
            ("check.password_sign_in", flag(found.password_sign_in)),
            ("check.hit_rate", number(found.hit_rate_percent)),
            ("check.memory_used", count(found.memory_used_bytes)),
            ("check.memory_limit", count(found.memory_limit_bytes)),
            ("check.evictions", count(found.evictions)),
            ("check.connections", count(found.connections)),
            ("check.search", number(found.search_secs)),
            ("check.round_trip", number(found.round_trip_secs)),
            ("check.memory_usage", number(memory_usage)),
        ]
    }
}

/// Whether a check of `kind` can say anything of `metric`, as a page of the
/// check's charts asks.
pub fn reads(metric: &str, kind: CheckKind) -> bool {
    kinds_of(metric).is_none_or(|kinds| kinds.has(kind))
}

/// The kinds of check that read a metric, if it's one of a check's.
fn kinds_of(metric: &str) -> Option<&'static Kinds> {
    let found = CHECK_KINDS.iter().find(|(read, _)| *read == metric);
    found.map(|(_, kinds)| kinds)
}

/// The kinds of check a metric is read from.
enum Kinds {
    Every,
    Only(&'static [CheckKind]),
    Except(&'static [CheckKind]),
}

impl Kinds {
    /// Whether a check of this kind reads the metric. One of a kind this build
    /// doesn't know might.
    fn has(&self, kind: CheckKind) -> bool {
        if kind == CheckKind::Unknown {
            return true;
        }
        match self {
            Self::Every => true,
            Self::Only(kinds) => kinds.contains(&kind),
            Self::Except(kinds) => !kinds.contains(&kind),
        }
    }
}

/// Every kind that reaches something, and so looks its name up, which a
/// heartbeat doesn't: it's pinged.
const REACHES: Kinds = Kinds::Except(&[CheckKind::Heartbeat]);
/// Every kind that opens a connection of its own, which looking up a name and
/// pinging don't.
const CONNECTS: Kinds = Kinds::Except(&[CheckKind::Dns, CheckKind::Ping, CheckKind::Heartbeat]);
/// Every kind that can use TLS, and so reads a certificate.
const SECURED: Kinds = Kinds::Except(&[
    CheckKind::Tcp,
    CheckKind::Dns,
    CheckKind::Ping,
    CheckKind::Heartbeat,
]);
/// Every kind that talks to the server it reaches in that server's own protocol,
/// and so can sign in to it or read what version it is.
const SIGNS_IN: Kinds = Kinds::Except(&[
    CheckKind::Tcp,
    CheckKind::Http,
    CheckKind::Tls,
    CheckKind::Dns,
    CheckKind::Ping,
    CheckKind::Heartbeat,
]);
/// The kinds that ask whether TLS is offered without signing in.
const OFFERS_TLS: Kinds = Kinds::Only(&[
    CheckKind::Postgres,
    CheckKind::Smtp,
    CheckKind::Imap,
    CheckKind::Pop3,
    CheckKind::Ftp,
    CheckKind::Ldap,
]);
/// The kinds that make a web request and time its answer: a website's, and a
/// UniFi console's, of the first thing it's asked, which is its version.
const REQUESTS: Kinds = Kinds::Only(&[CheckKind::Http, CheckKind::Unifi]);
/// What only a website's check does: it reads the page it's given, and looks up
/// its domain's registration. A UniFi check reads lists, not a page.
const HTTP: Kinds = Kinds::Only(&[CheckKind::Http]);
const DNS: Kinds = Kinds::Only(&[CheckKind::Dns]);
const PING: Kinds = Kinds::Only(&[CheckKind::Ping]);
const SSH: Kinds = Kinds::Only(&[CheckKind::Ssh]);
const MEMCACHED: Kinds = Kinds::Only(&[CheckKind::Memcached]);
const LDAP: Kinds = Kinds::Only(&[CheckKind::Ldap]);
const MQTT: Kinds = Kinds::Only(&[CheckKind::Mqtt]);

/// Each of a check's metrics, in the order they're described, and the kinds of
/// check that read it. Being down is a value of `check.up`, and why is the text of
/// `check.error`, as a check that's down has still found things out.
const CHECK_KINDS: [(&str, Kinds); 41] = [
    ("check.up", Kinds::Every),
    ("check.kind", Kinds::Every),
    ("check.error", Kinds::Every),
    ("check.response", Kinds::Every),
    ("check.dns", REACHES),
    ("check.connect", CONNECTS),
    ("check.tls", SECURED),
    ("check.tls_version", SECURED),
    ("check.cert_valid", SECURED),
    ("check.hostname_valid", SECURED),
    ("check.cert_valid_from", SECURED),
    ("check.cert_valid_until", SECURED),
    ("check.cert_days", SECURED),
    ("check.tls_offered", OFFERS_TLS),
    ("check.server_version", SIGNS_IN),
    ("check.signed_in", SIGNS_IN),
    ("check.first_byte", REQUESTS),
    ("check.download", REQUESTS),
    ("check.status", REQUESTS),
    ("check.protocol", REQUESTS),
    ("check.size", HTTP),
    ("check.compressed", REQUESTS),
    ("check.regex_matched", HTTP),
    ("check.domain_days", HTTP),
    ("check.domain_expires_at", HTTP),
    ("check.records", DNS),
    ("check.packet_loss", PING),
    ("check.rtt_min", PING),
    ("check.rtt_max", PING),
    ("check.rtt_stddev", PING),
    ("check.host_key", SSH),
    ("check.sign_in_methods", SSH),
    ("check.password_sign_in", SSH),
    ("check.hit_rate", MEMCACHED),
    ("check.memory_used", MEMCACHED),
    ("check.memory_limit", MEMCACHED),
    ("check.evictions", MEMCACHED),
    ("check.connections", MEMCACHED),
    ("check.search", LDAP),
    ("check.round_trip", MQTT),
    ("check.memory_usage", MEMCACHED),
];

/// What looking up a domain's registration says, which have why it couldn't be
/// looked up as their error.
const DOMAIN_METRICS: [&str; 2] = ["check.domain_days", "check.domain_expires_at"];

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time};
    use maxnines_protocol::Check;
    use maxnines_protocol::descriptions::find;
    use serde_json::{Value, json};

    use super::*;
    use crate::Findings;

    /// What a check that broke says of why.
    const BROKE: &str = "it failed unexpectedly";

    /// Every metric a check has, in the order they're described.
    const CHECK_METRICS: [&str; 41] = maxnines_protocol::descriptions::names_of(&CHECK);

    /// What a check named `name` found, down for `error` if there is one.
    fn found(name: &str, kind: CheckKind, error: Option<&str>, findings: Findings) -> CheckResult {
        CheckResult {
            name: name.to_string(),
            kind,
            up: error.is_none(),
            error: error.map(String::from),
            findings,
        }
    }

    /// What each of these results says.
    fn entries(results: &[CheckResult]) -> Vec<Entry> {
        let each = results.iter();
        each.flat_map(|result| result.entries(time())).collect()
    }

    fn moment(text: &str) -> Option<DateTime<Utc>> {
        Some(text.parse().unwrap())
    }

    /// What the entries say of one check, without its name.
    fn said_of(entries: &[Entry], check: &str) -> Vec<(String, Value)> {
        let series = format!("[{check}]");
        said(entries)
            .into_iter()
            .filter_map(|(name, value)| Some((name.strip_suffix(&series)?.to_string(), value)))
            .collect()
    }

    /// One check's result speaks only for its own series, where an entry with no
    /// series would speak for every other check's too.
    fn each_is_for_a_series(entries: &[Entry]) {
        for entry in entries {
            assert_eq!(entry.series.len(), 1, "{}", entry.metric);
        }
    }

    /// Every entry is for a metric a check is described as having.
    fn each_is_as_described(entries: &[Entry]) {
        for entry in entries {
            assert!(find(&CHECK, &entry.metric).is_some(), "{}", entry.metric);
        }
    }

    /// So none is described and never read, or read under a name nothing describes,
    /// and every one a result says has the kinds that read it.
    #[test]
    fn every_metric_a_check_describes_is_read_and_has_the_kinds_that_read_it() {
        let kinds: Vec<&str> = CHECK_KINDS.iter().map(|(metric, _)| *metric).collect();
        assert_eq!(kinds, CHECK_METRICS);
        let ping = Check::new("gateway", CheckKind::Ping, "192.0.2.1");
        let values = CheckResult::timed_out(&ping).values();
        let read: Vec<&str> = values.iter().map(|(metric, _)| *metric).collect();
        assert_eq!(read, CHECK_METRICS);
        for metric in DOMAIN_METRICS {
            assert!(CHECK_METRICS.contains(&metric), "{metric}");
        }
    }

    #[test]
    fn check_entries_have_a_series_for_each_check_with_the_metrics_of_its_kind() {
        let results = [
            found(
                "port",
                CheckKind::Tcp,
                None,
                Findings {
                    response_secs: Some(0.02),
                    dns_secs: Some(0.001),
                    connect_secs: Some(0.019),
                    ..Findings::default()
                },
            ),
            // Down, with what it found out before it failed.
            found(
                "site",
                CheckKind::Http,
                Some("it answered 503"),
                Findings {
                    dns_secs: Some(0.001),
                    connect_secs: Some(0.01),
                    tls_secs: Some(0.03),
                    first_byte_secs: Some(0.2),
                    download_secs: Some(0.01),
                    status: Some(503),
                    protocol: Some("HTTP/2.0".to_string()),
                    content_length: Some(512),
                    compressed: Some(true),
                    tls_version: Some("TLS 1.3".to_string()),
                    cert_valid: Some(true),
                    hostname_valid: Some(true),
                    cert_valid_from: moment("2026-10-01T00:00:00Z"),
                    cert_valid_until: moment("2026-12-30T00:00:00Z"),
                    cert_days_left: Some(32),
                    domain_error: Some("the registry didn't answer in time".to_string()),
                    ..Findings::default()
                },
            ),
            found(
                "cache",
                CheckKind::Memcached,
                None,
                Findings {
                    response_secs: Some(0.01),
                    server_version: Some("1.6.31".to_string()),
                    hit_rate_percent: Some(90.0),
                    evictions: Some(4),
                    memory_used_bytes: Some(250),
                    memory_limit_bytes: Some(1000),
                    connections: Some(3),
                    ..Findings::default()
                },
            ),
            // One without a name can't be told from the others.
            found("", CheckKind::Tcp, None, Findings::default()),
        ];
        let read = entries(&results);
        let of = |name: &str| name.to_string();
        assert_eq!(
            said_of(&read, "port"),
            [
                (of("check.up"), json!(true)),
                (of("check.kind"), json!("tcp")),
                (of("check.error"), Value::Null),
                (of("check.response"), json!(0.02)),
                (of("check.dns"), json!(0.001)),
                (of("check.connect"), json!(0.019)),
            ]
        );
        assert_eq!(
            said_of(&read, "site"),
            [
                // Down is what it found, and why is said beside it.
                (of("check.up"), json!(false)),
                (of("check.kind"), json!("http")),
                (of("check.error"), json!("it answered 503")),
                (of("check.response"), Value::Null),
                (of("check.dns"), json!(0.001)),
                (of("check.connect"), json!(0.01)),
                (of("check.tls"), json!(0.03)),
                (of("check.tls_version"), json!("TLS 1.3")),
                (of("check.cert_valid"), json!(true)),
                (of("check.hostname_valid"), json!(true)),
                (of("check.cert_valid_from"), json!("2026-10-01T00:00:00Z")),
                (of("check.cert_valid_until"), json!("2026-12-30T00:00:00Z")),
                (of("check.cert_days"), json!(32)),
                (of("check.first_byte"), json!(0.2)),
                (of("check.download"), json!(0.01)),
                (of("check.status"), json!(503)),
                (of("check.protocol"), json!("HTTP/2.0")),
                (of("check.size"), json!(512)),
                (of("check.compressed"), json!(true)),
                (of("check.regex_matched"), Value::Null),
                // Why the registration couldn't be looked up is the error of what
                // looking it up would have said.
                (
                    of("check.domain_days"),
                    json!({ "error": "the registry didn't answer in time" })
                ),
                (
                    of("check.domain_expires_at"),
                    json!({ "error": "the registry didn't answer in time" })
                ),
            ]
        );
        assert_eq!(
            said_of(&read, "cache"),
            [
                (of("check.up"), json!(true)),
                (of("check.kind"), json!("memcached")),
                (of("check.error"), Value::Null),
                (of("check.response"), json!(0.01)),
                (of("check.dns"), Value::Null),
                (of("check.connect"), Value::Null),
                (of("check.tls"), Value::Null),
                (of("check.tls_version"), Value::Null),
                (of("check.cert_valid"), Value::Null),
                (of("check.hostname_valid"), Value::Null),
                (of("check.cert_valid_from"), Value::Null),
                (of("check.cert_valid_until"), Value::Null),
                (of("check.cert_days"), Value::Null),
                (of("check.server_version"), json!("1.6.31")),
                (of("check.signed_in"), Value::Null),
                (of("check.hit_rate"), json!(90.0)),
                (of("check.memory_used"), json!(250)),
                (of("check.memory_limit"), json!(1000)),
                (of("check.evictions"), json!(4)),
                (of("check.connections"), json!(3)),
                (of("check.memory_usage"), json!(25.0)),
            ]
        );
        // The metrics no check here is of the kind for aren't said at all, as
        // nothing one check says is about the others, and the one without a name
        // says nothing.
        let named = said_of(&read, "port").len() + said_of(&read, "site").len();
        assert_eq!(read.len(), named + said_of(&read, "cache").len());
        each_is_for_a_series(&read);
        each_is_as_described(&read);

        // Nor is anything with no checks, or none run yet.
        assert_eq!(entries(&[]), []);
    }

    #[test]
    fn a_check_says_what_it_found_whatever_its_kind_and_one_of_an_unknown_kind_might_say_anything()
    {
        let why = "this agent doesn't know this kind of check";
        let results = [
            // Not something a TCP check finds out, but it's there.
            found(
                "port",
                CheckKind::Tcp,
                None,
                Findings {
                    records: Some(2),
                    memory_used_bytes: Some(1),
                    memory_limit_bytes: Some(4),
                    ..Findings::default()
                },
            ),
            // One the agent couldn't run says only that, and why.
            CheckResult::failed(&Check::new("nowhere", CheckKind::Unknown, ""), why),
        ];
        let read = entries(&results);
        let of = |name: &str| name.to_string();
        assert_eq!(
            said_of(&read, "port"),
            [
                (of("check.up"), json!(true)),
                (of("check.kind"), json!("tcp")),
                (of("check.error"), Value::Null),
                (of("check.response"), Value::Null),
                (of("check.dns"), Value::Null),
                (of("check.connect"), Value::Null),
                (of("check.records"), json!(2)),
                (of("check.memory_used"), json!(1)),
                (of("check.memory_limit"), json!(4)),
                (of("check.memory_usage"), json!(25.0)),
            ]
        );
        let nowhere = said_of(&read, "nowhere");
        let metrics: Vec<&str> = nowhere.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(metrics, CHECK_METRICS);
        for (metric, value) in &nowhere {
            let expected = match metric.as_str() {
                "check.up" => json!(false),
                "check.kind" => json!("unknown"),
                "check.error" => json!(why),
                _ => Value::Null,
            };
            assert_eq!(value, &expected, "{metric}");
        }
        each_is_for_a_series(&read);
        each_is_as_described(&read);
    }

    /// What the server's own kinds of check say: a UniFi console's is what its
    /// first request found, without a page's size or a domain, and a heartbeat
    /// reaches nothing, so it has nothing of a connection.
    #[test]
    fn a_unifi_check_has_its_requests_metrics_and_a_heartbeat_none_of_a_connection() {
        let console = Check::new("network", CheckKind::Unifi, "https://192.0.2.1");
        let heartbeat = Check::new("backup", CheckKind::Heartbeat, "");
        let read = entries(&[
            CheckResult::timed_out(&console),
            CheckResult::failed(&heartbeat, BROKE),
        ]);
        let metrics = |check: &str| -> Vec<String> {
            let said = said_of(&read, check).into_iter();
            said.map(|(metric, _)| metric).collect()
        };
        assert_eq!(
            metrics("network"),
            [
                "check.up",
                "check.kind",
                "check.error",
                "check.response",
                "check.dns",
                "check.connect",
                "check.tls",
                "check.tls_version",
                "check.cert_valid",
                "check.hostname_valid",
                "check.cert_valid_from",
                "check.cert_valid_until",
                "check.cert_days",
                "check.server_version",
                "check.signed_in",
                "check.first_byte",
                "check.download",
                "check.status",
                "check.protocol",
                "check.compressed",
            ]
        );
        assert_eq!(
            metrics("backup"),
            ["check.up", "check.kind", "check.error", "check.response"]
        );
        each_is_for_a_series(&read);
        each_is_as_described(&read);
    }

    /// The server's page of a check charts only what its kind reads.
    #[test]
    fn a_check_page_asks_for_only_what_its_kind_reads() {
        assert!(reads("check.up", CheckKind::Heartbeat));
        assert!(reads("check.first_byte", CheckKind::Unifi));
        assert!(!reads("check.size", CheckKind::Unifi));
        assert!(reads("check.password_sign_in", CheckKind::Ssh));
        assert!(!reads("check.password_sign_in", CheckKind::Http));
        assert!(reads("check.memory_usage", CheckKind::Memcached));
        assert!(!reads("check.memory_usage", CheckKind::Redis));
        assert!(!reads("check.dns", CheckKind::Heartbeat));
    }

    #[test]
    fn what_a_check_that_never_finished_reports_becomes_entries() {
        let ping = Check::new("gateway", CheckKind::Ping, "192.0.2.1");
        let web = Check::new("site", CheckKind::Http, "https://example.com/");
        let read = entries(&[
            CheckResult::timed_out(&ping),
            CheckResult::failed(&web, BROKE),
        ]);
        let of = |name: &str| name.to_string();
        assert_eq!(
            said_of(&read, "gateway"),
            [
                (of("check.up"), json!(false)),
                (of("check.kind"), json!("ping")),
                (of("check.error"), json!("timed out")),
                (of("check.response"), Value::Null),
                (of("check.dns"), Value::Null),
                (of("check.packet_loss"), Value::Null),
                (of("check.rtt_min"), Value::Null),
                (of("check.rtt_max"), Value::Null),
                (of("check.rtt_stddev"), Value::Null),
            ]
        );
        let site = said_of(&read, "site");
        assert_eq!(site[0], (of("check.up"), json!(false)));
        assert_eq!(site[2], (of("check.error"), json!(BROKE)));
        each_is_for_a_series(&read);
        each_is_as_described(&read);
    }
}

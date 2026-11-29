// What every metrics store has to do with entries, the same way. Each store's
// tests include this, with a `TestStore` of their own and four functions:
// `in_memory` makes an empty store, `restarted` opens a store's database again as
// a server starting up would, `stored_entries` reads back everything its entry
// tables hold, and `at_its_limit` leaves a host with as many series as it may have.
// What a store answers from entries is in `entry_read_contract_tests.rs`.

use std::collections::BTreeMap;

use maxnines_protocol::Sample;
use maxnines_protocol::entries::{Entry, EntryValue, Reading};
use serde_json::json;

use crate::store::shared::{MAX_NAME_BYTES, MAX_TEXT_BYTES};
use crate::store::{NewSample, Said, Store};

/// A reading as a store holds it: its host, metric, series, when it was read in
/// milliseconds, and its value.
type Held<T> = (String, String, Vec<String>, i64, T);

/// Everything a store holds of entries.
#[derive(Debug, Default, PartialEq)]
struct HeldEntries {
    /// Each metric that's had a value, and its kind.
    kinds: Vec<(String, String)>,
    numbers: Vec<Held<f64>>,
    flags: Vec<Held<bool>>,
    /// Nothing is text that stopped.
    texts: Vec<Held<Option<String>>>,
    latest: Vec<HeldLatest>,
}

/// The latest reading of a series.
#[derive(Debug, PartialEq)]
struct HeldLatest {
    host: String,
    metric: String,
    series: Vec<String>,
    time_ms: i64,
    value: HeldValue,
    /// The number read before it, and when in milliseconds.
    previous: Option<(i64, f64)>,
}

#[derive(Debug, PartialEq)]
enum HeldValue {
    Number(f64),
    Flag(bool),
    Text(String),
    Nothing,
}

/// What a store holds, in an order that doesn't depend on the store.
fn held(store: &TestStore) -> HeldEntries {
    fn sorted<T>(mut rows: Vec<Held<T>>) -> Vec<Held<T>> {
        rows.sort_by(|a, b| (&a.0, &a.1, &a.2, a.3).cmp(&(&b.0, &b.1, &b.2, b.3)));
        rows
    }
    let mut held = stored_entries(store);
    held.kinds.sort();
    held.latest
        .sort_by(|a, b| (&a.host, &a.metric, &a.series).cmp(&(&b.host, &b.metric, &b.series)));
    HeldEntries {
        numbers: sorted(held.numbers),
        flags: sorted(held.flags),
        texts: sorted(held.texts),
        ..held
    }
}

fn ms(ms: i64) -> crate::times::Timestamp {
    crate::times::from_ms(ms)
}

fn entry(metric: &str, series: &[&str], time_ms: i64, reading: Reading) -> Entry {
    Entry {
        metric: metric.to_string(),
        series: series.iter().map(|value| value.to_string()).collect(),
        time: ms(time_ms),
        reading,
    }
}

/// A number as JSON has it, so `5` is whole and `5.5` isn't.
fn number(json: &str) -> Reading {
    Reading::Value(EntryValue::Number(serde_json::from_str(json).unwrap()))
}

fn flag(flag: bool) -> Reading {
    Reading::Value(EntryValue::Bool(flag))
}

fn text(text: &str) -> Reading {
    Reading::Value(EntryValue::Text(text.to_string()))
}

/// A sample of entries. Its own time only tells it from the host's others.
fn said(host: &str, time_ms: i64, entries: Vec<Entry>) -> NewSample {
    NewSample {
        host_id: host.to_string(),
        hostname: "host".to_string(),
        time: ms(time_ms),
        said: Said::Entries(entries),
    }
}

/// Stores entries, in a sample sent when the first of them was read.
fn say(store: &mut TestStore, host: &str, entries: Vec<Entry>) {
    let sent = entries[0].time.timestamp_millis();
    store.write(&[said(host, sent, entries)]).unwrap();
}

fn of<T>(host: &str, metric: &str, series: &[&str], time_ms: i64, value: T) -> Held<T> {
    let series = series.iter().map(|value| value.to_string()).collect();
    (host.to_string(), metric.to_string(), series, time_ms, value)
}

fn latest_of(
    host: &str,
    metric: &str,
    series: &[&str],
    time_ms: i64,
    value: HeldValue,
    previous: Option<(i64, f64)>,
) -> HeldLatest {
    HeldLatest {
        host: host.to_string(),
        metric: metric.to_string(),
        series: series.iter().map(|value| value.to_string()).collect(),
        time_ms,
        value,
        previous,
    }
}

fn kinds(kinds: &[(&str, &str)]) -> Vec<(String, String)> {
    kinds
        .iter()
        .map(|(metric, kind)| (metric.to_string(), kind.to_string()))
        .collect()
}

#[test]
fn a_number_a_yes_or_no_and_text_are_each_kept_as_what_they_are() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("disk.used_bytes", &["/"], 1000, number("4096")),
            entry("cpu.usage", &[], 1000, number("12.5")),
            entry("service.running", &["nginx"], 1000, flag(true)),
            entry("service.running", &["cron"], 1000, flag(false)),
            entry("service.state", &["nginx"], 1000, text("active")),
        ],
    );

    let held = held(&store);
    assert_eq!(
        held.kinds,
        kinds(&[
            ("cpu.usage", "float"),
            ("disk.used_bytes", "int"),
            ("service.running", "flag"),
            ("service.state", "text"),
        ])
    );
    assert_eq!(
        held.numbers,
        [
            of("a", "cpu.usage", &[], 1000, 12.5),
            of("a", "disk.used_bytes", &["/"], 1000, 4096.0),
        ]
    );
    assert_eq!(
        held.flags,
        [
            of("a", "service.running", &["cron"], 1000, false),
            of("a", "service.running", &["nginx"], 1000, true),
        ]
    );
    assert_eq!(
        held.texts,
        [of(
            "a",
            "service.state",
            &["nginx"],
            1000,
            Some("active".to_string())
        )]
    );
    assert_eq!(
        held.latest,
        [
            latest_of("a", "cpu.usage", &[], 1000, HeldValue::Number(12.5), None),
            latest_of(
                "a",
                "disk.used_bytes",
                &["/"],
                1000,
                HeldValue::Number(4096.0),
                None
            ),
            latest_of(
                "a",
                "service.running",
                &["cron"],
                1000,
                HeldValue::Flag(false),
                None
            ),
            latest_of(
                "a",
                "service.running",
                &["nginx"],
                1000,
                HeldValue::Flag(true),
                None
            ),
            latest_of(
                "a",
                "service.state",
                &["nginx"],
                1000,
                HeldValue::Text("active".to_string()),
                None
            ),
        ]
    );
}

/// A sample's own time is only what an agent is told is stored: each entry is
/// kept at the time it was read.
#[test]
fn each_entry_is_kept_at_the_time_it_was_read() {
    let mut store = in_memory();
    let entries = vec![
        entry("cpu.usage", &[], 1000, number("1.5")),
        entry("smart.healthy", &["sda"], 4000, flag(true)),
    ];
    store.write(&[said("a", 9000, entries)]).unwrap();

    let held = held(&store);
    assert_eq!(held.numbers, [of("a", "cpu.usage", &[], 1000, 1.5)]);
    assert_eq!(held.flags, [of("a", "smart.healthy", &["sda"], 4000, true)]);
    let times: Vec<i64> = held.latest.iter().map(|latest| latest.time_ms).collect();
    assert_eq!(times, [1000, 4000]);
}

/// A run with nothing to say for a metric is only its series' latest reading,
/// which says the run happened.
#[test]
fn a_run_with_nothing_to_say_is_kept_as_the_latest_alone() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![entry("postgres.lag", &["main"], 1000, Reading::Nothing)],
    );

    let first = held(&store);
    assert_eq!(
        first.latest,
        [latest_of(
            "a",
            "postgres.lag",
            &["main"],
            1000,
            HeldValue::Nothing,
            None
        )]
    );
    assert!(first.kinds.is_empty(), "nothing says what kind it is");
    assert!(first.numbers.is_empty() && first.flags.is_empty() && first.texts.is_empty());

    // A value after it says what kind the metric is, and one with nothing after
    // that leaves the series with no value, and the number it had before.
    say(
        &mut store,
        "a",
        vec![entry("postgres.lag", &["main"], 2000, number("7"))],
    );
    say(
        &mut store,
        "a",
        vec![entry("postgres.lag", &["main"], 3000, Reading::Nothing)],
    );

    let held = held(&store);
    assert_eq!(held.kinds, kinds(&[("postgres.lag", "int")]));
    assert_eq!(
        held.numbers,
        [of("a", "postgres.lag", &["main"], 2000, 7.0)]
    );
    assert_eq!(
        held.latest,
        [latest_of(
            "a",
            "postgres.lag",
            &["main"],
            3000,
            HeldValue::Nothing,
            Some((2000, 7.0))
        )]
    );
}

/// An error is the main database's to keep, so the metrics store has nothing of
/// it, and the reading its series had stays the latest.
#[test]
fn an_error_is_not_stored() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![entry("postgres.lag", &["main"], 1000, number("7"))],
    );
    let before = held(&store);

    say(
        &mut store,
        "a",
        vec![
            entry(
                "postgres.lag",
                &["main"],
                2000,
                Reading::Error("refused".to_string()),
            ),
            entry(
                "postgres.size",
                &["main"],
                2000,
                Reading::Error("refused".to_string()),
            ),
        ],
    );

    assert_eq!(held(&store), before);
}

/// A series is its values in order, and no names. One that's empty is still a
/// value, and each host has its own.
#[test]
fn a_series_is_its_values_in_order() {
    let mut store = in_memory();
    let all: [&[&str]; 7] = [
        &[],
        &["main"],
        &["main", ""],
        &["main", "orders"],
        &["orders", "main"],
        &["main", "o'r\"d\\ers"],
        &["main\u{0}orders"],
    ];
    let entries = all
        .iter()
        .zip(1..)
        .map(|(series, n)| entry("postgres.rows", series, 1000, number(&n.to_string())));
    say(&mut store, "a", entries.collect());
    say(
        &mut store,
        "b",
        vec![entry("postgres.rows", &["main"], 1000, number("50"))],
    );

    let mut expected: Vec<Held<f64>> = all
        .iter()
        .zip(1..)
        .map(|(series, n)| of("a", "postgres.rows", series, 1000, f64::from(n)))
        .collect();
    expected.push(of("b", "postgres.rows", &["main"], 1000, 50.0));
    expected.sort_by(|a, b| (&a.0, &a.2).cmp(&(&b.0, &b.2)));
    let held = held(&store);
    assert_eq!(held.numbers, expected);
    assert_eq!(held.latest.len(), 8);
}

#[test]
fn the_latest_reading_keeps_the_number_read_before_it() {
    let mut store = in_memory();
    for (time_ms, total) in [(1000, "100"), (2000, "250"), (3000, "300")] {
        say(
            &mut store,
            "a",
            vec![entry("network.received_bytes", &["eth0"], time_ms, number(total))],
        );
    }

    let held = held(&store);
    assert_eq!(held.numbers.len(), 3, "every total is kept as it was sent");
    assert_eq!(
        held.latest,
        [latest_of(
            "a",
            "network.received_bytes",
            &["eth0"],
            3000,
            HeldValue::Number(300.0),
            Some((2000, 250.0))
        )]
    );
}

/// Several readings of a series in one write leave it as they would one at a time.
#[test]
fn readings_written_together_leave_the_latest_and_the_one_before_it() {
    let mut store = in_memory();
    let reading = |time_ms, total| entry("network.received_bytes", &["eth0"], time_ms, number(total));
    store
        .write(&[
            said("a", 1000, vec![reading(1000, "100"), reading(2000, "250")]),
            said("a", 3000, vec![reading(3000, "300")]),
        ])
        .unwrap();
    store
        .write(&[
            said("a", 4000, vec![reading(4000, "450")]),
            said("a", 5000, vec![reading(5000, "500")]),
        ])
        .unwrap();

    let held = held(&store);
    assert_eq!(held.numbers.len(), 5);
    assert_eq!(
        held.latest,
        [latest_of(
            "a",
            "network.received_bytes",
            &["eth0"],
            5000,
            HeldValue::Number(500.0),
            Some((4000, 450.0))
        )]
    );
}

/// An agent that was out of touch sends what it kept after what it's reading now.
#[test]
fn a_late_entry_is_stored_and_never_replaces_a_newer_latest() {
    let mut store = in_memory();
    let entries = |time_ms, load, up, state| {
        vec![
            entry("cpu.load", &["one"], time_ms, number(load)),
            entry("check.up", &["site"], time_ms, flag(up)),
            entry("service.state", &["nginx"], time_ms, text(state)),
            entry("postgres.lag", &["main"], time_ms, Reading::Nothing),
        ]
    };
    say(&mut store, "a", entries(1000, "1.0", true, "active"));
    say(&mut store, "a", entries(9000, "9.0", true, "active"));
    say(&mut store, "a", entries(5000, "5.0", false, "failed"));
    say(&mut store, "a", entries(500, "0.5", false, "failed"));

    let held = held(&store);
    let numbers: Vec<i64> = held.numbers.iter().map(|row| row.3).collect();
    assert_eq!(numbers, [500, 1000, 5000, 9000]);
    let flags: Vec<i64> = held.flags.iter().map(|row| row.3).collect();
    assert_eq!(flags, [500, 1000, 5000, 9000]);
    assert_eq!(
        held.latest,
        [
            latest_of("a", "check.up", &["site"], 9000, HeldValue::Flag(true), None),
            // The late number at 5000 is the one before the latest now, and the
            // one from before both of them isn't.
            latest_of(
                "a",
                "cpu.load",
                &["one"],
                9000,
                HeldValue::Number(9.0),
                Some((5000, 5.0))
            ),
            latest_of("a", "postgres.lag", &["main"], 9000, HeldValue::Nothing, None),
            latest_of(
                "a",
                "service.state",
                &["nginx"],
                9000,
                HeldValue::Text("active".to_string()),
                None
            ),
        ]
    );
}

/// An agent sends again what it never heard was stored. The writer catches a
/// whole sample sent again, and a store one whose entries it has the latest of.
#[test]
fn an_entry_sent_again_is_stored_once() {
    let mut store = in_memory();
    let entries = || {
        vec![
            entry("cpu.load", &["one"], 1000, number("1.5")),
            entry("check.up", &["site"], 1000, flag(true)),
            entry("service.state", &["nginx"], 1000, text("active")),
            entry("postgres.lag", &["main"], 1000, Reading::Nothing),
        ]
    };
    say(&mut store, "a", entries());
    let once = held(&store);

    say(&mut store, "a", entries());
    store
        .write(&[said("a", 1000, entries()), said("a", 1000, entries())])
        .unwrap();

    assert_eq!(held(&store), once);
}

#[test]
fn a_metric_that_shows_a_fraction_is_a_float_from_then_on() {
    let mut store = in_memory();
    for (time_ms, usage) in [(1000, "5"), (2000, "5.5"), (3000, "6")] {
        say(
            &mut store,
            "a",
            vec![entry("cpu.usage", &[], time_ms, number(usage))],
        );
        let kind = if time_ms == 1000 { "int" } else { "float" };
        assert_eq!(held(&store).kinds, kinds(&[("cpu.usage", kind)]));
    }

    assert_eq!(held(&store).numbers.len(), 3);
}

/// A metric is the kind its first value was, on every host. A value of another
/// kind is left out, and what was sent with it is stored.
#[test]
fn a_value_of_another_kind_than_its_metrics_is_skipped() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("check.up", &["site"], 1000, flag(true)),
            entry("check.latency", &["site"], 1000, number("0.25")),
            entry("check.error", &["site"], 1000, text("200 OK")),
        ],
    );
    let before = held(&store);

    say(
        &mut store,
        "b",
        vec![
            entry("check.up", &["site"], 2000, number("1")),
            entry("check.latency", &["site"], 2000, text("fast")),
            entry("check.error", &["site"], 2000, flag(true)),
            entry("check.up", &["other"], 2000, text("yes")),
            entry("cpu.usage", &[], 2000, number("3.5")),
        ],
    );

    let held = held(&store);
    assert_eq!(held.numbers.len(), before.numbers.len() + 1);
    assert_eq!(held.numbers[1], of("b", "cpu.usage", &[], 2000, 3.5));
    assert_eq!(held.flags, before.flags);
    assert_eq!(held.texts, before.texts);
    assert_eq!(held.latest.len(), before.latest.len() + 1);
    assert_eq!(held.kinds.len(), before.kinds.len() + 1);
}

/// A metric that's described is never the kind its first value happened to be.
/// A value of another kind than its description says is left out from the start,
/// so it can't have every right one after it refused, and one nothing describes
/// is whatever it's first sent as.
#[test]
fn a_described_metric_is_the_kind_it_is_described_as_whatever_is_sent_first() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            // A yes or no, a number and text, each sent first as something else.
            entry("check.up", &["site"], 1000, number("1")),
            entry("cpu.usage", &[], 1000, text("busy")),
            entry("smart.model", &["disk0"], 1000, flag(true)),
            entry("myapp.ready", &[], 1000, number("1")),
        ],
    );
    let held_first = held(&store);
    assert_eq!(held_first.kinds, kinds(&[("myapp.ready", "int")]));
    assert_eq!(held_first.numbers, [of("a", "myapp.ready", &[], 1000, 1.0)]);
    assert!(held_first.flags.is_empty() && held_first.texts.is_empty());
    assert_eq!(held_first.latest.len(), 1);

    say(
        &mut store,
        "a",
        vec![
            entry("check.up", &["site"], 2000, flag(true)),
            entry("cpu.usage", &[], 2000, number("12.5")),
            entry("smart.model", &["disk0"], 2000, text("Samsung SSD 990")),
            entry("myapp.ready", &[], 2000, flag(true)),
        ],
    );
    let held = held(&store);
    assert_eq!(
        held.kinds,
        kinds(&[
            ("check.up", "flag"),
            ("cpu.usage", "float"),
            ("myapp.ready", "int"),
            ("smart.model", "text"),
        ])
    );
    assert_eq!(held.flags, [of("a", "check.up", &["site"], 2000, true)]);
    assert_eq!(held.numbers.len(), 2);
    assert_eq!(held.texts.len(), 1);
}

#[test]
fn text_is_only_saved_when_it_changes() {
    let mut store = in_memory();
    for (time_ms, state) in [(1000, "active"), (2000, "active"), (3000, "failed")] {
        say(
            &mut store,
            "a",
            vec![entry("service.state", &["nginx"], time_ms, text(state))],
        );
    }

    let held = held(&store);
    assert_eq!(
        held.texts,
        [
            of("a", "service.state", &["nginx"], 1000, Some("active".to_string())),
            of("a", "service.state", &["nginx"], 3000, Some("failed".to_string())),
        ]
    );
    // The latest says when it was last read, changed or not.
    assert_eq!(held.latest[0].time_ms, 3000);
    assert_eq!(held.latest[0].value, HeldValue::Text("failed".to_string()));
}

#[test]
fn text_its_run_has_nothing_to_say_for_has_stopped_rather_than_stuck() {
    let mut store = in_memory();
    let said_at = |time_ms, reading| vec![entry("check.error", &["site"], time_ms, reading)];
    say(&mut store, "a", said_at(1000, text("refused")));
    say(&mut store, "a", said_at(2000, Reading::Nothing));
    say(&mut store, "a", said_at(3000, Reading::Nothing));
    assert_eq!(held(&store).latest[0].value, HeldValue::Nothing);
    say(&mut store, "a", said_at(4000, text("refused")));

    let held = held(&store);
    let texts: Vec<(i64, Option<&str>)> = held
        .texts
        .iter()
        .map(|row| (row.3, row.4.as_deref()))
        .collect();
    assert_eq!(
        texts,
        [
            (1000, Some("refused")),
            (2000, None),
            (4000, Some("refused"))
        ],
        "the same text again is news"
    );
}

#[test]
fn names_and_text_that_are_too_long_are_limited() {
    let mut store = in_memory();
    let long = "x".repeat(MAX_NAME_BYTES + 1);
    let fits = "x".repeat(MAX_NAME_BYTES);
    say(
        &mut store,
        "a",
        vec![
            entry(&format!("cpu.{long}"), &[], 1000, number("1")),
            entry("disk.used_bytes", &[&long], 1000, number("1")),
            entry("disk.used_bytes", &["/", &long], 1000, flag(true)),
            entry("disk.used_bytes", &[&fits], 1000, number("1")),
            entry("check.error", &["site"], 1000, text(&"é".repeat(MAX_TEXT_BYTES))),
        ],
    );

    let held = held(&store);
    assert_eq!(
        held.numbers,
        [of("a", "disk.used_bytes", &[&fits], 1000, 1.0)]
    );
    assert!(held.flags.is_empty());
    let saved = held.texts[0].4.as_deref().unwrap();
    assert_eq!(saved.len(), MAX_TEXT_BYTES);
    assert_eq!(held.latest.len(), 2);
    assert_eq!(held.latest[0].value, HeldValue::Text(saved.to_string()));
}

#[test]
fn one_host_cannot_flood_the_store() {
    let mut store = in_memory();
    at_its_limit(&mut store, "noisy");
    let before = held(&store);

    for host in ["noisy", "calm"] {
        say(
            &mut store,
            host,
            vec![
                entry("cpu.usage", &[], 1000, number("1.5")),
                entry("postgres.lag", &["main"], 1000, Reading::Nothing),
            ],
        );
    }

    let held = held(&store);
    let of_host = |host| held.latest.iter().filter(move |latest| latest.host == host);
    assert_eq!(of_host("calm").count(), 2);
    assert_eq!(of_host("noisy").count(), before.latest.len());
    assert_eq!(held.numbers.len(), before.numbers.len() + 1);
}

/// What the writer remembers is read back from the database when it starts.
#[test]
fn nothing_is_forgotten_across_a_restart() {
    let mut store = in_memory();
    let entries = |time_ms, total, state| {
        vec![
            entry("network.received_bytes", &["eth0"], time_ms, number(total)),
            entry("check.up", &["site"], time_ms, flag(true)),
            entry("service.state", &["nginx"], time_ms, text(state)),
            entry("postgres.lag", &["main"], time_ms, Reading::Nothing),
        ]
    };
    say(&mut store, "a", entries(1000, "100", "active"));
    say(&mut store, "a", entries(5000, "500", "active"));
    let before = held(&store);

    let mut store = restarted(store);
    assert_eq!(held(&store), before);

    // What it has the latest of is a repeat, an older reading is late, a metric
    // is still the kind it was, and unchanged text isn't saved again.
    say(&mut store, "a", entries(5000, "500", "active"));
    assert_eq!(held(&store), before);
    say(
        &mut store,
        "a",
        vec![
            entry("network.received_bytes", &["eth0"], 3000, number("300")),
            entry("check.up", &["site"], 6000, number("1")),
            entry("network.received_bytes", &["eth0"], 6000, text("many")),
        ],
    );
    say(&mut store, "a", entries(7000, "750.5", "active"));
    say(&mut store, "b", entries(7000, "1", "active"));

    let held = held(&store);
    assert_eq!(
        held.kinds,
        kinds(&[
            ("check.up", "flag"),
            ("network.received_bytes", "float"),
            ("service.state", "text"),
        ])
    );
    assert_eq!(held.numbers.len(), 5);
    assert_eq!(held.flags.len(), 4);
    assert_eq!(held.texts.len(), 2, "one for each host");
    assert_eq!(held.latest.len(), 8, "no series was added twice");
    assert_eq!(
        held.latest[1],
        latest_of(
            "a",
            "network.received_bytes",
            &["eth0"],
            7000,
            HeldValue::Number(750.5),
            Some((5000, 500.0))
        )
    );
}

#[test]
fn text_that_stopped_stays_stopped_across_a_restart() {
    let mut store = in_memory();
    let said_at = |time_ms, reading| vec![entry("check.error", &["site"], time_ms, reading)];
    say(&mut store, "a", said_at(1000, text("refused")));
    say(&mut store, "a", said_at(2000, Reading::Nothing));

    let mut store = restarted(store);
    say(&mut store, "a", said_at(3000, Reading::Nothing));
    assert_eq!(held(&store).texts.len(), 2, "nothing new to say");
    say(&mut store, "a", said_at(4000, text("refused")));

    assert_eq!(held(&store).texts.len(), 3, "the same text again is news");
}

/// A sample no store can keep fails its whole batch, and what the writer learned
/// from the batch on the way is forgotten, so that it goes again as if for the
/// first time.
#[test]
fn a_batch_that_fails_stores_none_of_it_and_forgets_what_it_learned() {
    let entries = |time_ms| {
        vec![
            entry("network.received_bytes", &["eth0"], time_ms, number("100")),
            entry("network.received_bytes", &["eth0"], time_ms + 1000, number("250.5")),
            entry("check.up", &["site"], time_ms, flag(true)),
            entry("service.state", &["nginx"], time_ms, text("failed")),
            entry("postgres.lag", &["main"], time_ms, Reading::Nothing),
        ]
    };
    let too_late = crate::store::latest_sample() + chrono::TimeDelta::milliseconds(1);
    let impossible = Entry {
        time: too_late,
        ..entry("cpu.usage", &[], 0, number("1"))
    };
    let earlier = || {
        vec![
            entry("network.received_bytes", &["eth0"], 1000, number("50")),
            entry("service.state", &["nginx"], 1000, text("active")),
        ]
    };

    let mut store = in_memory();
    say(&mut store, "a", earlier());
    let before = held(&store);
    let failed = store.write(&[
        said("a", 5000, entries(5000)),
        said("b", 5000, entries(5000)),
        said("b", 7000, vec![impossible]),
    ]);
    assert!(failed.is_err());
    assert_eq!(held(&store), before, "none of the batch is stored");

    store
        .write(&[said("a", 5000, entries(5000)), said("b", 5000, entries(5000))])
        .unwrap();

    // The same as a store that never saw the batch fail.
    let mut expected = in_memory();
    say(&mut expected, "a", earlier());
    expected
        .write(&[said("a", 5000, entries(5000)), said("b", 5000, entries(5000))])
        .unwrap();
    let stored = held(&store);
    assert_eq!(stored, held(&expected));
    assert_eq!(stored.numbers.len(), 5);
    assert_eq!(held(&restarted(store)), stored);
}

/// A time on a sample of entries is checked as any sample's is.
#[test]
fn a_sample_of_entries_with_a_time_no_store_can_keep_is_refused() {
    let mut store = in_memory();
    let before_1970 = -1;
    let entries = vec![entry("cpu.usage", &[], 1000, number("1"))];

    assert!(store.write(&[said("a", before_1970, entries)]).is_err());
    assert_eq!(held(&store), HeldEntries::default());
}

/// Until every agent sends entries, a batch can hold samples of both kinds, and
/// each is stored its own way.
#[test]
fn entries_and_collectors_output_are_stored_from_one_batch() {
    let mut store = in_memory();
    let sample = Sample {
        time: ms(1000),
        metrics: BTreeMap::from([("cpu".to_string(), json!({ "usage_percent": 12.5 }))]),
    };
    store
        .write(&[
            NewSample::collected("a".to_string(), "host".to_string(), sample),
            said("a", 2000, vec![entry("cpu.usage", &[], 2000, number("20.5"))]),
        ])
        .unwrap();

    assert_eq!(held(&store).numbers, [of("a", "cpu.usage", &[], 2000, 20.5)]);
    let reader = store.reader().unwrap();
    let output = reader.latest_output("a", "cpu", ms(0), ms(9000)).unwrap();
    assert_eq!(output, Some(json!({ "usage_percent": 12.5 })));
}

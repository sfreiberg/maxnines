// What every metrics store has to say is current of a host's metrics, by their
// names, whatever kind of value each holds. Each store's tests include this after
// `read_contract_tests.rs`, whose functions it uses.

use crate::store::{Current, CurrentValue, StoredMetric};

/// What's current of these metrics on a host, as each series' metric, values,
/// when it was read in milliseconds, and what it was.
fn current(store: &TestStore, host: &str, metrics: &[&Metric]) -> Vec<Current> {
    store.reader().unwrap().current(host, metrics).unwrap()
}

fn now(metric: &str, series: &[&str], time_ms: i64, value: CurrentValue) -> Current {
    Current {
        metric: metric.to_string(),
        series: series.iter().map(|value| value.to_string()).collect(),
        time: ms(time_ms),
        value,
        unit: None,
    }
}

fn words(text: &str) -> CurrentValue {
    CurrentValue::Text(text.to_string())
}

fn stored_metrics(store: &TestStore, host: &str) -> Vec<(String, Option<StoredKind>)> {
    let metrics: Vec<StoredMetric> = store.reader().unwrap().stored_metrics(host).unwrap();
    metrics.into_iter().map(|metric| (metric.name, metric.kind)).collect()
}

#[test]
fn what_is_current_is_each_series_latest_reading_whatever_its_kind() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("service.running", &["nginx"], 1000, flag(true)),
            entry("service.running", &["cron"], 1000, flag(false)),
            entry("service.state", &["nginx"], 1000, text("active")),
            entry("service.state", &["cron"], 1000, text("failed")),
            entry("updates.pending", &[], 500, number("3")),
            entry("cpu.usage", &[], 1000, number("12.5")),
        ],
    );
    say(&mut store, "a", vec![entry("cpu.usage", &[], 2000, number("14.5"))]);
    say(&mut store, "b", vec![entry("service.state", &["sshd"], 9000, text("active"))]);
    let running = flags("service.running", &["service"]);
    let state = described("service.state", &["service"], StoredKind::Text);
    let pending = numbers("updates.pending", &[]);

    // Only the metrics asked for, and only this host's, in order.
    assert_eq!(
        current(&store, "a", &[&state, &running, &pending]),
        [
            now("service.running", &["cron"], 1000, CurrentValue::Flag(false)),
            now("service.running", &["nginx"], 1000, CurrentValue::Flag(true)),
            now("service.state", &["cron"], 1000, words("failed")),
            now("service.state", &["nginx"], 1000, words("active")),
            now("updates.pending", &[], 500, CurrentValue::Number(3.0)),
        ]
    );
    assert_eq!(
        current(&store, "a", &[&cpu()]),
        [now("cpu.usage", &[], 2000, CurrentValue::Number(14.5))]
    );
    assert!(current(&store, "a", &[]).is_empty());
    assert!(current(&store, "nobody", &[&cpu()]).is_empty());
    assert!(current(&store, "b", &[&cpu()]).is_empty());
}

/// It's what was sent, so a running total is the total. Its rate is what's newest
/// of it.
#[test]
fn a_running_total_is_current_as_the_total() {
    let mut store = in_memory();
    for (time_ms, bytes) in [(1000, "100"), (11_000, "350")] {
        let read = entry("network.received_bytes", &["en0"], time_ms, number(bytes));
        say(&mut store, "a", vec![read]);
    }
    let metric = total("network.received_bytes", &["interface"]);

    assert_eq!(
        current(&store, "a", &[&metric]),
        [now("network.received_bytes", &["en0"], 11_000, CurrentValue::Number(350.0))]
    );
    assert_eq!(values(&newest(&store, &metric)), [("a", "en0", 11_000, 25.0)]);
}

#[test]
fn a_series_its_newest_run_left_out_is_not_current() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("smart.model", &["sda"], 1000, text("Samsung")),
            entry("smart.model", &["sdb"], 1000, text("WD")),
            entry("check.error", &["web"], 1000, text("timed out")),
        ],
    );
    say(
        &mut store,
        "a",
        vec![
            entry("smart.model", &["sda"], 5000, text("Samsung")),
            entry("check.error", &["db"], 5000, text("refused")),
        ],
    );
    let model = described("smart.model", &["drive"], StoredKind::Text);
    // Checks are read one at a time, so the newer run of one says nothing of the other.
    let error = per_item(described("check.error", &["check"], StoredKind::Text));

    assert_eq!(
        current(&store, "a", &[&model, &error]),
        [
            now("check.error", &["db"], 5000, words("refused")),
            now("check.error", &["web"], 1000, words("timed out")),
            now("smart.model", &["sda"], 5000, words("Samsung")),
        ]
    );
}

/// A run with nothing to say is still what's current: it says the run happened,
/// and when, and that what an older run read is gone.
#[test]
fn a_run_with_nothing_to_say_is_current_as_nothing() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("shop.waiting", &["main", "north"], 1000, number("4")),
            entry("shop.note", &["main"], 1000, text("busy")),
        ],
    );
    say(
        &mut store,
        "a",
        vec![
            entry("shop.waiting", &["main"], 2000, Reading::Nothing),
            entry("shop.note", &["main"], 2000, Reading::Nothing),
            // Nothing has ever had a value for this one.
            entry("shop.returns", &["main"], 2000, Reading::Nothing),
        ],
    );
    let waiting = per_item(numbers("shop.waiting", &["instance", "region"]));
    let note = per_item(described("shop.note", &["instance"], StoredKind::Text));
    let returns = per_item(numbers("shop.returns", &["instance"]));

    assert_eq!(
        current(&store, "a", &[&waiting, &note, &returns]),
        [
            now("shop.note", &["main"], 2000, CurrentValue::Nothing),
            now("shop.returns", &["main"], 2000, CurrentValue::Nothing),
            now("shop.waiting", &["main"], 2000, CurrentValue::Nothing),
        ]
    );
}

/// A metric nothing describes is read as a whole, like any that isn't read an item
/// at a time, and names that agents choose are only ever names.
#[test]
fn any_stored_metric_can_be_read_by_its_name() {
    let mut store = in_memory();
    let odd = "it's.\"odd\" \\ name";
    say(
        &mut store,
        "a",
        vec![
            entry(odd, &["x, y", "z"], 1000, number("7")),
            entry("custom.words", &[], 1000, text("it's fine")),
        ],
    );
    let mut metric = numbers("custom.odd", &[]);
    metric.name = odd.to_string();
    metric.stored.kind = None;
    let mut wordy = numbers("custom.words", &[]);
    wordy.stored.kind = None;

    assert_eq!(
        current(&store, "a", &[&metric, &wordy]),
        [
            now("custom.words", &[], 1000, words("it's fine")),
            now(odd, &["x, y", "z"], 1000, CurrentValue::Number(7.0)),
        ]
    );
}

#[test]
fn the_metrics_a_host_has_sent_are_listed_with_what_they_hold() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("cpu.usage", &[], 1000, number("12.5")),
            entry("disk.used_bytes", &["/"], 1000, number("4096")),
            entry("disk.used_bytes", &["/data"], 1000, number("1.5")),
            entry("service.running", &["nginx"], 1000, flag(true)),
            entry("service.state", &["nginx"], 1000, text("active")),
            // Its run had nothing to say, so nothing says what it holds.
            entry("postgres.lag", &["main"], 1000, Reading::Nothing),
        ],
    );
    say(&mut store, "b", vec![entry("custom.value", &["x"], 1000, number("1"))]);

    assert_eq!(
        stored_metrics(&store, "a"),
        [
            ("cpu.usage".to_string(), Some(StoredKind::Number)),
            ("disk.used_bytes".to_string(), Some(StoredKind::Number)),
            ("postgres.lag".to_string(), None),
            ("service.running".to_string(), Some(StoredKind::Flag)),
            ("service.state".to_string(), Some(StoredKind::Text)),
        ]
    );
    assert_eq!(
        stored_metrics(&store, "b"),
        [("custom.value".to_string(), Some(StoredKind::Number))]
    );
    assert!(stored_metrics(&store, "nobody").is_empty());
}

/// What a number is in, where only what read it could say, such as a custom
/// metric's value from its command's suffix: the newest reading's, which a late
/// reading leaves as it is.
#[test]
fn what_a_number_is_in_goes_with_its_latest_reading() {
    use maxnines_protocol::descriptions::Unit;

    let mut store = in_memory();
    let in_bytes = |time_ms, value| Entry {
        unit: Some(Unit::Bytes),
        ..entry("custom.value", &["queue"], time_ms, number(value))
    };
    say(&mut store, "a", vec![in_bytes(2000, "2048")]);
    // Late, and the one before the latest, which it leaves as it is.
    say(
        &mut store,
        "a",
        vec![entry("custom.value", &["queue"], 1000, number("1024"))],
    );
    let metric = numbers("custom.value", &["metric"]);
    let read = current(&store, "a", &[&metric]);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].value, CurrentValue::Number(2048.0));
    assert_eq!(read[0].unit, Some(Unit::Bytes));

    // A newer one that says nothing of it is in nothing.
    say(
        &mut store,
        "a",
        vec![entry("custom.value", &["queue"], 3000, number("12"))],
    );
    assert_eq!(current(&store, "a", &[&metric])[0].unit, None);
}

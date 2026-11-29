// What every metrics store has to answer from entries, the same way. Each store's
// tests include this after `entry_contract_tests.rs`, whose functions it uses. A
// metric here is described by hand, as the catalog doesn't describe any yet.

use crate::calculations::{Calculation, CalculationQuery, Member};
use crate::metrics::{
    Labelled, Metric, NewestReading, Point, Series, SeriesQuery, SeriesResult, ShowChart, Source,
    Stored, StoredKind, TimeRange, Trend, Unit,
};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// A metric whose description says its values are stored as `kind`, with a series
/// for each set of `labels`. Nothing was ever sent for it as a collector's output,
/// so reading it that way finds nothing.
fn described(name: &str, labels: &[&str], kind: StoredKind) -> Metric {
    let (collector, field) = name.split_once('.').unwrap();
    let labels: Vec<String> = labels.iter().map(|label| label.to_string()).collect();
    Metric {
        name: name.to_string(),
        title: name.to_string(),
        unit: Unit::Number,
        collector: collector.to_string(),
        description: None,
        template: None,
        kind: crate::metrics::Kind::Number,
        source: Source::Labelled(Labelled {
            field: field.to_string(),
            labels: labels.clone(),
            total: false,
        }),
        chart: ShowChart::WithData,
        stored: Some(Stored {
            labels,
            total: false,
            kind: Some(kind),
            per_item: false,
            worked_out: None,
        }),
    }
}

fn numbers(name: &str, labels: &[&str]) -> Metric {
    described(name, labels, StoredKind::Number)
}

/// A running total.
fn total(name: &str, labels: &[&str]) -> Metric {
    let mut metric = numbers(name, labels);
    metric.stored.as_mut().unwrap().total = true;
    metric
}

fn flags(name: &str, labels: &[&str]) -> Metric {
    described(name, labels, StoredKind::Flag)
}

/// The same metric, read an item at a time.
fn per_item(mut metric: Metric) -> Metric {
    metric.stored.as_mut().unwrap().per_item = true;
    metric
}

fn chart_between(
    store: &TestStore,
    host_id: &str,
    metric: &Metric,
    range: TimeRange,
    max_series: usize,
    only: Option<&str>,
) -> SeriesResult {
    let query = SeriesQuery {
        host_id,
        metric,
        range,
        max_series,
        only,
    };
    store.reader().unwrap().series(&query).unwrap()
}

/// A host's chart of the first hour of 1970, in buckets of 15 seconds.
fn chart(store: &TestStore, host_id: &str, metric: &Metric) -> SeriesResult {
    let range = TimeRange::new(ms(0), ms(HOUR_MS)).unwrap();
    chart_between(store, host_id, metric, range, 8, None)
}

fn names(result: &SeriesResult) -> Vec<&str> {
    result.series.iter().map(|s| s.name.as_str()).collect()
}

fn averages(series: &Series) -> Vec<f64> {
    series.points.iter().map(|point| point.avg).collect()
}

fn low_avg_high(series: &Series) -> Vec<(f64, f64, f64)> {
    let points = series.points.iter();
    points.map(|point| (point.min, point.avg, point.max)).collect()
}

/// What's newest of a metric, as of long after anything a test stores.
fn newest(store: &TestStore, metric: &Metric) -> Vec<NewestReading> {
    let long_after = crate::store::latest_sample().timestamp_millis();
    newest_until(store, metric, long_after)
}

/// Asked as the server asks, for the last few minutes, which is no reason to
/// leave out something older.
fn newest_until(store: &TestStore, metric: &Metric, until_ms: i64) -> Vec<NewestReading> {
    let reader = store.reader().unwrap();
    let since = ms((until_ms - 300_000).max(0));
    reader.newest(metric, since, ms(until_ms)).unwrap()
}

fn values(readings: &[NewestReading]) -> Vec<(&str, &str, i64, f64)> {
    readings
        .iter()
        .map(|r| (r.host_id.as_str(), r.series.as_str(), r.time.timestamp_millis(), r.value))
        .collect()
}

fn trends(store: &TestStore, metric: &Metric, since_ms: i64, until_ms: i64) -> Vec<Trend> {
    let reader = store.reader().unwrap();
    reader.trends(metric, ms(since_ms), ms(until_ms)).unwrap()
}

fn calculate(
    store: &TestStore,
    metric: &Metric,
    calculation: Calculation,
    members: &[(&str, &str)],
    by_series: bool,
) -> SeriesResult {
    let query = CalculationQuery {
        metric: std::sync::Arc::new(metric.clone()),
        range: TimeRange::new(ms(0), ms(HOUR_MS)).unwrap(),
        calculation,
        members: members
            .iter()
            .map(|(host_id, group)| Member {
                host_id: host_id.to_string(),
                group: group.to_string(),
            })
            .collect(),
        by_series,
        max_lines: 8,
    };
    store.reader().unwrap().calculate(&query).unwrap()
}

fn cpu() -> Metric {
    numbers("cpu.usage", &[])
}

/// Two hosts at 10% and 30%, and a third at 80% on its own.
fn three_hosts() -> TestStore {
    let mut store = in_memory();
    for (host, usage) in [("a", "10.0"), ("b", "30.0"), ("c", "80.0")] {
        say(&mut store, host, vec![entry("cpu.usage", &[], 1000, number(usage))]);
    }
    store
}

#[test]
fn values_in_a_bucket_are_summarized_together() {
    let mut store = in_memory();
    for (time_ms, usage) in [(1000, "10.0"), (2000, "30.0"), (16_000, "50.0")] {
        say(&mut store, "a", vec![entry("cpu.usage", &[], time_ms, number(usage))]);
    }

    let result = chart(&store, "a", &cpu());

    // A metric with one value has nothing to name its series by.
    assert_eq!(names(&result), [""]);
    assert_eq!(
        result.series[0].points,
        [
            Point {
                time: ms(0),
                avg: 20.0,
                min: 10.0,
                max: 30.0
            },
            Point {
                time: ms(15_000),
                avg: 50.0,
                min: 50.0,
                max: 50.0
            },
        ]
    );
}

#[test]
fn a_series_is_named_by_its_values_in_order() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("disk.usage", &["/"], 1000, number("10")),
            entry("disk.usage", &["/data"], 1000, number("20")),
            // A comma in a value doesn't make it two, and nor does a backslash.
            entry("shop.waiting", &["main", "north, upper"], 1000, number("3")),
            entry("shop.waiting", &["main", r"back\slash"], 1000, number("4")),
            entry("shop.waiting", &["main", "it's \"quoted\""], 1000, number("5")),
        ],
    );

    let disks = chart(&store, "a", &numbers("disk.usage", &["mount"]));
    assert_eq!(names(&disks), ["/", "/data"]);
    assert_eq!(averages(&disks.series[1]), [20.0]);

    let waiting = numbers("shop.waiting", &["instance", "region"]);
    let shop = chart(&store, "a", &waiting);
    assert_eq!(
        names(&shop),
        [r"main, back\\slash", "main, it's \"quoted\"", r"main, north\, upper"]
    );
    for series in &shop.series {
        let values = crate::metrics::series_values(&series.name);
        assert_eq!(crate::metrics::series_name(values.iter().map(String::as_str)), series.name);
    }
    assert_eq!(
        values(&newest(&store, &waiting)),
        [
            ("a", r"main, back\\slash", 1000, 4.0),
            ("a", "main, it's \"quoted\"", 1000, 5.0),
            ("a", r"main, north\, upper", 1000, 3.0),
        ]
    );
}

#[test]
fn a_chart_only_sees_its_host_and_its_time_range() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("1.5"))]);
    say(&mut store, "b", vec![entry("cpu.usage", &[], 1000, number("9.5"))]);
    say(&mut store, "a", vec![entry("cpu.usage", &[], HOUR_MS, number("7.5"))]);

    let result = chart(&store, "a", &cpu());

    assert_eq!(averages(&result.series[0]), [1.5]);
    assert_eq!(chart(&store, "' OR 1=1 --", &cpu()), SeriesResult::default());
    assert_eq!(chart(&store, "nobody", &cpu()), SeriesResult::default());
}

#[test]
fn only_the_highest_series_are_kept_and_the_rest_are_counted() {
    let mut store = in_memory();
    let disks = (0..12)
        .map(|index| {
            let mount = format!("/{index:02}");
            entry("disk.usage", &[&mount], 1000, number(&index.to_string()))
        })
        .collect();
    say(&mut store, "a", disks);
    let metric = numbers("disk.usage", &["mount"]);
    let range = TimeRange::new(ms(0), ms(HOUR_MS)).unwrap();

    let result = chart_between(&store, "a", &metric, range, 3, None);

    assert_eq!(names(&result), ["/09", "/10", "/11"]);
    assert_eq!(result.hidden, 9);
}

#[test]
fn a_running_total_is_read_as_its_rate_between_readings() {
    let mut store = in_memory();
    for (time_ms, bytes) in [(0, "999999"), (10_000, "1004999"), (30_000, "1024999")] {
        let read = entry("network.received_bytes", &["en0"], time_ms, number(bytes));
        say(&mut store, "a", vec![read]);
    }
    let metric = total("network.received_bytes", &["interface"]);

    let result = chart(&store, "a", &metric);

    // The first has nothing before it, so nothing says what time it covers.
    assert_eq!(names(&result), ["en0"]);
    assert_eq!(averages(&result.series[0]), [500.0, 1000.0]);
    // What's stored is the total as it was sent.
    assert_eq!(held(&store).numbers[2].4, 1_024_999.0);
}

/// A total starts again when whatever counts it restarts, which is no change for
/// that reading rather than a fall.
#[test]
fn a_total_that_went_backwards_is_no_change() {
    let mut store = in_memory();
    for (time_ms, count) in [(0, "5000"), (15_000, "6500"), (30_000, "40"), (45_000, "340")] {
        let read = entry("network.received_bytes", &["en0"], time_ms, number(count));
        say(&mut store, "a", vec![read]);
    }
    let metric = total("network.received_bytes", &["interface"]);

    let result = chart(&store, "a", &metric);
    assert_eq!(averages(&result.series[0]), [100.0, 0.0, 20.0]);

    say(
        &mut store,
        "b",
        vec![
            entry("network.received_bytes", &["en0"], 1000, number("900")),
            entry("network.received_bytes", &["en0"], 2000, number("7")),
        ],
    );
    let newest = newest(&store, &metric);
    assert_eq!(
        values(&newest),
        [("a", "en0", 45_000, 20.0), ("b", "en0", 2000, 0.0)]
    );
}

#[test]
fn an_idle_total_is_shown_at_zero_and_one_series_can_be_read_alone() {
    let mut store = in_memory();
    for (index, time_ms) in [0, 15_000, 30_000].into_iter().enumerate() {
        let busy = (index * 150).to_string();
        say(
            &mut store,
            "a",
            vec![
                entry("network.received_bytes", &["en0"], time_ms, number(&busy)),
                entry("network.received_bytes", &["utun3"], time_ms, number("0")),
            ],
        );
    }
    let metric = total("network.received_bytes", &["interface"]);
    let range = TimeRange::new(ms(0), ms(HOUR_MS)).unwrap();

    let result = chart(&store, "a", &metric);
    assert_eq!(names(&result), ["en0", "utun3"]);
    assert_eq!(averages(&result.series[0]), [10.0, 10.0]);
    assert_eq!(averages(&result.series[1]), [0.0, 0.0]);
    assert_eq!(result.hidden, 0);

    // With room for only one, it's the busy one, and the other counts as hidden.
    let result = chart_between(&store, "a", &metric, range, 1, None);
    assert_eq!(names(&result), ["en0"]);
    assert_eq!(result.hidden, 1);

    // Asked for by name, the quiet one is read alone, however many there are.
    let result = chart_between(&store, "a", &metric, range, 1, Some("utun3"));
    assert_eq!(names(&result), ["utun3"]);
    assert_eq!(averages(&result.series[0]), [0.0, 0.0]);
    assert_eq!(result.hidden, 0);
    let nothing = chart_between(&store, "a", &metric, range, 1, Some("nothing"));
    assert!(nothing.series.is_empty());
}

/// A yes or no is never averaged: a span of time was always yes, always no, or
/// both, which is halfway between with a lowest of no and a highest of yes.
#[test]
fn a_yes_or_no_is_always_yes_always_no_or_both() {
    let mut store = in_memory();
    let answers = [
        (1000, true),
        (2000, true),
        (16_000, false),
        (17_000, false),
        (31_000, true),
        (32_000, true),
        (33_000, true),
        (34_000, false),
    ];
    for (time_ms, up) in answers {
        say(&mut store, "a", vec![entry("check.up", &["site"], time_ms, flag(up))]);
    }
    let metric = flags("check.up", &["check"]);

    let result = chart(&store, "a", &metric);

    assert_eq!(names(&result), ["site"]);
    assert_eq!(
        low_avg_high(&result.series[0]),
        [(1.0, 1.0, 1.0), (0.0, 0.0, 0.0), (0.0, 0.5, 1.0)]
    );
    assert_eq!(values(&newest(&store, &metric)), [("a", "site", 34_000, 0.0)]);
    say(&mut store, "a", vec![entry("check.up", &["site"], 40_000, flag(true))]);
    assert_eq!(values(&newest(&store, &metric)), [("a", "site", 40_000, 1.0)]);
}

#[test]
fn numbers_too_large_to_add_up_are_skipped() {
    let mut store = in_memory();
    for (time_ms, value) in [(1000, "1e301"), (2000, "5.5"), (3000, "-1e301")] {
        say(&mut store, "a", vec![entry("custom.value", &["big"], time_ms, number(value))]);
    }
    let metric = numbers("custom.value", &["name"]);

    let result = chart(&store, "a", &metric);
    assert_eq!(low_avg_high(&result.series[0]), [(5.5, 5.5, 5.5)]);
    // The newest reading is the one that can't be used, so there's none.
    assert!(newest(&store, &metric).is_empty());
    let everyone = [("a", "All")];
    let sum = calculate(&store, &metric, Calculation::Sum, &everyone, false);
    assert_eq!(averages(&sum.series[0]), [5.5]);
}

/// Text has no numbers to chart, and a metric described as one kind whose values
/// are another has none either.
#[test]
fn a_metric_without_numbers_has_nothing_to_chart() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("service.state", &["nginx"], 1000, text("active")),
            entry("service.running", &["nginx"], 1000, flag(true)),
        ],
    );

    let state = described("service.state", &["service"], StoredKind::Text);
    assert_eq!(chart(&store, "a", &state), SeriesResult::default());
    assert!(newest(&store, &state).is_empty());
    assert!(trends(&store, &state, 0, HOUR_MS).is_empty());

    let wrong = numbers("service.running", &["service"]);
    assert_eq!(chart(&store, "a", &wrong), SeriesResult::default());
    assert!(newest(&store, &wrong).is_empty());
}

/// A template's column whose type only the database knows, and a metric nothing
/// describes, are read as whatever their first value was, which the store kept.
#[test]
fn a_metric_whose_kind_nothing_says_is_read_as_what_it_was_first_stored_as() {
    let mut store = in_memory();
    let answers = [(1000, true), (2000, false), (16_000, true)];
    for (time_ms, up) in answers {
        say(&mut store, "a", vec![entry("shop.open", &["main"], time_ms, flag(up))]);
    }
    for (time_ms, value) in [(1000, "4"), (2000, "8")] {
        say(&mut store, "a", vec![entry("shop.queue", &["main"], time_ms, number(value))]);
    }
    say(&mut store, "a", vec![entry("shop.note", &["main"], 1000, text("busy"))]);
    let unknown = |name: &str| {
        let mut metric = numbers(name, &["instance"]);
        metric.stored.as_mut().unwrap().kind = None;
        metric
    };

    // A yes or no isn't averaged, whoever says it's one.
    let open = chart(&store, "a", &unknown("shop.open"));
    assert_eq!(names(&open), ["main"]);
    assert_eq!(low_avg_high(&open.series[0]), [(0.0, 0.5, 1.0), (1.0, 1.0, 1.0)]);
    assert_eq!(
        values(&newest(&store, &unknown("shop.open"))),
        [("a", "main", 16_000, 1.0)]
    );
    let queue = chart(&store, "a", &unknown("shop.queue"));
    assert_eq!(low_avg_high(&queue.series[0]), [(4.0, 6.0, 8.0)]);
    // Text has nothing to chart, and nor has a metric with no value yet.
    assert_eq!(chart(&store, "a", &unknown("shop.note")), SeriesResult::default());
    say(&mut store, "a", vec![entry("shop.idle", &["main"], 1000, Reading::Nothing)]);
    assert_eq!(chart(&store, "a", &unknown("shop.idle")), SeriesResult::default());
}

/// A metric that isn't in collectors' output has nothing until entries say it,
/// whatever is asked of it.
#[test]
fn a_metric_that_is_only_said_as_entries_has_nothing_until_it_is_said() {
    let mut store = in_memory();
    collected(&mut store, "a", 1000, 10.0);
    let mut metric = numbers("cpu.busy", &[]);
    metric.source = Source::Unsent;

    assert_eq!(chart(&store, "a", &metric), SeriesResult::default());
    assert!(newest(&store, &metric).is_empty());
    assert!(trends(&store, &metric, 0, HOUR_MS).is_empty());
    let everyone = [("a", "All")];
    let sum = calculate(&store, &metric, Calculation::Sum, &everyone, false);
    assert_eq!(sum, SeriesResult::default());

    say(&mut store, "a", vec![entry("cpu.busy", &[], 2000, number("7"))]);
    let result = chart(&store, "a", &metric);
    assert_eq!(names(&result), [""]);
    assert_eq!(averages(&result.series[0]), [7.0]);
    assert_eq!(values(&newest(&store, &metric)), [("a", "", 2000, 7.0)]);
}

#[test]
fn newest_gives_each_hosts_latest_value_and_when_it_was_read() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("10.0"))]);
    say(&mut store, "a", vec![entry("cpu.usage", &[], 2000, number("20.0"))]);
    say(&mut store, "b", vec![entry("cpu.usage", &[], 1500, number("30.0"))]);
    // One that arrives late isn't the newest.
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1200, number("99.0"))]);

    assert_eq!(
        values(&newest(&store, &cpu())),
        [("a", "", 2000, 20.0), ("b", "", 1500, 30.0)]
    );
}

#[test]
fn newest_keeps_each_series_apart() {
    let mut store = in_memory();
    let disks = |time_ms, used| {
        vec![
            entry("disk.usage", &["/"], time_ms, number(used)),
            entry("disk.usage", &["/data"], time_ms, number("50")),
        ]
    };
    say(&mut store, "a", disks(1000, "10"));
    say(&mut store, "a", disks(2000, "20"));

    assert_eq!(
        values(&newest(&store, &numbers("disk.usage", &["mount"]))),
        [("a", "/", 2000, 20.0), ("a", "/data", 2000, 50.0)]
    );
}

/// There's no length of time after which a reading stops being the newest: a
/// collector read once a day is as current as one read every few seconds.
#[test]
fn a_reading_from_a_day_ago_is_still_the_newest() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("updates.pending", &[], 5000, number("3"))]);
    let metric = numbers("updates.pending", &[]);

    let a_day_later = newest_until(&store, &metric, DAY_MS + 5000);

    assert_eq!(values(&a_day_later), [("a", "", 5000, 3.0)]);
}

/// A clock that's far ahead dates a reading in the future, which isn't current
/// until then.
#[test]
fn a_reading_dated_after_now_is_not_the_newest() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], DAY_MS, number("10.0"))]);
    say(&mut store, "b", vec![entry("cpu.usage", &[], 2000, number("20.0"))]);

    assert_eq!(
        values(&newest_until(&store, &cpu(), 60_000)),
        [("b", "", 2000, 20.0)]
    );
}

/// Every entry of one run of a metric has the same time, so a series the newest
/// run doesn't have is gone, however recently it was read.
#[test]
fn a_series_left_out_of_a_newer_run_is_gone() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("disk.usage", &["/"], 1000, number("10")),
            entry("disk.usage", &["/mnt"], 1000, number("20")),
        ],
    );
    say(&mut store, "b", vec![entry("disk.usage", &["/mnt"], 1000, number("30"))]);
    say(&mut store, "a", vec![entry("disk.usage", &["/"], 2000, number("11"))]);
    let metric = numbers("disk.usage", &["mount"]);

    // The other host's is its own newest run.
    assert_eq!(
        values(&newest(&store, &metric)),
        [("a", "/", 2000, 11.0), ("b", "/mnt", 1000, 30.0)]
    );
    // It's still there to chart.
    assert_eq!(names(&chart(&store, "a", &metric)), ["/", "/mnt"]);

    // Back again, it's current again.
    say(
        &mut store,
        "a",
        vec![
            entry("disk.usage", &["/"], 3000, number("12")),
            entry("disk.usage", &["/mnt"], 3000, number("21")),
        ],
    );
    assert_eq!(
        values(&newest(&store, &metric)),
        [
            ("a", "/", 3000, 12.0),
            ("a", "/mnt", 3000, 21.0),
            ("b", "/mnt", 1000, 30.0)
        ]
    );
}

/// A metric read an item at a time has a run for each item, the first of its
/// series' values, so reading one item says nothing of the others.
#[test]
fn a_metric_read_an_item_at_a_time_keeps_its_other_items() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("shop.waiting", &["main", "north"], 1000, number("4")),
            entry("shop.waiting", &["main", "south"], 1000, number("6")),
        ],
    );
    say(
        &mut store,
        "a",
        vec![
            entry("shop.waiting", &["replica", "north"], 5000, number("1")),
            entry("shop.waiting", &["replica", "south"], 5000, number("2")),
        ],
    );
    // The newest run for `main` no longer has a south.
    say(
        &mut store,
        "a",
        vec![entry("shop.waiting", &["main", "north"], 9000, number("5"))],
    );
    let metric = per_item(numbers("shop.waiting", &["instance", "region"]));

    assert_eq!(
        values(&newest(&store, &metric)),
        [
            ("a", "main, north", 9000, 5.0),
            ("a", "replica, north", 5000, 1.0),
            ("a", "replica, south", 5000, 2.0),
        ]
    );

    // Read as a whole, only the newest run of them all would be current.
    let whole = numbers("shop.waiting", &["instance", "region"]);
    assert_eq!(
        values(&newest(&store, &whole)),
        [("a", "main, north", 9000, 5.0)]
    );
}

#[test]
fn each_check_is_current_from_its_own_last_run() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("check.up", &["web"], 1000, flag(true))]);
    say(&mut store, "a", vec![entry("check.up", &["db"], 60_000, flag(false))]);
    let metric = per_item(flags("check.up", &["check"]));

    assert_eq!(
        values(&newest(&store, &metric)),
        [("a", "db", 60_000, 0.0), ("a", "web", 1000, 1.0)]
    );
}

/// A run with nothing to say for a metric is the newest run, so what an older one
/// read is gone, and it has no value of its own.
#[test]
fn a_run_with_nothing_to_say_has_no_value_and_ends_what_came_before() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("shop.waiting", &["main", "north"], 1000, number("4")),
            entry("shop.waiting", &["replica", "north"], 1000, number("7")),
        ],
    );
    say(
        &mut store,
        "a",
        vec![entry("shop.waiting", &["main"], 2000, Reading::Nothing)],
    );
    let metric = per_item(numbers("shop.waiting", &["instance", "region"]));

    assert_eq!(
        values(&newest(&store, &metric)),
        [("a", "replica, north", 1000, 7.0)]
    );
    // The series itself was read at the newest time, and has nothing.
    say(
        &mut store,
        "a",
        vec![entry("shop.waiting", &["replica", "north"], 3000, Reading::Nothing)],
    );
    assert!(newest(&store, &metric).is_empty());
    // Nothing isn't a reading, so there's none to chart either.
    assert_eq!(names(&chart(&store, "a", &metric)), ["main, north", "replica, north"]);
    assert_eq!(averages(&chart(&store, "a", &metric).series[0]), [4.0]);
}

#[test]
fn newest_turns_totals_into_rates_for_each_host() {
    let mut store = in_memory();
    let read = |time_ms, bytes| vec![entry("network.received_bytes", &["en0"], time_ms, number(bytes))];
    say(&mut store, "a", read(10_000, "1000"));
    say(&mut store, "a", read(20_000, "6000"));
    // Read between the other host's, which mustn't affect its rate.
    say(&mut store, "b", read(15_000, "100"));
    say(&mut store, "b", read(16_000, "200"));
    let metric = total("network.received_bytes", &["interface"]);

    assert_eq!(
        values(&newest(&store, &metric)),
        [("a", "en0", 20_000, 500.0), ("b", "en0", 16_000, 100.0)]
    );
}

#[test]
fn newest_needs_two_readings_for_a_rate() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![entry("network.received_bytes", &["en0"], 10_000, number("1000"))],
    );
    let metric = total("network.received_bytes", &["interface"]);

    assert!(newest(&store, &metric).is_empty());
    assert_eq!(chart(&store, "a", &metric), SeriesResult::default());
}

#[test]
fn hosts_with_names_agents_choose_come_back_unharmed() {
    let mut store = in_memory();
    let host = "it's \"quoted\" \\ and; DROP TABLE hosts";
    say(&mut store, host, vec![entry("cpu.usage", &[], 1000, number("10.0"))]);

    assert_eq!(values(&newest(&store, &cpu())), [(host, "", 1000, 10.0)]);
    assert_eq!(averages(&chart(&store, host, &cpu()).series[0]), [10.0]);
    let sum = calculate(&store, &cpu(), Calculation::Sum, &[(host, "All")], false);
    assert_eq!(averages(&sum.series[0]), [10.0]);
}

#[test]
fn trends_fit_a_line_through_each_series() {
    let mut store = in_memory();
    // One disk filling by 2 a second, and one that isn't changing.
    for index in 0..5_i64 {
        let time_ms = 10_000 * index;
        let filling = (100 + 20 * index).to_string();
        say(
            &mut store,
            "a",
            vec![
                entry("disk.used", &["/"], time_ms, number(&filling)),
                entry("disk.used", &["/data"], time_ms, number("50")),
            ],
        );
    }
    say(&mut store, "b", vec![entry("disk.used", &["/"], 0, number("7"))]);
    say(&mut store, "b", vec![entry("disk.used", &["/"], 40_000, number("3"))]);
    let metric = numbers("disk.used", &["mount"]);

    let trends = trends(&store, &metric, 0, HOUR_MS);

    let found: Vec<_> = trends
        .iter()
        .map(|trend| {
            (
                trend.host_id.as_str(),
                trend.series.as_str(),
                trend.time.timestamp_millis(),
                trend.value,
                trend.first_time.timestamp_millis(),
                trend.samples,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("a", "/", 40_000, 180.0, 0, 5),
            ("a", "/data", 40_000, 50.0, 0, 5),
            ("b", "/", 40_000, 3.0, 0, 2),
        ]
    );
    assert!((trends[0].slope_per_sec - 2.0).abs() < 1e-9, "{trends:?}");
    assert!(trends[1].slope_per_sec.abs() < 1e-9, "{trends:?}");
    assert!((trends[2].slope_per_sec + 0.1).abs() < 1e-9, "{trends:?}");
}

#[test]
fn trends_need_two_readings_at_different_times_inside_the_window() {
    let mut store = in_memory();
    for (time_ms, used) in [(1000, "10"), (50_000, "20"), (90_000, "30")] {
        say(&mut store, "a", vec![entry("disk.used", &["/"], time_ms, number(used))]);
    }
    let metric = numbers("disk.used", &["mount"]);

    assert!(trends(&store, &metric, 40_000, 60_000).is_empty());
    assert_eq!(trends(&store, &metric, 40_000, 90_000).len(), 1);
    assert_eq!(trends(&store, &metric, 40_000, 90_000)[0].samples, 2);

    // A total's trend is its rate's, and the first reading has no rate.
    let mut store = in_memory();
    for (time_ms, sent) in [(0, "0"), (10_000, "100"), (20_000, "300"), (30_000, "600")] {
        say(&mut store, "a", vec![entry("network.sent_bytes", &["en0"], time_ms, number(sent))]);
    }
    let metric = total("network.sent_bytes", &["interface"]);
    let trends = trends(&store, &metric, 0, HOUR_MS);
    assert_eq!((trends[0].samples, trends[0].value), (3, 30.0));
    assert!((trends[0].slope_per_sec - 1.0).abs() < 1e-9, "{trends:?}");
}

#[test]
fn hosts_are_combined_into_one_line() {
    let store = three_hosts();
    let everyone = [("a", "All"), ("b", "All"), ("c", "All")];
    let line = |calculation| {
        let result = calculate(&store, &cpu(), calculation, &everyone, false);
        assert_eq!(names(&result), ["All"]);
        averages(&result.series[0])
    };

    assert_eq!(line(Calculation::Avg), [40.0]);
    assert_eq!(line(Calculation::Sum), [120.0]);
    assert_eq!(line(Calculation::Min), [10.0]);
    assert_eq!(line(Calculation::Max), [80.0]);
    assert_eq!(line(Calculation::Count), [3.0]);
}

#[test]
fn hosts_can_be_grouped_into_a_line_each_and_only_those_asked_for_count() {
    let store = three_hosts();
    let grouped = [("a", "Linux"), ("b", "Linux"), ("c", "macOS")];

    let result = calculate(&store, &cpu(), Calculation::Avg, &grouped, false);

    assert_eq!(names(&result), ["Linux", "macOS"]);
    assert_eq!(averages(&result.series[0]), [20.0]);
    assert_eq!(averages(&result.series[1]), [80.0]);

    let some = [("a", "All"), ("c", "All")];
    let result = calculate(&store, &cpu(), Calculation::Avg, &some, false);
    assert_eq!(averages(&result.series[0]), [45.0]);

    // A host nothing has been heard from is left out.
    let with_stranger = [("a", "All"), ("nobody", "All")];
    let result = calculate(&store, &cpu(), Calculation::Count, &with_stranger, false);
    assert_eq!(averages(&result.series[0]), [1.0]);
    let strangers = [("nobody", "All")];
    let result = calculate(&store, &cpu(), Calculation::Count, &strangers, false);
    assert_eq!(result, SeriesResult::default());
}

#[test]
fn a_metrics_own_series_can_each_have_a_line() {
    let mut store = in_memory();
    for (host, root, data) in [("a", "10", "40"), ("b", "30", "60")] {
        say(
            &mut store,
            host,
            vec![
                entry("disk.usage", &["/"], 1000, number(root)),
                entry("disk.usage", &["/data"], 1000, number(data)),
            ],
        );
    }
    let metric = numbers("disk.usage", &["mount"]);
    let everyone = [("a", "All"), ("b", "All")];

    let result = calculate(&store, &metric, Calculation::Avg, &everyone, true);
    assert_eq!(names(&result), ["/", "/data"]);
    assert_eq!(averages(&result.series[0]), [20.0]);
    assert_eq!(averages(&result.series[1]), [50.0]);

    // Without a line each, they're all the same thing, and combined.
    let result = calculate(&store, &metric, Calculation::Max, &everyone, false);
    assert_eq!(averages(&result.series[0]), [60.0]);
}

#[test]
fn hosts_reporting_at_different_moments_still_add_up() {
    let mut store = in_memory();
    // Within the same minute, a few seconds apart, and one of them twice.
    say(&mut store, "a", vec![entry("cpu.usage", &[], 61_000, number("10.0"))]);
    say(&mut store, "a", vec![entry("cpu.usage", &[], 76_000, number("30.0"))]);
    say(&mut store, "b", vec![entry("cpu.usage", &[], 67_000, number("5.0"))]);
    // The same entry sent again changes nothing.
    say(&mut store, "b", vec![entry("cpu.usage", &[], 67_000, number("5.0"))]);
    let everyone = [("a", "All"), ("b", "All")];

    let result = calculate(&store, &cpu(), Calculation::Sum, &everyone, false);

    assert_eq!(result.series[0].points.len(), 1);
    assert_eq!(result.series[0].points[0].time, ms(60_000));
    assert_eq!(averages(&result.series[0]), [25.0]);
}

/// The last moment of a range is still filling up, so it's left out rather than
/// shown with only the hosts heard from so far.
#[test]
fn a_moment_still_filling_up_is_left_out() {
    let mut store = in_memory();
    for host in ["a", "b"] {
        say(&mut store, host, vec![entry("cpu.usage", &[], 1000, number("10.0"))]);
    }
    say(&mut store, "a", vec![entry("cpu.usage", &[], 61_000, number("10.0"))]);
    let query = CalculationQuery {
        metric: std::sync::Arc::new(cpu()),
        range: TimeRange {
            from: ms(0),
            to: ms(90_000),
            step: chrono::TimeDelta::minutes(1),
        },
        calculation: Calculation::Sum,
        members: ["a", "b"]
            .iter()
            .map(|host_id| Member {
                host_id: host_id.to_string(),
                group: "All".to_string(),
            })
            .collect(),
        by_series: false,
        max_lines: 8,
    };

    let result = store.reader().unwrap().calculate(&query).unwrap();

    assert_eq!(result.series[0].points.len(), 1);
    assert_eq!(averages(&result.series[0]), [20.0]);
}

#[test]
fn the_highest_lines_are_kept_when_there_are_too_many() {
    let mut store = in_memory();
    let disks = (0..12)
        .map(|index| {
            let mount = format!("/{index:02}");
            entry("disk.usage", &[&mount], 1000, number(&index.to_string()))
        })
        .collect();
    say(&mut store, "a", disks);
    let metric = numbers("disk.usage", &["mount"]);

    let result = calculate(&store, &metric, Calculation::Avg, &[("a", "All")], true);

    assert_eq!(result.series.len(), 8);
    assert_eq!(names(&result)[0], "/04");
    assert_eq!(result.hidden, 4);
}

#[test]
fn rates_are_worked_out_for_each_host_before_being_combined() {
    let mut store = in_memory();
    let read = |time_ms, bytes: &str| {
        vec![entry("network.received_bytes", &["en0"], time_ms, number(bytes))]
    };
    say(&mut store, "a", read(60_000, "1000000"));
    say(&mut store, "a", read(70_000, "1001000"));
    say(&mut store, "b", read(62_000, "50"));
    say(&mut store, "b", read(72_000, "3050"));
    let metric = total("network.received_bytes", &["interface"]);
    let everyone = [("a", "All"), ("b", "All")];

    let result = calculate(&store, &metric, Calculation::Sum, &everyone, false);

    assert_eq!(averages(&result.series[0]), [400.0]);
}

/// How many hosts a yes or no holds for is its sum, a host counting for a moment
/// as it does on a chart: 1, 0, or halfway for both.
#[test]
fn a_yes_or_no_is_combined_across_hosts_without_averaging_its_readings() {
    let mut store = in_memory();
    for (host, answers) in [("a", [true, true, true]), ("b", [true, true, false]), ("c", [false; 3])] {
        for (index, up) in answers.into_iter().enumerate() {
            let time_ms = 61_000 + 1000 * index as i64;
            say(&mut store, host, vec![entry("host.up", &[], time_ms, flag(up))]);
        }
    }
    let metric = flags("host.up", &[]);
    let everyone = [("a", "All"), ("b", "All"), ("c", "All")];

    let sum = calculate(&store, &metric, Calculation::Sum, &everyone, false);
    assert_eq!(averages(&sum.series[0]), [1.5]);
    let lowest = calculate(&store, &metric, Calculation::Min, &everyone, false);
    assert_eq!(averages(&lowest.series[0]), [0.0]);
}

#[test]
fn reads_see_writes_and_work_while_writes_continue() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], 0, number("1.5"))]);
    let reader = store.reader().unwrap();
    let metric = cpu();

    let reads = std::thread::spawn(move || {
        for _ in 0..50 {
            reader.newest(&metric, ms(0), ms(HOUR_MS)).unwrap();
        }
        reader
    });
    for time_ms in 1..50 {
        say(&mut store, "a", vec![entry("cpu.usage", &[], time_ms, number("1.5"))]);
    }
    let reader = reads.join().unwrap();

    let newest = reader.newest(&cpu(), ms(0), ms(HOUR_MS)).unwrap();
    assert_eq!(newest[0].time, ms(49));
}

// ---- Entries, or else collectors' output, which goes when collectors' output does

/// A built-in metric as it is once its description says how it's stored.
fn cpu_either_way() -> Metric {
    let mut metric = (*crate::metrics::find("cpu.usage").unwrap()).clone();
    metric.stored = cpu().stored;
    metric
}

fn collected(store: &mut TestStore, host: &str, time_ms: i64, usage: f64) {
    let sample = Sample {
        time: ms(time_ms),
        metrics: BTreeMap::from([("cpu".to_string(), json!({ "usage_percent": usage }))]),
    };
    let new = NewSample::collected(host.to_string(), "host".to_string(), sample);
    store.write(&[new]).unwrap();
}

#[test]
fn a_metric_nothing_has_said_as_entries_is_read_from_collectors_output() {
    let mut store = in_memory();
    collected(&mut store, "a", 1000, 10.0);
    collected(&mut store, "a", 2000, 30.0);
    let metric = cpu_either_way();

    let result = chart(&store, "a", &metric);
    assert_eq!(names(&result), [""]);
    assert_eq!(averages(&result.series[0]), [20.0]);
    assert_eq!(
        values(&newest_until(&store, &metric, 60_000)),
        [("a", "", 2000, 30.0)]
    );
    assert_eq!(trends(&store, &metric, 0, HOUR_MS)[0].samples, 2);
    let sum = calculate(&store, &metric, Calculation::Sum, &[("a", "All")], false);
    assert_eq!(averages(&sum.series[0]), [20.0]);
}

#[test]
fn a_host_that_says_entries_is_charted_from_them_beside_one_that_does_not() {
    let mut store = in_memory();
    collected(&mut store, "old", 1000, 10.0);
    say(&mut store, "new", vec![entry("cpu.usage", &[], 1000, number("70.0"))]);
    let metric = cpu_either_way();

    let old = chart(&store, "old", &metric);
    assert_eq!((names(&old), averages(&old.series[0])), (vec![""], vec![10.0]));
    let new = chart(&store, "new", &metric);
    assert_eq!((names(&new), averages(&new.series[0])), (vec![""], vec![70.0]));

    // Across hosts, a metric that's said as entries at all is read from them alone.
    assert_eq!(
        values(&newest_until(&store, &metric, 60_000)),
        [("new", "", 1000, 70.0)]
    );
}

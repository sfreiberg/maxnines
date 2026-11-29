// How every metrics store has to keep entries over time, the same way: rolled up an
// hour at a time, so long ranges are quick and outlast the readings. Each store's
// tests include this after `entry_read_contract_tests.rs`, whose functions it uses,
// with a `with_retention` of their own that makes an empty store keeping things
// that long.

use chrono::TimeDelta;

use crate::catalog::{Catalog, SharedCatalog};
use crate::times::Timestamp;

const FIFTEEN_SECONDS: TimeDelta = TimeDelta::seconds(15);
const MINUTE: TimeDelta = TimeDelta::minutes(1);
const HOUR: TimeDelta = TimeDelta::hours(1);

/// The start of an hour this many hours before the current one, so charts read it
/// as they would any recent data.
fn hours_ago(hours: i32) -> Timestamp {
    crate::times::hour_of(crate::times::now()) - HOUR * hours
}

/// Does all the upkeep there is to do as of `now`.
fn settle(store: &mut TestStore, now: Timestamp) {
    while store.tidy(now).unwrap() {}
}

fn retention(full_days: i64, five_minute_days: i64, hour_days: Option<i64>) -> Retention {
    Retention {
        full: TimeDelta::days(full_days),
        five_minute: TimeDelta::days(five_minute_days),
        hour: hour_days.map(TimeDelta::days),
    }
}

/// Gives a store a catalog that describes these metrics, as a server's does once
/// descriptions are what it's made from.
fn describe(store: &mut TestStore, metrics: &[&Metric]) {
    let shared = SharedCatalog::default();
    shared.set(Catalog::with_metrics(metrics.iter().map(|metric| (*metric).clone())));
    store.use_catalog(shared);
}

fn entry_at(metric: &str, series: &[&str], time: Timestamp, reading: Reading) -> Entry {
    entry(metric, series, time.timestamp_millis(), reading)
}

/// A chart of one host, at a step chosen rather than worked out from the range.
fn chart_of(
    store: &TestStore,
    host_id: &str,
    metric: &Metric,
    (from, to): (Timestamp, Timestamp),
    step: TimeDelta,
) -> SeriesResult {
    chart_between(store, host_id, metric, TimeRange { from, to, step }, 8, None)
}

/// CPU every 15 seconds for `minutes`, at `percent` except where `spikes` say.
fn cpu_from(
    store: &mut TestStore,
    host: &str,
    start: Timestamp,
    minutes: i32,
    percent: &str,
    spikes: &[(Timestamp, &str)],
) {
    let entries = (0..minutes * 4).map(|index| {
        let time = start + FIFTEEN_SECONDS * index;
        let value = spikes
            .iter()
            .find(|(at, _)| *at == time)
            .map_or(percent, |(_, spike)| *spike);
        entry_at("cpu.usage", &[], time, number(value))
    });
    say(store, host, entries.collect());
}

fn high_avg_low(point: &Point) -> (f64, f64, f64) {
    (point.max, point.avg, point.min)
}

#[test]
fn a_spike_outlasts_its_readings_in_the_rollups() {
    let mut store = with_retention(retention(2, 4, None));
    let start = hours_ago(72);
    let spike = start + MINUTE * 30;
    cpu_from(&mut store, "a", start, 120, "10.0", &[(spike, "100.0")]);

    settle(&mut store, crate::times::now());

    // The readings themselves are gone, as they're older than two days.
    assert!(held(&store).numbers.is_empty());
    let hours = chart_of(&store, "a", &cpu(), (start, start + HOUR * 2), HOUR);
    let points = &hours.series[0].points;
    assert_eq!(points.len(), 2);
    let (high, avg, low) = high_avg_low(&points[0]);
    assert_eq!((high, low), (100.0, 10.0));
    assert!((avg - (239.0 * 10.0 + 100.0) / 240.0).abs() < 1e-9, "{avg}");
    assert_eq!(high_avg_low(&points[1]), (10.0, 10.0, 10.0));

    // Every 5 minutes is still kept, so a close look finds when it happened.
    let spans = chart_of(&store, "a", &cpu(), (start, start + HOUR), FIFTEEN_SECONDS);
    let points = &spans.series[0].points;
    assert_eq!(points.len(), 12);
    let peak = points.iter().find(|point| point.max == 100.0).unwrap();
    assert_eq!(peak.time, spike);
    assert_eq!(peak.avg, (19.0 * 10.0 + 100.0) / 20.0);

    // The latest reading is still the latest, long after it was read.
    let newest = newest(&store, &cpu());
    assert_eq!(newest[0].time, start + HOUR * 2 - FIFTEEN_SECONDS);
    assert_eq!(newest[0].value, 10.0);
}

/// A running total is rolled up as its rate, which is what a chart of it shows, so
/// a burst is still there once the totals themselves are gone.
#[test]
fn a_burst_keeps_its_peak_rate_once_rolled_up() {
    let mut store = with_retention(retention(2, 4, None));
    let metric = total("network.received_bytes", &["interface"]);
    describe(&mut store, &[&metric]);
    let start = hours_ago(72);
    let mut received: u64 = 123_456;
    let entries = (0..480).map(|index| {
        // 100 bytes a second, and ten seconds' worth at 10 kB a second once.
        received += if index == 100 { 150_000 } else { 1_500 };
        let time = start + FIFTEEN_SECONDS * index;
        entry_at("network.received_bytes", &["en0"], time, number(&received.to_string()))
    });
    say(&mut store, "a", entries.collect());

    settle(&mut store, crate::times::now());

    assert!(held(&store).numbers.is_empty());
    let hours = chart_of(&store, "a", &metric, (start, start + HOUR * 2), HOUR);
    let points = &hours.series[0].points;
    assert_eq!(names(&hours), ["en0"]);
    let (high, _, low) = high_avg_low(&points[0]);
    assert_eq!((high, low), (10_000.0, 100.0));
    // The first reading of the second hour has the last of the first before it.
    assert_eq!(high_avg_low(&points[1]), (100.0, 100.0, 100.0));
    let spans = chart_of(&store, "a", &metric, (start + HOUR, start + HOUR * 2), MINUTE * 5);
    assert_eq!(spans.series[0].points.len(), 12);
}

/// Nothing has to describe a metric for it to be kept as long as any other.
#[test]
fn a_metric_nothing_describes_is_rolled_up_as_the_numbers_it_was_sent_as() {
    let mut store = with_retention(retention(2, 4, None));
    let start = hours_ago(72);
    let entries = (0..8).map(|index| {
        let time = start + MINUTE * 5 * index;
        entry_at("custom.queue", &["mail"], time, number(&(index * 10).to_string()))
    });
    say(&mut store, "a", entries.collect());

    settle(&mut store, crate::times::now());

    assert!(held(&store).numbers.is_empty());
    let metric = numbers("custom.queue", &["name"]);
    let hours = chart_of(&store, "a", &metric, (start, start + HOUR), HOUR);
    assert_eq!(names(&hours), ["mail"]);
    assert_eq!(high_avg_low(&hours.series[0].points[0]), (70.0, 35.0, 0.0));
}

/// A yes or no is never averaged, however long ago it was: an hour was always yes,
/// always no, or both.
#[test]
fn a_yes_or_no_rolled_up_is_still_always_yes_always_no_or_both() {
    let mut store = with_retention(retention(2, 4, None));
    let start = hours_ago(72);
    let entries = (0..36).map(|index| {
        let time = start + MINUTE * 5 * index;
        // Up for the first hour, down for the second, and down once in the third.
        let up = index < 12 || (index >= 24 && index != 30);
        entry_at("check.up", &["site"], time, flag(up))
    });
    say(&mut store, "a", entries.collect());
    let metric = flags("check.up", &["check"]);

    settle(&mut store, crate::times::now());

    assert!(held(&store).flags.is_empty());
    let hours = chart_of(&store, "a", &metric, (start, start + HOUR * 3), HOUR);
    assert_eq!(names(&hours), ["site"]);
    assert_eq!(
        low_avg_high(&hours.series[0]),
        [(1.0, 1.0, 1.0), (0.0, 0.0, 0.0), (0.0, 0.5, 1.0)]
    );

    // A close look finds the 5 minutes it was down for.
    let third = (start + HOUR * 2, start + HOUR * 3);
    let spans = chart_of(&store, "a", &metric, third, MINUTE * 5);
    let down: Vec<_> = spans.series[0]
        .points
        .iter()
        .filter(|point| point.min == 0.0)
        .map(|point| (point.time, point.avg, point.max))
        .collect();
    assert_eq!(down, [(start + HOUR * 2 + MINUTE * 30, 0.0, 0.0)]);
    // And a span of both, made of spans that were each one or the other.
    let halves = chart_of(&store, "a", &metric, third, MINUTE * 30);
    assert_eq!(low_avg_high(&halves.series[0]), [(1.0, 1.0, 1.0), (0.0, 0.5, 1.0)]);
}

#[test]
fn the_newest_hour_is_charted_before_it_is_rolled_up() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(2);
    for (hour, percent) in [(0, "10.0"), (1, "20.0"), (2, "30.0")] {
        cpu_from(&mut store, "a", start + HOUR * hour, 10, percent, &[]);
    }

    // The two finished hours are rolled up, and the current one can't be yet.
    settle(&mut store, start + HOUR * 2 + MINUTE * 30);

    let chart = chart_of(&store, "a", &cpu(), (start, start + HOUR * 3), HOUR);
    assert_eq!(averages(&chart.series[0]), [10.0, 20.0, 30.0]);
}

#[test]
fn a_reading_that_arrives_late_is_rolled_up_too() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(5);
    cpu_from(&mut store, "a", start, 60, "10.0", &[]);
    say(&mut store, "a", vec![entry_at("host.up", &[], start, flag(true))]);
    settle(&mut store, crate::times::now());
    let range = (start, start + HOUR);
    let up = flags("host.up", &[]);
    assert_eq!(chart_of(&store, "a", &cpu(), range, HOUR).series[0].points[0].max, 10.0);
    assert_eq!(low_avg_high(&chart_of(&store, "a", &up, range, HOUR).series[0]), [(1.0, 1.0, 1.0)]);

    // As from an agent that was cut off and sends what it kept once it's back.
    let late = start + MINUTE * 20 + TimeDelta::seconds(5);
    say(
        &mut store,
        "a",
        vec![
            entry_at("cpu.usage", &[], late, number("90.0")),
            entry_at("host.up", &[], late, flag(false)),
        ],
    );
    settle(&mut store, crate::times::now());

    let point = chart_of(&store, "a", &cpu(), range, HOUR).series[0].points[0];
    assert_eq!(point.max, 90.0);
    assert!((point.avg - (240.0 * 10.0 + 90.0) / 241.0).abs() < 1e-9, "{point:?}");
    assert_eq!(low_avg_high(&chart_of(&store, "a", &up, range, HOUR).series[0]), [(0.0, 0.5, 1.0)]);
}

#[test]
fn rollups_go_once_they_are_older_than_they_are_kept() {
    let mut store = with_retention(retention(2, 3, Some(4)));
    let five_days_ago = hours_ago(120);
    let three_and_a_half_days_ago = hours_ago(84);
    cpu_from(&mut store, "a", five_days_ago, 60, "10.0", &[]);
    cpu_from(&mut store, "a", three_and_a_half_days_ago, 60, "20.0", &[]);
    let up = |time| entry_at("host.up", &[], time, flag(true));
    say(&mut store, "a", vec![up(five_days_ago), up(three_and_a_half_days_ago)]);

    settle(&mut store, crate::times::now());

    let gone = (five_days_ago, five_days_ago + HOUR);
    let up = flags("host.up", &[]);
    assert!(chart_of(&store, "a", &cpu(), gone, HOUR).series.is_empty());
    assert!(chart_of(&store, "a", &up, gone, HOUR).series.is_empty());
    // Its 5 minute spans are past three days, but its hour is still kept, so a
    // range that old is read from the hours whatever its step.
    let kept = (three_and_a_half_days_ago, three_and_a_half_days_ago + HOUR);
    let close_look = chart_of(&store, "a", &cpu(), kept, FIFTEEN_SECONDS);
    assert_eq!(averages(&close_look.series[0]), [20.0]);
    let close_look = chart_of(&store, "a", &up, kept, FIFTEEN_SECONDS);
    assert_eq!(low_avg_high(&close_look.series[0]), [(1.0, 1.0, 1.0)]);
}

#[test]
fn hosts_are_combined_from_their_rollups() {
    let mut store = with_retention(retention(2, 4, None));
    let start = hours_ago(72);
    cpu_from(&mut store, "a", start, 60, "10.0", &[]);
    cpu_from(&mut store, "b", start, 60, "30.0", &[]);
    settle(&mut store, crate::times::now());
    assert!(held(&store).numbers.is_empty());

    let query = CalculationQuery {
        metric: std::sync::Arc::new(cpu()),
        range: TimeRange {
            from: start,
            to: start + HOUR * 2,
            step: HOUR,
        },
        calculation: Calculation::Avg,
        members: ["a", "b"]
            .iter()
            .map(|host_id| Member {
                host_id: host_id.to_string(),
                group: "all".to_string(),
            })
            .collect(),
        by_series: false,
        max_lines: 8,
    };
    let result = store.reader().unwrap().calculate(&query).unwrap();
    assert_eq!(averages(&result.series[0]), [20.0]);
}

/// How far entries are rolled up is kept, so a restart neither rolls an hour up
/// twice nor forgets the hours waiting to be done again.
#[test]
fn rolling_up_carries_on_where_it_was_after_a_restart() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(5);
    cpu_from(&mut store, "a", start, 60, "10.0", &[]);
    settle(&mut store, crate::times::now());

    let mut store = restarted(store);
    let late = start + MINUTE * 20 + TimeDelta::seconds(5);
    say(&mut store, "a", vec![entry_at("cpu.usage", &[], late, number("90.0"))]);
    let mut store = restarted(store);
    cpu_from(&mut store, "a", start + HOUR, 60, "30.0", &[]);
    settle(&mut store, crate::times::now());

    let chart = chart_of(&store, "a", &cpu(), (start, start + HOUR * 2), HOUR);
    let points = &chart.series[0].points;
    assert_eq!(high_avg_low(&points[1]), (30.0, 30.0, 30.0));
    assert_eq!((points[0].max, points[0].min), (90.0, 10.0));
    assert!((points[0].avg - (240.0 * 10.0 + 90.0) / 241.0).abs() < 1e-9, "{points:?}");
}

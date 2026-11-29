// What every metrics store has to do about the entries it holds, the same way:
// count them, say when each host last sent any, forget a host, and keep a reading
// once however often it was sent. Each store's tests include this after the other
// entry tests, whose functions it uses, with a `rows_of` of their own that counts a
// host's rows in every entry table, by the table's name, along with any rows left
// that belong to no host at all.

use crate::metrics::LastSample;
use crate::store::CollectorStats;

fn last_samples(store: &TestStore, since_ms: i64, until_ms: i64) -> Vec<(String, i64)> {
    let reader = store.reader().unwrap();
    let mut last: Vec<LastSample> = reader.last_samples(ms(since_ms), ms(until_ms)).unwrap();
    last.sort_by(|a, b| a.host_id.cmp(&b.host_id));
    last.into_iter()
        .map(|last| (last.host_id, last.time.timestamp_millis()))
        .collect()
}

/// Something in every entry table for a host: numbers, a running total, a yes or
/// no and text, over two finished hours and the current one, and a run with
/// nothing to say.
fn everything(store: &mut TestStore, host: &str, start: Timestamp) {
    let this_hour = hours_ago(0);
    let mut entries = Vec::new();
    for time in [start, start + MINUTE, start + HOUR, this_hour] {
        let minutes = (time - start).num_minutes().to_string();
        entries.extend([
            entry_at("cpu.usage", &[], time, number("10.5")),
            entry_at("network.received_bytes", &["en0"], time, number(&minutes)),
            entry_at("check.up", &["site"], time, flag(true)),
            entry_at("service.state", &["nginx"], time, text(&format!("up {minutes}"))),
        ]);
    }
    entries.push(entry_at("postgres.lag", &["main"], this_hour, Reading::Nothing));
    say(store, host, entries);
}

#[test]
fn deleting_a_host_leaves_nothing_of_it_in_any_entry_table() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(5);
    for host in ["gone", "kept"] {
        everything(&mut store, host, start);
    }
    settle(&mut store, crate::times::now());
    // A table with nothing of the host in it would say nothing about deleting it.
    let before = rows_of(&store, "gone");
    assert!(before.iter().all(|(_, rows)| *rows > 0), "{before:?}");
    let kept = rows_of(&store, "kept");
    let range = (start, start + HOUR * 2);
    let kept_chart = chart_of(&store, "kept", &cpu(), range, HOUR);
    assert_eq!(kept_chart.series[0].points.len(), 2);

    store.delete_host("gone").unwrap();

    let after = rows_of(&store, "gone");
    assert!(after.iter().all(|(_, rows)| *rows == 0), "{after:?}");
    assert_eq!(rows_of(&store, "kept"), kept);
    assert_eq!(chart_of(&store, "kept", &cpu(), range, HOUR), kept_chart);
    assert!(chart_of(&store, "gone", &cpu(), range, HOUR).series.is_empty());
    let hosts: Vec<String> = newest(&store, &cpu()).into_iter().map(|r| r.host_id).collect();
    assert_eq!(hosts, ["kept"]);
    assert!(current(&store, "gone", &[&cpu()]).is_empty());
    assert!(stored_metrics(&store, "gone").is_empty());
    let tomorrow = crate::times::now().timestamp_millis() + DAY_MS;
    assert_eq!(
        last_samples(&store, 0, tomorrow),
        [("kept".to_string(), hours_ago(0).timestamp_millis())]
    );

    // If it sends again it starts afresh: a reading older than any it had is its
    // latest, with none before it, and text it had already said is news.
    say(
        &mut store,
        "gone",
        vec![
            entry_at("network.received_bytes", &["en0"], start, number("5")),
            entry_at("service.state", &["nginx"], start, text("up 0")),
        ],
    );
    let held = held(&store);
    let again: Vec<_> = held.latest.iter().filter(|latest| latest.host == "gone").collect();
    let start_ms = start.timestamp_millis();
    assert_eq!(
        again,
        [
            &latest_of(
                "gone",
                "network.received_bytes",
                &["en0"],
                start_ms,
                HeldValue::Number(5.0),
                None
            ),
            &latest_of(
                "gone",
                "service.state",
                &["nginx"],
                start_ms,
                HeldValue::Text("up 0".to_string()),
                None
            ),
        ]
    );
    let texts = held.texts.iter().filter(|text| text.0 == "gone").count();
    assert_eq!(texts, 1);
}

/// The writer only remembers each series' two newest readings once it's started
/// again, so an older one sent again is stored again, and dropped in tidying up.
#[test]
fn an_entry_sent_again_after_a_restart_is_kept_once() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(3);
    let readings = |count: i32| -> Vec<Entry> {
        (0..count)
            .flat_map(|index| {
                let time = start + MINUTE * index;
                let usage = ((index + 1) * 10).to_string();
                [
                    entry_at("cpu.usage", &[], time, number(&usage)),
                    entry_at("host.up", &[], time, flag(index != 1)),
                ]
            })
            .collect()
    };
    say(&mut store, "a", readings(5));
    settle(&mut store, crate::times::now());

    let mut store = restarted(store);
    // The first three again, as from an agent that never heard they were stored.
    say(&mut store, "a", readings(3));
    let mut store = restarted(store);
    say(&mut store, "a", readings(2));
    settle(&mut store, crate::times::now());

    let held = held(&store);
    assert_eq!((held.numbers.len(), held.flags.len()), (5, 5));
    // Each counts once, in the readings and once they're rolled up.
    for step in [MINUTE * 30, HOUR] {
        let chart = chart_of(&store, "a", &cpu(), (start, start + HOUR), step);
        assert_eq!(high_avg_low(&chart.series[0].points[0]), (50.0, 30.0, 10.0));
    }
    let trend = &trends(
        &store,
        &cpu(),
        start.timestamp_millis(),
        (start + HOUR).timestamp_millis(),
    )[0];
    assert_eq!(trend.samples, 5);
}

/// A total that started again is no change however it's read: from the readings,
/// or from what they were rolled up to once they're gone.
#[test]
fn a_total_that_started_again_is_no_change_once_rolled_up() {
    let mut store = with_retention(retention(2, 4, None));
    let metric = total("network.received_bytes", &["interface"]);
    describe(&mut store, &[&metric]);
    let start = hours_ago(72);
    let entries = (0..40).map(|index| {
        // 100 bytes a second, starting again from nothing halfway.
        let since_it_started = if index < 20 { index } else { index - 20 };
        let received = (since_it_started * 1500).to_string();
        let time = start + FIFTEEN_SECONDS * index;
        entry_at("network.received_bytes", &["en0"], time, number(&received))
    });
    say(&mut store, "a", entries.collect());

    settle(&mut store, crate::times::now());

    assert!(held(&store).numbers.is_empty());
    let hours = chart_of(&store, "a", &metric, (start, start + HOUR), HOUR);
    let point = &hours.series[0].points[0];
    assert_eq!((point.max, point.min), (100.0, 0.0));
    assert!((point.avg - 38.0 * 100.0 / 39.0).abs() < 1e-9, "{point:?}");
}

#[test]
fn charts_are_the_same_before_and_after_tidying_up() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    let start = hours_ago(2);
    let metric = total("network.received_bytes", &["interface"]);
    let up = flags("check.up", &["check"]);
    describe(&mut store, &[&metric]);
    everything(&mut store, "a", start);
    let charts = |store: &TestStore| {
        let range = (start, start + HOUR * 3);
        [
            chart_of(store, "a", &cpu(), range, MINUTE),
            chart_of(store, "a", &metric, range, MINUTE),
            chart_of(store, "a", &up, range, MINUTE),
        ]
    };
    let before = charts(&store);
    assert_eq!(before[0].series[0].points.len(), 4);
    assert_eq!(before[1].series[0].points.len(), 3);

    settle(&mut store, crate::times::now());

    assert_eq!(charts(&store), before);
}

#[test]
fn stats_work_on_a_store_with_no_entries() {
    let store = in_memory();
    let stats = store.reader().unwrap().stats(ms(0)).unwrap();
    assert!(stats.collectors.is_empty());
    assert_eq!(store.reader().unwrap().series_count().unwrap(), 0);
}

/// Entries are counted under what their metrics' names start with, which is what a
/// collector's output is counted under too, so both count together for now.
#[test]
fn stats_count_the_last_hour_of_entries_by_what_their_metrics_start_with() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("cpu.usage", &[], 1000, number("1.5")),
            entry("cpu.count", &[], 2000, number("8")),
            entry("disk.usage", &["/"], 2000, number("40")),
            entry("service.running", &["nginx"], 5000, flag(true)),
            entry("service.running", &["cron"], 7000, flag(false)),
            // Text isn't a row for every reading, so it isn't counted.
            entry("service.state", &["nginx"], 5000, text("active")),
        ],
    );
    say(&mut store, "b", vec![entry("cpu.usage", &[], 9000, number("2.5"))]);
    collected(&mut store, "c", 6000, 10.0);

    let stats = store.reader().unwrap().stats(ms(4000)).unwrap();

    // The disk and the earlier CPU readings are from before the hour.
    let counted = |name: &str, rows, oldest_ms, newest_ms| CollectorStats {
        name: name.to_string(),
        rows: None,
        rows_last_hour: rows,
        oldest_sample_at: ms(oldest_ms),
        newest_sample_at: ms(newest_ms),
    };
    assert_eq!(
        stats.collectors,
        [counted("cpu", 2, 6000, 9000), counted("service", 2, 5000, 7000)]
    );
}

#[test]
fn series_of_entries_are_counted_once_however_often_they_report() {
    let mut store = in_memory();
    for time_ms in [1000, 2000, 3000] {
        say(
            &mut store,
            "a",
            vec![
                entry("cpu.usage", &[], time_ms, number("1.5")),
                entry("disk.usage", &["/"], time_ms, number("40")),
                entry("disk.usage", &["/data"], time_ms, number("50")),
            ],
        );
    }
    say(&mut store, "b", vec![entry("cpu.usage", &[], 1000, number("2.5"))]);
    assert_eq!(store.reader().unwrap().series_count().unwrap(), 4);

    // A series of a collector's output is one more, while there are any.
    collected(&mut store, "c", 1000, 10.0);
    assert_eq!(store.reader().unwrap().series_count().unwrap(), 5);
}

/// When a host last sent anything is the newest time any entry of its was read
/// at, whichever metric it was for.
#[test]
fn last_samples_give_each_hosts_newest_entry() {
    let mut store = in_memory();
    let entries = vec![
        entry("cpu.usage", &[], 1000, number("1.5")),
        entry("disk.usage", &["/"], 3000, number("40")),
    ];
    store.write(&[said("a", 3000, entries)]).unwrap();
    // One that arrives late changes nothing.
    say(&mut store, "a", vec![entry("cpu.usage", &[], 2000, number("1.5"))]);
    say(&mut store, "b", vec![entry("service.running", &["nginx"], 4000, flag(true))]);
    // A run with nothing to say is still the host reporting.
    say(&mut store, "e", vec![entry("postgres.lag", &["main"], 7000, Reading::Nothing)]);
    collected(&mut store, "d", 6000, 10.0);

    assert_eq!(
        last_samples(&store, 0, HOUR_MS),
        [
            ("a".to_string(), 3000),
            ("b".to_string(), 4000),
            ("d".to_string(), 6000),
            ("e".to_string(), 7000),
        ]
    );
    // Only those heard from since.
    assert_eq!(
        last_samples(&store, 3500, HOUR_MS),
        [
            ("b".to_string(), 4000),
            ("d".to_string(), 6000),
            ("e".to_string(), 7000),
        ]
    );
}

/// The server's readings of an agent's clock are saved whether or not anything the
/// agent sends is, so they don't say the host reported.
#[test]
fn last_samples_leave_out_the_servers_readings_of_a_hosts_clock() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("1.5"))]);
    for host in ["a", "quiet"] {
        say(
            &mut store,
            host,
            vec![
                entry("clock.difference_secs", &[], 9000, number("0.5")),
                entry("clock.round_trip_secs", &[], 9000, number("0.25")),
            ],
        );
    }

    assert_eq!(last_samples(&store, 0, HOUR_MS), [("a".to_string(), 1000)]);
}

/// When a host last said anything as entries is known however long ago it was,
/// as what it said is current until something newer is. What's read from
/// collectors' output isn't among it, and nor is the server's reading of a clock.
#[test]
fn when_each_host_last_said_anything_as_entries_is_known_however_long_ago() {
    let mut store = in_memory();
    say(
        &mut store,
        "a",
        vec![
            entry("cpu.usage", &[], 1000, number("1")),
            entry("cpu.usage", &[], 5000, number("2")),
            entry("disk.usage", &["/"], 3000, number("60")),
        ],
    );
    say(&mut store, "b", vec![entry("clock.difference", &[], 9000, number("0.1"))]);
    collected(&mut store, "c", 6000, 10.0);
    let reports = |until_ms: i64| {
        let reader = store.reader().unwrap();
        let mut last: Vec<LastSample> = reader.last_reports(ms(until_ms)).unwrap();
        last.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        last.into_iter()
            .map(|last| (last.host_id, last.time.timestamp_millis()))
            .collect::<Vec<_>>()
    };

    let long_after = 400 * 24 * 3_600_000;
    assert_eq!(reports(long_after), [("a".to_string(), 5000)]);
    // A reading dated after now isn't when it last said anything.
    assert_eq!(reports(4000), [("a".to_string(), 3000)]);
    assert_eq!(reports(500), []);
}

/// A metric is read from entries once any host has said it as them, which is
/// what whoever reads its newest values goes by.
#[test]
fn a_store_says_whether_a_metric_is_read_from_entries() {
    let mut store = in_memory();
    collected(&mut store, "c", 6000, 10.0);
    let said = |store: &TestStore, metric: &Metric| {
        store.reader().unwrap().said_as_entries(metric).unwrap()
    };
    assert!(!said(&store, &cpu()));

    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("1"))]);
    assert!(said(&store, &cpu()));
    assert!(!said(&store, &numbers("memory.usage", &["kind"])));
    // One nothing says how to read from entries never is.
    let mut undescribed = cpu();
    undescribed.stored = None;
    assert!(!said(&store, &undescribed));
}

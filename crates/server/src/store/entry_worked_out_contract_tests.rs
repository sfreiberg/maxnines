// What every metrics store has to answer about metrics that are worked out when
// they're read, the same way: the readings they're worked out from, as stored.
// Each store's tests include this after `entry_upkeep_contract_tests.rs`, and it
// uses the functions of the files before it.

use crate::store::{PointsQuery, StoredPoint};

/// Readings of these metrics in the first hour of 1970, for `hosts` or for all.
fn points(store: &TestStore, metrics: &[&str], hosts: Option<&[&str]>) -> Vec<StoredPoint> {
    points_between(store, metrics, hosts, 0, HOUR_MS)
}

fn points_between(
    store: &TestStore,
    metrics: &[&str],
    hosts: Option<&[&str]>,
    from_ms: i64,
    to_ms: i64,
) -> Vec<StoredPoint> {
    let query = PointsQuery {
        metrics,
        hosts,
        from: ms(from_ms),
        to: ms(to_ms),
    };
    store.reader().unwrap().points(&query).unwrap()
}

fn point(host: &str, metric: &str, series: &str, time_ms: i64, value: f64) -> StoredPoint {
    StoredPoint {
        host_id: host.to_string(),
        metric: metric.to_string(),
        series: series.to_string(),
        time: ms(time_ms),
        value,
    }
}

/// A database's cache, as PostgreSQL counts it: running totals of the blocks found
/// in memory and the blocks read from disk, with how many are connected.
fn cache(time_ms: i64, database: &str, hits: &str, reads: &str, backends: &str) -> Vec<Entry> {
    vec![
        entry("pg.hits", &["main", database], time_ms, number(hits)),
        entry("pg.reads", &["main", database], time_ms, number(reads)),
        entry("pg.backends", &["main", database], time_ms, number(backends)),
    ]
}

#[test]
fn stored_readings_are_handed_over_as_they_were_said() {
    let mut store = in_memory();
    say(&mut store, "a", cache(1000, "shop", "100", "50", "3"));
    say(&mut store, "a", cache(2000, "shop", "190", "60", "4"));

    // A running total is the total, not how fast it's changing, and nothing has
    // to describe a metric for its readings to be read.
    assert_eq!(
        points(&store, &["pg.hits", "pg.backends"], None),
        [
            point("a", "pg.backends", "main, shop", 1000, 3.0),
            point("a", "pg.hits", "main, shop", 1000, 100.0),
            point("a", "pg.backends", "main, shop", 2000, 4.0),
            point("a", "pg.hits", "main, shop", 2000, 190.0),
        ]
    );
}

#[test]
fn stored_readings_are_in_order_of_host_series_and_time() {
    let mut store = in_memory();
    say(&mut store, "b", cache(1000, "shop", "1", "1", "1"));
    say(&mut store, "a", cache(2000, "shop", "2", "2", "2"));
    say(&mut store, "a", cache(2000, "blog, old", "3", "3", "3"));
    say(&mut store, "a", cache(1000, "shop", "4", "4", "4"));

    assert_eq!(
        points(&store, &["pg.reads"], None),
        [
            point("a", "pg.reads", "main, blog\\, old", 2000, 3.0),
            point("a", "pg.reads", "main, shop", 1000, 4.0),
            point("a", "pg.reads", "main, shop", 2000, 2.0),
            point("b", "pg.reads", "main, shop", 1000, 1.0),
        ]
    );
}

#[test]
fn stored_readings_are_only_those_of_the_hosts_and_the_time_asked_for() {
    let mut store = in_memory();
    for host in ["a", "b", "c"] {
        say(&mut store, host, cache(1000, "shop", "1", "1", "1"));
        say(&mut store, host, cache(2000, "shop", "2", "2", "2"));
        say(&mut store, host, cache(3000, "shop", "3", "3", "3"));
    }

    let hosts: &[&str] = &["a", "c", "nobody's"];
    assert_eq!(
        points_between(&store, &["pg.hits"], Some(hosts), 2000, 3000),
        [
            point("a", "pg.hits", "main, shop", 2000, 2.0),
            point("c", "pg.hits", "main, shop", 2000, 2.0),
        ]
    );
    // No hosts is none of them, which isn't every one.
    assert_eq!(points(&store, &["pg.hits"], Some(&[])), []);
    assert_eq!(points(&store, &["pg.hits"], None).len(), 9);
}

#[test]
fn a_yes_or_no_is_handed_over_as_one_or_nought_and_text_isnt() {
    let mut store = in_memory();
    let entries = vec![
        entry("pg.up", &["main"], 1000, flag(true)),
        entry("pg.version", &["main"], 1000, text("17.2")),
        entry("pg.backends", &["main"], 1000, number("3")),
        // A run with nothing to say has no reading.
        entry("pg.reads", &["main"], 1000, Reading::Nothing),
        entry("pg.up", &["main"], 2000, flag(false)),
    ];
    say(&mut store, "a", entries);

    let metrics = ["pg.up", "pg.version", "pg.backends", "pg.reads", "pg.unheard_of"];
    assert_eq!(
        points(&store, &metrics, None),
        [
            point("a", "pg.backends", "main", 1000, 3.0),
            point("a", "pg.up", "main", 1000, 1.0),
            point("a", "pg.up", "main", 2000, 0.0),
        ]
    );
    assert_eq!(points(&store, &[], None), []);
    assert_eq!(points(&store, &["pg.unheard_of"], None), []);
}

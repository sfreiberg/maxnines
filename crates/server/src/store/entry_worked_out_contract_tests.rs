// What every metrics store has to answer about metrics that are worked out when
// they're read, the same way: the readings they're worked out from, as stored, and
// through a `WorkedOutReader`, the metrics themselves. Each store's tests include
// this after `entry_upkeep_contract_tests.rs`, and it uses the functions of the
// files before it.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use crate::store::worked_out::{HostFacts, WorkedOutReader};
use crate::store::{MetricsReader, PointsQuery, RolledPoint, StoredPoint};
use crate::templates::values::read_values;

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
        lead: TimeDelta::zero(),
        step: None,
    };
    let stored = store.reader().unwrap().points(&query).unwrap();
    // Every reading was asked for, so nothing is read rolled up.
    assert_eq!((stored.read_from, stored.rolled.len()), (ms(from_ms), 0));
    stored.read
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

    // Readings from a while before are handed over too when that's asked for, to
    // work out what a running total changed by.
    let query = PointsQuery {
        metrics: &["pg.hits"],
        hosts: Some(&["a"]),
        from: ms(3000),
        to: ms(HOUR_MS),
        lead: TimeDelta::seconds(1),
        step: None,
    };
    let stored = store.reader().unwrap().points(&query).unwrap();
    assert_eq!(
        stored.read,
        [
            point("a", "pg.hits", "main, shop", 2000, 2.0),
            point("a", "pg.hits", "main, shop", 3000, 3.0),
        ]
    );
    assert_eq!(stored.read_from, ms(3000));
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

/// Hosts that all have the same facts.
struct SameFacts(Value);

impl HostFacts for SameFacts {
    fn current(&self, host_ids: &[&str]) -> anyhow::Result<HashMap<String, Value>> {
        let facts = host_ids.iter().map(|host| (host.to_string(), self.0.clone()));
        Ok(facts.collect())
    }
}

/// A reader of a store that works out what's worked out when it's read, for hosts
/// with these facts.
fn working_out(store: &TestStore, facts: Value) -> WorkedOutReader {
    WorkedOutReader::new(store.reader().unwrap(), Arc::new(SameFacts(facts)))
}

/// One of a template's `value` metrics, described as the template has it: worked
/// out when it's read, with a series for each set of `labels`.
fn worked_out(template: &str, name: &str, labels: &[&str]) -> Metric {
    let template = maxnines_protocol::templates::parse(template).unwrap();
    let described = read_values(&template).into_iter().find(|(metric, _)| metric == name);
    let mut metric = numbers(name, labels);
    metric.stored.as_mut().unwrap().worked_out = Some(described.unwrap().1);
    metric
}

/// The same metric, working out to a yes or no.
fn yes_or_no(mut metric: Metric) -> Metric {
    metric.stored.as_mut().unwrap().kind = Some(StoredKind::Flag);
    metric
}

const PG: &str = r#"
    template "pg" {
      name     = "PG"
      database = "postgres"
      query "cache" {
        sql     = "SELECT datname AS database, numbackends AS backends, blks_hit AS hits, blks_read AS reads FROM pg_stat_database"
        labels  = ["database"]
        metrics = {
          hits      = { total = true }
          reads     = { total = true }
          cache_hit = { value = "rate(hits) / (rate(hits) + rate(reads)) * 100", unit = "%" }
          busy      = { value = "backends > 3" }
          unknown   = { value = "backends + waiting" }
        }
      }
    }
"#;

/// How much of what a database read was already in memory.
fn cache_hit() -> Metric {
    worked_out(PG, "pg.cache_hit", &["instance", "database"])
}

/// A host's chart of the first hour of 1970, in buckets of 15 seconds.
fn chart_from(reader: &WorkedOutReader, host_id: &str, metric: &Metric) -> SeriesResult {
    let range = TimeRange::new(ms(0), ms(HOUR_MS)).unwrap();
    let query = SeriesQuery {
        host_id,
        metric,
        range,
        max_series: 8,
        only: None,
    };
    reader.series(&query).unwrap()
}

/// Each point of a chart's only series, as when its bucket starts in milliseconds
/// and its lowest, average and highest.
fn only_series(result: &SeriesResult) -> Vec<(i64, f64, f64, f64)> {
    assert_eq!(result.series.len(), 1, "{result:?}");
    let points = result.series[0].points.iter();
    points
        .map(|point| (point.time.timestamp_millis(), point.min, point.avg, point.max))
        .collect()
}

#[test]
fn a_value_is_worked_out_from_what_is_stored_when_it_is_charted() {
    let mut store = in_memory();
    say(&mut store, "a", cache(1000, "shop", "1000", "500", "3"));
    say(&mut store, "a", cache(16000, "shop", "1120", "530", "3"));
    say(&mut store, "a", cache(31000, "shop", "1120", "560", "4"));
    say(&mut store, "a", cache(32000, "shop", "1150", "570", "4"));
    let reader = working_out(&store, Value::Null);

    // Of the 150 blocks read between the first two readings, 120 were in memory,
    // then none of 30, then 30 of 40. The first reading has nothing before it.
    let chart = chart_from(&reader, "a", &cache_hit());
    assert_eq!(names(&chart), ["main, shop"]);
    assert_eq!(
        only_series(&chart),
        [(15000, 80.0, 80.0, 80.0), (30000, 0.0, 37.5, 75.0)]
    );
    assert_eq!(chart.hidden, 0);

    // Nothing is stored for it: the store holds what was read, and that's all.
    let stored: Vec<String> = held(&store).kinds.into_iter().map(|(name, _)| name).collect();
    assert_eq!(stored, ["pg.backends", "pg.hits", "pg.reads"]);
}

#[test]
fn a_value_is_worked_out_from_the_reading_before_the_chart_starts() {
    let mut store = in_memory();
    say(&mut store, "a", cache(1000, "shop", "1000", "500", "3"));
    say(&mut store, "a", cache(16000, "shop", "1120", "530", "3"));
    let reader = working_out(&store, Value::Null);

    let metric = cache_hit();
    let query = SeriesQuery {
        host_id: "a",
        metric: &metric,
        range: TimeRange {
            from: ms(15000),
            to: ms(HOUR_MS),
            step: TimeDelta::seconds(15),
        },
        max_series: 8,
        only: None,
    };
    let chart = reader.series(&query).unwrap();
    assert_eq!(only_series(&chart), [(15000, 80.0, 80.0, 80.0)]);
}

#[test]
fn a_value_whose_input_is_missing_is_not_worked_out() {
    let mut store = in_memory();
    // One host's reads are never said, and the other's have nothing to say once.
    let hits_only = |time_ms: i64, hits: &str| {
        vec![entry("pg.hits", &["main", "shop"], time_ms, number(hits))]
    };
    say(&mut store, "a", hits_only(1000, "1000"));
    say(&mut store, "a", hits_only(16000, "1120"));
    say(&mut store, "b", cache(1000, "shop", "1000", "500", "3"));
    let quiet = vec![
        entry("pg.hits", &["main", "shop"], 16000, number("1120")),
        entry("pg.reads", &["main", "shop"], 16000, Reading::Nothing),
    ];
    say(&mut store, "b", quiet);
    say(&mut store, "b", cache(31000, "shop", "1240", "530", "3"));
    say(&mut store, "b", cache(46000, "shop", "1360", "560", "3"));
    let reader = working_out(&store, Value::Null);

    assert_eq!(chart_from(&reader, "a", &cache_hit()), SeriesResult::default());
    // Reads weren't read at 16 seconds, so there's no knowing what they changed by
    // then, nor by the reading after.
    let chart = chart_from(&reader, "b", &cache_hit());
    assert_eq!(only_series(&chart), [(45000, 80.0, 80.0, 80.0)]);

    // Nor is one naming something the query never reads, though what else it
    // names is stored.
    let unknown = worked_out(PG, "pg.unknown", &["instance", "database"]);
    assert_eq!(chart_from(&reader, "b", &unknown), SeriesResult::default());
    // A host that has said nothing has no chart.
    assert_eq!(chart_from(&reader, "c", &cache_hit()), SeriesResult::default());
}

const MONGO: &str = r#"
    template "mongo" {
      name     = "Mongo"
      database = "mongodb"
      query "members" {
        command = "{ \"replSetGetStatus\": 1 }"
        rows    = "members"
        labels  = ["member"]
        columns = {
          member  = "name"
          _health = "health"
          _optime = "optimeDate"
          _leader = "$.members[state=1].optimeDate"
        }
        metrics = {
          healthy = { value = "_health == 1" }
          lag     = { value = "_leader - _optime", unit = "s" }
        }
      }
    }
"#;

/// What a member of a replica set said of itself, in columns that are only there
/// to work others out from.
fn member(time_ms: i64, name: &str, health: &str, optime: &str, leader: &str) -> Vec<Entry> {
    vec![
        entry("mongo._health", &["main", name], time_ms, number(health)),
        entry("mongo._optime", &["main", name], time_ms, number(optime)),
        entry("mongo._leader", &["main", name], time_ms, number(leader)),
    ]
}

#[test]
fn columns_only_there_to_work_others_out_are_stored_like_any_other() {
    let mut store = in_memory();
    say(&mut store, "a", member(1000, "db2", "1", "940", "1000"));
    say(&mut store, "a", member(16000, "db2", "0", "955", "1015"));
    say(&mut store, "a", member(17000, "db2", "1", "1016", "1016"));
    let reader = working_out(&store, Value::Null);

    // Nothing describes them, and the store is only asked for them by name.
    let stored: Vec<String> = reader
        .stored_metrics("a")
        .unwrap()
        .into_iter()
        .map(|metric| metric.name)
        .collect();
    assert_eq!(stored, ["mongo._health", "mongo._leader", "mongo._optime"]);

    let lag = worked_out(MONGO, "mongo.lag", &["instance", "member"]);
    let chart = chart_from(&reader, "a", &lag);
    assert_eq!(names(&chart), ["main, db2"]);
    assert_eq!(
        only_series(&chart),
        [(0, 60.0, 60.0, 60.0), (15000, 0.0, 30.0, 60.0)]
    );

    // A yes or no that's worked out is no more averaged than one that's stored: a
    // span that was both is halfway.
    let healthy = yes_or_no(worked_out(MONGO, "mongo.healthy", &["instance", "member"]));
    let chart = chart_from(&reader, "a", &healthy);
    assert_eq!(
        only_series(&chart),
        [(0, 1.0, 1.0, 1.0), (15000, 0.0, 0.5, 1.0)]
    );
}

#[test]
fn only_the_highest_worked_out_series_are_kept_and_the_rest_are_counted() {
    let mut store = in_memory();
    for (database, hits) in [("blog", "1010"), ("shop", "1090"), ("wiki", "1050")] {
        say(&mut store, "a", cache(1000, database, "1000", "500", "3"));
        say(&mut store, "a", cache(16000, database, hits, "510", "3"));
    }
    let reader = working_out(&store, Value::Null);
    let metric = cache_hit();
    let range = TimeRange::new(ms(0), ms(HOUR_MS)).unwrap();
    let query = |max_series, only| SeriesQuery {
        host_id: "a",
        metric: &metric,
        range,
        max_series,
        only,
    };

    let top = reader.series(&query(2, None)).unwrap();
    assert_eq!(names(&top), ["main, shop", "main, wiki"]);
    assert_eq!(top.hidden, 1);
    // One asked for by name is the only one there is to choose from.
    let one = reader.series(&query(1, Some("main, blog"))).unwrap();
    assert_eq!(only_series(&one), [(15000, 50.0, 50.0, 50.0)]);
    assert_eq!(one.hidden, 0);
    let none = reader.series(&query(1, Some("main, gone"))).unwrap();
    assert_eq!(none, SeriesResult::default());
}

const IIS: &str = r#"
    template "iis" {
      name    = "IIS"
      service = "W3SVC"
      counters "pools" {
        object  = "APP_POOL_WAS"
        label   = "pool"
        metrics = {
          pool_running = { counter = "Current Application Pool State", value = "value == 3" }
          pool_cpu     = { counter = "% Processor Time", value = "value / facts.cpu.logical_cores" }
        }
      }
    }
"#;

#[test]
fn a_counters_value_is_worked_out_from_its_own_stored_reading_and_the_hosts_facts() {
    let mut store = in_memory();
    let pool = |time_ms: i64, state: &str, cpu: &str| {
        vec![
            entry("iis.pool_running", &["web"], time_ms, number(state)),
            entry("iis.pool_cpu", &["web"], time_ms, number(cpu)),
        ]
    };
    say(&mut store, "a", pool(1000, "3", "50"));
    say(&mut store, "a", pool(16000, "5", "200"));
    let reader = working_out(&store, json!({ "cpu": { "logical_cores": 4 } }));

    // What's stored under its name is what the counter read, which what's worked
    // out is read in place of.
    let running = yes_or_no(worked_out(IIS, "iis.pool_running", &["pool"]));
    let chart = chart_from(&reader, "a", &running);
    assert_eq!(names(&chart), ["web"]);
    assert_eq!(
        only_series(&chart),
        [(0, 1.0, 1.0, 1.0), (15000, 0.0, 0.0, 0.0)]
    );
    let cpu = worked_out(IIS, "iis.pool_cpu", &["pool"]);
    assert_eq!(
        only_series(&chart_from(&reader, "a", &cpu)),
        [(0, 12.5, 12.5, 12.5), (15000, 50.0, 50.0, 50.0)]
    );

    // A host without the fact has no value, rather than a wrong one.
    let reader = working_out(&store, json!({}));
    assert_eq!(chart_from(&reader, "a", &cpu), SeriesResult::default());
}

#[test]
fn a_metric_that_is_read_as_it_is_stored_is_left_to_the_store() {
    let mut store = in_memory();
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("12.5"))]);
    let reader = working_out(&store, Value::Null);

    assert_eq!(chart_from(&reader, "a", &cpu()), chart(&store, "a", &cpu()));
    assert_eq!(only_series(&chart_from(&reader, "a", &cpu())), [(0, 12.5, 12.5, 12.5)]);
    let long_after = crate::store::latest_sample();
    assert_eq!(
        reader.newest(&cpu(), ms(0), long_after).unwrap(),
        newest(&store, &cpu())
    );
    assert_eq!(
        reader.trends(&cpu(), ms(0), ms(HOUR_MS)).unwrap(),
        trends(&store, &cpu(), 0, HOUR_MS)
    );
}

/// What's newest of a metric, as of long after anything a test stores.
fn newest_from(reader: &WorkedOutReader, metric: &Metric) -> Vec<NewestReading> {
    let long_after = crate::store::latest_sample();
    reader.newest(metric, ms(0), long_after).unwrap()
}

/// Whether a database has more than three connected.
fn busy() -> Metric {
    worked_out(PG, "pg.busy", &["instance", "database"])
}

#[test]
fn the_newest_value_is_worked_out_from_each_series_latest_readings() {
    let mut store = in_memory();
    say(&mut store, "a", cache(1000, "shop", "1000", "500", "3"));
    say(&mut store, "a", cache(1000, "blog", "1000", "500", "4"));
    say(&mut store, "a", cache(16000, "shop", "1120", "530", "3"));
    say(&mut store, "a", cache(16000, "blog", "1010", "510", "4"));
    say(&mut store, "b", cache(1000, "shop", "1000", "500", "5"));
    let reader = working_out(&store, Value::Null);

    // A running total's change comes from the reading kept with its latest, and
    // a host that's only been read once has none yet.
    assert_eq!(
        values(&newest_from(&reader, &cache_hit())),
        [
            ("a", "main, blog", 16000, 50.0),
            ("a", "main, shop", 16000, 80.0),
        ]
    );
    // What needs no reading before it has a value from the first.
    assert_eq!(
        values(&newest_from(&reader, &busy())),
        [
            ("a", "main, blog", 16000, 1.0),
            ("a", "main, shop", 16000, 0.0),
            ("b", "main, shop", 1000, 1.0),
        ]
    );
    // A latest reading dated after the time asked about is left out, as it is
    // for a metric that's stored.
    let earlier = reader.newest(&busy(), ms(0), ms(1000)).unwrap();
    assert_eq!(values(&earlier), [("b", "main, shop", 1000, 1.0)]);
    let unknown = worked_out(PG, "pg.unknown", &["instance", "database"]);
    assert_eq!(newest_from(&reader, &unknown), []);
}

#[test]
fn a_worked_out_series_its_inputs_newest_run_left_out_is_gone() {
    let mut store = in_memory();
    let connected = |time_ms: i64, instance: &str, database: &str, reading: Reading| {
        entry("pg.backends", &[instance, database], time_ms, reading)
    };
    let first = vec![
        connected(1000, "main", "shop", number("5")),
        connected(1000, "main", "blog", number("2")),
    ];
    say(&mut store, "a", first);
    // A database template is read a database at a time, each on its own schedule.
    say(&mut store, "a", vec![connected(2000, "spare", "shop", number("9"))]);
    say(&mut store, "a", vec![connected(16000, "main", "shop", number("1"))]);
    let reader = working_out(&store, Value::Null);

    let metric = per_item(busy());
    assert_eq!(
        values(&newest_from(&reader, &metric)),
        [("a", "main, shop", 16000, 0.0), ("a", "spare, shop", 2000, 1.0)]
    );
    // Read all together, the newest run is the only one there is.
    assert_eq!(
        values(&newest_from(&reader, &busy())),
        [("a", "main, shop", 16000, 0.0)]
    );

    // A run with nothing to say is the newest, and there's nothing to work out.
    say(&mut store, "a", vec![connected(31000, "main", "shop", Reading::Nothing)]);
    assert_eq!(
        values(&newest_from(&reader, &metric)),
        [("a", "spare, shop", 2000, 1.0)]
    );
}

#[test]
fn the_newest_counters_value_is_worked_out_with_the_hosts_facts() {
    let mut store = in_memory();
    let pool = |time_ms: i64, state: &str, cpu: &str| {
        vec![
            entry("iis.pool_running", &["web"], time_ms, number(state)),
            entry("iis.pool_cpu", &["web"], time_ms, number(cpu)),
        ]
    };
    say(&mut store, "a", pool(1000, "3", "50"));
    say(&mut store, "a", pool(16000, "5", "200"));
    let reader = working_out(&store, json!({ "cpu": { "logical_cores": 4 } }));

    let running = yes_or_no(worked_out(IIS, "iis.pool_running", &["pool"]));
    assert_eq!(values(&newest_from(&reader, &running)), [("a", "web", 16000, 0.0)]);
    let cpu = worked_out(IIS, "iis.pool_cpu", &["pool"]);
    assert_eq!(values(&newest_from(&reader, &cpu)), [("a", "web", 16000, 50.0)]);
}

#[test]
fn trends_fit_a_line_through_what_is_worked_out() {
    let mut store = in_memory();
    // One member catching up by a second each second, and one read only once.
    say(&mut store, "a", member(1000, "db2", "1", "940", "1000"));
    say(&mut store, "a", member(16000, "db2", "1", "970", "1015"));
    say(&mut store, "a", member(31000, "db2", "1", "1000", "1030"));
    say(&mut store, "a", member(31000, "db3", "1", "1000", "1030"));
    // After the time asked about.
    say(&mut store, "a", member(46000, "db2", "1", "1000", "1090"));
    let reader = working_out(&store, Value::Null);

    let lag = worked_out(MONGO, "mongo.lag", &["instance", "member"]);
    let trends = reader.trends(&lag, ms(0), ms(31000)).unwrap();
    assert_eq!(trends.len(), 1, "{trends:?}");
    let trend = &trends[0];
    assert_eq!(
        (trend.host_id.as_str(), trend.series.as_str()),
        ("a", "main, db2")
    );
    assert_eq!((trend.time, trend.value), (ms(31000), 30.0));
    assert_eq!((trend.first_time, trend.samples), (ms(1000), 3));
    assert!((trend.slope_per_sec + 1.0).abs() < 1e-9, "{trend:?}");
}

#[test]
fn a_trend_needs_two_worked_out_values_at_different_times() {
    let mut store = in_memory();
    // Three readings of totals are two rates, and two are only one.
    say(&mut store, "a", cache(1000, "shop", "1000", "500", "3"));
    say(&mut store, "a", cache(16000, "shop", "1120", "530", "3"));
    say(&mut store, "a", cache(31000, "shop", "1210", "590", "3"));
    say(&mut store, "b", cache(1000, "shop", "1000", "500", "3"));
    say(&mut store, "b", cache(16000, "shop", "1120", "530", "3"));
    let reader = working_out(&store, Value::Null);

    let trends = reader.trends(&cache_hit(), ms(0), ms(HOUR_MS)).unwrap();
    assert_eq!(trends.len(), 1, "{trends:?}");
    let trend = &trends[0];
    assert_eq!(trend.host_id, "a");
    assert_eq!((trend.time, trend.value), (ms(31000), 60.0));
    assert_eq!((trend.first_time, trend.samples), (ms(16000), 2));
    // From 80 to 60 in 15 seconds.
    assert!((trend.slope_per_sec + 20.0 / 15.0).abs() < 1e-9, "{trend:?}");
}

/// A calculation over the first hour of 1970, a minute at a time, keeping 8 lines.
fn combining(
    metric: &Metric,
    calculation: Calculation,
    members: &[(&str, &str)],
    by_series: bool,
) -> CalculationQuery {
    CalculationQuery {
        metric: Arc::new(metric.clone()),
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
    }
}

/// Each line of a calculation, as its name and each point's time in milliseconds
/// and value.
fn lines(result: &SeriesResult) -> Vec<(&str, Vec<(i64, f64)>)> {
    let points = |series: &Series| {
        let points = series.points.iter();
        points
            .map(|point| {
                assert_eq!((point.min, point.max), (point.avg, point.avg));
                (point.time.timestamp_millis(), point.avg)
            })
            .collect()
    };
    result
        .series
        .iter()
        .map(|series| (series.name.as_str(), points(series)))
        .collect()
}

/// Three hosts whose shop databases found 80%, 50% and all of what they read in
/// memory, the first with a blog that found none of it.
fn three_caches() -> TestStore {
    let mut store = in_memory();
    for host in ["a", "b", "c"] {
        say(&mut store, host, cache(1000, "shop", "1000", "500", "3"));
    }
    say(&mut store, "a", cache(1000, "blog", "1000", "500", "3"));
    say(&mut store, "a", cache(16000, "shop", "1120", "530", "3"));
    say(&mut store, "a", cache(16000, "blog", "1000", "530", "3"));
    say(&mut store, "b", cache(16000, "shop", "1010", "510", "3"));
    say(&mut store, "c", cache(16000, "shop", "1120", "500", "3"));
    store
}

#[test]
fn hosts_worked_out_values_are_combined_into_one_line() {
    let store = three_caches();
    let reader = working_out(&store, Value::Null);
    let everyone = [("a", "all"), ("b", "all"), ("c", "all"), ("nobody's", "all")];

    let cases = [
        (Calculation::Avg, 57.5),
        (Calculation::Sum, 230.0),
        (Calculation::Min, 0.0),
        (Calculation::Max, 100.0),
        (Calculation::Count, 4.0),
    ];
    for (calculation, expected) in cases {
        let query = combining(&cache_hit(), calculation, &everyone, false);
        let result = reader.calculate(&query).unwrap();
        assert_eq!(lines(&result), [("all", vec![(0, expected)])], "{calculation:?}");
        assert_eq!(result.hidden, 0);
    }
}

#[test]
fn hosts_worked_out_values_are_combined_a_group_or_a_series_at_a_time() {
    let store = three_caches();
    let reader = working_out(&store, Value::Null);
    let grouped = [("a", "web"), ("b", "web"), ("c", "db")];

    let query = combining(&cache_hit(), Calculation::Sum, &grouped, false);
    assert_eq!(
        lines(&reader.calculate(&query).unwrap()),
        [("db", vec![(0, 100.0)]), ("web", vec![(0, 130.0)])]
    );
    // Only the hosts asked for count.
    let query = combining(&cache_hit(), Calculation::Max, &grouped[..2], true);
    assert_eq!(
        lines(&reader.calculate(&query).unwrap()),
        [("main, blog", vec![(0, 0.0)]), ("main, shop", vec![(0, 80.0)])]
    );
    let nobody = combining(&cache_hit(), Calculation::Max, &[], true);
    assert_eq!(reader.calculate(&nobody).unwrap(), SeriesResult::default());
}

#[test]
fn the_highest_worked_out_lines_are_kept_and_a_moment_still_filling_is_left_out() {
    let mut store = three_caches();
    // Another reading of each in the second minute, which is only half asked for.
    say(&mut store, "a", cache(61000, "shop", "1240", "560", "3"));
    say(&mut store, "b", cache(61000, "shop", "1020", "520", "3"));
    say(&mut store, "c", cache(61000, "shop", "1240", "500", "3"));
    let reader = working_out(&store, Value::Null);
    let each = [("a", "a"), ("b", "b"), ("c", "c")];

    let mut query = combining(&cache_hit(), Calculation::Avg, &each, false);
    query.range = TimeRange {
        from: ms(0),
        to: ms(90_000),
        step: TimeDelta::seconds(15),
    };
    query.max_lines = 2;
    let result = reader.calculate(&query).unwrap();
    // The first host's two databases come to 40% between them.
    assert_eq!(lines(&result), [("b", vec![(0, 50.0)]), ("c", vec![(0, 100.0)])]);
    assert_eq!(result.hidden, 1);

    // A metric that's read as it's stored is left to the store.
    say(&mut store, "a", vec![entry("cpu.usage", &[], 1000, number("12.5"))]);
    let query = combining(&cpu(), Calculation::Avg, &each, false);
    assert_eq!(
        reader.calculate(&query).unwrap(),
        calculate(&store, &cpu(), Calculation::Avg, &each, false)
    );
}

/// A database's cache every 15 seconds from `start`, as running totals: 8 blocks
/// a second found in memory, and as many read from disk as `reads` says for each
/// reading in turn.
fn cache_from(
    store: &mut TestStore,
    start: Timestamp,
    readings: i32,
    reads: impl Fn(i32) -> u64,
) {
    let (mut found, mut read) = (1000_u64, 500_u64);
    let entries = (0..readings).flat_map(|index| {
        found += 8 * 15;
        read += reads(index) * 15;
        let time = start + FIFTEEN_SECONDS * index;
        [
            entry_at("pg.hits", &["main", "shop"], time, number(&found.to_string())),
            entry_at("pg.reads", &["main", "shop"], time, number(&read.to_string())),
        ]
    });
    say(store, "a", entries.collect());
}

/// Has a store's catalog say that the cache's totals are running totals, as a
/// template says of its own, so they're rolled up as rates.
fn describe_cache(store: &mut TestStore) {
    let labels = ["instance", "database"];
    describe(store, &[&total("pg.hits", &labels), &total("pg.reads", &labels)]);
}

/// A chart of host `a`, at a step chosen rather than worked out from the range.
fn chart_at(
    reader: &WorkedOutReader,
    metric: &Metric,
    (from, to): (Timestamp, Timestamp),
    step: TimeDelta,
) -> SeriesResult {
    let query = SeriesQuery {
        host_id: "a",
        metric,
        range: TimeRange { from, to, step },
        max_series: 8,
        only: None,
    };
    reader.series(&query).unwrap()
}

#[test]
fn a_value_is_worked_out_from_what_its_inputs_came_to_once_they_are_rolled_up() {
    let mut store = with_retention(retention(2, 4, None));
    describe_cache(&mut store);
    let start = hours_ago(72);
    // 2 blocks a second read from disk, but for 5 minutes of 8 a second, from
    // half past the first hour.
    let reads = |index| if (120..140).contains(&index) { 8 } else { 2 };
    cache_from(&mut store, start, 480, reads);

    settle(&mut store, crate::times::now());

    // The readings themselves are gone, as they're older than two days, and
    // what's kept of each total is how fast it was changing.
    assert!(held(&store).numbers.is_empty());
    let query = PointsQuery {
        metrics: &["pg.hits"],
        hosts: Some(&["a"]),
        from: start + HOUR,
        to: start + HOUR * 2,
        lead: TimeDelta::zero(),
        step: Some(HOUR),
    };
    let stored = store.reader().unwrap().points(&query).unwrap();
    let second_hour = RolledPoint {
        host_id: "a".to_string(),
        metric: "pg.hits".to_string(),
        series: "main, shop".to_string(),
        time: start + HOUR,
        low: 8.0,
        high: 8.0,
        mean: 8.0,
        samples: 240,
    };
    assert_eq!((stored.rolled, stored.span), (vec![second_hour], HOUR));
    assert!(stored.read.is_empty() && stored.read_from >= start + HOUR * 2);

    let reader = working_out(&store, Value::Null);
    let hours = chart_at(&reader, &cache_hit(), (start, start + HOUR * 2), HOUR);
    assert_eq!(names(&hours), ["main, shop"]);
    let points = &hours.series[0].points;
    assert_eq!(points.len(), 2);
    // An hour's average is worked out from its inputs' averages. The first reading
    // has no rate, so 239 do, of which 20 were of 8 a second.
    let read = (219.0 * 2.0 + 20.0 * 8.0) / 239.0;
    let average = 8.0 / (8.0 + read) * 100.0;
    assert!((points[0].avg - average).abs() < 1e-9, "{points:?}");
    // Its lowest is worked out from its inputs' highests, here, and its highest
    // from their lowests.
    assert_eq!((points[0].min, points[0].max), (50.0, 80.0));
    assert_eq!(low_avg_high(&hours.series[0])[1], (80.0, 80.0, 80.0));

    // Every 5 minutes is still kept, so a close look finds when it happened.
    let spans = chart_at(&reader, &cache_hit(), (start, start + HOUR), MINUTE * 5);
    let points = &spans.series[0].points;
    assert_eq!(points.len(), 12);
    let dips: Vec<_> = points.iter().filter(|point| point.avg != 80.0).collect();
    assert_eq!(dips.len(), 1, "{points:?}");
    assert_eq!(
        (dips[0].time, dips[0].min, dips[0].avg, dips[0].max),
        (start + MINUTE * 30, 50.0, 50.0, 50.0)
    );

    // Hosts are combined from what was rolled up too.
    let mut query = combining(&cache_hit(), Calculation::Max, &[("a", "all")], false);
    query.range = TimeRange {
        from: start,
        to: start + HOUR * 2,
        step: HOUR,
    };
    let combined = reader.calculate(&query).unwrap();
    assert_eq!(names(&combined), ["all"]);
    assert_eq!(combined.series[0].points[1].avg, 80.0);
    assert!((combined.series[0].points[0].avg - average).abs() < 1e-9);

    // The latest reading is still the latest, long after it was read.
    let newest = newest_from(&reader, &cache_hit());
    let last = (start + HOUR * 2 - FIFTEEN_SECONDS).timestamp_millis();
    assert_eq!(values(&newest), [("a", "main, shop", last, 80.0)]);
}

#[test]
fn the_newest_hour_of_a_worked_out_metric_is_charted_before_it_is_rolled_up() {
    let mut store = with_retention(Retention::KEEP_EVERYTHING);
    describe_cache(&mut store);
    let start = hours_ago(2);
    // 2 blocks a second read from disk for an hour, then 8, then none.
    cache_from(&mut store, start, 520, |index| [2, 8, 0][(index / 240) as usize]);

    // The two finished hours are rolled up, and the current one can't be yet. Its
    // first reading has the last of the hour before to have changed from.
    settle(&mut store, start + HOUR * 2 + MINUTE * 30);

    let reader = working_out(&store, Value::Null);
    let chart = chart_at(&reader, &cache_hit(), (start, start + HOUR * 3), HOUR);
    assert_eq!(averages(&chart.series[0]), [80.0, 50.0, 100.0]);
}

#[test]
fn a_worked_out_yes_or_no_is_still_always_yes_always_no_or_both_once_rolled_up() {
    let mut store = with_retention(retention(2, 4, None));
    let start = hours_ago(72);
    let entries = (0..36).map(|index| {
        let time = start + MINUTE * 5 * index;
        // Healthy for the first hour, not for the second, and not once in the third.
        let healthy = index < 12 || (index >= 24 && index != 30);
        entry_at("mongo._health", &["main", "db2"], time, flag(healthy))
    });
    say(&mut store, "a", entries.collect());

    settle(&mut store, crate::times::now());

    assert!(held(&store).flags.is_empty());
    let reader = working_out(&store, Value::Null);
    let healthy = yes_or_no(worked_out(MONGO, "mongo.healthy", &["instance", "member"]));
    let hours = chart_at(&reader, &healthy, (start, start + HOUR * 3), HOUR);
    assert_eq!(names(&hours), ["main, db2"]);
    assert_eq!(
        low_avg_high(&hours.series[0]),
        [(1.0, 1.0, 1.0), (0.0, 0.0, 0.0), (0.0, 0.5, 1.0)]
    );
}

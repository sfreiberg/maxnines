use std::collections::BTreeMap;

use maxnines_protocol::templates::work::JoinWork;
use serde_json::json;

use super::*;
use crate::entries::testing::{said, time};
#[cfg(windows)]
use maxnines_protocol::entries::Reading;

/// Asked every five seconds, a block read every fifteen is read each fifteen,
/// however late in those five seconds each ask comes.
#[test]
fn a_counters_block_keeps_to_its_own_schedule() {
    let at = Instant::now();
    let every = Duration::from_secs(15);
    let secs = |secs: f64| at + Duration::from_secs_f64(secs);

    assert_eq!(next_after(at, every, at), secs(15.0));
    // Asked a little late, it's still due when it would have been.
    assert_eq!(next_after(at, every, secs(0.004)), secs(15.0));
    assert_eq!(next_after(secs(15.0), every, secs(15.001)), secs(30.0));
    // Asked so late it missed a turn, it keeps to the same schedule.
    assert_eq!(next_after(at, every, secs(31.0)), secs(45.0));
}

fn metric(key: &str, counter: &str) -> CounterWork {
    CounterWork {
        key: key.to_string(),
        counter: counter.to_string(),
        total: false,
        highest: counter.starts_with('%'),
    }
}

/// A counters block labelled by its instances' names, if it's labelled so, and by
/// nothing otherwise, until a test says what the server sent.
fn block(instances: Instances, metrics: Vec<CounterWork>) -> CountersWork {
    let labels = match &instances {
        Instances::Labelled(label) => vec![label.clone()],
        _ => Vec::new(),
    };
    CountersWork {
        key: "pools".to_string(),
        object: "W3SVC_W3WP".to_string(),
        instances,
        exclude: Vec::new(),
        groups: BTreeMap::new(),
        join: None,
        labels,
        interval: None,
        metrics,
    }
}

fn labels(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

fn readings(counters: &[(&str, &[(&str, f64)])]) -> Readings {
    Readings {
        counters: counters
            .iter()
            .map(|(counter, values)| {
                let values = values
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), *value))
                    .collect();
                ((*counter).to_string(), values)
            })
            .collect(),
        joined: Vec::new(),
    }
}

#[test]
fn each_instance_is_labelled_by_its_name_leaving_out_the_total_and_those_excluded() {
    let mut work = block(
        Instances::Labelled("site".to_string()),
        vec![metric("connections", "Current Connections")],
    );
    work.exclude = vec!["Old".to_string()];
    let read = readings(&[(
        "Current Connections",
        &[("_Total", 9.0), ("Shop", 5.0), ("Old", 1.0), ("Blog", 3.0)],
    )]);
    assert_eq!(
        rows(&work, &read, &mut Totals::default()),
        [
            json!({ "labels": { "site": "Blog" }, "connections": 3.0, "_query": "pools" }),
            json!({ "labels": { "site": "Shop" }, "connections": 5.0, "_query": "pools" }),
        ]
    );
}

/// Past the most series there can be, the same instances are kept each read,
/// whatever order Windows gives them in.
#[test]
fn past_the_most_instances_the_same_are_kept_each_read() {
    let work = block(
        Instances::Labelled("site".to_string()),
        vec![metric("connections", "Current Connections")],
    );
    let names: Vec<String> = (0..MAX_INSTANCES + 3)
        .map(|n| format!("site{n:03}"))
        .collect();
    let read = |names: &[String]| {
        let values: Vec<(&str, f64)> = names.iter().map(|name| (name.as_str(), 1.0)).collect();
        rows(
            &work,
            &readings(&[("Current Connections", &values)]),
            &mut Totals::default(),
        )
    };
    let mut reversed = names.clone();
    reversed.reverse();
    let forwards = read(&names);
    assert_eq!(forwards.len(), MAX_INSTANCES);
    assert_eq!(forwards, read(&reversed));
    assert_eq!(forwards[0]["labels"]["site"], "site000");
}

#[test]
fn a_pattern_labels_by_its_groups_and_same_labels_add_up_or_take_the_highest() {
    let work = block(
        Instances::Pattern(r"^\d+_(?<pool>.+)$".to_string()),
        vec![
            metric("active_requests", "Active Requests"),
            metric("server_errors", "% 500 HTTP Response Sent"),
        ],
    );
    let read = readings(&[
        (
            "Active Requests",
            &[
                ("_Total", 7.0),
                ("41_shop", 2.0),
                ("52_shop", 3.0),
                ("60_api", 2.0),
                ("odd", 1.0),
            ],
        ),
        (
            "% 500 HTTP Response Sent",
            &[("41_shop", 4.0), ("52_shop", 1.0), ("60_api", 0.5)],
        ),
    ]);
    assert_eq!(
        rows(&work, &read, &mut Totals::default()),
        [
            json!({ "labels": { "pool": "api" }, "active_requests": 2.0, "server_errors": 0.5, "_query": "pools" }),
            json!({ "labels": { "pool": "shop" }, "active_requests": 5.0, "server_errors": 4.0, "_query": "pools" }),
        ]
    );
}

#[test]
fn a_running_total_is_sent_as_its_change_from_the_second_read() {
    let mut failures = metric("worker_failures", "Total Worker Process Failures");
    failures.total = true;
    let work = block(Instances::Labelled("pool".to_string()), vec![failures]);
    let mut totals = Totals::default();
    let read = |value: f64| readings(&[("Total Worker Process Failures", &[("shop", value)])]);
    assert!(rows(&work, &read(4.0), &mut totals).is_empty());
    assert_eq!(
        rows(&work, &read(6.0), &mut totals)[0]["worker_failures"],
        2.0
    );
    // Counted again from nothing, as when IIS restarts.
    assert_eq!(
        rows(&work, &read(1.0), &mut totals)[0]["worker_failures"],
        1.0
    );
}

/// A read that misses a running total, as a counter can, loses nothing of it: its
/// change is worked out from its last reading when it's back. One gone for longer
/// starts again from nothing.
#[test]
fn a_running_total_that_misses_a_read_keeps_its_last_reading() {
    let mut failures = metric("worker_failures", "Total Worker Process Failures");
    failures.total = true;
    let work = block(Instances::Labelled("pool".to_string()), vec![failures]);
    let mut totals = Totals::default();
    let read = |value: f64| readings(&[("Total Worker Process Failures", &[("shop", value)])]);
    let missed = readings(&[("Total Worker Process Failures", &[])]);
    rows(&work, &read(4.0), &mut totals);
    assert!(rows(&work, &missed, &mut totals).is_empty());
    assert_eq!(
        rows(&work, &read(9.0), &mut totals)[0]["worker_failures"],
        5.0
    );

    for _ in 0..=TOTAL_MISSES {
        rows(&work, &missed, &mut totals);
    }
    assert!(rows(&work, &read(12.0), &mut totals).is_empty());
}

/// Windows lists each English name after its number, and a name can be there twice.
#[test]
fn english_names_are_read_from_windows_list_of_numbers_and_names() {
    let list: Vec<String> = [
        "1", "1847", "2", "System", "230", "Process", "232", "Process",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let names = english_pairs(&list);
    assert_eq!(names["process"], 230);
    assert_eq!(names["system"], 2);
    assert_eq!(names.len(), 3);
}

#[test]
fn one_instance_or_a_set_with_none_is_one_unlabelled_series() {
    let work = block(
        Instances::One("__Total__".to_string()),
        vec![metric("aspnet_requests", "Requests/Sec")],
    );
    let read = readings(&[("Requests/Sec", &[(ONLY, 12.0)])]);
    assert_eq!(
        rows(&work, &read, &mut Totals::default()),
        [json!({ "labels": {}, "aspnet_requests": 12.0, "_query": "pools" })]
    );
    assert_eq!(
        path(&work, "Requests/Sec"),
        r"\W3SVC_W3WP(__Total__)\Requests/Sec"
    );
    let none = block(Instances::None, Vec::new());
    assert_eq!(
        path(&none, "Requests Queued"),
        r"\W3SVC_W3WP\Requests Queued"
    );
    let every = block(Instances::Labelled("x".to_string()), Vec::new());
    assert_eq!(
        path(&every, "Active Requests"),
        r"\W3SVC_W3WP(*)\Active Requests"
    );
}

#[test]
fn a_join_by_a_group_in_both_patterns_labels_with_the_others_groups() {
    let mut work = block(
        Instances::Pattern(r"^w3wp:(?<pid>\d+)$".to_string()),
        vec![metric("pool_memory", "Working Set - Private")],
    );
    work.object = "Process V2".to_string();
    work.join = Some(JoinWork {
        object: "W3SVC_W3WP".to_string(),
        pattern: r"^(?<pid>\d+)_(?<pool>.+)$".to_string(),
    });
    let mut read = readings(&[(
        "Working Set - Private",
        &[
            ("w3wp:41", 100.0),
            ("w3wp:52", 50.0),
            ("w3wp:60", 10.0),
            ("w3wp:99", 7.0),
            ("svchost:3", 1.0),
        ],
    )]);
    read.joined = ["_Total", "41_shop", "52_shop", "60_api"]
        .map(String::from)
        .to_vec();
    assert_eq!(
        rows(&work, &read, &mut Totals::default()),
        [
            json!({ "labels": { "pool": "api" }, "pool_memory": 10.0, "_query": "pools" }),
            json!({ "labels": { "pool": "shop" }, "pool_memory": 150.0, "_query": "pools" }),
        ]
    );
}

#[test]
fn a_group_read_from_a_counter_joins_as_a_patterns_group_does() {
    let mut work = block(
        Instances::Pattern(String::new()),
        vec![metric("pool_memory", "Working Set - Private")],
    );
    work.object = "Process".to_string();
    work.groups = BTreeMap::from([("pid".to_string(), "ID Process".to_string())]);
    work.join = Some(JoinWork {
        object: "W3SVC_W3WP".to_string(),
        pattern: r"^(?<pid>\d+)_(?<pool>.+)$".to_string(),
    });
    let mut read = readings(&[
        (
            "Working Set - Private",
            &[
                ("_Total", 999.0),
                ("w3wp", 100.0),
                ("w3wp#1", 50.0),
                ("explorer", 5.0),
            ],
        ),
        (
            "ID Process",
            &[
                ("_Total", 0.0),
                ("w3wp", 41.0),
                ("w3wp#1", 52.0),
                ("explorer", 7.0),
            ],
        ),
    ]);
    read.joined = ["41_shop", "52_api"].map(String::from).to_vec();
    assert_eq!(
        rows(&work, &read, &mut Totals::default()),
        [
            json!({ "labels": { "pool": "api" }, "pool_memory": 50.0, "_query": "pools" }),
            json!({ "labels": { "pool": "shop" }, "pool_memory": 100.0, "_query": "pools" }),
        ]
    );
}

#[test]
fn the_counters_a_block_reads_are_each_read_once() {
    let mut work = block(
        Instances::Labelled("pool".to_string()),
        vec![
            metric("pool_state", "Current Application Pool State"),
            metric("pool_running", "Current Application Pool State"),
        ],
    );
    work.groups = BTreeMap::from([("pid".to_string(), "ID Process".to_string())]);
    assert_eq!(
        counters_read(&work),
        ["Current Application Pool State", "ID Process"]
    );
}

fn all(pairs: &[(&str, Value)]) -> Vec<(String, Value)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()))
        .collect()
}

#[test]
fn a_reads_entries_are_each_series_metrics_with_a_running_total_as_the_total() {
    let mut work = block(
        Instances::Labelled("site".to_string()),
        vec![
            metric("connections", "Current Connections"),
            CounterWork {
                total: true,
                ..metric("requests", "Total Method Requests")
            },
        ],
    );
    work.exclude = vec!["Old".to_string()];
    let read = readings(&[
        (
            "Current Connections",
            &[("_Total", 9.0), ("Shop", 5.0), ("Old", 1.0), ("Blog", 3.0)],
        ),
        // One instance has nothing for it, and another nothing that's a number.
        (
            "Total Method Requests",
            &[("_Total", 900.0), ("Shop", 500.0), ("Blog", f64::NAN)],
        ),
    ]);
    // The same every read, as nothing is worked out from the read before.
    for _ in 0..2 {
        assert_eq!(
            said(&entries("iis", &work, Ok(&read), &[], time())),
            all(&[
                ("iis.connections[Blog]", json!(3.0)),
                ("iis.connections[Shop]", json!(5.0)),
                ("iis.requests[Blog]", Value::Null),
                ("iis.requests[Shop]", json!(500.0)),
            ])
        );
    }
}

#[test]
fn a_series_is_its_labels_values_in_the_order_the_server_names_them() {
    // Whatever order that is: the server's, which is the template's, and not one
    // worked out here from the pattern and the groups read from counters.
    let mut work = block(
        Instances::Pattern(r"^(?<site>[a-z]+)_(?<app>[a-z]+)$".to_string()),
        vec![metric("requests", "Requests")],
    );
    work.groups = BTreeMap::from([("pid".to_string(), "ID Process".to_string())]);
    let read = readings(&[
        ("Requests", &[("shop_cart", 2.0), ("odd", 1.0)]),
        ("ID Process", &[("shop_cart", 41.0), ("odd", 7.0)]),
    ]);
    for (order, series) in [
        (["pid", "site", "app"], "iis.requests[41, shop, cart]"),
        (["app", "pid", "site"], "iis.requests[cart, 41, shop]"),
    ] {
        work.labels = labels(&order);
        assert_eq!(
            said(&entries("iis", &work, Ok(&read), &[], time())),
            all(&[(series, json!(2.0))])
        );
    }

    // A group in both patterns is only for joining, and the other's groups label.
    let mut joined = block(
        Instances::Pattern(r"^w3wp:(?<pid>\d+)$".to_string()),
        vec![metric("pool_memory", "Working Set - Private")],
    );
    joined.join = Some(JoinWork {
        object: "W3SVC_W3WP".to_string(),
        pattern: r"^(?<pid>\d+)_(?<pool>.+)$".to_string(),
    });
    joined.labels = labels(&["pool"]);
    let mut read = readings(&[(
        "Working Set - Private",
        &[("w3wp:41", 100.0), ("w3wp:52", 50.0), ("w3wp:99", 7.0)],
    )]);
    read.joined = ["41_shop", "52_shop"].map(String::from).to_vec();
    assert_eq!(
        said(&entries("iis", &joined, Ok(&read), &[], time())),
        all(&[("iis.pool_memory[shop]", json!(150.0))])
    );

    // One instance, or a set with none, is one series with no labels.
    let one = block(
        Instances::One("_Total".to_string()),
        vec![metric("connections", "Current Connections")],
    );
    assert!(one.labels.is_empty());
    let read = readings(&[("Current Connections", &[(ONLY, 9.0)])]);
    assert_eq!(
        said(&entries("iis", &one, Ok(&read), &[], time())),
        all(&[("iis.connections", json!(9.0))])
    );
}

/// An instance its pattern gives nothing for one group of is still a series of
/// its own, with nothing there, rather than left out.
#[test]
fn an_instance_with_nothing_for_a_label_is_a_series_of_its_own() {
    let mut work = block(
        Instances::Pattern(r"^(?<site>[a-z]+)(?:_(?<app>[a-z]+))?$".to_string()),
        vec![metric("requests", "Requests")],
    );
    work.labels = labels(&["site", "app"]);
    let read = readings(&[("Requests", &[("shop_cart", 2.0), ("blog", 1.0)])]);
    let entries = entries("iis", &work, Ok(&read), &[], time());
    let series: Vec<&[String]> = entries.iter().map(|entry| &entry.series[..]).collect();
    assert_eq!(series, [&["shop", "cart"][..], &["blog", ""]]);
}

#[test]
fn a_block_with_no_instances_says_nothing_of_each_metric() {
    let work = block(
        Instances::Labelled("site".to_string()),
        vec![
            metric("connections", "Current Connections"),
            metric("requests", "Requests"),
        ],
    );
    let none = all(&[
        ("iis.connections", Value::Null),
        ("iis.requests", Value::Null),
    ]);
    // None but the total, and none at all.
    let only_total = readings(&[("Current Connections", &[("_Total", 0.0)])]);
    for read in [only_total, Readings::default()] {
        assert_eq!(said(&entries("iis", &work, Ok(&read), &[], time())), none);
    }
}

#[test]
fn counters_that_could_not_be_read_are_why_on_the_metrics_they_would_have_been() {
    let mut work = block(
        Instances::Labelled("site".to_string()),
        vec![
            metric("connections", "Current Connections"),
            metric("requests", "Requests"),
        ],
    );
    let read = readings(&[("Current Connections", &[("Shop", 5.0)])]);

    // A counter the host hasn't got is that metric's error, and the rest are read.
    let lacking = ["Requests".to_string()];
    assert_eq!(
        said(&entries("iis", &work, Ok(&read), &lacking, time())),
        all(&[
            ("iis.connections[Shop]", json!(5.0)),
            (
                "iis.requests",
                json!({ "error": r"Windows has no counter \W3SVC_W3WP(*)\Requests" })
            ),
        ])
    );

    // Without a counter its instances are labelled from, none of it can be read.
    work.groups = BTreeMap::from([("pid".to_string(), "ID Process".to_string())]);
    let lacking = ["ID Process".to_string()];
    let why = json!({ "error": r"Windows has no counter \W3SVC_W3WP(*)\ID Process" });
    assert_eq!(
        said(&entries("iis", &work, Ok(&read), &lacking, time())),
        all(&[("iis.connections", why.clone()), ("iis.requests", why)])
    );

    // Nor when its counters couldn't be opened at all, which is said every read.
    for _ in 0..2 {
        let why = "Windows wouldn't open a query for its counters";
        assert_eq!(
            said(&entries("iis", &work, Err(why), &[], time())),
            all(&[
                ("iis.connections", json!({ "error": why })),
                ("iis.requests", json!({ "error": why })),
            ])
        );
    }

    // A pattern that isn't one reads nothing, and says so.
    let bad = block(
        Instances::Pattern("(".to_string()),
        vec![metric("connections", "Current Connections")],
    );
    let said = said(&entries("iis", &bad, Ok(&read), &[], time()));
    assert_eq!(said.len(), 1);
    assert!(said[0].1["error"].is_string(), "{said:?}");
}

/// A metric whose name can't be one has no entry, rather than one the server
/// would refuse.
#[test]
fn a_metric_has_entries_only_if_its_name_can_be_a_metrics() {
    let work = block(
        Instances::None,
        vec![
            metric("connections", "Current Connections"),
            metric("Not One", "Requests"),
        ],
    );
    let read = readings(&[
        ("Current Connections", &[(ONLY, 5.0)]),
        ("Requests", &[(ONLY, 7.0)]),
    ]);
    let read = said(&entries("iis", &work, Ok(&read), &[], time()));
    assert_eq!(read, all(&[("iis.connections", json!(5.0))]));
}

/// A template on the host with one counters block that isn't due for an hour, so
/// only what's put there is there to take.
fn waiting(templates: &mut HostTemplates) -> &mut CountersAt {
    let work = block(
        Instances::Labelled("site".to_string()),
        vec![metric("connections", "Current Connections")],
    );
    let later = Instant::now() + Duration::from_secs(3600);
    let running = HostTemplate {
        work: TemplateWork {
            template: "iis".to_string(),
            database: None,
            awaiting: Vec::new(),
            discover: Vec::new(),
            queries: Vec::new(),
            counters: vec![work.clone()],
        },
        discover_at: Vec::new(),
        said: None,
        said_errors: Some(BTreeMap::new()),
        unsent_found: None,
        unsent_errors: None,
        found_to_say: None,
        awaited: Vec::new(),
        counters: vec![CountersAt::new(&work, later)],
    };
    templates.templates.insert("iis".to_string(), running);
    let running = templates.templates.get_mut("iis").unwrap();
    &mut running.counters[0]
}

#[test]
fn what_discovery_found_is_handed_over_once_and_apart_from_a_sample() {
    let mut templates = HostTemplates::default();
    waiting(&mut templates);
    assert!(templates.found().is_empty());

    let values = json!({ "version": "10.0" }).as_object().unwrap().clone();
    let running = templates.templates.get_mut("iis").unwrap();
    running.unsent_found = Some(values.clone());
    running.found_to_say = Some(values.clone());
    let found = vec![Discovered {
        template: "iis".to_string(),
        database: None,
        values,
    }];
    assert_eq!(templates.found(), found);
    assert!(templates.found().is_empty());
    // A sample's own copy is still there.
    let every = Duration::from_secs(10);
    assert_eq!(templates.collect(every).discovered, found);
    assert!(templates.collect(every).discovered.is_empty());
}

#[test]
fn a_read_is_handed_over_once_as_entries_and_apart_from_a_samples_rows() {
    let mut templates = HostTemplates::default();
    let every = Duration::from_secs(10);
    // Nothing before anything's read.
    waiting(&mut templates);
    assert_eq!(templates.read(every, time()), []);
    assert_eq!(templates.metrics(), ["iis.connections"]);

    let read = readings(&[("Current Connections", &[("Shop", 5.0)])]);
    let finish = |templates: &mut HostTemplates| {
        let counters = waiting(templates);
        counters.rows = rows(&counters.work, &read, &mut Totals::default());
        counters.entries = entries("iis", &counters.work, Ok(&read), &[], time());
    };
    let wanted = all(&[("iis.connections[Shop]", json!(5.0))]);

    // Entries first: once, and the sample's rows are still there.
    finish(&mut templates);
    assert_eq!(said(&templates.read(every, time())), wanted);
    assert_eq!(templates.read(every, time()), []);
    assert_eq!(templates.collect(every).rows["iis"].len(), 1);
    assert!(templates.collect(every).rows.is_empty());

    // The sample's rows first: the entries are still there.
    finish(&mut templates);
    assert_eq!(templates.collect(every).rows["iis"].len(), 1);
    assert_eq!(said(&templates.read(every, time())), wanted);
    assert_eq!(templates.read(every, time()), []);
}

/// A template on the host whose discover block is due, with these metrics
/// waiting for what it finds.
fn awaiting(templates: &mut HostTemplates, metrics: &[&str]) {
    use maxnines_protocol::templates::work::DiscoverWork;

    let discover = DiscoverWork {
        key: "server".to_string(),
        interval: Duration::from_secs(3600),
        sql: None,
        columns: Default::default(),
        registry: Vec::new(),
        counter_sets: BTreeMap::from([("web".to_string(), "Web Service".to_string())]),
    };
    let running = HostTemplate {
        work: TemplateWork {
            template: "iis".to_string(),
            database: None,
            awaiting: metrics.iter().map(|metric| (*metric).to_string()).collect(),
            discover: vec![discover],
            queries: Vec::new(),
            counters: Vec::new(),
        },
        discover_at: vec![(Instant::now(), None)],
        said: None,
        said_errors: Some(BTreeMap::new()),
        unsent_found: None,
        unsent_errors: None,
        found_to_say: None,
        awaited: Vec::new(),
        counters: Vec::new(),
    };
    templates.templates.insert("iis".to_string(), running);
}

#[test]
fn what_waited_for_discovery_says_nothing_with_no_series() {
    let waited = labels(&["requests", "Not One", "connections"]);
    assert_eq!(
        said(&awaited("iis", &waited, time())),
        [
            ("iis.requests".to_string(), Value::Null),
            ("iis.connections".to_string(), Value::Null),
        ]
    );
    assert_eq!(awaited("iis", &[], time()), []);
}

/// Looking at the host always finds something, so the run that looked says
/// nothing of what waited for it, which ends anything said to be wrong with it.
#[test]
fn what_waits_for_discovery_says_nothing_once_it_has_looked() {
    let mut templates = HostTemplates::default();
    let every = Duration::from_secs(10);
    awaiting(&mut templates, &["requests", "connections"]);
    assert_eq!(templates.metrics(), ["iis.connections", "iis.requests"]);

    let nothing = [
        ("iis.requests".to_string(), Value::Null),
        ("iis.connections".to_string(), Value::Null),
    ];
    assert_eq!(said(&templates.read(every, time())), nothing);
    // What it found is there to hand over too, and neither is said twice: its
    // discover block isn't due again for an hour.
    assert_eq!(templates.found().len(), 1);
    assert_eq!(templates.read(every, time()), []);

    // With nothing waiting, discovery says nothing of any metric.
    let mut templates = HostTemplates::default();
    awaiting(&mut templates, &[]);
    assert_eq!(templates.read(every, time()), []);
    assert!(templates.metrics().is_empty());
}

/// The server takes what was found and sends work with nothing waiting, which may
/// come before the run that says discovery looked is handed over.
#[cfg(windows)]
#[test]
fn that_discovery_looked_is_still_said_once_nothing_waits_any_more() {
    let mut templates = HostTemplates::default();
    awaiting(&mut templates, &["requests"]);
    let running = templates.templates.get_mut("iis").unwrap();
    // Not due again, so only what's put there is there to take.
    running.discover_at[0].0 = Instant::now() + Duration::from_secs(3600);
    running.discover_at[0].1 = Some(Map::new());
    running.awaited = awaited("iis", &running.work.awaiting, time());
    let mut work = running.work.clone();

    work.awaiting.clear();
    templates.update(std::slice::from_ref(&work));
    let every = Duration::from_secs(3600);
    assert_eq!(
        said(&templates.read(every, time())),
        [("iis.requests".to_string(), Value::Null)]
    );

    // Not once the template isn't read at all.
    let running = templates.templates.get_mut("iis").unwrap();
    running.awaited = awaited("iis", &labels(&["requests"]), time());
    templates.update(&[]);
    assert_eq!(templates.read(every, time()), []);
}

#[cfg(not(windows))]
#[test]
fn elsewhere_nothing_is_read_for_templates_on_the_host() {
    let work = TemplateWork {
        template: "iis".to_string(),
        database: None,
        awaiting: Vec::new(),
        discover: Vec::new(),
        queries: Vec::new(),
        counters: vec![block(
            Instances::Labelled("site".to_string()),
            vec![metric("connections", "Current Connections")],
        )],
    };
    let mut templates = HostTemplates::default();
    templates.update(&[work]);
    let read = templates.collect(Duration::from_secs(10));
    assert!(read.rows.is_empty() && read.discovered.is_empty());
    assert!(templates.found().is_empty());
    assert_eq!(templates.read(Duration::from_secs(10), time()), []);
    assert!(templates.metrics().is_empty());
}

/// What a Windows host has: its own processor's counters, and a registry value
/// every Windows has, read the way a template has them read.
#[cfg(windows)]
#[test]
fn this_host_reads_counters_counter_sets_and_the_registry() {
    use maxnines_protocol::templates::work::{DiscoverWork, RegistryWork};

    let work = TemplateWork {
        template: "win".to_string(),
        database: None,
        awaiting: Vec::new(),
        discover: vec![DiscoverWork {
            key: "os".to_string(),
            interval: Duration::from_secs(3600),
            sql: None,
            columns: Default::default(),
            registry: vec![RegistryWork {
                key: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion".to_string(),
                values: BTreeMap::from([
                    ("build".to_string(), "CurrentBuildNumber".to_string()),
                    ("nothing".to_string(), "No Such Value".to_string()),
                ]),
            }],
            counter_sets: BTreeMap::from([
                ("processor".to_string(), "Processor".to_string()),
                ("missing".to_string(), "No Such Counter Set".to_string()),
            ]),
        }],
        queries: Vec::new(),
        counters: vec![
            CountersWork {
                key: "cpu".to_string(),
                object: "Processor".to_string(),
                instances: Instances::Labelled("core".to_string()),
                exclude: Vec::new(),
                groups: BTreeMap::new(),
                join: None,
                labels: labels(&["core"]),
                interval: None,
                metrics: vec![metric("busy", "% Processor Time")],
            },
            CountersWork {
                key: "memory".to_string(),
                object: "Memory".to_string(),
                instances: Instances::None,
                exclude: Vec::new(),
                groups: BTreeMap::new(),
                join: None,
                labels: Vec::new(),
                interval: None,
                metrics: vec![metric("available", "Available MBytes")],
            },
            // Each process joined to the processor core of the same number: the
            // Idle process, whose ID is 0, to the first core, which every host has.
            CountersWork {
                key: "processes".to_string(),
                object: "Process".to_string(),
                instances: Instances::Pattern(String::new()),
                exclude: Vec::new(),
                groups: BTreeMap::from([("pid".to_string(), "ID Process".to_string())]),
                join: Some(JoinWork {
                    object: "Processor".to_string(),
                    pattern: r"^(?<pid>(?<core>\d+))$".to_string(),
                }),
                labels: labels(&["core"]),
                interval: None,
                metrics: vec![metric("threads", "Thread Count")],
            },
        ],
    };
    let mut templates = HostTemplates::default();
    templates.update(std::slice::from_ref(&work));
    std::thread::sleep(Duration::from_millis(250));
    // Counters every sample, with no wait between them.
    let read = templates.collect(Duration::ZERO);

    // What discovery found is there to hand over on its own too, once, whether
    // or not a sample has taken its copy.
    assert_eq!(templates.found(), read.discovered);
    assert!(templates.found().is_empty());

    let found = &read.discovered[0];
    assert_eq!(found.template, "win");
    assert_eq!(found.database, None);
    let build = found.values["build"].as_str().unwrap_or_default();
    assert!(build.parse::<u64>().is_ok(), "{found:?}");
    assert!(!found.values.contains_key("nothing"), "{found:?}");
    assert_eq!(found.values["processor"], json!(true), "{found:?}");
    assert_eq!(found.values["missing"], json!(false), "{found:?}");

    let rows = &read.rows["win"];
    let of = |block: &str| -> Vec<&Value> {
        rows.iter()
            .filter(|row| row[QUERY_FIELD] == block)
            .collect()
    };
    let cpu = of("cpu");
    assert!(!cpu.is_empty(), "{rows:?}");
    assert!(
        cpu.iter().all(|row| row["labels"]["core"] != TOTAL),
        "{rows:?}"
    );
    let memory = of("memory");
    assert!(memory[0]["available"].as_f64().unwrap() > 0.0, "{rows:?}");
    let idle = of("processes")
        .into_iter()
        .find(|row| row["labels"] == json!({ "core": "0" }))
        .unwrap_or_else(|| panic!("no Idle process joined to core 0 in {rows:?}"));
    assert!(idle["threads"].as_f64().unwrap() > 0.0, "{rows:?}");

    // Discovery waits for its interval, and counters read again.
    let again = templates.collect(Duration::ZERO);
    assert!(again.discovered.is_empty());
    assert!(!again.rows["win"].is_empty());

    // The same reads as entries, which the samples above left: a series for each
    // core, memory with none, and a process by the core it's joined to.
    let entries = templates.read(Duration::ZERO, time());
    let of = |metric: &str| -> Vec<&Entry> {
        let of = entries.iter().filter(|entry| entry.metric == metric);
        of.collect()
    };
    let busy = of("win.busy");
    assert!(!busy.is_empty(), "{entries:?}");
    assert!(
        busy.iter()
            .all(|entry| entry.series.len() == 1 && entry.series[0] != TOTAL),
        "{entries:?}"
    );
    let available = of("win.available");
    assert_eq!(available.len(), 1, "{entries:?}");
    assert!(available[0].series.is_empty(), "{entries:?}");
    assert!(
        matches!(available[0].reading, Reading::Value(_)),
        "{entries:?}"
    );
    assert!(
        of("win.threads").iter().any(|entry| entry.series == ["0"]),
        "{entries:?}"
    );
    assert!(entries.iter().all(|entry| entry.time == time()));
    for entry in &entries {
        assert!(templates.metrics().contains(&entry.metric), "{entry:?}");
    }
    // And a sample's rows are still there after them.
    assert!(!templates.collect(Duration::ZERO).rows["win"].is_empty());

    // A discover block that changed runs at once, and what it found before goes.
    let mut changed = work.clone();
    changed.discover[0].counter_sets.clear();
    templates.update(&[changed]);
    let after = templates.collect(Duration::ZERO);
    assert_eq!(templates.found(), after.discovered);
    let found = &after.discovered[0];
    assert!(found.values.contains_key("build"), "{found:?}");
    assert!(!found.values.contains_key("processor"), "{found:?}");
}

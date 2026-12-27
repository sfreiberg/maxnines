//! Samples said as entries: what tests build them with, and how the server takes
//! one from an agent.

use maxnines_protocol::entries::{self, Entry, EntryValue, Reading};

use super::*;
use crate::metrics::{Kind, Metric, Stored, StoredKind, Unit};
use crate::store::{Current, CurrentValue};
use maxnines_protocol::descriptions::Chart;

/// One metric's reading for one series, read at `time`.
pub(super) fn entry(metric: &str, series: &[&str], time: Timestamp, reading: Reading) -> Entry {
    Entry {
        metric: metric.to_string(),
        series: series.iter().map(|part| part.to_string()).collect(),
        time,
        reading,
        unit: None,
    }
}

/// A number as JSON has it, so `5` is whole and `5.5` isn't.
pub(super) fn number(json: &str) -> Reading {
    Reading::Value(EntryValue::Number(serde_json::from_str(json).unwrap()))
}

pub(super) fn text(text: &str) -> Reading {
    Reading::Value(EntryValue::Text(text.to_string()))
}

/// A yes or a no.
pub(super) fn flag(yes: bool) -> Reading {
    Reading::Value(EntryValue::Bool(yes))
}

/// Why there's nothing for a metric.
pub(super) fn error(message: &str) -> Reading {
    Reading::Error(message.to_string())
}

/// Each metric of an item's, read at one time: its series is the item alone.
pub(super) fn of_item(item: &str, time: Timestamp, read: Vec<(&str, Reading)>) -> Vec<Entry> {
    let entries = read.into_iter();
    entries
        .map(|(metric, reading)| entry(metric, &[item], time, reading))
        .collect()
}

/// Each metric of something a host has one of, read at one time.
pub(super) fn of_host(time: Timestamp, read: Vec<(&str, Reading)>) -> Vec<Entry> {
    let entries = read.into_iter();
    entries
        .map(|(metric, reading)| entry(metric, &[], time, reading))
        .collect()
}

/// A sample of entries, sent at `time`.
pub(super) fn entries(time: Timestamp, entries: Vec<Entry>) -> AgentMessage {
    AgentMessage::Sample(entries::Sample {
        time,
        entries,
        refused: Vec::new(),
    })
}

/// Reads until the server says it has the sample sent at `time`.
pub(super) async fn wait_for_ack(client: &mut Client, time: Timestamp) {
    loop {
        if let ServerMessage::Ack { time: acked } = read_server_message(client).await {
            assert_eq!(acked, time);
            return;
        }
    }
}

/// A metric as a store reads it from entries, with these parts to its series.
pub(super) fn stored(name: &str, labels: &[&str], kind: StoredKind) -> Metric {
    let (collector, _) = name.split_once('.').unwrap();
    let labels: Vec<String> = labels.iter().map(|label| label.to_string()).collect();
    Metric {
        name: name.to_string(),
        title: name.to_string(),
        unit: Unit::Number,
        collector: collector.to_string(),
        description: None,
        template: None,
        kind: Kind::Number,
        chart: Chart::WithData,
        series: &[],
        states: None,
        stored: Stored {
            labels,
            total: false,
            kind: Some(kind),
            per_item: false,
            worked_out: None,
        },
    }
}

/// Starts with a real metrics database, and something to read it with by metric
/// name.
pub(super) async fn start_storing() -> (TestServer, Arc<dyn MetricsReader>) {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("metrics.duckdb");
    let text = format!("metrics \"duckdb\" {{\n  path = {path:?}\n}}\n");
    let config = Config::parse(&text).unwrap();
    let store = store::open(&config.metrics, config.retention).unwrap();
    let reader = store.reader().unwrap();
    let server = start_on("", store, reader.clone(), Saved::default(), Some(folder)).await;
    (server, reader)
}

/// The names of the metrics a host has entries stored for.
fn stored_names(reader: &Arc<dyn MetricsReader>, host: &Identity) -> Vec<String> {
    let metrics = reader.stored_metrics(&host.id()).unwrap();
    metrics.into_iter().map(|metric| metric.name).collect()
}

/// What's current of a metric on a host, as each series and its value.
fn current(
    reader: &Arc<dyn MetricsReader>,
    host: &Identity,
    metric: &Metric,
) -> Vec<(Vec<String>, CurrentValue)> {
    let current: Vec<Current> = reader.current(&host.id(), &[metric]).unwrap();
    current
        .into_iter()
        .map(|current| (current.series, current.value))
        .collect()
}

#[tokio::test]
async fn a_sample_said_as_entries_is_stored_and_answered() {
    let (server, reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let sample = entries(
        at(5000),
        vec![
            entry("cpu.usage", &[], at(1000), number("12.5")),
            entry("disk.usage", &["/"], at(2000), number("60")),
            entry("disk.usage", &["/data"], at(2000), number("71")),
            entry("smart.model", &["disk0"], at(3000), text("Samsung SSD 990")),
            // An error isn't a store's to keep, and costs nothing sent with it.
            entry(
                "raid.degraded",
                &[],
                at(3000),
                Reading::Error("no arrays".to_string()),
            ),
        ],
    );
    send(&mut client, &sample).await;
    // It's answered by when it was sent, not by when anything in it was read.
    wait_for_ack(&mut client, at(5000)).await;

    assert_eq!(
        stored_names(&reader, &host),
        ["cpu.usage", "disk.usage", "smart.model"]
    );
    assert_eq!(
        current(
            &reader,
            &host,
            &stored("disk.usage", &["mount"], StoredKind::Number)
        ),
        [
            (vec!["/".to_string()], CurrentValue::Number(60.0)),
            (vec!["/data".to_string()], CurrentValue::Number(71.0)),
        ]
    );
    assert_eq!(
        current(
            &reader,
            &host,
            &stored("smart.model", &["drive"], StoredKind::Text)
        ),
        [(
            vec!["disk0".to_string()],
            CurrentValue::Text("Samsung SSD 990".to_string())
        )]
    );
}

#[tokio::test]
async fn an_entry_that_cannot_be_kept_is_skipped_and_the_rest_are_stored() {
    let (server, reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let read_at = "1970-01-01T00:00:01Z";
    let sample = json!({
        "type": "sample",
        "time": at(5000),
        "entries": [
            { "metric": "cpu.usage", "time": read_at, "value": 12.5 },
            // Not an entry at all.
            { "metric": "Not One", "time": read_at, "value": 1 },
            { "metric": "cpu.load", "time": read_at, "value": 1, "error": "no" },
            // Read at a time no store can hold.
            { "metric": "memory.usage", "series": ["Memory"],
              "time": store::latest_sample() + TimeDelta::milliseconds(1), "value": 61 },
            { "metric": "memory.usage", "series": ["Swap"],
              "time": "1970-01-01T00:00:01.0005Z", "value": 2 },
            // A series with a part longer than any store keeps.
            { "metric": "disk.usage", "series": ["x".repeat(513)], "time": read_at, "value": 9 },
            { "metric": "disk.usage", "series": ["x".repeat(512)], "time": read_at, "value": 8 },
            // And one with more parts than any metric has labels.
            { "metric": "disk.usage", "series": vec!["x"; 33], "time": read_at, "value": 7 },
            { "metric": "disk.usage", "series": ["/"], "time": read_at, "value": 60 },
        ],
    });
    client
        .send(Message::text(sample.to_string()))
        .await
        .unwrap();
    wait_for_ack(&mut client, at(5000)).await;

    assert_eq!(stored_names(&reader, &host), ["cpu.usage", "disk.usage"]);
    assert_eq!(
        current(
            &reader,
            &host,
            &stored("disk.usage", &["mount"], StoredKind::Number)
        ),
        [
            (vec!["/".to_string()], CurrentValue::Number(60.0)),
            (vec!["x".repeat(512)], CurrentValue::Number(8.0)),
        ]
    );
}

#[tokio::test]
async fn a_sample_of_entries_sent_again_is_answered_and_stored_once() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let sample = entries(
        at(5000),
        vec![entry("cpu.usage", &[], at(1000), number("12.5"))],
    );
    send(&mut client, &sample).await;
    wait_for_ack(&mut client, at(5000)).await;
    // As an agent does when it never heard the first was stored.
    send(&mut client, &sample).await;
    wait_for_ack(&mut client, at(5000)).await;

    // Whatever comes after is written after both, so there's nothing left to come.
    let next = entries(
        at(6000),
        vec![entry("cpu.usage", &[], at(6000), number("13"))],
    );
    send(&mut client, &next).await;
    wait_for_ack(&mut client, at(6000)).await;
    let times: Vec<Timestamp> = server
        .saved
        .samples
        .lock()
        .unwrap()
        .iter()
        .map(|sample| sample.2)
        .collect();
    assert_eq!(times, [at(5000), at(6000)]);
}

#[tokio::test]
async fn entries_sent_at_an_impossible_time_are_answered_but_never_stored() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let impossible = store::latest_sample() + TimeDelta::milliseconds(1);
    let read = vec![entry("cpu.usage", &[], at(1000), number("12.5"))];
    send(&mut client, &entries(impossible, read.clone())).await;
    wait_for_ack(&mut client, impossible).await;

    send(&mut client, &entries(at(5), read)).await;
    wait_for_ack(&mut client, at(5)).await;
    let times: Vec<Timestamp> = server
        .saved
        .samples
        .lock()
        .unwrap()
        .iter()
        .map(|sample| sample.2)
        .collect();
    assert_eq!(times, [at(5)], "and it blocked nothing");
}

#[tokio::test]
async fn a_full_write_queue_stops_entries_being_read_but_not_the_heartbeat() {
    let server = start_quick_to_drop().await;
    let host = identity();
    let client = server.connect_approved(&host, "web-1").await;
    let (mut sender, receiver) = client.split();
    let pings = count_pings(receiver);
    server.saved.paused.store(true, Ordering::Relaxed);

    // One lot being written, a full queue, and more waiting behind them.
    let count = 2 * WRITE_QUEUE_SIZE as i64 + 100;
    for time in 0..count {
        let read = vec![entry("cpu.usage", &[], at(time), number("12.5"))];
        let text = serde_json::to_string(&entries(at(time), read)).unwrap();
        sender.send(Message::text(text)).await.unwrap();
    }

    // Long enough to be taken for dead, had the wait counted as silence.
    sleep(server.state.heartbeat.timeout + Duration::from_millis(500)).await;
    more_pings(&pings).await;
    assert!(server.state.presence.get(&host.id()).unwrap().online);

    server.saved.paused.store(false, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(30);
    while (server.saved.samples.lock().unwrap().len() as i64) < count {
        assert!(Instant::now() < deadline, "samples went missing");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn when_a_host_started_is_taken_from_its_entry() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let booted_at = at(1_764_000_000_000);
    let read = vec![
        entry("host.uptime", &[], at(1000), number("60")),
        entry(
            "host.booted_at",
            &[],
            at(1000),
            text(&booted_at.to_rfc3339()),
        ),
    ];
    send(&mut client, &entries(at(5000), read)).await;

    let deadline = Instant::now() + Duration::from_secs(30);
    while server.state.database.boot_time(&host.id()).await.unwrap() != Some(booted_at) {
        assert!(Instant::now() < deadline, "the boot time was never saved");
        sleep(Duration::from_millis(10)).await;
    }
}

/// A moment a little before now, to the millisecond, as an agent's readings are
/// dated, so that a chart of the last hour has it.
pub(super) fn lately(secs_ago: i64) -> Timestamp {
    at(crate::times::now().timestamp_millis()) - TimeDelta::seconds(secs_ago)
}

#[tokio::test]
async fn what_a_host_says_is_charted_whether_or_not_anything_describes_it() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    let other = identity();
    let _other_client = server.connect_approved(&other, "web-2").await;

    let read = lately(30);
    let sample = entries(
        lately(0),
        vec![
            // Named in code, only described, and described by nothing at all.
            entry("cpu.usage", &[], read, number("12.5")),
            entry("memory.total", &[], read, number("8000000000")),
            entry("smart.model", &["disk0"], read, text("Samsung SSD 990")),
            entry("myapp.queue_depth", &["jobs"], read, number("7")),
            entry("myapp.workers", &[], read, number("3")),
            entry("myapp.mode", &[], read, text("busy")),
        ],
    );
    let AgentMessage::Sample(sent) = &sample else {
        unreachable!();
    };
    let sent_at = sent.time;
    send(&mut client, &sample).await;
    wait_for_ack(&mut client, sent_at).await;

    let key = Some(server.api_key.as_str());
    let get = async |path: String| json_body(&server.http("GET", &path, key).await);
    let series = async |metric: &str| {
        let body = get(format!("/api/v1/hosts/{id}/metrics/{metric}")).await;
        let names: Vec<String> = body["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|series| series["name"].as_str().unwrap().to_string())
            .collect();
        let value = body["series"][0]["points"][0]["avg"].as_f64();
        (body["unit"].as_str().unwrap().to_string(), names, value)
    };

    // A metric with one value has no series of its own to name, so it goes by
    // its title.
    let (unit, names, value) = series("cpu.usage").await;
    assert_eq!((unit.as_str(), value), ("percent", Some(12.5)));
    assert_eq!(names, ["CPU usage"]);
    let (unit, names, value) = series("memory.total").await;
    assert_eq!((unit.as_str(), value), ("bytes", Some(8_000_000_000.0)));
    assert_eq!(names, ["Memory installed"]);

    // What nothing describes is listed for the host that said it, and read under
    // its own name.
    let undescribed = get(format!("/api/v1/hosts/{id}/metrics")).await;
    let listed: Vec<(&str, &str)> = undescribed
        .as_array()
        .unwrap()
        .iter()
        .map(|metric| {
            (
                metric["name"].as_str().unwrap(),
                metric["unit"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("myapp.mode", "text"),
            ("myapp.queue_depth", "number"),
            ("myapp.workers", "number"),
        ]
    );
    assert_eq!(undescribed[1]["title"], "myapp.queue_depth");
    assert_eq!(undescribed[1]["collector"], "myapp");
    let (unit, names, value) = series("myapp.queue_depth").await;
    assert_eq!((unit.as_str(), value), ("number", Some(7.0)));
    assert_eq!(names, ["jobs"]);
    let (_, names, value) = series("myapp.workers").await;
    assert_eq!(
        (names, value),
        (vec!["myapp.workers".to_string()], Some(3.0))
    );

    // Nobody else has it, and nor is there anything nobody said.
    let none = get(format!("/api/v1/hosts/{}/metrics", other.id())).await;
    assert_eq!(none, json!([]));
    for path in [
        format!("/api/v1/hosts/{}/metrics/myapp.queue_depth", other.id()),
        format!("/api/v1/hosts/{id}/metrics/myapp.nothing"),
        "/api/v1/hosts/nope/metrics".to_string(),
    ] {
        let response = server.http("GET", &path, key).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }

    // The host's page charts each under its name, after what's described, and
    // text isn't charted.
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}/metrics")).await;
    assert_eq!(page.status, 200);
    for charted in [
        "CPU usage",
        "Memory installed",
        "myapp.queue_depth",
        "myapp.workers",
    ] {
        assert!(page.body.contains(charted), "{charted}");
    }
    assert!(!page.body.contains("myapp.mode"));
    assert!(!page.body.contains("Drive model"));
    let described = page.body.find("Memory installed").unwrap();
    assert!(described < page.body.find("myapp.queue_depth").unwrap());
    let data = format!("/hosts/{id}/metrics/myapp.queue_depth");
    let page = browser.get(&server, &data).await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("myapp.queue_depth"));
    let missing = format!("/hosts/{}/metrics/myapp.queue_depth", other.id());
    assert_eq!(browser.get(&server, &missing).await.status, 404);
    let page = browser
        .get(&server, &format!("/hosts/{}/metrics", other.id()))
        .await;
    assert!(!page.body.contains("myapp.queue_depth"));
}

const SHOP: &str = r#"
    template "shop" {
      name     = "Shop"
      database = "postgres"
      query "load" {
        sql     = "SELECT numbackends AS backends, xact_commit AS committed FROM pg_stat_database"
        metrics = {
          committed = { title = "Shop transactions committed", total = true }
          per_core  = { title = "Shop sessions a core", value = "backends / facts.cpu.logical_cores" }
          commits   = { title = "Shop commits", value = "rate(committed)", unit = "/s" }
        }
      }
    }
"#;

/// Nothing is stored for a template's `value` metric: the server works it out
/// each time it's read, from what the host said of the columns it names and from
/// the host's facts, which are in the main database.
#[tokio::test]
async fn a_templates_value_is_worked_out_as_it_is_read_with_the_hosts_facts() {
    let (server, reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "db-1").await;
    let template = crate::templates::load(SHOP, &json!({}), &server.state.catalog()).unwrap();
    let database = &server.state.database;
    database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();
    let facts = AgentMessage::Facts {
        facts: json!({ "cpu": { "logical_cores": 4 } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&id, 1).await;

    let second = lately(30);
    let first = second - TimeDelta::seconds(15);
    let read = |time: Timestamp, backends: &str, commits: &str| {
        vec![
            entry("shop.backends", &["main"], time, number(backends)),
            entry("shop.committed", &["main"], time, number(commits)),
        ]
    };
    let mut said = read(first, "8", "1000");
    said.extend(read(second, "12", "1060"));
    let sent_at = lately(0);
    send(&mut client, &entries(sent_at, said)).await;
    wait_for_ack(&mut client, sent_at).await;

    let key = Some(server.api_key.as_str());
    let points = async |metric: &str| {
        let path = format!("/api/v1/hosts/{id}/metrics/{metric}");
        let body = json_body(&server.http("GET", &path, key).await);
        assert_eq!(body["series"].as_array().unwrap().len(), 1, "{body}");
        assert_eq!(body["series"][0]["name"], "main");
        let points = body["series"][0]["points"].as_array().unwrap().clone();
        let highest = points.iter().filter_map(|point| point["max"].as_f64());
        let lowest = points.iter().filter_map(|point| point["min"].as_f64());
        (
            lowest.fold(f64::INFINITY, f64::min),
            highest.fold(f64::NEG_INFINITY, f64::max),
        )
    };
    // 8 and then 12 sessions on 4 cores.
    assert_eq!(points("shop.per_core").await, (2.0, 3.0));
    // 60 commits in the 15 seconds between the two readings.
    assert_eq!(points("shop.commits").await, (4.0, 4.0));

    // Only what was read is stored. A column of a type only the database knows is
    // read as the number it turned out to be, and a running total as its rate.
    assert_eq!(
        stored_names(&reader, &host),
        ["shop.backends", "shop.committed"]
    );
    assert_eq!(points("shop.backends").await, (8.0, 12.0));
    assert_eq!(points("shop.committed").await, (4.0, 4.0));
    // Everything it said is described by its template.
    let undescribed = server
        .http("GET", &format!("/api/v1/hosts/{id}/metrics"), key)
        .await;
    assert_eq!(json_body(&undescribed), json!([]));

    // The host's page charts what's worked out, under its title.
    let page = Browser::default()
        .get(&server, &format!("/hosts/{id}/metrics"))
        .await;
    assert!(page.body.contains("Shop sessions a core"));
    assert!(page.body.contains("Shop commits"));
}

/// A disk sends running totals, and the server works out how busy it was, how long
/// each read took and how many waited from two readings of them when they're read,
/// as it does a template's `value` metrics.
#[tokio::test]
async fn a_disks_busy_share_latency_and_queue_are_worked_out_from_its_totals_when_read() {
    let (server, reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "db-1").await;

    let second = lately(30);
    let first = second - TimeDelta::seconds(10);
    let read = |time: Timestamp, reads: &str, read_secs: &str, busy: &str, queued: &str| {
        vec![
            entry("disk.read_ops", &["/"], time, number(reads)),
            entry("disk._read_secs", &["/"], time, number(read_secs)),
            entry("disk._busy_secs", &["/"], time, number(busy)),
            entry("disk._queued_secs", &["/"], time, number(queued)),
        ]
    };
    let mut said = read(first, "1000", "2.0", "40.0", "100.0");
    said.extend(read(second, "1500", "3.0", "44.0", "115.0"));
    let sent_at = lately(0);
    send(&mut client, &entries(sent_at, said)).await;
    wait_for_ack(&mut client, sent_at).await;

    let key = Some(server.api_key.as_str());
    let points = async |metric: &str| {
        let path = format!("/api/v1/hosts/{id}/metrics/{metric}");
        let body = json_body(&server.http("GET", &path, key).await);
        let series = body["series"].as_array().unwrap();
        let points: Vec<(f64, f64)> = series
            .iter()
            .flat_map(|series| series["points"].as_array().unwrap())
            .map(|point| {
                (
                    point["min"].as_f64().unwrap(),
                    point["max"].as_f64().unwrap(),
                )
            })
            .collect();
        assert!(series.iter().all(|series| series["name"] == "/"), "{body}");
        points
    };
    // 500 reads in the 10 seconds between the two readings.
    assert_eq!(points("disk.read_ops").await, [(50.0, 50.0)]);
    // They took a second between them, so 2 milliseconds each.
    assert_eq!(points("disk.read_latency").await, [(0.002, 0.002)]);
    // Busy for 4 of the 10 seconds.
    assert_eq!(points("disk.busy").await, [(40.0, 40.0)]);
    // 15 seconds of waiting or under way in 10 is one and a half at a time.
    assert_eq!(points("disk.queue").await, [(1.5, 1.5)]);
    // Nothing was said of writes, so there's no knowing how long they took.
    assert_eq!(points("disk.write_latency").await, []);

    // Only the totals are stored, and nothing lists what's only there to work
    // others out from.
    assert_eq!(
        stored_names(&reader, &host),
        [
            "disk._busy_secs",
            "disk._queued_secs",
            "disk._read_secs",
            "disk.read_ops"
        ]
    );
    let listed = server
        .http("GET", &format!("/api/v1/hosts/{id}/metrics"), key)
        .await;
    assert_eq!(json_body(&listed), json!([]));
}

/// Sends a host's entries, and returns once they're stored.
pub(super) async fn say(client: &mut Client, said: Vec<Entry>) {
    // No two of a host's samples are sent at the same moment.
    static SENT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let nth = SENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sent_at = lately(0) + TimeDelta::milliseconds(nth);
    send(client, &entries(sent_at, said)).await;
    wait_for_ack(client, sent_at).await;
}

/// What's newest of a built-in metric now, as each host, series and value.
async fn newest_now(server: &TestServer, metric: &str) -> Vec<(String, String, f64)> {
    let metrics = &server.state.metrics;
    let metric = crate::metrics::find(metric).unwrap();
    let newest = metrics.newest(&metric, crate::times::now()).await.unwrap();
    newest
        .into_iter()
        .map(|reading| (reading.host_id, reading.series, reading.value))
        .collect()
}

async fn current_now(server: &TestServer) -> Value {
    let key = Some(server.api_key.as_str());
    json_body(&server.http("GET", "/api/v1/metrics/current", key).await)
}

/// A collector that reads once an hour has said how things are until it reads
/// again, so what it said 50 minutes ago is what's current.
#[tokio::test]
async fn a_reading_is_current_however_long_ago_it_was_read() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;

    let long_ago = lately(50 * 60);
    say(
        &mut client,
        vec![
            entry("updates.pending", &[], long_ago, number("7")),
            entry("cpu.usage", &[], long_ago, number("12.5")),
            // What the host read a moment ago, so it's still reporting.
            entry("memory.usage", &["Memory"], lately(5), number("61")),
        ],
    )
    .await;

    assert_eq!(
        newest_now(&server, "updates.pending").await,
        [(id.clone(), String::new(), 7.0)]
    );
    let current = current_now(&server).await;
    assert_eq!(current[&id]["cpu_percent"], 12.5);
    assert_eq!(current[&id]["memory_percent"], 61.0);
    // Until something newer is read, which takes its place.
    say(
        &mut client,
        vec![entry("updates.pending", &[], lately(60), number("2"))],
    )
    .await;
    assert_eq!(
        newest_now(&server, "updates.pending").await,
        [(id, String::new(), 2.0)]
    );
}

#[tokio::test]
async fn a_host_that_is_not_reporting_has_nothing_current() {
    let (server, _reader) = start_storing().await;
    let (gone, quiet, fine) = (identity(), identity(), identity());
    let mut gone_client = server.connect_approved(&gone, "gone").await;
    let mut quiet_client = server.connect_approved(&quiet, "quiet").await;
    let mut fine_client = server.connect_approved(&fine, "fine").await;

    let read =
        |secs_ago: i64, usage: &str| vec![entry("cpu.usage", &[], lately(secs_ago), number(usage))];
    say(&mut gone_client, read(5, "10")).await;
    // Connected, and silent for far more than a few of its intervals.
    say(&mut quiet_client, read(20 * 60, "20")).await;
    say(&mut fine_client, read(5, "30")).await;
    let hosts = async || {
        let mut hosts: Vec<String> = newest_now(&server, "cpu.usage")
            .await
            .into_iter()
            .map(|(host_id, ..)| host_id)
            .collect();
        hosts.sort();
        hosts
    };
    let mut expected = vec![gone.id(), fine.id()];
    expected.sort();
    assert_eq!(hosts().await, expected);

    // One whose agent went away has none from then on, though what it said is
    // moments old.
    drop(gone_client);
    server.wait_for_online(&gone.id(), false).await;
    assert_eq!(hosts().await, [fine.id()]);
    let current = current_now(&server).await;
    let listed: Vec<&String> = current.as_object().unwrap().keys().collect();
    assert_eq!(listed, [&fine.id()]);
    assert_eq!(current[fine.id()]["cpu_percent"], 30.0);

    // Until it's back and says something.
    let mut back = server.connect().await;
    handshake(&mut back, &gone, "gone", None).await;
    server.wait_for_online(&gone.id(), true).await;
    say(&mut back, read(1, "11")).await;
    assert_eq!(hosts().await, expected);
}

/// A template's query runs for a database while its `when` holds of what discovery
/// found there. Once it doesn't, or the database is gone, nothing newer will be
/// said of what it read, so what was last said isn't how things are.
#[tokio::test]
async fn a_template_query_that_no_longer_runs_has_nothing_current() {
    use maxnines_protocol::templates::work::Discovered;

    const ROLES: &str = r#"template "stock" {
  name     = "Stock"
  database = "postgres"
  discover "server" {
    sql = "SELECT 'primary' AS role"
  }
  query "orders" {
    sql = "SELECT count(*) AS waiting FROM orders"
  }
  query "standbys" {
    when = "role == 'primary'"
    sql  = "SELECT 1 AS lag"
    metrics = {
      lag_doubled = { value = "lag * 2" }
    }
  }
}"#;

    let (server, _reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "db-1").await;
    TestServer::next_config(&mut client).await;
    let databases = |names: &[&str]| AgentMessage::Facts {
        facts: json!({ "agent": { "databases": names
            .iter()
            .map(|name| (name.to_string(), json!("postgres")))
            .collect::<serde_json::Map<String, Value>>() } }),
    };
    send(&mut client, &databases(&["a", "b"])).await;
    server.wait_for_facts(&id, 1).await;
    let database = &server.state.database;
    let template = crate::templates::load(ROLES, &json!({}), &database.catalog()).unwrap();
    database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();
    TestServer::next_config(&mut client).await;
    let found = |role: &str, database: &str| Discovered {
        template: "stock".to_string(),
        database: Some(database.to_string()),
        values: json!({ "role": role }).as_object().unwrap().clone(),
    };
    let discovered = AgentMessage::Discovered {
        time: lately(30),
        found: vec![found("primary", "a"), found("primary", "b")],
    };
    send(&mut client, &discovered).await;
    TestServer::next_config(&mut client).await;

    say(
        &mut client,
        vec![
            entry("stock.lag", &["a"], lately(20), number("1")),
            entry("stock.lag", &["b"], lately(20), number("2")),
            entry("stock.waiting", &["a"], lately(20), number("3")),
            entry("stock.waiting", &["b"], lately(20), number("4")),
        ],
    )
    .await;
    let newest = async |name: &str| {
        let metric = database.catalog().find(name).unwrap().clone();
        let metrics = &server.state.metrics;
        let newest = metrics.newest(&metric, crate::times::now()).await.unwrap();
        let mut read: Vec<(String, f64)> = newest
            .into_iter()
            .inspect(|reading| assert_eq!(reading.host_id, id))
            .map(|reading| (reading.series, reading.value))
            .collect();
        read.sort_by(|a, b| a.0.cmp(&b.0));
        read
    };
    let both = |one: f64, two: f64| vec![("a".to_string(), one), ("b".to_string(), two)];
    assert_eq!(newest("stock.lag").await, both(1.0, 2.0));
    assert_eq!(newest("stock.lag_doubled").await, both(2.0, 4.0));

    // A replica isn't sent the query, so neither its own metric nor what's worked
    // out from it is current there. The other query's are as they were.
    let now_a_replica = AgentMessage::Discovered {
        time: lately(10),
        found: vec![found("replica", "a")],
    };
    send(&mut client, &now_a_replica).await;
    TestServer::next_config(&mut client).await;
    let only_b = |two: f64| vec![("b".to_string(), two)];
    assert_eq!(newest("stock.lag").await, only_b(2.0));
    assert_eq!(newest("stock.lag_doubled").await, only_b(4.0));
    assert_eq!(newest("stock.waiting").await, both(3.0, 4.0));

    // Nor is anything read of a database the host no longer has.
    send(&mut client, &databases(&["a"])).await;
    TestServer::next_config(&mut client).await;
    assert_eq!(newest("stock.lag").await, []);
    assert_eq!(newest("stock.waiting").await, [("a".to_string(), 3.0)]);
}

/// The server reads its own database with its templates itself, so what it read
/// is current while the server still reads that, as it is of any other host.
#[tokio::test]
async fn what_the_server_reads_of_its_own_database_is_current_while_it_reads_it() {
    use crate::remote_checks::LOCAL_HOST_ID;
    use crate::templates::own_database::OwnWork;
    use crate::templates::work::database_work;

    let server = start().await;
    let state = &server.state;
    // As a real server knows its own host.
    let hosts = state.database.load_hosts().await.unwrap();
    let local = hosts.into_iter().find(|host| host.id == LOCAL_HOST_ID);
    state.registry.insert_for_test(local.unwrap()).await;
    let own = OwnWork::default();
    let reporting = crate::reporting::Reporting::new(
        state.presence.clone(),
        state.registry.clone(),
        state.configs.clone(),
        state.database.clone(),
        own.clone(),
    );
    let built_in = crate::templates::built_in::all().unwrap();
    state
        .database
        .sync_templates(&built_in, crate::times::now())
        .await
        .unwrap();
    let postgres = built_in
        .into_iter()
        .find(|built_in| built_in.template.key == "postgres")
        .unwrap()
        .template;
    let series = ["maxnines".to_string()];
    let reads = async |metric: &str| {
        let items = reporting.items(LOCAL_HOST_ID).await.unwrap();
        items.reads_template_metric(metric, &series)
    };
    // Nothing reads it yet.
    assert!(!reads("postgres.connections_used").await);

    // A primary's: what every PostgreSQL reads, and what only a primary does.
    let primary = serde_json::json!({ "role": "primary", "version": "16.4" });
    *own.lock().unwrap() = vec![database_work(&postgres, "maxnines", primary.as_object())];
    assert!(reads("postgres.connections_used").await);
    assert!(reads("postgres.standby_repl_lag").await);
    assert!(!reads("postgres.lag").await);
    // Nor anything of a database it doesn't read.
    let items = reporting.items(LOCAL_HOST_ID).await.unwrap();
    assert!(!items.reads_template_metric("postgres.connections_used", &["other".to_string()]));
}

/// A check is something a host is told to run by name. Once it isn't, nothing
/// newer will be said of it, so what was last said of it isn't how things are.
#[tokio::test]
async fn a_check_its_host_is_no_longer_told_to_run_has_nothing_current() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    let checks = |names: &[&str]| {
        let checks: Vec<Value> = names
            .iter()
            .map(|name| json!({ "name": name, "kind": "tcp", "target": "localhost:80" }))
            .collect();
        RuleInput {
            name: "checks".to_string(),
            priority: 100,
            applies_to: Some("true".to_string()),
            operating_systems: Vec::new(),
            enabled: true,
            settings: json!({ "collectors": { "checks": { "checks": checks } } }),
        }
    };
    let database = &server.state.database;
    let rule = database
        .create_rule(&checks(&["site", "old"]))
        .await
        .unwrap();
    server.state.config_changed();

    say(
        &mut client,
        vec![
            entry("check.response", &["site"], lately(20), number("0.25")),
            entry("check.response", &["old"], lately(10), number("0.5")),
            entry("cpu.usage", &[], lately(5), number("12.5")),
        ],
    )
    .await;
    let running = async || {
        let mut newest = newest_now(&server, "check.response").await;
        newest.sort_by(|a, b| a.1.cmp(&b.1));
        newest
    };
    assert_eq!(
        running().await,
        [
            (id.clone(), "old".to_string(), 0.5),
            (id.clone(), "site".to_string(), 0.25)
        ]
    );

    assert!(
        database
            .update_rule(rule, &checks(&["site"]))
            .await
            .unwrap()
    );
    server.state.config_changed();
    assert_eq!(running().await, [(id.clone(), "site".to_string(), 0.25)]);
    // What isn't something it's told to read by name is as it was.
    assert_eq!(newest_now(&server, "cpu.usage").await.len(), 1);

    // With the collector turned off, it runs none.
    let mut off = checks(&["site"]);
    off.settings["collectors"]["checks"]["enabled"] = json!(false);
    assert!(database.update_rule(rule, &off).await.unwrap());
    server.state.config_changed();
    assert_eq!(running().await, []);
}

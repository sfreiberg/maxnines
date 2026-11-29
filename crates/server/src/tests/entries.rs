//! Samples said as entries: what tests build them with, and how the server takes
//! one from an agent.

use maxnines_protocol::entries::{self, Entry, EntryValue, Reading};

use super::*;
use crate::metrics::{Kind, Labelled, Metric, ShowChart, Source, Stored, StoredKind, Unit};
use crate::store::{Current, CurrentValue};

/// One metric's reading for one series, read at `time`.
pub(super) fn entry(metric: &str, series: &[&str], time: Timestamp, reading: Reading) -> Entry {
    Entry {
        metric: metric.to_string(),
        series: series.iter().map(|part| part.to_string()).collect(),
        time,
        reading,
    }
}

/// A number as JSON has it, so `5` is whole and `5.5` isn't.
pub(super) fn number(json: &str) -> Reading {
    Reading::Value(EntryValue::Number(serde_json::from_str(json).unwrap()))
}

pub(super) fn text(text: &str) -> Reading {
    Reading::Value(EntryValue::Text(text.to_string()))
}

/// A sample of entries, sent at `time`.
pub(super) fn entries(time: Timestamp, entries: Vec<Entry>) -> AgentMessage {
    AgentMessage::Sample(EitherSample::Entries(entries::Sample {
        time,
        entries,
        refused: Vec::new(),
    }))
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
    let (collector, field) = name.split_once('.').unwrap();
    let labels: Vec<String> = labels.iter().map(|label| label.to_string()).collect();
    Metric {
        name: name.to_string(),
        title: name.to_string(),
        unit: Unit::Number,
        collector: collector.to_string(),
        description: None,
        template: None,
        kind: Kind::Number,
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

/// Starts with a real metrics database, and something to read it with by metric
/// name.
async fn start_storing() -> (TestServer, Arc<dyn MetricsReader>) {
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

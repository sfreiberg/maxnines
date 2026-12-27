//! What's going wrong reading metrics, as an agent's connection keeps it from the
//! entries the agent sends.

use maxnines_protocol::entries::{Entry, Reading};
use sea_orm::{ConnectionTrait, Statement};

use super::entries::{entries, entry, number, wait_for_ack};
use super::*;
use crate::models::MetricError;

fn error(message: &str) -> Reading {
    Reading::Error(message.to_string())
}

fn failing(metric: &str, series: &[&str], message: &str, since: Timestamp) -> MetricError {
    MetricError {
        metric: metric.to_string(),
        series: series.iter().map(|part| part.to_string()).collect(),
        message: message.to_string(),
        since,
    }
}

/// What reading for pending updates said at `time`, in a sample sent then.
fn updates(time: Timestamp, reading: Reading) -> AgentMessage {
    entries(time, vec![entry("updates.pending", &[], time, reading)])
}

impl TestServer {
    /// Waits until what's kept as going wrong on a host is this, however long the
    /// database takes.
    async fn wait_for_errors(&self, host: &Identity, expected: &[MetricError]) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let database = &self.state.database;
            let kept = database.metric_errors(&host.id()).await.unwrap();
            if kept == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected:?}, kept {kept:?}"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// The ID of every row there is of something going wrong, in order. A row
    /// written again has a new one, and no ID is used twice.
    async fn error_rows(&self) -> Vec<i64> {
        let connection = self.state.database.connection();
        let sql = "SELECT id FROM metric_errors ORDER BY id";
        let query = Statement::from_string(connection.get_database_backend(), sql);
        let rows = connection.query_all_raw(query).await.unwrap();
        rows.iter()
            .map(|row| row.try_get_by_index(0).unwrap())
            .collect()
    }

    /// Connects an agent that's been approved before.
    async fn connect_again(&self, host: &Identity) -> Client {
        let mut client = self.connect().await;
        assert_eq!(
            handshake(&mut client, host, "web-1", None).await,
            RegistrationStatus::Approved
        );
        client
    }
}

#[tokio::test]
async fn an_error_is_written_when_it_starts_when_it_changes_and_when_it_ends() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let read: Vec<Entry> = vec![
        entry("cpu.usage", &[], at(1000), number("12.5")),
        entry("updates.pending", &[], at(1000), error("apt is locked")),
        entry("postgres.lag", &["main"], at(1000), error("timed out")),
    ];
    send(&mut client, &entries(at(1000), read)).await;
    server
        .wait_for_errors(
            &host,
            &[
                failing("postgres.lag", &["main"], "timed out", at(1000)),
                failing("updates.pending", &[], "apt is locked", at(1000)),
            ],
        )
        .await;

    // Saying something else, it's since it first said that.
    send(&mut client, &updates(at(2000), error("no network"))).await;
    server
        .wait_for_errors(
            &host,
            &[
                failing("postgres.lag", &["main"], "timed out", at(1000)),
                failing("updates.pending", &[], "no network", at(2000)),
            ],
        )
        .await;

    send(&mut client, &updates(at(3000), number("4"))).await;
    server
        .wait_for_errors(
            &host,
            &[failing("postgres.lag", &["main"], "timed out", at(1000))],
        )
        .await;
}

#[tokio::test]
async fn the_same_error_said_a_hundred_times_is_written_once() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    send(&mut client, &updates(at(1000), error("apt is locked"))).await;
    let first = [failing("updates.pending", &[], "apt is locked", at(1000))];
    server.wait_for_errors(&host, &first).await;
    let rows = server.error_rows().await;
    assert_eq!(rows.len(), 1);

    for again in 1..=100 {
        let time = at(1000 + again * 5000);
        send(&mut client, &updates(time, error("apt is locked"))).await;
    }
    // Something else going wrong is written after everything said before it, so
    // once it's there, there's nothing of the hundred left to come.
    let other = entry("raid.degraded", &[], at(900_000), error("no arrays"));
    send(&mut client, &entries(at(900_000), vec![other])).await;
    server
        .wait_for_errors(
            &host,
            &[
                failing("raid.degraded", &[], "no arrays", at(900_000)),
                first[0].clone(),
            ],
        )
        .await;

    // The first row is the one written at the start, and the next row written
    // after it is the other error's: nothing was written between them.
    assert_eq!(server.error_rows().await, [rows[0], rows[0] + 1]);
}

#[tokio::test]
async fn an_error_still_going_on_when_an_agent_connects_again_keeps_when_it_began() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    send(&mut client, &updates(at(1000), error("apt is locked"))).await;
    let first = [failing("updates.pending", &[], "apt is locked", at(1000))];
    server.wait_for_errors(&host, &first).await;
    let rows = server.error_rows().await;

    drop(client);
    server.wait_for_online(&host.id(), false).await;
    // As on a server that's just started, which knows only what the database
    // kept.
    server.state.metric_errors.forget(&host.id());
    let mut client = server.connect_again(&host).await;
    // What it kept while it was away says nothing of what's gone wrong since.
    send(&mut client, &updates(at(500), number("3"))).await;
    send(&mut client, &updates(at(60_000), error("apt is locked"))).await;
    let other = entry("raid.degraded", &[], at(60_000), error("no arrays"));
    send(&mut client, &entries(at(61_000), vec![other])).await;
    server
        .wait_for_errors(
            &host,
            &[
                failing("raid.degraded", &[], "no arrays", at(60_000)),
                first[0].clone(),
            ],
        )
        .await;
    assert_eq!(server.error_rows().await, [rows[0], rows[0] + 1]);

    // And it ends as any other does.
    send(&mut client, &updates(at(120_000), number("0"))).await;
    server
        .wait_for_errors(
            &host,
            &[failing("raid.degraded", &[], "no arrays", at(60_000))],
        )
        .await;
}

#[tokio::test]
async fn a_sample_is_answered_while_the_main_database_is_stalled() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let stalled = server.state.database.stall_for_test().await;

    // Each is answered once the metrics store has it, with nothing of what's
    // going wrong written, as nothing can be.
    send(&mut client, &updates(at(1000), error("apt is locked"))).await;
    wait_for_ack(&mut client, at(1000)).await;
    send(&mut client, &updates(at(2000), error("no network"))).await;
    wait_for_ack(&mut client, at(2000)).await;

    // What's going wrong now is written once it can be.
    drop(stalled);
    server
        .wait_for_errors(
            &host,
            &[failing("updates.pending", &[], "no network", at(2000))],
        )
        .await;
}

#[tokio::test]
async fn deleting_a_host_forgets_what_was_going_wrong_on_it() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    send(&mut client, &updates(at(1000), error("apt is locked"))).await;
    let first = [failing("updates.pending", &[], "apt is locked", at(1000))];
    server.wait_for_errors(&host, &first).await;

    let registry = &server.state.registry;
    registry
        .decide(&host.id(), HostState::Revoked)
        .await
        .unwrap();
    assert!(is_closed(&mut client).await);
    server.wait_for_online(&host.id(), false).await;
    server.state.delete_host(&host.id()).await.unwrap();
    assert!(server.error_rows().await.is_empty());

    // The same host, approved anew, starts with nothing going wrong: the same
    // error is one that began now.
    let mut client = server.connect_approved(&host, "web-1").await;
    send(&mut client, &updates(at(9000), error("apt is locked"))).await;
    let again = [failing("updates.pending", &[], "apt is locked", at(9000))];
    server.wait_for_errors(&host, &again).await;
}

impl TestServer {
    /// Waits until what's kept as going wrong on a host is as `wanted` says.
    async fn wait_for_errors_that(&self, host: &Identity, wanted: impl Fn(&[MetricError]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let database = &self.state.database;
            let kept = database.metric_errors(&host.id()).await.unwrap();
            if wanted(&kept) {
                return;
            }
            assert!(Instant::now() < deadline, "kept {kept:?}");
            sleep(Duration::from_millis(10)).await;
        }
    }
}

const STOCK: &str = r#"template "stock" {
  name     = "Stock"
  database = "postgres"
  query "orders" {
    sql = "SELECT count(*) AS waiting FROM orders"
  }
}"#;

/// A moment a little before now, to the millisecond, as an agent dates what it
/// reads.
fn secs_ago(secs: i64) -> Timestamp {
    at(crate::times::now().timestamp_millis()) - TimeDelta::seconds(secs)
}

/// An error an agent says of a metric is shown where its template runs, under the
/// query that reads the metric. Nothing ends an error for a query that isn't run,
/// so it's only shown while the query is, and what the query says when it runs
/// again takes its place.
#[tokio::test]
async fn an_error_for_a_query_is_shown_while_it_runs_and_replaced_when_it_runs_again() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "db-1").await;
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres" } } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&host.id(), 1).await;
    let database = &server.state.database;
    let template = crate::templates::load(STOCK, &json!({}), &database.catalog()).unwrap();
    let id = database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();

    let waiting = |time: Timestamp, reading: Reading| {
        entries(time, vec![entry("stock.waiting", &["a"], time, reading)])
    };
    let first = secs_ago(30);
    let missing = "relation orders does not exist";
    send(&mut client, &waiting(first, error(missing))).await;
    server
        .wait_for_errors(&host, &[failing("stock.waiting", &["a"], missing, first)])
        .await;

    let key = Some(server.api_key.as_str());
    let runs = async || {
        let path = format!("/api/v1/templates/{id}/runs");
        let runs = json_body(&server.http("GET", &path, key).await);
        assert_eq!(runs.as_array().unwrap().len(), 1, "{runs}");
        let on_host = format!("/api/v1/hosts/{}/templates", host.id());
        assert_eq!(json_body(&server.http("GET", &on_host, key).await), runs);
        runs[0].clone()
    };
    let run = runs().await;
    assert_eq!(run["database"], "a");
    assert_eq!(run["queries"], json!(["orders"]));
    assert_eq!(
        run["errors"],
        json!([{ "part": "query orders", "message": missing, "since": first }])
    );
    let mut browser = Browser::default();
    for path in [format!("/templates/{id}"), format!("/hosts/{}", host.id())] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(page.body.contains("query orders"), "{path}");
        assert!(page.body.contains(missing), "{path}");
    }

    // Turned off, the query isn't read there, so nothing says what's become of
    // its error. It's kept, and not shown.
    let mut off = template.clone();
    off.queries[0].enabled = false;
    let now = crate::times::now();
    assert!(database.update_template(id, &off, now).await.unwrap());
    let run = runs().await;
    assert_eq!(run["queries"], json!([]));
    assert_eq!(run["errors"], json!([]));
    assert_eq!(database.metric_errors(&host.id()).await.unwrap().len(), 1);
    let page = browser.get(&server, &format!("/hosts/{}", host.id())).await;
    assert!(!page.body.contains(missing));

    // On again, it's what the query last said until it says something else.
    let now = crate::times::now();
    assert!(database.update_template(id, &template, now).await.unwrap());
    assert_eq!(runs().await["errors"][0]["message"], missing);
    let second = secs_ago(10);
    let denied = "permission denied for table orders";
    send(&mut client, &waiting(second, error(denied))).await;
    server
        .wait_for_errors(&host, &[failing("stock.waiting", &["a"], denied, second)])
        .await;
    assert_eq!(
        runs().await["errors"],
        json!([{ "part": "query orders", "message": denied, "since": second }])
    );

    // And once it reads, nothing's going wrong.
    send(&mut client, &waiting(secs_ago(5), number("3"))).await;
    server.wait_for_errors(&host, &[]).await;
    assert_eq!(runs().await["errors"], json!([]));
}

#[tokio::test]
async fn what_a_collector_could_not_read_is_listed_for_its_host_while_it_runs() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    let other = identity();
    let _other_client = server.connect_approved(&other, "web-2").await;
    let watched = json!({ "collectors": { "files": { "paths": ["/var/log/app.log"] } } });
    server.create_rule("files", 100, "true", watched).await;

    let time = secs_ago(20);
    let read: Vec<Entry> = vec![
        // A collector that failed outright says so of each of its metrics.
        entry("smart.healthy", &[], time, error("smartctl is missing")),
        entry("smart.temperature", &[], time, error("smartctl is missing")),
        entry(
            "file.exists",
            &["/var/log/app.log"],
            time,
            error("permission denied"),
        ),
        // A file it's no longer told to watch, a collector that's off, and a
        // metric no collector describes.
        entry("file.exists", &["/gone"], time, error("no longer watched")),
        entry("gpu.usage", &[], time, error("there is no GPU")),
        entry("myapp.depth", &[], time, error("nothing describes it")),
    ];
    send(&mut client, &entries(time, read)).await;
    server
        .wait_for_errors_that(&host, |kept| kept.len() == 6)
        .await;

    let key = Some(server.api_key.as_str());
    let path = format!("/api/v1/hosts/{id}/collector-errors");
    let errors = json_body(&server.http("GET", &path, key).await);
    assert_eq!(
        errors,
        json!([
            {
                "collector": "files",
                "errors": [{
                    "metrics": ["file.exists"],
                    "series": ["/var/log/app.log"],
                    "message": "permission denied",
                    "since": time,
                }],
            },
            {
                "collector": "smart",
                "errors": [{
                    "metrics": ["smart.healthy", "smart.temperature"],
                    "series": [],
                    "message": "smartctl is missing",
                    "since": time,
                }],
            },
        ])
    );
    let none = format!("/api/v1/hosts/{}/collector-errors", other.id());
    assert_eq!(json_body(&server.http("GET", &none, key).await), json!([]));
    let unknown = server
        .http("GET", "/api/v1/hosts/nope/collector-errors", key)
        .await;
    assert!(unknown.starts_with("HTTP/1.1 404"), "{unknown}");

    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert_eq!(page.status, 200, "{}", page.body);
    for shown in [
        "<h2>Collectors going wrong</h2>",
        "smartctl is missing",
        "<code>smart.healthy</code>",
        "permission denied",
        "/var/log/app.log",
    ] {
        assert!(page.body.contains(shown), "{shown}\n{}", page.body);
    }
    for hidden in [
        "no longer watched",
        "there is no GPU",
        "nothing describes it",
    ] {
        assert!(!page.body.contains(hidden), "{hidden}");
    }
    assert!(page.has_only_our_scripts());
    let page = browser
        .get(&server, &format!("/hosts/{}", other.id()))
        .await;
    assert!(!page.body.contains("Collectors going wrong"));

    // Once the collector reads again, it's gone.
    let later = secs_ago(5);
    let read: Vec<Entry> = vec![
        entry(
            "smart.healthy",
            &["disk0"],
            later,
            Reading::Value(maxnines_protocol::entries::EntryValue::Bool(true)),
        ),
        entry("smart.temperature", &["disk0"], later, number("41")),
    ];
    send(&mut client, &entries(later, read)).await;
    server
        .wait_for_errors_that(&host, |kept| kept.len() == 4)
        .await;
    let errors = json_body(&server.http("GET", &path, key).await);
    assert_eq!(errors.as_array().unwrap().len(), 1, "{errors}");
    assert_eq!(errors[0]["collector"], "files");
}

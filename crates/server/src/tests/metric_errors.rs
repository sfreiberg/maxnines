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

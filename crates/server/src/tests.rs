//! Tests that run the real router over real sockets.

mod agentless;
mod alerting;
mod app_sign_ins;
mod audit;
mod built_in_rules;
mod dashboards;
mod docs;
mod entries;
mod events;
mod heartbeats;
mod mcp;
mod metric_errors;
mod proxies;
mod readings;
mod roles;
mod sign_ins;
mod template_parts;
mod template_runs;
mod templates;
mod two_factor;
mod unifi;
mod users;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum_csrf::CsrfConfig;
use chrono::TimeDelta;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use maxnines_protocol::auth::Identity;
use maxnines_protocol::entries::Reading;
use maxnines_protocol::{AgentConfig, AgentMessage, RegistrationStatus, ServerMessage};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::app_state::{AppState, Heartbeat};
use crate::config::Config;
use crate::controllers::app;
use crate::controllers::host_list::PAGE_SIZE;
use crate::facts::FlatFacts;
use crate::metrics::{Metrics, TimeRange};
use crate::models::{Database, FactVersion, RuleInput};
use crate::presence::Presence;
use crate::registration::{HostState, Registry, Rules};
use crate::server_stats::ServerStatus;
use crate::store::testing::{MemoryStore, Saved};
use crate::store::{self, MetricsReader, Store, WRITE_QUEUE_SIZE, spawn_writer};
use crate::times::Timestamp;
use crate::views::Views;
use crate::{Cli, Command, HostsCommand};

const AUDIENCE: &str = "wss://monitor.example.com/ws";

type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct TestServer {
    address: SocketAddr,
    /// A signed in user's session, which browsers use unless they're anonymous.
    session: String,
    /// A key for the API, as scripts use.
    api_key: String,
    state: AppState,
    saved: Saved,
    /// Holds the metrics database, for tests that use a real one.
    _folder: Option<tempfile::TempDir>,
}

fn identity() -> Identity {
    Identity::from_pkcs8(&Identity::generate().unwrap()).unwrap()
}

/// What the pages call the database these tests are running against.
pub fn main_database_engine() -> &'static str {
    match std::env::var("MAXNINES_TEST_DATABASE_URL") {
        Ok(url) if url.starts_with("postgres") => "PostgreSQL",
        Ok(_) => "MySQL",
        Err(_) => "SQLite",
    }
}

async fn start() -> TestServer {
    start_with("").await
}

/// A host with no agent, added as Hosts → Add a host does, for checks to be about.
async fn host_without_agent(server: &TestServer, hostname: &str) -> String {
    let registry = &server.state.registry;
    registry.add_agentless(hostname, "test").await.unwrap().id
}

async fn start_with(config: &str) -> TestServer {
    let saved = Saved::default();
    let store = Box::new(MemoryStore(saved.clone()));
    let reader = store.reader().unwrap();
    start_on(config, store, reader, saved, None).await
}

/// Pings often, so tests about pings needn't wait, and gives up on a quiet client only
/// after a long time. Most tests hold clients they don't read, and a busy host
/// running every test at once can leave a test unable to read for seconds.
const TEST_HEARTBEAT: Heartbeat = Heartbeat {
    interval: Duration::from_millis(50),
    timeout: Duration::from_secs(120),
    // Only the tests about clocks are asked, as the rest read what they expect next.
    clock_every: Duration::from_secs(3600),
};

/// How long the health check waits on a database in tests. A busy host running every
/// test at once can stall a thread for seconds, which a real server's limit would
/// call a failing database.
const TEST_HEALTH_LIMIT: Duration = Duration::from_secs(30);

/// For the tests about clocks, which wait to be asked.
async fn start_asking_the_time() -> TestServer {
    let saved = Saved::default();
    let store = Box::new(MemoryStore(saved.clone()));
    let reader = store.reader().unwrap();
    let heartbeat = Heartbeat {
        clock_every: Duration::from_millis(50),
        ..TEST_HEARTBEAT
    };
    start_with_heartbeat("", store, reader, saved, None, heartbeat, TEST_HEALTH_LIMIT).await
}

/// For the tests about giving up on a quiet client, which wait for it to happen.
async fn start_quick_to_drop() -> TestServer {
    let saved = Saved::default();
    let store = Box::new(MemoryStore(saved.clone()));
    let reader = store.reader().unwrap();
    let heartbeat = Heartbeat {
        timeout: Duration::from_secs(1),
        ..TEST_HEARTBEAT
    };
    start_with_heartbeat("", store, reader, saved, None, heartbeat, TEST_HEALTH_LIMIT).await
}

/// For the tests about a stalled database, which wait for the health check to give up.
async fn start_quick_to_call_it_failing() -> TestServer {
    let saved = Saved::default();
    let store = Box::new(MemoryStore(saved.clone()));
    let reader = store.reader().unwrap();
    let limit = Duration::from_secs(1);
    start_with_heartbeat("", store, reader, saved, None, TEST_HEARTBEAT, limit).await
}

/// Starts with a real metrics database, for tests of what's stored.
async fn start_with_metrics() -> TestServer {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("metrics.duckdb");
    let text = format!("metrics \"duckdb\" {{\n  path = {path:?}\n}}\n");
    let config = Config::parse(&text).unwrap();
    let store = store::open(&config.metrics, config.retention).unwrap();
    let reader = store.reader().unwrap();
    start_on("", store, reader, Saved::default(), Some(folder)).await
}

async fn start_on(
    config: &str,
    store: Box<dyn Store>,
    reader: Arc<dyn MetricsReader>,
    saved: Saved,
    folder: Option<tempfile::TempDir>,
) -> TestServer {
    start_with_heartbeat(
        config,
        store,
        reader,
        saved,
        folder,
        TEST_HEARTBEAT,
        TEST_HEALTH_LIMIT,
    )
    .await
}

async fn start_with_heartbeat(
    config: &str,
    mut store: Box<dyn Store>,
    reader: Arc<dyn MetricsReader>,
    saved: Saved,
    folder: Option<tempfile::TempDir>,
    heartbeat: Heartbeat,
    health_limit: Duration,
) -> TestServer {
    let text = format!("{config}\nmetrics \"duckdb\" {{\n  path = \"x\"\n}}\n");
    let config = Config::parse(&text).unwrap();

    let database = Database::for_test().await;
    // Tests start with the Default config rule alone, and no alert rules, so each
    // says what it relies on. The other built-in rules have tests of their own.
    let default_rule: Vec<_> = crate::built_in_rules::all()
        .unwrap()
        .into_iter()
        .filter(|built_in| built_in.key == "host")
        .collect();
    database
        .sync_built_in_rules(&default_rule, crate::times::now())
        .await
        .unwrap();
    for rule in database.list_alert_rules().await.unwrap() {
        database
            .delete_alert_rule(rule.id, crate::times::now())
            .await
            .unwrap();
    }
    let (user, _) = database
        .create_user(
            "test@example.com",
            "Tester",
            crate::roles::Role::Admin,
            crate::times::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let session = database
        .start_session(user.id, crate::times::now(), None)
        .await
        .unwrap();
    let (_, api_key) = database
        .create_api_key(
            "tests",
            user.id,
            crate::roles::Role::Admin,
            None,
            crate::times::now(),
        )
        .await
        .unwrap();
    let status = Arc::new(ServerStatus::new(None).unwrap());
    store.use_catalog(database.shared_catalog());
    let (writer, _thread) = spawn_writer(store, status.writes.clone());
    let proxies = crate::proxies::Proxies::new(config.trusted_networks().unwrap());
    proxies.set_decisions(&database.list_proxies().await.unwrap());
    let presence = Arc::new(Presence::refilling_slowly());
    let registry = Arc::new(Registry::new(
        Vec::new(),
        Rules::compile(&config.registration).unwrap(),
        config.registration.max_pending,
        database.clone(),
    ));
    let configs = Arc::new(crate::agent_configs::AgentConfigs::new(database.clone()));
    let reporting = crate::reporting::Reporting::new(
        presence.clone(),
        registry.clone(),
        configs.clone(),
        database.clone(),
        Default::default(),
    );
    let state = AppState {
        presence,
        registry,
        actions: crate::actions::Actions::new(database.clone()),
        configs,
        metric_errors: Arc::new(crate::metric_errors::MetricErrors::new(database.clone())),
        metrics: Metrics::new(reader, database.clone(), reporting),
        database,
        writer,
        senders: Default::default(),
        check_results: Arc::default(),
        page_reads: Arc::default(),
        status,
        heartbeat,
        audience: AUDIENCE.into(),
        proxies: Arc::new(proxies),
        views: Arc::new(Views::load().unwrap()),
        csrf: CsrfConfig::default(),
        web_url: "http://site.test".into(),
        public_web_url: None,
        sign_ins: Arc::default(),
        pings: Arc::default(),
        require_two_factor: Arc::default(),
        pending_sign_ins: Arc::default(),
        client_documents: Arc::default(),
        health_limit,
        template_upgrades: Arc::default(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = app(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await });

    TestServer {
        address,
        session,
        api_key,
        state,
        saved,
        _folder: folder,
    }
}

impl TestServer {
    /// The signed in user's ID.
    async fn user_id(&self) -> i64 {
        let database = &self.state.database;
        let user = database.active_user_by_email("test@example.com").await;
        user.unwrap().unwrap().id
    }

    async fn connect(&self) -> Client {
        connect_async(format!("ws://{}/ws", self.address))
            .await
            .unwrap()
            .0
    }

    async fn connect_from(&self, forwarded_for: &str) -> Client {
        let mut request = format!("ws://{}/ws", self.address)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("x-forwarded-for", forwarded_for.parse().unwrap());
        connect_async(request).await.unwrap().0
    }

    /// Connects an already approved agent.
    async fn connect_approved(&self, host: &Identity, hostname: &str) -> Client {
        let mut client = self.connect().await;
        assert_eq!(
            handshake(&mut client, host, hostname, None).await,
            RegistrationStatus::Pending
        );
        self.approve(host).await;

        let mut client = self.connect().await;
        assert_eq!(
            handshake(&mut client, host, hostname, None).await,
            RegistrationStatus::Approved
        );
        self.wait_for_online(&host.id(), true).await;
        client
    }

    async fn approve(&self, host: &Identity) {
        let id = host.id();
        let registry = &self.state.registry;
        registry.decide(&id, HostState::Approved).await.unwrap();
    }

    /// Returns as soon as it's so, so a long deadline costs nothing.
    async fn wait_for_online(&self, id: &str, online: bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self
                .state
                .presence
                .get(id)
                .is_some_and(|p| p.online == online)
            {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("{id} never reached online={online}");
    }

    async fn wait_for_sample(&self) -> (String, String, Timestamp) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some(sample) = self.saved.samples.lock().unwrap().first() {
                return sample.clone();
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("no sample arrived");
    }

    async fn http(&self, method: &str, path: &str, token: Option<&str>) -> String {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }
}

async fn read_server_message(client: &mut Client) -> ServerMessage {
    loop {
        match client.next().await.unwrap().unwrap() {
            Message::Text(text) => return serde_json::from_str(&text).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("unexpected message {other:?}"),
        }
    }
}

async fn read_nonce(client: &mut Client) -> String {
    match read_server_message(client).await {
        ServerMessage::Challenge { nonce, .. } => nonce,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

async fn read_status(client: &mut Client) -> RegistrationStatus {
    match read_server_message(client).await {
        ServerMessage::Registration { status } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn send(client: &mut Client, message: &AgentMessage) {
    let text = serde_json::to_string(message).unwrap();
    client.send(Message::text(text)).await.unwrap();
}

fn hello(host: &Identity, hostname: &str, signature: String, token: Option<&str>) -> AgentMessage {
    AgentMessage::Hello {
        hostname: hostname.to_string(),
        public_key: host.public_key(),
        signature,
        token: token.map(String::from),
        protocol: maxnines_protocol::PROTOCOL_VERSION,
        agent_version: AGENT_VERSION.to_string(),
    }
}

/// What the agents in these tests say they are: the agent released with the server.
const AGENT_VERSION: &str = crate::agent_versions::NEWEST_AGENT_VERSION;

async fn handshake(
    client: &mut Client,
    host: &Identity,
    hostname: &str,
    token: Option<&str>,
) -> RegistrationStatus {
    let nonce = read_nonce(client).await;
    let signature = host.sign(AUDIENCE, &nonce);
    send(client, &hello(host, hostname, signature, token)).await;
    read_status(client).await
}

/// The moment `ms` milliseconds after 1970, for samples that only need a time of
/// their own.
fn at(ms: i64) -> Timestamp {
    crate::times::from_ms(ms)
}

/// A sample sent at `time` that says nothing, for tests about samples themselves.
fn sample(time: Timestamp) -> AgentMessage {
    entries::entries(time, Vec::new())
}

/// True once the server has closed the connection.
async fn is_closed(client: &mut Client) -> bool {
    let reading = async {
        loop {
            match client.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), reading)
        .await
        .is_ok()
}

// ---- registration

/// Answers the challenge as an agent speaking `protocol`, and gives the server's
/// answer.
async fn hello_speaking(client: &mut Client, host: &Identity, protocol: u32) -> ServerMessage {
    let nonce = read_nonce(client).await;
    let signature = host.sign(AUDIENCE, &nonce);
    let mut said = serde_json::to_value(hello(host, "web-1", signature, None)).unwrap();
    said["protocol"] = json!(protocol);
    client.send(Message::text(said.to_string())).await.unwrap();
    read_server_message(client).await
}

fn reason(answer: ServerMessage) -> String {
    match answer {
        ServerMessage::Refused { reason } => reason,
        other => panic!("expected to be refused, got {other:?}"),
    }
}

#[tokio::test]
async fn the_challenge_says_which_protocols_the_server_takes() {
    let server = start().await;
    let mut client = server.connect().await;

    let ServerMessage::Challenge { protocols, .. } = read_server_message(&mut client).await else {
        panic!("expected a challenge");
    };
    assert_eq!(protocols, maxnines_protocol::Protocols::SUPPORTED);
}

/// The host as the API gives it.
async fn host_from_api(server: &TestServer, id: &str) -> Value {
    let path = format!("/api/v1/hosts/{id}");
    json_body(&server.http("GET", &path, Some(&server.api_key)).await)
}

#[tokio::test]
async fn an_approved_agent_too_old_for_the_server_is_refused_saying_to_upgrade_it() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    drop(server.connect_approved(&host, "web-1").await);
    server.wait_for_online(&id, false).await;

    let mut client = server.connect().await;
    let reason = reason(hello_speaking(&mut client, &host, 0).await);

    assert!(reason.contains("too old"), "{reason}");
    assert!(reason.contains("Upgrade the agent"), "{reason}");
    assert!(is_closed(&mut client).await);
    assert!(!server.state.presence.get(&id).unwrap().online);

    // People see why, not just that it's offline.
    let api = host_from_api(&server, &id).await;
    assert_eq!(api["needs_upgrading"], "agent", "{api}");
    assert_eq!(api["refused_protocol"], 0, "{api}");
    assert_eq!(api["refused_reason"], reason.as_str(), "{api}");
    assert!(api["refused_at"].is_string(), "{api}");
    assert_eq!(api["health"], "offline", "{api}");
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(
        page.body.contains(">Agent needs upgrading</span>"),
        "{}",
        page.body
    );
    assert!(page.body.contains(&reason), "{}", page.body);
    assert!(page.body.contains("Refused for "), "{}", page.body);
    let list = browser.get(&server, "/hosts?view=table").await;
    assert!(
        list.body.contains(">Agent needs upgrading</span>"),
        "{}",
        list.body
    );
    assert!(
        !list.body.contains(r#"aria-label="Offline""#),
        "{}",
        list.body
    );
}

/// Why a host's agent is refused, as kept, and as the server would load it again.
async fn refusal_of(server: &TestServer, id: &str) -> crate::registration::Refusal {
    let kept = server.state.registry.get(id).await.unwrap().refusal;
    let saved = server.state.database.load_hosts().await.unwrap();
    let saved = saved.into_iter().find(|saved| saved.id == id).unwrap();
    assert_eq!(saved.refusal, kept);
    kept
}

#[tokio::test]
async fn an_upgraded_agent_is_no_longer_refused() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect().await;
    reason(hello_speaking(&mut client, &host, 0).await);
    assert_eq!(
        server
            .state
            .registry
            .get(&id)
            .await
            .unwrap()
            .needs_upgrading(),
        Some(crate::registration::Upgrade::Agent)
    );
    assert_eq!(refusal_of(&server, &id).await.refused_protocol, Some(0));

    // Upgraded, it waits for approval like any other.
    let mut client = server.connect().await;
    assert_eq!(
        handshake(&mut client, &host, "web-1", None).await,
        RegistrationStatus::Pending
    );
    assert_eq!(
        refusal_of(&server, &id).await,
        crate::registration::Refusal::default()
    );
    let api = host_from_api(&server, &id).await;
    assert_eq!(api["needs_upgrading"], Value::Null, "{api}");
    assert_eq!(api["refused_reason"], Value::Null, "{api}");
    assert_eq!(api["refused_at"], Value::Null, "{api}");
}

/// A refused agent tries again every few minutes, and a fleet of them shouldn't
/// write each time.
#[tokio::test]
async fn a_refusal_is_kept_from_when_it_began_while_its_reason_stays_the_same() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect().await;
    let first_reason = reason(hello_speaking(&mut client, &host, 0).await);
    let first = refusal_of(&server, &id).await;
    assert_eq!(first.refused_reason.as_deref(), Some(first_reason.as_str()));

    let mut client = server.connect().await;
    reason(hello_speaking(&mut client, &host, 0).await);
    assert_eq!(refusal_of(&server, &id).await, first);
    let registry = &server.state.registry;
    assert!(!registry.refused(&id, 0, &first_reason).await.unwrap());

    // A different reason is a new refusal.
    let newer = maxnines_protocol::PROTOCOL_VERSION + 1;
    let mut client = server.connect().await;
    let reason = reason(hello_speaking(&mut client, &host, newer).await);
    let now = refusal_of(&server, &id).await;
    assert_eq!(now.refused_reason.as_deref(), Some(reason.as_str()));
    assert_eq!(now.refused_protocol, Some(newer));
    assert!(now.refused_at >= first.refused_at);
}

/// An agent trying too often is still told why, but nothing more is kept.
#[tokio::test]
async fn a_refusal_is_not_kept_for_an_agent_trying_too_often() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    drop(server.connect_approved(&host, "web-1").await);
    server.wait_for_online(&id, false).await;
    while server.state.presence.allow_connection(&id) {}

    let mut client = server.connect().await;
    let reason = reason(hello_speaking(&mut client, &host, 0).await);

    assert!(reason.contains("Upgrade the agent"), "{reason}");
    assert_eq!(
        refusal_of(&server, &id).await,
        crate::registration::Refusal::default()
    );
}

#[tokio::test]
async fn revoking_a_host_forgets_that_its_agent_was_refused() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    drop(server.connect_approved(&host, "web-1").await);
    server.wait_for_online(&id, false).await;
    let mut client = server.connect().await;
    reason(hello_speaking(&mut client, &host, 0).await);
    assert!(refusal_of(&server, &id).await.refused_at.is_some());

    let revoked = server
        .state
        .registry
        .decide(&id, HostState::Revoked)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(revoked.refusal, crate::registration::Refusal::default());
    assert_eq!(
        refusal_of(&server, &id).await,
        crate::registration::Refusal::default()
    );
    let api = host_from_api(&server, &id).await;
    assert_eq!(api["refused_reason"], Value::Null, "{api}");
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(!page.body.contains("Refused for"), "{}", page.body);
}

#[tokio::test]
async fn a_new_agent_too_old_for_the_server_waits_for_approval_and_is_told_to_upgrade() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;

    let reason = reason(hello_speaking(&mut client, &host, 0).await);

    assert!(reason.contains("too old"), "{reason}");
    assert!(is_closed(&mut client).await);
    let waiting = server.state.registry.get(&host.id()).await.unwrap();
    assert_eq!(waiting.state, HostState::Pending);
    let mut browser = Browser::default();
    let page = browser.get(&server, "/hosts").await;
    assert!(page.body.contains("Waiting for approval"), "{}", page.body);
    assert!(
        page.body.contains(">Agent needs upgrading</span>"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn an_agent_newer_than_the_server_is_told_to_upgrade_the_server_first() {
    let server = start().await;
    let host = identity();
    drop(server.connect_approved(&host, "web-1").await);

    let mut client = server.connect().await;
    let newer = maxnines_protocol::PROTOCOL_VERSION + 1;
    let reason = reason(hello_speaking(&mut client, &host, newer).await);

    assert!(reason.contains(&format!("protocol {newer}")), "{reason}");
    assert!(reason.contains("Upgrade the server first"), "{reason}");
    assert!(is_closed(&mut client).await);
    let api = host_from_api(&server, &host.id()).await;
    assert_eq!(api["needs_upgrading"], "server", "{api}");
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{}", host.id())).await;
    assert!(
        page.body.contains(">Server needs upgrading</span>"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn a_revoked_agent_is_only_told_it_is_rejected_whatever_it_speaks() {
    let server = start().await;
    let host = identity();
    drop(server.connect_approved(&host, "web-1").await);
    let registry = &server.state.registry;
    registry
        .decide(&host.id(), HostState::Revoked)
        .await
        .unwrap();

    let mut client = server.connect().await;
    let answer = hello_speaking(&mut client, &host, 0).await;

    assert_eq!(
        answer,
        ServerMessage::Registration {
            status: RegistrationStatus::Rejected
        }
    );
}

#[tokio::test]
async fn a_new_agent_is_pending_and_disconnected() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;

    let status = handshake(&mut client, &host, "web-1", None).await;

    assert_eq!(status, RegistrationStatus::Pending);
    assert!(is_closed(&mut client).await);
    assert!(server.state.presence.get(&host.id()).is_none());
}

#[tokio::test]
async fn a_pending_agent_can_not_send_samples() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;

    let _ = client
        .send(Message::text(
            serde_json::to_string(&sample(at(1))).unwrap(),
        ))
        .await;
    sleep(Duration::from_millis(100)).await;

    assert!(server.saved.samples.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_approved_agent_is_accepted_and_its_samples_are_attributed() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    send(&mut client, &sample(at(42))).await;

    assert_eq!(
        server.wait_for_sample().await,
        (host.id(), "web-1".to_string(), at(42))
    );
}

#[tokio::test]
async fn revoking_a_connected_agent_drops_it_and_keeps_it_out() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let id = host.id();
    let registry = &server.state.registry;
    registry.decide(&id, HostState::Revoked).await.unwrap();

    assert!(is_closed(&mut client).await);
    server.wait_for_online(&host.id(), false).await;

    let mut client = server.connect().await;
    assert_eq!(
        handshake(&mut client, &host, "web-1", None).await,
        RegistrationStatus::Rejected
    );
}

#[tokio::test]
async fn approving_one_agent_does_not_disturb_another() {
    let server = start().await;
    let first = identity();
    let mut client = server.connect_approved(&first, "web-1").await;

    server.connect_approved(&identity(), "web-2").await;

    send(&mut client, &sample(at(42))).await;
    assert_eq!(server.wait_for_sample().await.2, at(42));
}

// ---- authentication

#[tokio::test]
async fn a_signature_for_another_server_is_rejected() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;

    let nonce = read_nonce(&mut client).await;
    let signature = host.sign("wss://evil.example.com/ws", &nonce);
    send(&mut client, &hello(&host, "web-1", signature, None)).await;

    assert_eq!(read_status(&mut client).await, RegistrationStatus::Rejected);
    assert!(server.state.registry.list().await.is_empty());
}

#[tokio::test]
async fn a_replayed_signature_is_rejected() {
    let server = start().await;
    let host = identity();

    let mut first = server.connect().await;
    let nonce = read_nonce(&mut first).await;
    let captured = host.sign(AUDIENCE, &nonce);
    send(&mut first, &hello(&host, "web-1", captured.clone(), None)).await;
    read_status(&mut first).await;
    server.approve(&host).await;

    let mut second = server.connect().await;
    read_nonce(&mut second).await;
    send(&mut second, &hello(&host, "web-1", captured, None)).await;

    assert_eq!(read_status(&mut second).await, RegistrationStatus::Rejected);
}

#[tokio::test]
async fn an_approved_agents_public_key_is_useless_without_its_private_key() {
    let server = start().await;
    let host = identity();
    server.connect_approved(&host, "web-1").await;

    let attacker = identity();
    let mut client = server.connect().await;
    let nonce = read_nonce(&mut client).await;
    let forged = attacker.sign(AUDIENCE, &nonce);
    send(&mut client, &hello(&host, "web-1", forged, None)).await;

    assert_eq!(read_status(&mut client).await, RegistrationStatus::Rejected);
}

#[tokio::test]
async fn a_sample_before_the_handshake_ends_the_connection() {
    let server = start().await;
    let mut client = server.connect().await;

    read_nonce(&mut client).await;
    send(&mut client, &sample(at(1))).await;

    assert!(is_closed(&mut client).await);
    assert!(server.saved.samples.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_hostname_that_will_not_do_ends_the_connection() {
    let server = start().await;
    for hostname in [
        "x".repeat(256),
        String::new(),
        "  ".to_string(),
        "web\u{1b}[2J".to_string(),
    ] {
        let host = identity();
        let mut client = server.connect().await;

        let nonce = read_nonce(&mut client).await;
        let signature = host.sign(AUDIENCE, &nonce);
        send(&mut client, &hello(&host, &hostname, signature, None)).await;

        assert!(is_closed(&mut client).await, "{hostname:?}");
        assert!(
            server.state.registry.list().await.is_empty(),
            "{hostname:?}"
        );
    }
}

/// Anyone can open a connection, so what one can make the server hold in memory
/// is limited before the handshake as well as after it.
#[tokio::test]
async fn a_huge_message_ends_the_connection_before_and_after_the_handshake() {
    let server = start().await;
    let huge = "x".repeat(2 * 1024 * 1024);

    let mut client = server.connect().await;
    read_nonce(&mut client).await;
    let _ = client.send(Message::text(huge.clone())).await;
    assert!(is_closed(&mut client).await);

    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let _ = client.send(Message::text(huge)).await;
    assert!(is_closed(&mut client).await);
    assert!(server.saved.samples.lock().unwrap().is_empty());
}

/// One key, one connection: a second host with the same key would otherwise
/// share the agent's identity quietly.
#[tokio::test]
async fn a_newer_connection_replaces_the_older_one() {
    let server = start().await;
    let host = identity();
    let mut first = server.connect_approved(&host, "web-1").await;

    let mut second = server.connect().await;
    assert_eq!(
        handshake(&mut second, &host, "web-1", None).await,
        RegistrationStatus::Approved
    );

    assert!(is_closed(&mut first).await);
    assert!(server.state.presence.get(&host.id()).unwrap().online);
}

#[tokio::test]
async fn an_agent_connecting_too_often_is_told_to_wait() {
    let server = start().await;
    let host = identity();
    let _first = server.connect_approved(&host, "web-1").await;

    let mut clients = Vec::new();
    for _ in 1..10 {
        let mut client = server.connect().await;
        assert_eq!(
            handshake(&mut client, &host, "web-1", None).await,
            RegistrationStatus::Approved
        );
        clients.push(client);
    }

    let mut client = server.connect().await;
    assert_eq!(
        handshake(&mut client, &host, "web-1", None).await,
        RegistrationStatus::Pending
    );
    assert!(is_closed(&mut client).await);
}

#[tokio::test]
async fn facts_reported_too_often_are_dropped() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    for version in 0..8 {
        send(&mut client, &facts(&format!("24.{version}"))).await;
    }
    // Messages are judged in the order they come, so once a sample after them is
    // confirmed, every one of the facts has been kept or dropped.
    send(&mut client, &sample(at(1))).await;
    let confirmed = async {
        while let Some(Ok(message)) = client.next().await {
            if let Message::Text(text) = message
                && let Ok(ServerMessage::Ack { .. }) = serde_json::from_str(&text)
            {
                return;
            }
        }
        panic!("the connection ended");
    };
    tokio::time::timeout(Duration::from_secs(30), confirmed)
        .await
        .unwrap();

    // The family once, and each version kept.
    let history = server.wait_for_facts(&host.id(), 6).await;
    let versions: Vec<&str> = history
        .iter()
        .filter(|fact| fact.name == "os.version")
        .filter_map(|fact| fact.value.as_str())
        .collect();
    assert_eq!(versions.len(), 5, "{versions:?}");
}

#[tokio::test]
async fn the_hosts_page_says_when_a_waiting_agent_last_asked() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "new-box", None).await;

    let page = Browser::default().get(&server, "/hosts").await;

    assert!(page.body.contains("Waiting for approval"), "{}", page.body);
    assert!(page.body.contains("asked "), "{}", page.body);
}

#[tokio::test]
async fn the_online_count_is_out_of_approved_agents_only() {
    let server = start().await;
    let (kept, revoked) = (identity(), identity());
    let _client = server.connect_approved(&kept, "web-1").await;
    let _gone = server.connect_approved(&revoked, "web-2").await;
    server
        .state
        .registry
        .decide(&revoked.id(), HostState::Revoked)
        .await
        .unwrap();

    let page = Browser::default().get(&server, "/hosts").await;

    assert!(page.body.contains("1 of 1 online"), "{}", page.body);
}

#[tokio::test]
async fn a_connection_that_never_answers_the_challenge_is_closed() {
    let server = start_quick_to_drop().await;
    let mut client = server.connect().await;

    assert!(is_closed(&mut client).await);
    assert!(server.state.registry.list().await.is_empty());
}

// ---- automatic rules through real connections

#[tokio::test]
async fn a_token_rule_approves_over_a_real_connection() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("token");
    std::fs::write(&path, "enroll-me").unwrap();
    let config = format!(
        "registration {{\nrule \"token\" {{\n  action = \"approve\"\n  token_file = {:?}\n}}\n}}",
        path.display().to_string()
    );
    let server = start_with(&config).await;

    let mut client = server.connect().await;
    let status = handshake(&mut client, &identity(), "web-1", Some("enroll-me")).await;

    assert_eq!(status, RegistrationStatus::Approved);
}

const SUBNET_CONFIG: &str = r#"
trusted_proxies = ["127.0.0.1"]
registration {
  rule "subnet" {
    action       = "approve"
    source_cidrs = ["10.20.0.0/16"]
  }
}
"#;

#[tokio::test]
async fn a_source_rule_uses_the_address_from_a_trusted_proxy() {
    let server = start_with(SUBNET_CONFIG).await;

    let mut client = server.connect_from("10.20.1.2").await;
    let status = handshake(&mut client, &identity(), "web-1", None).await;

    assert_eq!(status, RegistrationStatus::Approved);
}

#[tokio::test]
async fn a_forged_forwarded_header_does_not_match_a_source_rule() {
    // Without trusted_proxies, the same header must count for nothing.
    let server = start_with(&SUBNET_CONFIG.replace(r#"["127.0.0.1"]"#, "[]")).await;

    let mut client = server.connect_from("10.20.1.2").await;
    let status = handshake(&mut client, &identity(), "web-1", None).await;

    assert_eq!(status, RegistrationStatus::Pending);
}

// ---- presence and heartbeats

#[tokio::test]
async fn a_clean_close_marks_the_agent_offline() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    client.close(None).await.unwrap();

    server.wait_for_online(&host.id(), false).await;
}

/// Reads until the server asks the time, and returns what to send back with it.
async fn asked_the_time(client: &mut Client) -> String {
    loop {
        if let ServerMessage::AskTime { nonce } = read_server_message(client).await {
            return nonce;
        }
    }
}

#[tokio::test]
async fn a_hosts_clock_is_asked_for_and_saved_under_the_servers_time() {
    let server = start_asking_the_time().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let before = crate::times::now();

    let an_hour_ahead = crate::times::now() + TimeDelta::hours(1);
    let answer = |nonce: &str| AgentMessage::Time {
        nonce: nonce.to_string(),
        answered_at: an_hour_ahead,
    };
    // A busy host can be asked again before its answer arrives, and that answer
    // then counts for nothing, so each question is answered until one has counted.
    let mut questions = Vec::new();
    while server.saved.samples.lock().unwrap().is_empty() {
        let nonce = asked_the_time(&mut client).await;
        // An answer to a question that was never asked is ignored, and so is the
        // right answer sent a second time.
        send(&mut client, &answer("made up")).await;
        send(&mut client, &answer(&nonce)).await;
        send(&mut client, &answer(&nonce)).await;
        assert!(!questions.contains(&nonce), "the same question twice");
        questions.push(nonce);
    }

    let saved = server.saved.samples.lock().unwrap().clone();
    assert!(saved.len() <= questions.len(), "{saved:?}");
    let (id, hostname, time) = &saved[0];
    assert_eq!((id, hostname.as_str()), (&host.id(), "web-1"));
    // Dated by the server, not by the clock that's an hour out.
    assert!(
        (before..an_hour_ahead - TimeDelta::minutes(1)).contains(time),
        "{time}"
    );
}

#[tokio::test]
async fn a_clock_nothing_was_said_of_is_going_wrong_until_it_is_read() {
    let server = start_asking_the_time().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let database = &server.state.database;

    // Asked again with the last question still unanswered.
    asked_the_time(&mut client).await;
    asked_the_time(&mut client).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    let said = loop {
        let said = database.metric_errors(&host.id()).await.unwrap();
        if !said.is_empty() {
            break said;
        }
        assert!(
            Instant::now() < deadline,
            "nothing was said to be going wrong"
        );
        sleep(Duration::from_millis(10)).await;
    };
    let metrics: Vec<&str> = said.iter().map(|error| error.metric.as_str()).collect();
    assert_eq!(metrics, ["clock.difference", "clock.round_trip"]);
    for error in &said {
        assert_eq!(error.message, crate::clock::UNANSWERED);
        assert!(error.series.is_empty());
    }

    // A busy host can be asked again before its answer arrives, so each question
    // is answered until one has counted.
    while !database.metric_errors(&host.id()).await.unwrap().is_empty() {
        let nonce = asked_the_time(&mut client).await;
        let answer = AgentMessage::Time {
            nonce,
            answered_at: crate::times::now(),
        };
        send(&mut client, &answer).await;
    }
}

/// Reads in the background as an agent would, counting the server's pings.
fn count_pings(receiver: futures_util::stream::SplitStream<Client>) -> Arc<AtomicU64> {
    let pings = Arc::new(AtomicU64::new(0));
    let counted = pings.clone();
    tokio::spawn(async move {
        let mut receiver = receiver;
        while let Some(Ok(message)) = receiver.next().await {
            if matches!(message, Message::Ping(_)) {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    pings
}

/// An address nothing can listen on, so connecting fails at once on every system. A
/// port that was free a moment ago can be given to another test meanwhile, and one
/// held without listening is refused on Linux but ignored on macOS until it times out.
const CLOSED_ADDRESS: &str = "127.0.0.1:0";

/// Waits for another ping to arrive, however long the host takes.
async fn more_pings(pings: &AtomicU64) {
    let before = pings.load(Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(30);
    while pings.load(Ordering::Relaxed) == before {
        assert!(Instant::now() < deadline, "pings stopped");
        sleep(Duration::from_millis(10)).await;
    }
}

mod health {
    use super::*;

    async fn health(server: &TestServer) -> (u16, Value) {
        let page = Browser::anonymous().get(server, "/health").await;
        (page.status, serde_json::from_str(&page.body).unwrap())
    }

    #[tokio::test]
    async fn a_working_server_says_so_to_anyone() {
        let server = start().await;

        let (status, body) = health(&server).await;

        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body,
            json!({
                "status": "ok",
                "checks": {
                    "database": "ok",
                    "metrics": "ok",
                    "writer": "ok",
                    "alerts": "ok",
                },
            })
        );
    }

    /// Some uptime monitors can only send `HEAD`, so the status has to tell them.
    #[tokio::test]
    async fn a_head_request_gets_the_status_with_no_body() {
        let server = start().await;

        let response = server.http("HEAD", "/health", None).await;

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(body.is_empty(), "{body}");
    }

    #[tokio::test]
    async fn a_head_request_hears_about_a_failure_too() {
        let server = start().await;
        server.state.database.break_for_test().await;

        let response = server.http("HEAD", "/health", None).await;

        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(body.is_empty(), "{body}");
    }

    #[tokio::test]
    async fn a_database_that_is_down_fails_the_check_without_saying_why() {
        let server = start().await;
        server.state.database.break_for_test().await;

        let (status, body) = health(&server).await;

        assert_eq!(status, 503);
        assert_eq!(body["status"], "failing");
        assert_eq!(body["checks"]["database"], "failing");
        assert_eq!(body["checks"]["metrics"], "ok");
    }

    #[tokio::test]
    async fn a_stalled_database_counts_as_failing_rather_than_hanging() {
        let server = start_quick_to_call_it_failing().await;
        let _stalled = server.state.database.stall_for_test().await;

        let (status, body) = health(&server).await;

        assert_eq!(status, 503);
        assert_eq!(body["checks"]["database"], "failing");
    }

    #[tokio::test]
    async fn alert_rules_that_have_stopped_fail_the_check() {
        let server = start().await;
        let long_ago = crate::times::now() - TimeDelta::minutes(2);
        let mut stale = ServerStatus::new(None).unwrap();
        stale.started_at = long_ago;
        let mut state = server.state.clone();
        state.status = Arc::new(stale);
        state.status.alert_pass_finished(long_ago);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = app(state).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });

        let response = get_health(address).await;
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(response.contains(r#""alerts":"failing""#), "{response}");
    }

    async fn get_health(address: SocketAddr) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }
}

#[tokio::test]
async fn a_stalled_database_does_not_hold_up_samples_or_heartbeats() {
    let server = start().await;
    let host = identity();
    let client = server.connect_approved(&host, "web-1").await;
    let (mut sender, receiver) = client.split();
    let pings = count_pings(receiver);
    let stalled = server.state.database.stall_for_test().await;

    let facts = AgentMessage::Facts {
        facts: json!({ "os": "linux" }),
    };
    for message in [&facts, &sample(at(1))] {
        let text = serde_json::to_string(message).unwrap();
        sender.send(Message::text(text)).await.unwrap();
    }

    assert_eq!(server.wait_for_sample().await.2, at(1));
    more_pings(&pings).await;

    drop(stalled);
    let facts = server.wait_for_facts(&host.id(), 1).await;
    assert_eq!(facts[0].name, "os");
}

#[tokio::test]
async fn a_dropped_connection_marks_the_agent_offline() {
    let server = start().await;
    let host = identity();
    let client = server.connect_approved(&host, "web-1").await;

    drop(client);

    server.wait_for_online(&host.id(), false).await;
}

#[tokio::test]
async fn an_agent_that_stops_responding_goes_offline() {
    let server = start_quick_to_drop().await;
    let host = identity();
    // Held open but never read, like a hung agent or a dead network.
    let _client = server.connect_approved(&host, "web-1").await;

    server.wait_for_online(&host.id(), false).await;
}

#[tokio::test]
async fn an_agent_answering_pings_stays_online() {
    let server = start_quick_to_drop().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    // Past the point where a quiet agent counts as gone. Reading is what answers
    // the pings.
    let deadline = Instant::now() + server.state.heartbeat.timeout + Duration::from_millis(500);
    // Stops at the deadline, or when the server closes the connection.
    while let Ok(Some(Ok(_))) = tokio::time::timeout_at(deadline, client.next()).await {}

    assert!(server.state.presence.get(&host.id()).unwrap().online);
}

#[tokio::test]
async fn invalid_messages_do_not_end_the_connection() {
    let server = start().await;
    let mut client = server.connect_approved(&identity(), "web-1").await;

    client.send(Message::text("not json")).await.unwrap();
    send(&mut client, &sample(at(42))).await;

    assert_eq!(server.wait_for_sample().await.2, at(42));
}

#[tokio::test]
async fn a_message_from_a_newer_agent_is_ignored() {
    let server = start().await;
    let mut client = server.connect_approved(&identity(), "web-1").await;

    let newer = json!({ "type": "logs", "lines": ["started"] });
    client.send(Message::text(newer.to_string())).await.unwrap();
    send(&mut client, &sample(at(42))).await;

    assert_eq!(server.wait_for_sample().await.2, at(42));
}

// ---- facts

impl TestServer {
    async fn wait_for_facts(&self, id: &str, count: usize) -> Vec<FactVersion> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let history = self.state.database.facts_history(id).await.unwrap();
            if history.len() >= count {
                return history;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("{id} never reached {count} facts");
    }
}

fn facts(version: &str) -> AgentMessage {
    AgentMessage::Facts {
        facts: json!({ "os": { "family": "linux", "version": version } }),
    }
}

#[tokio::test]
async fn facts_are_stored_with_their_history() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    send(&mut client, &facts("24.04")).await;
    send(&mut client, &facts("24.04")).await;
    send(&mut client, &facts("24.10")).await;

    let history = server.wait_for_facts(&host.id(), 3).await;

    // os.family stayed the same, so only os.version has a second row.
    let versions: Vec<_> = history.iter().filter(|f| f.name == "os.version").collect();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].value, "24.04");
    assert_eq!(versions[1].value, "24.10");
    assert_eq!(history.iter().filter(|f| f.name == "os.family").count(), 1);
}

#[tokio::test]
async fn custom_fact_names_with_dots_are_shown_nested() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;

    let dotted = AgentMessage::Facts {
        facts: json!({ "os": { "family": "linux" }, "custom": { "one.thing": "x" } }),
    };
    send(&mut client, &dotted).await;
    server.wait_for_facts(&id, 2).await;

    let response = server
        .http(
            "GET",
            &format!("/api/v1/hosts/{id}/facts"),
            Some(&server.api_key),
        )
        .await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let view: serde_json::Value = serde_json::from_str(body).unwrap();

    assert_eq!(view["reported"]["custom"]["one"]["thing"], "x");
    assert_eq!(view["reported"]["os"]["family"], "linux");
}

#[tokio::test]
async fn list_items_are_stored_under_indexed_names() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;

    let tagged = AgentMessage::Facts {
        facts: json!({ "custom": { "tags": ["web", "prod", "eu"] } }),
    };
    send(&mut client, &tagged).await;
    server.wait_for_facts(&id, 3).await;

    let response = server
        .http(
            "GET",
            &format!("/api/v1/hosts/{id}/facts"),
            Some(&server.api_key),
        )
        .await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let view: serde_json::Value = serde_json::from_str(body).unwrap();

    assert_eq!(
        view["reported"]["custom"]["tags"],
        json!(["web", "prod", "eu"])
    );

    let rows = server.state.database.current_facts(&id).await.unwrap();
    let names: Vec<&str> = rows.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        ["custom.tags[0]", "custom.tags[1]", "custom.tags[2]"]
    );
}

#[tokio::test]
async fn values_come_back_with_the_type_they_went_in_with() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;

    let typed = AgentMessage::Facts {
        facts: json!({
            "web": {
                "id": 1,
                "text_id": "1",
                "ratio": 1.5,
                "enabled": true,
                "big": 18_446_744_073_709_551_615_u64,
            },
        }),
    };
    send(&mut client, &typed).await;
    server.wait_for_facts(&id, 5).await;

    let response = server
        .http(
            "GET",
            &format!("/api/v1/hosts/{id}/facts"),
            Some(&server.api_key),
        )
        .await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let view: serde_json::Value = serde_json::from_str(body).unwrap();
    let web = &view["reported"]["web"];

    assert_eq!(web["id"], json!(1));
    assert_eq!(web["text_id"], json!("1"));
    assert_eq!(web["ratio"], json!(1.5));
    assert_eq!(web["enabled"], json!(true));
    assert_eq!(web["big"], json!(18_446_744_073_709_551_615_u64));
}

#[tokio::test]
async fn invalid_facts_are_skipped_without_ending_the_connection() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let not_an_object = AgentMessage::Facts { facts: json!([1]) };
    send(&mut client, &not_an_object).await;
    let too_long = AgentMessage::Facts {
        facts: json!({ "custom": { "note": "x".repeat(256) } }),
    };
    send(&mut client, &too_long).await;
    let oversized = AgentMessage::Facts {
        facts: json!({ "custom": { "note": "x".repeat(70_000) } }),
    };
    send(&mut client, &oversized).await;
    send(&mut client, &facts("24.04")).await;

    let history = server.wait_for_facts(&host.id(), 2).await;
    assert_eq!(history.len(), 2);
    assert!(history.iter().any(|f| f.value == "24.04"));
}

#[tokio::test]
async fn a_pending_agent_can_not_report_facts() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;

    let text = serde_json::to_string(&facts("24.04")).unwrap();
    let _ = client.send(Message::text(text)).await;
    sleep(Duration::from_millis(100)).await;

    let history = server.state.database.facts_history(&host.id()).await;
    assert!(history.unwrap().is_empty());
}

#[tokio::test]
async fn the_admin_api_separates_trusted_and_reported_facts() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;

    // An agent claiming to be approved or to have another ID changes nothing.
    let lying = AgentMessage::Facts {
        facts: json!({ "trusted": { "state": "revoked" }, "host_id": "someone-else" }),
    };
    send(&mut client, &lying).await;
    server.wait_for_facts(&id, 2).await;

    let response = server
        .http(
            "GET",
            &format!("/api/v1/hosts/{id}/facts"),
            Some(&server.api_key),
        )
        .await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let view: serde_json::Value = serde_json::from_str(body).unwrap();

    assert_eq!(view["trusted"]["host_id"], json!(id));
    assert_eq!(view["trusted"]["state"], "approved");
    assert_eq!(view["trusted"]["decided_by"], "admin");
    assert_eq!(view["trusted"]["online"], true);
    assert_eq!(view["trusted"]["source_address"], "127.0.0.1");
    assert_eq!(view["reported"]["host_id"], "someone-else");
    assert_eq!(view["reported"]["trusted"]["state"], "revoked");
}

#[tokio::test]
async fn the_facts_api_needs_the_token_and_a_known_agent() {
    let server = start().await;
    let host = identity();
    server.connect_approved(&host, "web-1").await;
    let id = host.id();

    for path in [
        format!("/api/v1/hosts/{id}/facts"),
        format!("/api/v1/hosts/{id}/facts/history"),
        format!("/api/v1/hosts/{id}/drives"),
        format!("/api/v1/hosts/{id}/raid"),
        format!("/api/v1/hosts/{id}/updates"),
        format!("/api/v1/hosts/{id}/services"),
    ] {
        let response = server.http("GET", &path, None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    }
    for path in [
        "/api/v1/hosts/nope/facts",
        "/api/v1/hosts/nope/facts/history",
        "/api/v1/hosts/nope/drives",
        "/api/v1/hosts/nope/raid",
        "/api/v1/hosts/nope/updates",
        "/api/v1/hosts/nope/services",
    ] {
        let response = server.http("GET", path, Some(&server.api_key)).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }
}

#[tokio::test]
async fn the_history_api_returns_every_change_in_order() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    send(&mut client, &facts("24.04")).await;
    send(&mut client, &facts("24.10")).await;
    server.wait_for_facts(&id, 3).await;

    let path = format!("/api/v1/hosts/{id}/facts/history");
    let response = server.http("GET", &path, Some(&server.api_key)).await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let history: Vec<FactVersion> = serde_json::from_str(body).unwrap();

    assert_eq!(history.len(), 3);
    assert_eq!(history.last().unwrap().value, "24.10");
}

// ---- agent config

impl TestServer {
    /// Reads what a connected agent is sent until the config arrives.
    async fn next_config(client: &mut Client) -> (String, AgentConfig) {
        let reading = async {
            loop {
                if let ServerMessage::Config { version, config } = read_server_message(client).await
                {
                    return (version, config);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), reading)
            .await
            .expect("no config arrived")
    }

    async fn create_rule(&self, name: &str, priority: i32, condition: &str, settings: Value) {
        let input = RuleInput {
            name: name.to_string(),
            priority,
            applies_to: Some(condition.to_string()),
            operating_systems: Vec::new(),
            enabled: true,
            settings,
        };
        self.state.database.create_rule(&input).await.unwrap();
        self.state.config_changed();
    }

    async fn request(&self, method: &str, path: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.api_key,
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }
}

#[tokio::test]
async fn an_approved_agent_is_sent_the_default_config() {
    let server = start().await;
    let mut client = server.connect_approved(&identity(), "web-1").await;

    let (version, config) = TestServer::next_config(&mut client).await;

    assert_eq!(version, config.version().unwrap());
    assert_eq!(config.interval, Duration::from_secs(15));
    assert_eq!(config.collectors.len(), 10);
    assert!(config.collectors["system"].enabled);
    assert!(config.collectors["smart"].enabled);
    assert!(config.collectors["raid"].enabled);
    assert!(config.collectors["updates"].enabled);
    assert!(config.collectors["time_sync"].enabled);
}

#[tokio::test]
async fn a_rule_change_reaches_connected_agents() {
    let server = start().await;
    let mut client = server.connect_approved(&identity(), "web-1").await;
    TestServer::next_config(&mut client).await;

    server
        .create_rule("faster", 100, "true", json!({ "interval_secs": 5 }))
        .await;

    let (_, config) = TestServer::next_config(&mut client).await;
    assert_eq!(config.interval, Duration::from_secs(5));
}

#[tokio::test]
async fn an_agent_gets_a_new_config_when_its_facts_start_matching_a_rule() {
    let server = start().await;
    server
        .create_rule(
            "linux",
            100,
            r#"facts.os.family == "linux""#,
            json!({ "interval_secs": 7 }),
        )
        .await;
    let mut client = server.connect_approved(&identity(), "web-1").await;

    let (_, first) = TestServer::next_config(&mut client).await;
    assert_eq!(first.interval, Duration::from_secs(15));

    send(&mut client, &facts("24.04")).await;

    let (_, second) = TestServer::next_config(&mut client).await;
    assert_eq!(second.interval, Duration::from_secs(7));
}

#[tokio::test]
async fn an_unchanged_config_is_not_sent_again() {
    let server = start().await;
    let mut client = server.connect_approved(&identity(), "web-1").await;
    TestServer::next_config(&mut client).await;

    // Matches nothing, so the config stays the same.
    server
        .create_rule("nothing", 100, "false", json!({ "interval_secs": 5 }))
        .await;

    let next = tokio::time::timeout(
        Duration::from_millis(150),
        TestServer::next_config(&mut client),
    );
    assert!(next.await.is_err());
}

#[tokio::test]
async fn an_agent_is_only_sent_collectors_it_supports() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    TestServer::next_config(&mut client).await;

    let older = AgentMessage::Facts {
        facts: json!({ "agent": { "collectors": ["cpu", "memory"] } }),
    };
    send(&mut client, &older).await;

    let (_, config) = TestServer::next_config(&mut client).await;
    let names: Vec<&str> = config.collectors.keys().map(String::as_str).collect();
    assert_eq!(names, ["cpu", "memory"]);
}

#[tokio::test]
async fn a_hosts_page_says_why_collectors_are_left_out() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    TestServer::next_config(&mut client).await;
    let path = format!("/hosts/{}", host.id());
    let mut browser = Browser::default();

    let older = AgentMessage::Facts {
        facts: json!({ "agent": { "version": "0.0.1", "collectors": ["cpu", "memory"] } }),
    };
    send(&mut client, &older).await;
    TestServer::next_config(&mut client).await;
    let page = browser.get(&server, &path).await;
    assert!(
        page.body.contains("left out of this agent's config, as")
            && page
                .body
                .contains("this version of the agent can't run them. Upgrade it to"),
        "{}",
        page.body
    );

    let current = AgentMessage::Facts {
        facts: json!({
            "agent": {
                "version": crate::agent_versions::NEWEST_AGENT_VERSION,
                "collectors": ["cpu"],
            },
            "os": { "long_version": "Plan 9 4" },
        }),
    };
    send(&mut client, &current).await;
    TestServer::next_config(&mut client).await;
    let page = browser.get(&server, &path).await;
    assert!(
        page.body.contains("they don't run on Plan 9 4."),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn an_agents_config_result_is_recorded_and_shown() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    let (version, _) = TestServer::next_config(&mut client).await;

    let result = AgentMessage::ConfigResult {
        version: version.clone(),
        error: Some("x".repeat(5000)),
        skipped_collectors: Vec::new(),
    };
    send(&mut client, &result).await;

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.state.database.config_status(&id).await.unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "no status arrived");
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(status.version, version);
    assert_eq!(status.error.unwrap().len(), 1000);

    let path = format!("/api/v1/hosts/{id}/config");
    let response = server.request("GET", &path, "").await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let view: Value = serde_json::from_str(body).unwrap();

    assert_eq!(view["desired"]["version"], json!(version));
    assert_eq!(view["desired"]["config"]["interval_secs"], 15);
    assert_eq!(view["desired"]["matched_rules"], json!(["Host"]));
    assert_eq!(view["reported"]["version"], json!(version));
}

#[tokio::test]
async fn collectors_an_agent_does_not_know_are_kept_and_shown() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, "web-1").await;
    let (version, _) = TestServer::next_config(&mut client).await;

    // Only collectors this server has could have been sent.
    let made_up = AgentMessage::ConfigResult {
        version: "made-up".to_string(),
        error: None,
        skipped_collectors: vec!["zfs".to_string()],
    };
    send(&mut client, &made_up).await;
    let result = AgentMessage::ConfigResult {
        version: version.clone(),
        error: None,
        skipped_collectors: ["sensors", "gpu", "sensors"].map(String::from).to_vec(),
    };
    send(&mut client, &result).await;

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.state.database.config_status(&id).await.unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "no status arrived");
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(status.version, version);
    assert_eq!(status.skipped_collectors, ["gpu", "sensors"]);

    let path = format!("/api/v1/hosts/{id}/config");
    let view = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(
        view["reported"]["skipped_collectors"],
        json!(["gpu", "sensors"])
    );
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(
        page.body.contains(
            "This agent doesn't know <code>gpu</code> and <code>sensors</code>, which are \
             newer, so it needs upgrading to run them."
        ),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn rules_can_be_managed_through_the_api() {
    let server = start().await;

    let body = r#"{"name":"web","priority":100,"applies_to":"facts.custom.role == \"web\"","settings":{"interval_secs":5}}"#;
    let created = server.request("POST", "/api/v1/rules", body).await;
    assert!(created.starts_with("HTTP/1.1 201"), "{created}");
    let id: Value = serde_json::from_str(created.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let path = format!("/api/v1/rules/{}", id["id"]);

    let shown = server.request("GET", &path, "").await;
    assert!(shown.contains(r#""interval_secs":5"#), "{shown}");

    let changed =
        r#"{"name":"web","priority":100,"applies_to":null,"enabled":false,"settings":{}}"#;
    let updated = server.request("PUT", &path, changed).await;
    assert!(updated.starts_with("HTTP/1.1 204"), "{updated}");

    let listed = server.request("GET", "/api/v1/rules", "").await;
    assert!(listed.contains(r#""enabled":false"#), "{listed}");

    let deleted = server.request("DELETE", &path, "").await;
    assert!(deleted.starts_with("HTTP/1.1 204"), "{deleted}");
    let gone = server.request("GET", &path, "").await;
    assert!(gone.starts_with("HTTP/1.1 404"), "{gone}");
}

#[tokio::test]
async fn invalid_rules_are_refused_with_a_reason() {
    let server = start().await;

    let cases = [
        (
            r#"{"name":"","priority":1,"applies_to":null,"settings":{}}"#,
            "name",
        ),
        (
            r#"{"name":"a","priority":1,"applies_to":"1 +","settings":{}}"#,
            "condition",
        ),
        (
            r#"{"name":"a","priority":1,"applies_to":null,"settings":{"intervl":5}}"#,
            "settings",
        ),
        (
            r#"{"name":"a","priority":1,"applies_to":null,"settings":{"interval_secs":0}}"#,
            "at least 1",
        ),
        (
            r#"{"name":"a","priority":1,"applies_to":null,"settings":{"collectors":{"nope":{}}}}"#,
            "unknown collector",
        ),
        (
            r#"{"name":"Host","priority":1,"applies_to":null,"settings":{}}"#,
            "already exists",
        ),
    ];

    for (body, reason) in cases {
        let response = server.request("POST", "/api/v1/rules", body).await;
        assert!(response.starts_with("HTTP/1.1 422"), "{body}: {response}");
        assert!(response.contains(reason), "{body}: {response}");
    }
    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_rules_api_needs_the_token() {
    let server = start().await;
    let response = server.http("GET", "/api/v1/rules", None).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
}

// ---- web pages

/// A browser: keeps the CSRF cookie and reads tokens out of forms.
#[derive(Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
    /// Stays signed out until it signs in, unlike other browsers in these tests.
    anonymous: bool,
}

struct Page {
    status: u16,
    headers: String,
    body: String,
}

impl Page {
    /// Whether the only scripts here are the ones embedded in the binary, so nothing
    /// an agent or a person typed has become a script.
    fn has_only_our_scripts(&self) -> bool {
        self.body
            .match_indices("<script")
            .all(|(at, _)| self.body[at..].starts_with(r#"<script src="/assets/js/"#))
    }

    fn token(&self) -> String {
        let marker = r#"name="authenticity_token" value=""#;
        let start = self.body.find(marker).expect("no form on this page") + marker.len();
        let end = self.body[start..].find('"').unwrap();
        self.body[start..start + end].to_string()
    }

    fn header(&self, name: &str) -> Option<&str> {
        let prefix = format!("{}: ", name.to_lowercase());
        self.headers.lines().find_map(|line| {
            line.to_lowercase()
                .starts_with(&prefix)
                .then(|| &line[prefix.len()..])
        })
    }
}

impl Browser {
    fn anonymous() -> Self {
        Self {
            anonymous: true,
            ..Self::default()
        }
    }

    fn cookie_header(&self, server: &TestServer) -> String {
        let mut cookies = self.cookies.clone();
        if !self.anonymous {
            cookies
                .entry("maxnines_session".to_string())
                .or_insert_with(|| server.session.clone());
        }
        let pairs = cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"));
        pairs.collect::<Vec<_>>().join("; ")
    }

    async fn send(&mut self, server: &TestServer, request: String) -> Page {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let response = String::from_utf8_lossy(&bytes);

        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        for line in headers.lines() {
            if line.to_lowercase().starts_with("set-cookie: ") {
                let cookie = line["set-cookie: ".len()..].split(';').next().unwrap();
                let (name, value) = cookie.split_once('=').unwrap();
                self.cookies.insert(name.to_string(), value.to_string());
            }
        }
        Page {
            status: headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
            headers: headers.to_string(),
            body: body.to_string(),
        }
    }

    async fn get(&mut self, server: &TestServer, path: &str) -> Page {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: x\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            self.cookie_header(server)
        );
        self.send(server, request).await
    }

    async fn post(&mut self, server: &TestServer, path: &str, fields: &[(&str, &str)]) -> Page {
        let body: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("{name}={}", encode(value)))
            .collect();
        let body = body.join("&");
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nCookie: {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.cookie_header(server),
            body.len()
        );
        self.send(server, request).await
    }

    async fn get_gzipped(&mut self, server: &TestServer, path: &str) -> Page {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: x\r\nCookie: {}\r\nAccept-Encoding: gzip\r\n\
             Connection: close\r\n\r\n",
            self.cookie_header(server)
        );
        self.send(server, request).await
    }

    /// Opens a page and submits its form, as a person would.
    async fn submit(
        &mut self,
        server: &TestServer,
        form_page: &str,
        path: &str,
        fields: &[(&str, &str)],
    ) -> Page {
        let token = self.get(server, form_page).await.token();
        let mut all = vec![("authenticity_token", token.as_str())];
        all.extend_from_slice(fields);
        self.post(server, path, &all).await
    }
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

const RULE_FIELDS: [(&str, &str); 7] = [
    ("name", "Web servers"),
    ("priority", "100"),
    ("clause_fact_0", "custom.role"),
    ("clause_operator_0", "equals"),
    ("clause_value_0", "web"),
    ("enabled", "on"),
    ("interval_secs", "30"),
];

#[tokio::test]
async fn every_page_renders() {
    let server = start().await;
    let host = identity();
    server.connect_approved(&host, "web-1").await;
    let rule = server.state.database.list_rules().await.unwrap()[0].id;
    let mut browser = Browser::default();

    for path in [
        "/".to_string(),
        "/settings".to_string(),
        "/settings/audit-log".to_string(),
        "/hosts".to_string(),
        format!("/hosts/{}", host.id()),
        "/rules".to_string(),
        "/rules/new".to_string(),
        format!("/rules/{rule}/edit"),
        "/map".to_string(),
        "/map/rules".to_string(),
        "/map/rules/new".to_string(),
        format!("/map/rules/new?host={}", host.id()),
    ] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}: {}", page.body);
        assert!(page.body.contains("MaxNines"), "{path}");
    }
}

#[tokio::test]
async fn the_home_page_is_the_overview() {
    let server = start().await;
    let page = Browser::default().get(&server, "/").await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("All clear"), "{}", page.body);
}

#[tokio::test]
async fn unknown_pages_are_a_friendly_not_found() {
    let server = start().await;
    let mut browser = Browser::default();

    for path in ["/nope", "/hosts/nope", "/rules/9999/edit"] {
        let page = browser.get(&server, path).await;
        assert_eq!(page.status, 404, "{path}");
        assert!(page.body.contains("Page not found"), "{path}");
    }
}

#[tokio::test]
async fn embedded_assets_are_served_and_nothing_else_is() {
    let server = start().await;
    let mut browser = Browser::default();

    let css = browser.get(&server, "/assets/css/application.css").await;
    assert_eq!(css.status, 200);
    assert_eq!(css.header("content-type"), Some("text/css"));

    for path in [
        "/assets/js/htmx.min.js",
        "/assets/js/idiomorph-ext.min.js",
        "/assets/js/application.js",
        "/assets/js/charts.js",
        "/assets/js/map.js",
        "/assets/js/cel_complete.js",
        "/assets/js/template_import.js",
    ] {
        let script = browser.get(&server, path).await;
        assert_eq!(script.status, 200, "{path}");
        assert_eq!(
            script.header("content-type"),
            Some("text/javascript"),
            "{path}"
        );
    }

    // Every logo the stylesheet asks for.
    for system in ["macos", "linux", "windows", "freebsd", "openbsd"] {
        let path = format!("/assets/os/{system}.svg");
        assert!(css.body.contains(&path), "{path}");
        let logo = browser.get(&server, &path).await;
        assert_eq!(logo.status, 200, "{path}");
        assert_eq!(logo.header("content-type"), Some("image/svg+xml"), "{path}");
    }

    for path in [
        "/assets/nope.css",
        "/assets/../Cargo.toml",
        "/assets/%2e%2e/Cargo.toml",
        "/assets/..%2f..%2fCargo.toml",
    ] {
        let page = browser.get(&server, path).await;
        assert_eq!(page.status, 404, "{path}");
        assert!(!page.body.contains("[package]"), "{path}");
    }
}

const THEMES_CSS: &str = include_str!("../assets/static/css/themes.css");

/// Each theme's name with its colours, as they're written in themes.css.
fn themes() -> Vec<(&'static str, HashMap<&'static str, &'static str>)> {
    THEMES_CSS
        .split(r#"[data-theme=""#)
        .skip(1)
        .map(|block| {
            let (name, rest) = block.split_once('"').unwrap();
            let colours = rest
                .split_once('{')
                .unwrap()
                .1
                .split_once('}')
                .unwrap()
                .0
                .lines()
                .filter_map(|line| line.trim().strip_prefix("--")?.strip_suffix(';'))
                .filter_map(|line| line.split_once(": "))
                .collect();
            (name, colours)
        })
        .collect()
}

/// How bright a colour like #0f1114 looks, as WCAG defines it.
fn luminance(colour: &str) -> f64 {
    let channel = |at: usize| {
        let value = f64::from(u8::from_str_radix(&colour[at..at + 2], 16).unwrap()) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

fn contrast(first: &str, second: &str) -> f64 {
    let (first, second) = (luminance(first), luminance(second));
    (first.max(second) + 0.05) / (first.min(second) + 0.05)
}

#[test]
fn every_theme_is_readable() {
    const TEXT: f64 = 4.5;
    const GRAPHIC: f64 = 3.0;
    let pairs = [
        ("text", "background", TEXT),
        ("text", "surface", TEXT),
        ("text", "sunken", TEXT),
        ("text", "raised", TEXT),
        ("muted", "background", TEXT),
        ("muted", "surface", TEXT),
        ("muted", "sunken", TEXT),
        ("muted", "raised", TEXT),
        ("muted", "neutral-surface", TEXT),
        ("accent-text", "accent", TEXT),
        ("accent-text", "accent-hover", TEXT),
        ("accent-ink", "background", TEXT),
        ("accent-ink", "surface", TEXT),
        ("accent-ink", "accent-surface", TEXT),
        ("good", "good-surface", TEXT),
        ("good", "surface", TEXT),
        ("bad", "bad-surface", TEXT),
        ("bad", "surface", TEXT),
        ("bad-text", "bad", TEXT),
        ("warn", "warn-surface", TEXT),
        ("warn", "surface", TEXT),
        ("code-comment", "sunken", TEXT),
        ("code-keyword", "sunken", TEXT),
        ("code-string", "sunken", TEXT),
        ("code-number", "sunken", TEXT),
        ("code-name", "sunken", TEXT),
        ("meter", "surface", GRAPHIC),
        ("meter-hot", "surface", GRAPHIC),
    ];

    let themes = themes();
    assert!(themes.len() >= 5);
    for (theme, colours) in &themes {
        for (foreground, background, least) in pairs {
            let ratio = contrast(colours[foreground], colours[background]);
            assert!(
                ratio >= least,
                "{theme}: {foreground} on {background} is only {ratio:.2}:1"
            );
        }
    }
}

#[test]
fn every_theme_sets_the_same_colours() {
    let themes = themes();
    let (_, first) = &themes[0];
    for (theme, colours) in &themes {
        let mut names: Vec<_> = colours.keys().collect();
        let mut expected: Vec<_> = first.keys().collect();
        names.sort();
        expected.sort();
        assert_eq!(names, expected, "{theme}");
    }
}

#[test]
fn everyone_can_choose_every_theme() {
    for (theme, _) in themes() {
        assert!(crate::models::is_theme(theme), "{theme}");
    }
}

#[tokio::test]
async fn pages_load_the_theme_before_they_draw() {
    let server = start().await;
    let page = Browser::default().get(&server, "/hosts").await;

    let theme = page.body.find(r#"<script src="/assets/js/theme.js">"#);
    assert!(theme.unwrap() < page.body.find("<body").unwrap());
    let mut browser = Browser::default();
    for path in [
        "/assets/js/theme.js",
        "/assets/css/themes.css",
        "/assets/fonts/inter.woff2",
        "/assets/fonts/jetbrains-mono.woff2",
    ] {
        assert_eq!(browser.get(&server, path).await.status, 200, "{path}");
    }
}

#[tokio::test]
async fn the_site_can_be_installed_as_an_app() {
    let server = start().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/").await;
    for tag in [
        r#"<link rel="manifest" href="/assets/manifest.webmanifest">"#,
        r#"<link rel="apple-touch-icon" href="/assets/icons/apple-touch-icon.png">"#,
        r#"<meta name="apple-mobile-web-app-capable" content="yes">"#,
    ] {
        assert!(page.body.contains(tag), "{tag}");
    }
    // theme.js fills this in, so it has to come first.
    let colour = page.body.find(r#"<meta name="theme-color""#).unwrap();
    assert!(colour < page.body.find("/assets/js/theme.js").unwrap());

    let response = browser.get(&server, "/assets/manifest.webmanifest").await;
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("content-type"),
        Some("application/manifest+json")
    );
    let manifest: Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(manifest["display"], "standalone");
    assert_eq!(manifest["start_url"], "/");

    let mut icons: Vec<(String, u32)> = manifest["icons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|icon| {
            let size = icon["sizes"].as_str().unwrap().split('x').next().unwrap();
            let path = icon["src"].as_str().unwrap().to_string();
            (path, size.parse().unwrap())
        })
        .collect();
    assert!(icons.iter().any(|(_, size)| *size == 192));
    assert!(icons.iter().any(|(_, size)| *size == 512));
    icons.push(("/assets/icons/apple-touch-icon.png".to_string(), 180));
    for (path, size) in icons {
        let file = crate::views::StaticFiles::get(path.strip_prefix("/assets/").unwrap());
        let data = file.unwrap_or_else(|| panic!("{path} is missing")).data;
        let width = u32::from_be_bytes(data[16..20].try_into().unwrap());
        assert!(data.starts_with(b"\x89PNG"), "{path}");
        assert_eq!(width, size, "{path}");
    }
}

#[tokio::test]
async fn only_pages_that_update_themselves_say_they_are_live() {
    let server = start().await;
    let mut browser = Browser::default();

    for path in ["/", "/hosts", "/alerts", "/server"] {
        let page = browser.get(&server, path).await;
        assert!(page.body.contains(r#"id="live-status""#), "{path}");
    }
    for path in ["/settings", "/rules/new", "/settings/api-keys"] {
        let page = browser.get(&server, path).await;
        assert!(!page.body.contains(r#"id="live-status""#), "{path}");
    }
}

#[tokio::test]
async fn pages_carry_security_headers() {
    let server = start().await;
    let page = Browser::default().get(&server, "/hosts").await;

    let policy = page.header("content-security-policy").unwrap();
    assert!(policy.contains("default-src 'none'"), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
}

#[tokio::test]
async fn a_rule_created_in_the_browser_is_stored_and_reaches_agents() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    TestServer::next_config(&mut client).await;
    let role = AgentMessage::Facts {
        facts: json!({ "custom": { "role": "web" } }),
    };
    send(&mut client, &role).await;
    server.wait_for_facts(&host.id(), 1).await;

    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/rules/new", "/rules", &RULE_FIELDS)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let rules = server.state.database.list_rules().await.unwrap();
    let rule = &rules.last().unwrap().rule;
    assert_eq!(rule.name, "Web servers");
    assert_eq!(rule.priority, 100);
    assert_eq!(rule.settings, json!({ "interval_secs": 30 }));

    let (_, config) = TestServer::next_config(&mut client).await;
    assert_eq!(config.interval, Duration::from_secs(30));

    let list = browser.get(&server, "/rules").await;
    assert!(list.body.contains("Web servers"));
    assert!(list.body.contains("every 30s"));
}

/// An agent that hasn't reported facts counts for the same rules on the Rules
/// page as it gets a config for, including ones about facts it doesn't have.
#[tokio::test]
async fn the_rules_page_counts_agents_without_facts_the_same_as_their_config() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    server
        .create_rule(
            "Needs setup",
            10,
            "!has(facts.os)",
            json!({ "interval_secs": 5 }),
        )
        .await;
    let config = server.state.config_for(&host.id()).await.unwrap();
    assert!(
        config.matched_rules.contains(&"Needs setup".to_string()),
        "{:?}",
        config.matched_rules
    );

    let page = Browser::default().get(&server, "/rules").await;

    let row = &page.body[page.body.find("Needs setup").unwrap()..];
    let row = &row[..row.find("</tr>").unwrap()];
    assert!(row.contains(r#"<td class="number">1</td>"#), "{row}");
}

#[tokio::test]
async fn a_rule_can_be_edited_and_deleted_in_the_browser() {
    let server = start().await;
    let mut browser = Browser::default();
    browser
        .submit(&server, "/rules/new", "/rules", &RULE_FIELDS)
        .await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;
    let edit = format!("/rules/{id}/edit");

    let form = browser.get(&server, &edit).await;
    assert!(
        form.body.contains(r#"value="Web servers""#),
        "{}",
        form.body
    );

    let page = browser
        .submit(
            &server,
            &edit,
            &format!("/rules/{id}"),
            &[
                ("name", "Renamed"),
                ("priority", "5"),
                ("collector_cpu", "off"),
            ],
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let rule = server
        .state
        .database
        .get_rule(id)
        .await
        .unwrap()
        .unwrap()
        .rule;
    assert_eq!(rule.name, "Renamed");
    assert!(!rule.enabled);
    assert_eq!(rule.applies_to, None);
    assert_eq!(
        rule.settings,
        json!({ "collectors": { "cpu": { "enabled": false } } })
    );

    let page = browser
        .submit(&server, &edit, &format!("/rules/{id}/delete"), &[])
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert_eq!(server.state.database.get_rule(id).await.unwrap(), None);
}

#[tokio::test]
async fn an_invalid_rule_shows_why_and_keeps_what_was_typed() {
    let server = start().await;
    let mut browser = Browser::default();

    let cases: [(&[(&str, &str)], &str); 5] = [
        (&[("name", ""), ("priority", "1")], "needs a name"),
        (&[("name", "a"), ("priority", "high")], "priority"),
        (
            &[
                ("name", "a"),
                ("priority", "1"),
                ("condition_mode", "expression"),
                ("applies_to", "1 +"),
            ],
            "invalid condition",
        ),
        (
            &[("name", "a"), ("priority", "1"), ("interval_secs", "0")],
            "at least 1",
        ),
        (&[("name", "Host"), ("priority", "1")], "already exists"),
    ];

    for (fields, reason) in cases {
        let page = browser
            .submit(&server, "/rules/new", "/rules", fields)
            .await;
        assert_eq!(page.status, 422, "{fields:?}: {}", page.body);
        assert!(page.body.contains(reason), "{fields:?}: {}", page.body);
    }

    let typed = [
        ("name", "Keep me"),
        ("priority", "1"),
        ("condition_mode", "expression"),
        ("applies_to", "1 +"),
    ];
    let page = browser
        .submit(&server, "/rules/new", "/rules", &typed)
        .await;
    assert!(page.body.contains(r#"value="Keep me""#), "{}", page.body);
    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
}

#[tokio::test]
async fn agents_can_be_approved_and_revoked_in_the_browser() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;

    let path = format!("/hosts/{id}");
    let mut browser = Browser::default();

    let page = browser
        .submit(&server, &path, &format!("{path}/approve"), &[])
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(server.state.registry.is_approved(&id).await);

    let page = browser
        .submit(&server, &path, &format!("{path}/revoke"), &[])
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(!server.state.registry.is_approved(&id).await);
}

#[tokio::test]
async fn every_form_refuses_a_missing_or_wrong_csrf_token() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;
    let rule = server.state.database.list_rules().await.unwrap()[0].id;

    let paths = [
        "/rules".to_string(),
        format!("/rules/{rule}"),
        format!("/rules/{rule}/delete"),
        format!("/hosts/{id}/approve"),
        format!("/hosts/{id}/revoke"),
    ];
    let mut browser = Browser::default();
    browser.get(&server, "/rules/new").await;

    for path in &paths {
        let missing = browser
            .post(&server, path, &[("name", "x"), ("priority", "1")])
            .await;
        assert_eq!(missing.status, 403, "{path}");

        let wrong = [
            ("authenticity_token", "wrong"),
            ("name", "x"),
            ("priority", "1"),
        ];
        let page = browser.post(&server, path, &wrong).await;
        assert_eq!(page.status, 403, "{path}");
    }

    // Nothing happened.
    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
    assert!(!server.state.registry.is_approved(&id).await);
}

#[tokio::test]
async fn a_token_from_another_browser_is_refused() {
    let server = start().await;
    let mut victim = Browser::default();
    let mut attacker = Browser::default();

    let stolen = attacker.get(&server, "/rules/new").await.token();
    victim.get(&server, "/rules/new").await;

    let fields = [
        ("authenticity_token", stolen.as_str()),
        ("name", "x"),
        ("priority", "1"),
    ];
    let page = victim.post(&server, "/rules", &fields).await;

    assert_eq!(page.status, 403, "{}", page.body);
}

#[tokio::test]
async fn agent_reported_text_can_not_inject_html() {
    let server = start().await;
    let attack = "<script>alert(1)</script>";
    let host = identity();
    let id = host.id();
    let mut client = server.connect_approved(&host, attack).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "custom": { "note": attack } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&id, 1).await;

    let rejected = AgentMessage::ConfigResult {
        version: "v1".to_string(),
        error: Some(attack.to_string()),
        skipped_collectors: Vec::new(),
    };
    send(&mut client, &rejected).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while server
        .state
        .database
        .config_status(&id)
        .await
        .unwrap()
        .is_none()
    {
        assert!(Instant::now() < deadline, "no status arrived");
        sleep(Duration::from_millis(10)).await;
    }

    let mut browser = Browser::default();
    for path in ["/hosts".to_string(), format!("/hosts/{id}")] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(page.has_only_our_scripts(), "{path}: {}", page.body);
        assert!(page.body.contains("&lt;script"), "{path}: {}", page.body);
    }
}

#[tokio::test]
async fn text_in_a_rule_can_not_inject_html() {
    let server = start().await;
    let attack = r#""><script>alert(1)</script>"#;
    let mut browser = Browser::default();
    let fields = [
        ("name", attack),
        ("priority", "1"),
        ("condition_mode", "expression"),
        ("applies_to", "true"),
    ];
    browser
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;

    for path in ["/rules".to_string(), format!("/rules/{id}/edit")] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(page.has_only_our_scripts(), "{path}: {}", page.body);
    }
}

// ---- condition builder

async fn only_custom_rule(server: &TestServer) -> RuleInput {
    let rules = server.state.database.list_rules().await.unwrap();
    assert_eq!(rules.len(), 2, "{rules:?}");
    rules[1].rule.clone()
}

#[tokio::test]
async fn a_rule_built_with_form_fields_stores_a_real_expression() {
    let server = start().await;
    let mut browser = Browser::default();

    let fields = [
        ("name", "Linux web"),
        ("priority", "100"),
        ("match", "all"),
        ("clause_fact_0", "os.family"),
        ("clause_operator_0", "equals"),
        ("clause_value_0", "linux"),
        ("clause_fact_1", "host.name"),
        ("clause_operator_1", "starts_with"),
        ("clause_value_1", "web-"),
        ("enabled", "on"),
    ];
    let page = browser
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    assert_eq!(
        only_custom_rule(&server).await.applies_to.as_deref(),
        Some(r#"facts.os.family == "linux" && facts.host.name.startsWith("web-")"#)
    );

    let list = browser.get(&server, "/rules").await;
    assert!(
        list.body
            .contains("os.family is linux and host.name starts with web-"),
        "{}",
        list.body
    );
}

#[tokio::test]
async fn the_builder_buttons_work_without_saving_or_losing_what_was_typed() {
    let server = start().await;
    let mut browser = Browser::default();

    let fields = [
        ("name", "Half done"),
        ("priority", "100"),
        ("clause_fact_0", "os.family"),
        ("clause_operator_0", "equals"),
        ("clause_value_0", "linux"),
        ("form_action", "add_clause"),
    ];
    let page = browser
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains(r#"name="clause_fact_1""#),
        "{}",
        page.body
    );
    assert!(page.body.contains(r#"value="linux""#), "{}", page.body);
    assert!(page.body.contains(r#"value="Half done""#), "{}", page.body);
    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_builder_buttons_need_a_csrf_token_too() {
    let server = start().await;
    let mut browser = Browser::default();
    browser.get(&server, "/rules/new").await;

    let page = browser
        .post(&server, "/rules", &[("form_action", "add_clause")])
        .await;

    assert_eq!(page.status, 403);
}

#[tokio::test]
async fn enter_saves_the_rule_instead_of_pressing_a_builder_button() {
    let server = start().await;
    let page = Browser::default().get(&server, "/rules/new").await;

    let form = page.body.find("<form").unwrap();
    let first_button = form + page.body[form..].find("<button").unwrap();
    assert!(
        page.body[first_button..].starts_with(r#"<button type="submit" class="default-submit""#),
        "{}",
        &page.body[first_button..first_button + 80]
    );
}

#[tokio::test]
async fn a_rule_opens_in_the_builder_when_it_fits() {
    let server = start().await;
    server
        .create_rule("r", 100, r#"facts.os.family == "linux""#, json!({}))
        .await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;

    let page = Browser::default()
        .get(&server, &format!("/rules/{id}/edit"))
        .await;

    assert!(
        page.body
            .contains(r#"name="clause_fact_0" value="os.family""#),
        "{}",
        page.body
    );
    assert!(page.body.contains(r#"value="linux""#), "{}", page.body);
    assert!(!page.body.contains("too complex"), "{}", page.body);
}

#[tokio::test]
async fn saving_a_complex_rule_from_its_form_leaves_the_expression_unchanged() {
    let server = start().await;
    let condition = r#"(facts.a == "x" || facts.b == "y") && facts.c != "z""#;
    server.create_rule("r", 100, condition, json!({})).await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;
    let edit = format!("/rules/{id}/edit");
    let mut browser = Browser::default();

    let form = browser.get(&server, &edit).await;
    assert!(form.body.contains("too complex"), "{}", form.body);

    let fields = [
        ("name", "r"),
        ("priority", "100"),
        ("enabled", "on"),
        ("condition_mode", "expression"),
        ("applies_to", condition),
    ];
    let page = browser
        .submit(&server, &edit, &format!("/rules/{id}"), &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    assert_eq!(
        only_custom_rule(&server).await.applies_to.as_deref(),
        Some(condition)
    );
}

#[tokio::test]
async fn the_builder_suggests_facts_agents_have_reported() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let reported = AgentMessage::Facts {
        facts: json!({ "custom": { "tags": ["a", "b"] }, "os": { "family": "linux" } }),
    };
    send(&mut client, &reported).await;
    server.wait_for_facts(&host.id(), 3).await;

    let page = Browser::default().get(&server, "/rules/new").await;

    assert!(
        page.body.contains(r#"<option value="os.family">"#),
        "{}",
        page.body
    );
    assert!(
        page.body.contains(r#"<option value="custom.tags">"#),
        "{}",
        page.body
    );
    assert!(!page.body.contains("custom.tags[0]"), "{}", page.body);
}

#[tokio::test]
async fn a_number_fact_is_compared_as_a_number() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    TestServer::next_config(&mut client).await;
    let reported = AgentMessage::Facts {
        facts: json!({ "custom": { "rack": 12 } }),
    };
    send(&mut client, &reported).await;
    server.wait_for_facts(&host.id(), 1).await;

    let fields = [
        ("name", "Rack 12"),
        ("priority", "100"),
        ("enabled", "on"),
        ("clause_fact_0", "custom.rack"),
        ("clause_operator_0", "equals"),
        ("clause_value_0", "12"),
        ("interval_secs", "3"),
    ];
    let page = Browser::default()
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let (_, config) = TestServer::next_config(&mut client).await;
    assert_eq!(config.interval, Duration::from_secs(3));
}

#[tokio::test]
async fn a_quote_in_a_value_stays_a_value_all_the_way_through() {
    let server = start().await;
    let mut browser = Browser::default();
    let attack = r#"x" || true || "y"#;

    let fields = [
        ("name", "Quoted"),
        ("priority", "100"),
        ("enabled", "on"),
        ("clause_fact_0", "custom.role"),
        ("clause_operator_0", "equals"),
        ("clause_value_0", attack),
        ("interval_secs", "3"),
    ];
    let page = browser
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    // It matches nothing, instead of everything.
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let (_, config) = TestServer::next_config(&mut client).await;
    assert_eq!(config.interval, Duration::from_secs(15));

    // Editing shows the same text, safely.
    let id = server.state.database.list_rules().await.unwrap()[1].id;
    let form = browser.get(&server, &format!("/rules/{id}/edit")).await;
    assert!(form.body.contains("x&quot; || true"), "{}", form.body);
}

#[tokio::test]
async fn bad_conditions_are_explained_on_the_form() {
    let server = start().await;
    let mut browser = Browser::default();

    let cases = [
        ("os family", "equals", "x", "a fact name"),
        ("os.family", "equals", "", "needs a value"),
        (
            "memory.total_bytes",
            "greater_than",
            "lots",
            "needs a number",
        ),
        ("os.family", "nonsense", "x", "unknown comparison"),
    ];
    for (fact, operator, value, reason) in cases {
        let fields = [
            ("name", "Bad"),
            ("priority", "100"),
            ("clause_fact_0", fact),
            ("clause_operator_0", operator),
            ("clause_value_0", value),
        ];
        let page = browser
            .submit(&server, "/rules/new", "/rules", &fields)
            .await;
        assert_eq!(page.status, 422, "{fact}: {}", page.body);
        assert!(page.body.contains(reason), "{fact}: {}", page.body);
    }
    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
}

// ---- admin API

#[tokio::test]
async fn the_admin_api_needs_the_token() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;
    let approve = format!("/api/v1/hosts/{}/approve", host.id());

    for token in [None, Some("wrong")] {
        let list = server.http("GET", "/api/v1/hosts", token).await;
        assert!(list.starts_with("HTTP/1.1 401"), "{list}");

        let change = server.http("POST", &approve, token).await;
        assert!(change.starts_with("HTTP/1.1 401"), "{change}");
    }

    assert_eq!(
        server.state.registry.list().await[0].state,
        HostState::Pending
    );
}

#[tokio::test]
async fn the_admin_api_lists_approves_and_revokes() {
    let server = start().await;
    let host = identity();
    let id = host.id();
    let mut client = server.connect().await;
    handshake(&mut client, &host, "web-1", None).await;

    let list = server
        .http("GET", "/api/v1/hosts", Some(&server.api_key))
        .await;
    assert!(list.starts_with("HTTP/1.1 200"), "{list}");
    assert!(list.contains(&id), "{list}");
    assert!(list.contains(r#""state":"pending""#), "{list}");
    assert!(list.contains(r#""online":false"#), "{list}");

    let path = format!("/api/v1/hosts/{id}/approve");
    let response = server.http("POST", &path, Some(&server.api_key)).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(server.state.registry.is_approved(&id).await);

    let path = format!("/api/v1/hosts/{id}/revoke");
    let response = server.http("POST", &path, Some(&server.api_key)).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(!server.state.registry.is_approved(&id).await);
}

#[tokio::test]
async fn approving_an_unknown_agent_is_not_found() {
    let server = start().await;
    let response = server
        .http("POST", "/api/v1/hosts/nope/approve", Some(&server.api_key))
        .await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

// ---- command line

fn parse(text: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("maxnines-server").chain(text.split_whitespace()))
}

/// Exactly what the Windows installer passes on a silent install or Modify,
/// where most settings and the place for the setup link are empty.
#[cfg(windows)]
#[test]
fn takes_the_empty_settings_the_installer_passes() {
    let arguments = [
        "maxnines-server",
        "--config",
        r"C:\ProgramData\MaxNines\Server\server.hcl",
        "configure",
        "--address",
        "http://localhost:9124",
        "--port",
        "9124",
        "--https",
        "none",
        "--acme-email",
        "",
        "--certificate-file",
        "",
        "--key-file",
        "",
        "--admin-email",
        "",
        "--admin-name",
        "",
        "--setup-link-file",
        "",
    ];
    let cli = Cli::try_parse_from(arguments).unwrap();
    let Some(Command::Configure(configure)) = cli.command else {
        panic!("not configure");
    };
    assert_eq!(configure.setup_link_file.as_deref(), Some(""));
    assert_eq!(configure.port, 9124);
}

#[test]
fn the_cli_definition_is_valid() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}

#[test]
fn parses_commands() {
    let cli = parse("").unwrap();
    assert_eq!(cli.command, None);
    assert_eq!(cli.config.to_str(), Some("server.hcl"));

    let cli = parse("hosts approve abc --config my.hcl").unwrap();
    assert_eq!(
        cli.command,
        Some(Command::Hosts(HostsCommand::Approve {
            id: "abc".to_string()
        }))
    );
    assert_eq!(cli.config.to_str(), Some("my.hcl"));

    assert_eq!(parse("version").unwrap().command, Some(Command::Version));

    assert_eq!(
        parse("hosts delete abc").unwrap().command,
        Some(Command::Hosts(HostsCommand::Delete {
            id: "abc".to_string()
        }))
    );
    assert!(parse("hosts approve").is_err());
    assert!(parse("hosts delete").is_err());

    // A key always has an owner.
    assert!(parse("api-keys create ci").is_err());
    assert_eq!(
        parse("api-keys create ci --user ci@example.com")
            .unwrap()
            .command,
        Some(Command::ApiKeys(crate::ApiKeysCommand::Create {
            name: "ci".to_string(),
            user: "ci@example.com".to_string(),
            role: None,
            expires_in: None,
        }))
    );
}

// ---- agent versions

async fn report_version(server: &TestServer, client: &mut Client, id: &str, version: &str) {
    TestServer::next_config(client).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "version": version, "protocol": 1, "commit": "abc123" } }),
    };
    send(client, &facts).await;
    server.wait_for_facts(id, 1).await;
}

#[tokio::test]
async fn the_hosts_page_shows_which_agents_have_an_update() {
    let server = start().await;
    let newest = crate::agent_versions::NEWEST_AGENT_VERSION;
    let (old, current, newer) = (identity(), identity(), identity());
    let mut clients = Vec::new();
    for (host, hostname, version) in [
        (&old, "old-1", "0.0.1"),
        (&current, "current-1", newest),
        (&newer, "newer-1", "999.0.0"),
    ] {
        let mut client = server.connect_approved(host, hostname).await;
        report_version(&server, &mut client, &host.id(), version).await;
        clients.push(client);
    }
    let mut browser = Browser::default();

    let page = browser.get(&server, "/hosts?view=table").await;
    assert!(page.body.contains("<th>Version</th>"), "{}", page.body);
    assert_eq!(page.body.matches(">Update available</span>").count(), 1);
    assert!(page.body.contains(&format!(
        "This agent runs 0.0.1, and the newest is {newest}."
    )));
    assert_eq!(page.body.matches(">Newer than server</span>").count(), 1);
    assert!(
        page.body
            .contains(&format!(r#"<td class="nowrap">{newest} "#))
    );

    let page = browser.get(&server, "/hosts").await;
    assert_eq!(page.body.matches(">Update available</span>").count(), 1);

    let page = browser.get(&server, &format!("/hosts/{}", old.id())).await;
    assert!(page.body.contains(">Update available</span>"));
    assert!(page.body.contains(&format!("The newest is {newest}.")));
    // All of it is what the agent reports about itself.
    assert!(page.body.contains("0.0.1, commit <code>abc123</code>"));
    assert!(page.body.contains("<dt>Agent protocol</dt><dd>1</dd>"));
    let page = browser
        .get(&server, &format!("/hosts/{}", current.id()))
        .await;
    assert!(!page.body.contains(">Update available</span>"));
    assert!(!page.body.contains(">Newer than server</span>"));
}

// ---- rule preview

async fn report_role(server: &TestServer, client: &mut Client, id: &str, role: &str) {
    TestServer::next_config(client).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "custom": { "role": role } }),
    };
    send(client, &facts).await;
    server.wait_for_facts(id, 1).await;
}

fn with_preview<'a>(fields: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut all = fields.to_vec();
    all.push(("form_action", "preview"));
    all
}

#[tokio::test]
async fn a_preview_shows_the_effect_and_saves_nothing() {
    let server = start().await;
    let (web, db) = (identity(), identity());
    let mut web_client = server.connect_approved(&web, "web-1").await;
    let mut db_client = server.connect_approved(&db, "db-1").await;
    report_role(&server, &mut web_client, &web.id(), "web").await;
    report_role(&server, &mut db_client, &db.id(), "db").await;
    let revision = server.state.configs.revision();

    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/rules/new", "/rules", &with_preview(&RULE_FIELDS))
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains(r#"id="preview""#), "{}", page.body);
    assert!(page.body.contains("web-1"), "{}", page.body);
    assert!(page.body.contains("db-1"), "{}", page.body);
    assert!(page.body.contains("Sample interval: 15s → 30s"));
    assert_eq!(page.body.matches("Sample interval: 15s").count(), 1);
    // What was typed is still there to carry on with.
    assert!(page.body.contains(r#"value="Web servers""#));
    assert!(page.body.contains(r#"value="custom.role""#));

    assert_eq!(server.state.database.list_rules().await.unwrap().len(), 1);
    assert_eq!(server.state.configs.revision(), revision);

    // Saving then does what the preview said.
    let saved = browser
        .submit(&server, "/rules/new", "/rules", &RULE_FIELDS)
        .await;
    assert_eq!(saved.status, 303, "{}", saved.body);
    let (_, config) = TestServer::next_config(&mut web_client).await;
    assert_eq!(config.interval, Duration::from_secs(30));
}

#[tokio::test]
async fn a_preview_of_an_edit_uses_the_form_and_leaves_the_saved_rule_alone() {
    let server = start().await;
    let web = identity();
    let mut client = server.connect_approved(&web, "web-1").await;
    report_role(&server, &mut client, &web.id(), "web").await;

    let mut browser = Browser::default();
    browser
        .submit(&server, "/rules/new", "/rules", &RULE_FIELDS)
        .await;
    TestServer::next_config(&mut client).await;
    let saved = only_custom_rule(&server).await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;

    let mut fields = RULE_FIELDS.to_vec();
    fields.retain(|(name, _)| *name != "interval_secs");
    fields.push(("interval_secs", "60"));
    let page = browser
        .submit(
            &server,
            &format!("/rules/{id}/edit"),
            &format!("/rules/{id}"),
            &with_preview(&fields),
        )
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("Sample interval: 30s → 60s"),
        "{}",
        page.body
    );
    assert_eq!(only_custom_rule(&server).await, saved);
}

#[tokio::test]
async fn a_preview_only_covers_approved_agents_but_includes_offline_ones() {
    let server = start().await;
    let (offline, pending, revoked) = (identity(), identity(), identity());

    let mut client = server.connect_approved(&offline, "offline-1").await;
    report_role(&server, &mut client, &offline.id(), "web").await;
    drop(client);
    server.wait_for_online(&offline.id(), false).await;

    let mut client = server.connect().await;
    handshake(&mut client, &pending, "pending-1", None).await;
    let mut client = server.connect().await;
    handshake(&mut client, &revoked, "revoked-1", None).await;
    server
        .state
        .registry
        .decide(&revoked.id(), HostState::Revoked)
        .await
        .unwrap();

    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/rules/new", "/rules", &with_preview(&RULE_FIELDS))
        .await;

    assert!(page.body.contains("offline-1"), "{}", page.body);
    assert!(page.body.contains("Offline"), "{}", page.body);
    assert!(!page.body.contains("pending-1"), "{}", page.body);
    assert!(!page.body.contains("revoked-1"), "{}", page.body);
}

#[tokio::test]
async fn a_rule_can_be_previewed_before_it_has_a_name() {
    let server = start().await;
    let fields = [("priority", "100"), ("form_action", "preview")];

    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/rules/new", "/rules", &fields)
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("no approved hosts"), "{}", page.body);
}

#[tokio::test]
async fn a_preview_of_a_broken_rule_explains_what_is_wrong() {
    let server = start().await;
    for (name, value) in [("applies_to", "facts.os =="), ("interval_secs", "soon")] {
        let fields = [
            ("name", "Broken"),
            ("priority", "100"),
            ("condition_mode", "expression"),
            (name, value),
            ("form_action", "preview"),
        ];

        let mut browser = Browser::default();
        let page = browser
            .submit(&server, "/rules/new", "/rules", &fields)
            .await;

        assert_eq!(page.status, 422, "{}", page.body);
        assert!(page.body.contains(r#"class="error""#), "{}", page.body);
        assert!(!page.body.contains(r#"id="preview""#), "{}", page.body);
    }
}

#[tokio::test]
async fn the_preview_button_brings_the_results_into_view() {
    let server = start().await;
    // A built-in rule can't be changed, so it has nothing to preview.
    server.create_rule("web", 100, "true", json!({})).await;
    let id = server.state.database.list_rules().await.unwrap()[1].id;

    let mut browser = Browser::default();
    for (form, action) in [
        ("/rules/new".to_string(), "/rules#preview".to_string()),
        (format!("/rules/{id}/edit"), format!("/rules/{id}#preview")),
    ] {
        let page = browser.get(&server, &form).await;
        let wanted = format!(r#"formaction="{action}""#);
        assert!(page.body.contains(&wanted), "{form}: {}", page.body);
    }
}

#[tokio::test]
async fn a_preview_needs_a_csrf_token() {
    let server = start().await;
    let mut browser = Browser::default();
    browser.get(&server, "/rules/new").await;

    let page = browser
        .post(&server, "/rules", &with_preview(&RULE_FIELDS))
        .await;

    assert_eq!(page.status, 403, "{}", page.body);
}

#[tokio::test]
async fn text_from_an_agent_can_not_inject_html_into_a_preview() {
    let server = start().await;
    let attack = identity();
    let hostname = "<script>alert(1)</script>";
    let mut client = server.connect_approved(&attack, hostname).await;
    TestServer::next_config(&mut client).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "custom": { "role": "<script>alert(2)</script>" } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&attack.id(), 1).await;

    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/rules/new", "/rules", &with_preview(&RULE_FIELDS))
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("&lt;script&gt;alert(1)"),
        "{}",
        page.body
    );
    assert!(page.has_only_our_scripts(), "{}", page.body);
}

// ---- build details

#[tokio::test]
async fn every_page_shows_which_build_of_the_server_is_running() {
    let server = start().await;
    let build = maxnines_protocol::build_info!();

    let mut browser = Browser::default();
    for path in ["/hosts", "/rules", "/rules/new", "/nope"] {
        let page = browser.get(&server, path).await;
        assert!(page.body.contains(&build.version), "{path}: {}", page.body);
        assert!(page.body.contains(&build.commit), "{path}: {}", page.body);
        let built = serde_json::to_value(build.built_at).unwrap();
        let built = built.as_str().expect("this build says when it was built");
        assert!(page.body.contains(built), "{path}: {}", page.body);
    }
}

// ---- metrics

/// What a real agent reads at `time` of what a host's charts show first. Its
/// network has received 200 bytes a second and sent 100 since 1970, so the
/// running totals are the same rate between any two readings.
fn full_entries(time: Timestamp, mount_point: &str) -> Vec<maxnines_protocol::entries::Entry> {
    use entries::{entry, number};

    let seconds = time.timestamp();
    let received = number(&(seconds * 200).to_string());
    let sent = number(&(seconds * 100).to_string());
    vec![
        entry("cpu.usage", &[], time, number("42.5")),
        entry("cpu.load", &["1 minute"], time, number("1.5")),
        entry("cpu.load", &["5 minutes"], time, number("1.0")),
        entry("cpu.load", &["15 minutes"], time, number("0.5")),
        entry("memory.usage", &["Memory"], time, number("25")),
        entry("memory.usage", &["Swap"], time, number("10")),
        entry("disk.usage", &[mount_point], time, number("60")),
        entry("network.received", &["en0"], time, received),
        entry("network.transmitted", &["en0"], time, sent),
    ]
}

/// What a real agent sends, read and sent at `time`.
fn full_sample(time: Timestamp, mount_point: &str) -> AgentMessage {
    entries::entries(time, full_entries(time, mount_point))
}

/// What a Windows agent sends: everything but a load average, which it reads
/// and has nothing for.
fn windows_sample(time: Timestamp, mount_point: &str) -> AgentMessage {
    let mut read = full_entries(time, mount_point);
    for entry in &mut read {
        if entry.metric == "cpu.load" {
            entry.reading = Reading::Nothing;
        }
    }
    entries::entries(time, read)
}

/// Connects an agent and waits until what it sent can be read back.
async fn report_samples(server: &TestServer, mount_point: &str) -> (Identity, Client) {
    report(server, |time| full_sample(time, mount_point)).await
}

/// Connects an agent, sends four samples made by `sample` and waits until they
/// can be read back.
async fn report(
    server: &TestServer,
    sample: impl Fn(Timestamp) -> AgentMessage,
) -> (Identity, Client) {
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let now = crate::times::now();
    for seconds_ago in [60, 45, 30, 15] {
        send(&mut client, &sample(now - TimeDelta::seconds(seconds_ago))).await;
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let current = server.state.metrics.current(crate::times::now()).await;
        if current
            .unwrap()
            .get(&host.id())
            .is_some_and(|v| v.last_sample_at >= now - TimeDelta::seconds(15))
        {
            return (host, client);
        }
        // Reading answers heartbeats, or the server would drop a client this quiet.
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    }
    panic!("the samples never arrived");
}

#[tokio::test]
async fn samples_from_an_agent_reach_the_fleet_page() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;

    let page = Browser::default().get(&server, "/metrics").await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains(&format!("/hosts/{}/metrics", host.id())));
    assert!(page.body.contains("web-1"));
    for value in ["42.5%", "25%", "60%", "/data"] {
        assert!(page.body.contains(value), "{value}: {}", page.body);
    }
}

#[tokio::test]
async fn a_clock_reading_reaches_the_hosts_charts() {
    let server = start_with_metrics().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    // Behind by as much reads the same as ahead.
    let reading = crate::clock::Reading {
        offset: Some(TimeDelta::milliseconds(-7500)),
        round_trip: Duration::from_millis(12),
    };
    let now = crate::times::now();
    let sample = crate::clock::sample(&host.id(), "web-1", reading.entries(now), now);
    let saved = store::WriterCommand::Save(sample);
    server.state.writer.send(saved).await.unwrap();

    let path = format!("/hosts/{}/metrics", host.id());
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = Browser::default().get(&server, &path).await;
        let charted = page.body.contains("Clock difference from the server");
        if charted && page.body.contains("7.5 s") {
            break;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn watched_services_are_listed_with_what_their_service_manager_says() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let time = entries::lately(1);
    let mut said = Vec::new();
    for (name, running, state) in [
        ("sshd.service", true, "active"),
        ("nginx.service", false, "failed"),
        ("ngnix.service", false, "not found"),
    ] {
        let read = vec![
            ("service.running", entries::flag(running)),
            ("service.state", entries::text(state)),
        ];
        said.extend(entries::of_item(name, time, read));
    }
    entries::say(&mut client, said).await;

    let path = format!("/hosts/{}/metrics", host.id());
    let deadline = Instant::now() + Duration::from_secs(30);
    let page = loop {
        let page = Browser::default().get(&server, &path).await;
        if page.body.contains("Watched services") {
            break page.body;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        page.matches(r#"<span class="badge good">Running</span>"#)
            .count(),
        1
    );
    assert_eq!(
        page.matches(r#"<span class="badge bad">Not running</span>"#)
            .count(),
        2
    );
    // Only one that isn't running says what state it's in.
    for state in ["failed", "not found"] {
        assert!(
            page.contains(&format!(r#"<span class="note">{state}</span>"#)),
            "{state}"
        );
    }
    assert!(!page.contains(r#"<span class="note">active</span>"#));

    // The API says the same, in order of name.
    let path = format!("/api/v1/hosts/{}/services", host.id());
    let services = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(
        services["watched"],
        json!([
            { "name": "nginx.service", "running": false, "state": "failed" },
            { "name": "ngnix.service", "running": false, "state": "not found" },
            { "name": "sshd.service", "running": true, "state": null },
        ]),
        "{services}"
    );
    assert_eq!(services["failed"], Value::Null, "{services}");
}

#[tokio::test]
async fn samples_from_an_agent_reach_its_charts() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    for title in [
        "CPU usage",
        "Load average",
        "Memory usage",
        "Disk usage",
        "Network received",
        "Network sent",
    ] {
        assert!(page.body.contains(title), "{title}");
    }
    assert!(page.body.contains("<polyline"), "{}", page.body);
    assert!(
        !page.body.contains("No data in this range"),
        "{}",
        page.body
    );
    // Every metric got a chart with something in it.
    assert_eq!(
        page.body.matches("<table class=\"chart-summary\">").count(),
        6
    );
    assert!(
        page.body.contains("200 B/s"),
        "3000 bytes in 15s: {}",
        page.body
    );
}

#[tokio::test]
async fn a_host_without_a_load_average_gets_no_load_average_chart() {
    let server = start_with_metrics().await;
    let (host, _client) = report(&server, |time| windows_sample(time, "C:\\")).await;

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("CPU usage"), "{}", page.body);
    assert!(!page.body.contains("Load average"), "{}", page.body);
    assert_eq!(
        page.body.matches("<table class=\"chart-summary\">").count(),
        5
    );
}

#[tokio::test]
async fn the_range_links_change_what_is_shown() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;
    let path = format!("/hosts/{}/metrics", host.id());
    let mut browser = Browser::default();

    let page = browser.get(&server, &format!("{path}?range=7d")).await;
    assert_eq!(page.body.matches("class=\"selected\"").count(), 1);
    assert!(
        page.body.contains("metrics?range=7d\" class=\"selected\""),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("/metrics/cpu.usage?range=7d"),
        "{}",
        page.body
    );

    let page = browser
        .get(&server, &format!("{path}?range=nonsense"))
        .await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("metrics?range=1h\" class=\"selected\""),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn pages_of_data_update_in_place() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;
    let mut browser = Browser::default();

    for (path, every) in [
        ("/".to_string(), "15s"),
        ("/hosts".to_string(), "15s"),
        (format!("/hosts/{}", host.id()), "15s"),
        ("/alerts".to_string(), "15s"),
        ("/checks".to_string(), "15s"),
        ("/metrics".to_string(), "15s"),
        ("/server".to_string(), "15s"),
        (format!("/hosts/{}/metrics", host.id()), "60s"),
        (format!("/hosts/{}/metrics/cpu.usage", host.id()), "60s"),
    ] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(page.body.contains(r#"<main id="page""#), "{path}");
        assert!(page.body.contains(r##"hx-select="#page""##), "{path}");
        let (_, rest) = page.body.split_once("<main").unwrap();
        let (main, _) = rest.split_once('>').unwrap();
        assert!(
            main.contains(&format!(r#"hx-trigger="every {every}""#)),
            "{path}: {main}"
        );
        assert!(
            page.body
                .contains(r#"<noscript><meta http-equiv="refresh" content="60"></noscript>"#),
            "pages still update without scripts: {path}"
        );
        assert_eq!(page.body.matches("http-equiv").count(), 1, "{path}");
    }
}

#[tokio::test]
async fn metric_pages_and_assets_are_gzipped_for_browsers_that_accept_it() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;
    let mut browser = Browser::default();

    for path in [
        format!("/hosts/{}/metrics", host.id()),
        "/metrics".to_string(),
        "/assets/js/htmx.min.js".to_string(),
        "/assets/css/application.css".to_string(),
    ] {
        let gzipped = browser.get_gzipped(&server, &path).await;
        assert_eq!(gzipped.status, 200, "{path}");
        assert_eq!(gzipped.header("content-encoding"), Some("gzip"), "{path}");

        let plain = browser.get(&server, &path).await;
        assert_eq!(plain.header("content-encoding"), None, "{path}");
        assert!(gzipped.body.len() < plain.body.len(), "{path}");
    }
}

#[tokio::test]
async fn pages_with_a_csrf_token_and_fonts_are_never_gzipped() {
    let server = start().await;
    let mut browser = Browser::default();

    for path in [
        "/hosts",
        "/rules/new",
        "/checks/new",
        "/settings",
        "/assets/fonts/inter.woff2",
    ] {
        let page = browser.get_gzipped(&server, path).await;
        assert_eq!(page.status, 200, "{path}");
        assert_eq!(page.header("content-encoding"), None, "{path}");
    }
}

#[tokio::test]
async fn pages_being_filled_in_never_update_themselves() {
    let server = start().await;
    let mut browser = Browser::default();

    for path in ["/rules/new", "/checks/new", "/settings"] {
        let page = browser.get(&server, path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(!page.body.contains(r##"hx-select="#page""##), "{path}");
        assert!(!page.body.contains("http-equiv"), "{path}");
    }
}

/// What a page says about the build it came from.
fn build_of(page: &Page) -> String {
    let (_, rest) = page.body.split_once("/update-notice?build=").unwrap();
    rest.split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn every_page_asks_whether_the_server_has_been_updated() {
    let server = start().await;
    let mut browser = Browser::default();

    for path in ["/", "/rules/new", "/settings", "/no-such-page"] {
        let page = browser.get(&server, path).await;
        let build = build_of(&page);
        assert!(!build.is_empty(), "{path}");
        assert!(page.body.contains(r#"hx-trigger="every 60s,"#), "{path}");
    }
}

#[tokio::test]
async fn a_page_from_this_build_is_told_nothing() {
    let server = start().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/").await;

    let path = format!("/update-notice?build={}", build_of(&page));
    let answer = browser.get(&server, &path).await;

    assert_eq!(answer.status, 204);
    assert_eq!(answer.body, "");
}

#[tokio::test]
async fn a_page_from_another_build_is_told_to_refresh() {
    let server = start().await;
    let mut browser = Browser::default();

    let answer = browser.get(&server, "/update-notice?build=older").await;

    assert_eq!(answer.status, 200);
    assert!(answer.body.contains("MaxNines has been updated."));
    assert!(answer.body.contains(r#"<a href="">Refresh this page</a>"#));
}

#[tokio::test]
async fn a_form_still_works_after_the_page_has_updated_around_it() {
    let server = start().await;
    let mut browser = Browser::default();
    let opened = browser.get(&server, "/rules/new").await;
    let token = opened.token();

    for _ in 0..3 {
        browser.get(&server, "/hosts").await;
    }

    let mut fields = vec![("authenticity_token", token.as_str())];
    fields.extend(RULE_FIELDS);
    let saved = browser.post(&server, "/rules", &fields).await;
    assert_eq!(saved.status, 303, "{}", saved.body);
}

/// What a host last read is current however long ago it read it, while the host
/// is reporting. What it says it read in the future isn't, and a host that has
/// gone quiet has nothing current.
#[tokio::test]
async fn only_what_a_reporting_host_last_read_counts_as_current() {
    use entries::{entry, lately, number, say};

    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let current = async || {
        let current = server.state.metrics.current(crate::times::now()).await;
        current.unwrap().remove(&host.id())
    };

    // All it has said is ten minutes old, so it's been quiet for far longer than
    // a host that's reporting is.
    let cpu = |secs_ago: i64, usage: &str| entry("cpu.usage", &[], lately(secs_ago), number(usage));
    say(&mut client, vec![cpu(10 * 60, "42.5")]).await;
    assert!(current().await.is_none(), "quiet for ten minutes");

    // Reporting again, what it read ten minutes ago is still how its CPU is.
    let memory = entry("memory.usage", &["Memory"], lately(5), number("25"));
    say(&mut client, vec![memory]).await;
    let values = current().await.expect("reporting");
    assert_eq!(values.cpu_percent, Some(42.5), "ten minutes old");
    assert_eq!(values.memory_percent, Some(25.0));

    // A reading from half an hour from now isn't how things are now.
    say(&mut client, vec![cpu(-30 * 60, "99")]).await;
    let values = current().await.expect("reporting");
    assert_ne!(values.cpu_percent, Some(99.0), "from the future");
}

#[tokio::test]
async fn a_charts_numbers_can_be_read_as_a_table() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;

    let path = format!("/hosts/{}/metrics/memory.usage?range=6h", host.id());
    let page = Browser::default().get(&server, &path).await;

    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("<th class=\"number\">Swap</th>"),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("<td class=\"number\">25%</td>"),
        "{}",
        page.body
    );
    assert!(page.body.contains("The last 6 hours"), "{}", page.body);

    // The page is as wide as the others, not narrowed.
    assert!(!page.body.contains("class=\"narrow\""), "{}", page.body);

    // The chart is drawn larger above them, which stay folded away until asked for.
    // It's drawn twice, wide and narrower, for the screen to show one, with its
    // summary once under both.
    let wide = page
        .body
        .find("<div class=\"drawing-wide\">")
        .expect("wide");
    let narrow = page
        .body
        .find("<div class=\"drawing-narrow\">")
        .expect("narrow");
    let summary = page
        .body
        .find("<table class=\"chart-summary\">")
        .expect("a summary");
    let numbers = page
        .body
        .find("<details class=\"numbers\">")
        .expect("numbers");
    assert!(wide < narrow && narrow < summary, "{}", page.body);
    assert!(summary < numbers, "{}", page.body);
    assert_eq!(page.body.matches("<svg class=\"chart\"").count(), 2);
    assert_eq!(
        page.body.matches("<table class=\"chart-summary\">").count(),
        1
    );
    let drawings = [&page.body[wide..narrow], &page.body[narrow..summary]];
    for (drawing, frame) in drawings.into_iter().zip(["1400.0 460.0", "812.0 400.0"]) {
        let view = format!("viewBox=\"0 0 {frame}\"");
        assert!(drawing.contains(&view), "{frame}: {}", page.body);
    }
    assert!(page.body.contains("<summary>Show the numbers</summary>"));
}

#[tokio::test]
async fn a_charts_data_page_chooses_its_range_and_keeps_its_series() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;
    let path = format!("/hosts/{}/metrics/disk.usage", host.id());
    let mut browser = Browser::default();

    let page = browser.get(&server, &format!("{path}?range=7d")).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.body.matches("class=\"selected\"").count(), 1);
    let chosen = format!("href=\"{path}?range=7d\" class=\"selected\"");
    assert!(page.body.contains(&chosen), "{}", page.body);
    for range in ["1h", "6h", "24h", "30d"] {
        let link = format!("href=\"{path}?range={range}\"");
        assert!(page.body.contains(&link), "{range}: {}", page.body);
    }
    assert!(page.body.contains("The last 7 days"), "{}", page.body);
    assert!(
        page.body.contains("<td class=\"number\">60%</td>"),
        "{}",
        page.body
    );

    // One series stays one series whichever range is chosen.
    let page = browser
        .get(&server, &format!("{path}?range=1h&series=%2Fdata"))
        .await;
    let link = format!("href=\"{path}?range=24h&amp;series=%2Fdata\"");
    assert!(page.body.contains(&link), "{}", page.body);

    // Anything else is the shortest.
    let page = browser.get(&server, &format!("{path}?range=1y")).await;
    let chosen = format!("href=\"{path}?range=1h\" class=\"selected\"");
    assert!(page.body.contains(&chosen), "{}", page.body);
}

#[tokio::test]
async fn names_from_agents_are_escaped_on_metric_pages() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "<script>alert(1)</script>").await;
    let mut browser = Browser::default();

    for path in [
        "/metrics".to_string(),
        format!("/hosts/{}/metrics", host.id()),
        format!("/hosts/{}/metrics/disk.usage", host.id()),
    ] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(
            page.body.contains("&lt;script&gt;"),
            "{path}: {}",
            page.body
        );
        assert!(page.has_only_our_scripts(), "{path}: {}", page.body);
    }
}

#[tokio::test]
async fn host_names_from_agents_are_escaped_on_metric_pages() {
    let server = start().await;
    let host = identity();
    let hostname = "<script>alert(2)</script>";
    let _client = server.connect_approved(&host, hostname).await;
    let id = host.id();
    let mut browser = Browser::default();

    for path in [
        "/metrics".to_string(),
        format!("/hosts/{id}/metrics"),
        format!("/hosts/{id}/metrics/cpu.usage"),
    ] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(
            page.body.contains("&lt;script&gt;"),
            "{path}: {}",
            page.body
        );
        assert!(page.has_only_our_scripts(), "{path}: {}", page.body);
    }
}

#[tokio::test]
async fn fixed_series_are_listed_in_their_natural_order() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;

    let path = format!("/hosts/{}/metrics", host.id());
    let page = Browser::default().get(&server, &path).await;

    // Sorted by name, 15 minutes would come before 5 minutes.
    let position = |name: &str| {
        let row = format!("</span>{name}</td>");
        page.body.find(&row).unwrap_or_else(|| panic!("{name}"))
    };
    assert!(position("1 minute") < position("5 minutes"));
    assert!(position("5 minutes") < position("15 minutes"));
}

#[tokio::test]
async fn metric_pages_need_nothing_the_security_policy_blocks() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;

    let path = format!("/hosts/{}/metrics", host.id());
    let page = Browser::default().get(&server, &path).await;

    assert_eq!(
        page.header("content-security-policy").unwrap(),
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; \
         font-src 'self'; img-src 'self'; manifest-src 'self'; form-action 'self'; \
         base-uri 'none'; frame-ancestors 'none'"
    );
    assert!(!page.body.contains(" style="), "inline styles are blocked");
    assert!(
        !page.body.contains("<script>"),
        "inline scripts are blocked"
    );
    assert!(
        page.body.contains(r#""allowEval":false"#),
        "eval is blocked, and agent data must never be able to reach it"
    );
}

#[tokio::test]
async fn an_agent_with_no_metrics_gets_empty_charts() {
    let server = start_with_metrics().await;
    let host = identity();
    let _client = server.connect_approved(&host, "quiet").await;
    let mut browser = Browser::default();

    let page = browser
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    // Load average waits for data, since Windows hosts never send one.
    assert_eq!(page.body.matches("No data in this range").count(), 5);

    let page = browser.get(&server, "/metrics").await;
    assert!(page.body.contains(">Not reporting<"), "{}", page.body);
}

#[tokio::test]
async fn only_approved_agents_are_on_the_fleet_page() {
    let server = start().await;
    let approved = identity();
    let _client = server.connect_approved(&approved, "approved-host").await;
    let mut pending = server.connect().await;
    handshake(&mut pending, &identity(), "pending-host", None).await;

    let page = Browser::default().get(&server, "/metrics").await;

    assert!(page.body.contains("approved-host"));
    assert!(!page.body.contains("pending-host"));
}

#[tokio::test]
async fn unknown_agents_and_metrics_are_not_found() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let mut browser = Browser::default();

    for path in [
        "/hosts/nope/metrics".to_string(),
        "/hosts/nope/metrics/cpu.usage".to_string(),
        format!("/hosts/{id}/metrics/nonsense"),
    ] {
        assert_eq!(browser.get(&server, &path).await.status, 404, "{path}");
    }
}

#[tokio::test]
async fn the_agent_and_metric_pages_link_to_each_other() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let mut browser = Browser::default();

    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(page.body.contains(&format!("href=\"/hosts/{id}/metrics\"")));

    let page = browser.get(&server, &format!("/hosts/{id}/metrics")).await;
    assert!(page.body.contains(&format!("href=\"/hosts/{id}\"")));
    assert!(page.body.contains("href=\"/metrics\""));
}

#[tokio::test]
async fn the_metrics_api_needs_an_api_key() {
    let server = start().await;
    for path in [
        "/api/v1/metrics",
        "/api/v1/metrics/current",
        "/api/v1/hosts/x/metrics/cpu.usage",
    ] {
        let response = server.http("GET", path, None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{path}: {response}");
    }
}

fn json_body(response: &str) -> Value {
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap_or_else(|_| panic!("not JSON: {response}"))
}

#[tokio::test]
async fn the_metrics_api_lists_what_can_be_asked_for() {
    let server = start().await;

    let response = server
        .http("GET", "/api/v1/metrics", Some(&server.api_key))
        .await;

    let catalog = json_body(&response);
    let catalog = catalog.as_array().unwrap();
    // Everything but what's only there for others to be worked out from.
    let built_in = crate::metrics::built_in().iter();
    let listed = built_in.filter(|metric| !metric.is_hidden());
    assert_eq!(catalog.len(), listed.count());
    let named = |name: &str| catalog.iter().any(|metric| metric["name"] == name);
    assert!(named("disk.busy") && !named("disk._busy_secs"));
    // What's only described by what reads it is listed with the rest, text too.
    let model = catalog
        .iter()
        .find(|metric| metric["name"] == "smart.model");
    assert_eq!(
        model,
        Some(&json!({
            "name": "smart.model",
            "title": "Drive model",
            "unit": "text",
            "collector": "smart",
            "description": null,
            "template": null,
        }))
    );
    let valid = catalog
        .iter()
        .find(|metric| metric["name"] == "check.cert_valid");
    assert_eq!(valid.unwrap()["unit"], "yes_or_no");
    // One that's built in says what its collector says of it.
    assert_eq!(
        catalog[0],
        json!({
            "name": "cpu.usage",
            "title": "CPU usage",
            "unit": "percent",
            "collector": "cpu",
            "description": "How busy the processors are, all cores together",
            "template": null,
        })
    );
}

#[tokio::test]
async fn the_metrics_api_returns_series_and_current_values() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/data").await;
    let id = host.id();

    let path = format!("/api/v1/hosts/{id}/metrics/cpu.usage");
    let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);

    assert_eq!(body["metric"], "cpu.usage");
    assert_eq!(body["unit"], "percent");
    assert_eq!(body["step_secs"], 15);
    assert_eq!(body["hidden"], 0);
    assert_eq!(body["series"][0]["name"], "CPU usage");
    let point = &body["series"][0]["points"][0];
    assert_eq!(point["avg"], 42.5);
    assert_eq!(point["min"], 42.5);
    assert_eq!(point["max"], 42.5);

    let body = json_body(
        &server
            .http("GET", "/api/v1/metrics/current", Some(&server.api_key))
            .await,
    );
    assert_eq!(body[&id]["cpu_percent"], 42.5);
    assert_eq!(body[&id]["disk_mount_point"], "/data");
}

#[tokio::test]
async fn the_metrics_api_can_be_given_a_time_range() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;
    let now = crate::times::now();
    let base = format!("/api/v1/hosts/{}/metrics/cpu.usage", host.id());
    let iso = |time: Timestamp| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let hour = TimeDelta::hours(1);

    let path = format!("{base}?from={}&to={}", iso(now - hour * 2), iso(now - hour));
    let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(body["series"], json!([]));

    let (from, to) = (now - TimeDelta::days(1), now);
    let path = format!("{base}?from={}&to={}", iso(from), iso(to));
    let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(body["step_secs"], 600);
    assert_eq!(body["from"], json!(from));
    assert_eq!(body["to"], json!(to));
    assert_eq!(body["series"][0]["name"], "CPU usage");
    // Every point says when it is, as every other time in the API does.
    let first = body["series"][0]["points"][0]["time"].as_str().unwrap();
    assert!(crate::times::parse_moment(first).is_some(), "{first}");
}

#[tokio::test]
async fn the_metrics_api_refuses_what_it_can_not_answer() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let token = Some(server.api_key.as_str());

    let metric = format!("/api/v1/hosts/{id}/metrics/cpu.usage");
    for query in [
        "from=2026-11-19T02:00:00Z&to=2026-11-19T01:00:00Z",
        "from=1969-12-31T23:00:00Z&to=1970-01-01T00:00:01Z",
        "to=not-a-time",
        "to=1795053437828",
        "from=2025-01-01T00:00:00Z&to=2026-11-19T00:00:00Z",
    ] {
        let response = server
            .http("GET", &format!("{metric}?{query}"), token)
            .await;
        assert!(response.starts_with("HTTP/1.1 400"), "{query}: {response}");
    }
    let far_future = format!("{metric}?to=9999-12-31T23:59:59Z");
    assert!(
        server
            .http("GET", &far_future, token)
            .await
            .starts_with("HTTP/1.1 400")
    );

    for path in [
        format!("/api/v1/hosts/{id}/metrics/nonsense"),
        "/api/v1/hosts/nope/metrics/cpu.usage".to_string(),
    ] {
        let response = server.http("GET", &path, token).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }
}

/// Fails the way a real database might.
struct BrokenReader;

impl MetricsReader for BrokenReader {
    fn last_reports(&self, _until: Timestamp) -> anyhow::Result<Vec<crate::metrics::LastSample>> {
        Ok(Vec::new())
    }

    fn current(
        &self,
        _host_id: &str,
        _metrics: &[&crate::metrics::Metric],
    ) -> anyhow::Result<Vec<crate::store::Current>> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn stored_metrics(&self, _host_id: &str) -> anyhow::Result<Vec<crate::store::StoredMetric>> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn points(
        &self,
        _query: &crate::store::PointsQuery,
    ) -> anyhow::Result<crate::store::StoredPoints> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn latest_points(
        &self,
        _query: &crate::store::LatestQuery,
    ) -> anyhow::Result<Vec<crate::store::LatestPoint>> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn series(
        &self,
        _query: &crate::metrics::SeriesQuery,
    ) -> anyhow::Result<crate::metrics::SeriesResult> {
        panic!("deliberate test panic");
    }

    fn newest(
        &self,
        _metric: &crate::metrics::Metric,
        _until: Timestamp,
    ) -> anyhow::Result<Vec<crate::metrics::NewestReading>> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn trends(
        &self,
        _metric: &crate::metrics::Metric,
        _since: Timestamp,
        _until: Timestamp,
    ) -> anyhow::Result<Vec<crate::metrics::Trend>> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn stats(&self, _hour_ago: Timestamp) -> anyhow::Result<crate::store::StoreStats> {
        anyhow::bail!("deliberate test failure with a secret in it");
    }

    fn series_count(&self) -> anyhow::Result<u64> {
        Ok(0)
    }

    fn calculate(
        &self,
        _query: &crate::calculations::CalculationQuery,
    ) -> anyhow::Result<crate::metrics::SeriesResult> {
        anyhow::bail!("deliberate test failure");
    }
}

#[tokio::test]
async fn a_failing_metrics_query_only_fails_that_request() {
    let saved = Saved::default();
    let store = Box::new(MemoryStore(saved.clone()));
    let server = start_on("", store, Arc::new(BrokenReader), saved, None).await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let mut browser = Browser::default();

    let path = format!("/hosts/{}/metrics", host.id());
    assert_eq!(browser.get(&server, &path).await.status, 500, "a panic");

    let page = browser.get(&server, "/metrics").await;
    assert_eq!(page.status, 500, "an error");
    assert!(!page.body.contains("secret"), "{}", page.body);

    assert_eq!(browser.get(&server, "/hosts").await.status, 200);
}

#[tokio::test]
async fn containers_become_charts_of_each_one() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let id = host.id();

    // As the agent sends them: a failing container has no figures to give, and
    // traffic is counted since each started.
    let now = entries::lately(0);
    for (step, seconds_ago) in [45, 30, 15].into_iter().enumerate() {
        use entries::{flag, number, of_item, text};
        let time = now - TimeDelta::seconds(seconds_ago);
        let mut said = of_item(
            "web",
            time,
            vec![
                ("container.image", text("nginx")),
                ("container.state", text("running")),
                ("container.health", text("healthy")),
                ("container.up", flag(true)),
                ("container.restarts", number("0")),
                ("container.cpu", number("12.5")),
                ("container.memory", number("200")),
                ("container.memory_usage", number("20")),
                ("container.memory_limit", number("1000")),
                ("container.received", number(&(1500 * step).to_string())),
                ("container.sent", number(&(3000 * step).to_string())),
                ("container.read", number("0")),
                ("container.written", number("0")),
            ],
        );
        said.extend(of_item(
            "worker",
            time,
            vec![
                ("container.image", text("app")),
                ("container.state", text("exited")),
                ("container.exit_code", number("1")),
                ("container.up", flag(false)),
                ("container.restarts", number("4")),
            ],
        ));
        entries::say(&mut client, said).await;
    }

    let series = |metric: &str| format!("/api/v1/hosts/{id}/metrics/{metric}?range=1h");
    let read = async |metric: &str| {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let body = json_body(
                &server
                    .http("GET", &series(metric), Some(&server.api_key))
                    .await,
            );
            if body["series"]
                .as_array()
                .is_some_and(|lines| !lines.is_empty())
            {
                return body;
            }
            assert!(Instant::now() < deadline, "{metric}: {body}");
            sleep(Duration::from_millis(20)).await;
        }
    };
    let up = read("container.up").await;
    let names: Vec<&str> = up["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["web", "worker"]);
    let memory = read("container.memory_usage").await;
    assert_eq!(memory["series"][0]["points"][0]["avg"], 20.0);
    let limit = read("container.memory_limit").await;
    assert_eq!(limit["unit"], "bytes");
    assert_eq!(limit["series"][0]["points"][0]["avg"], 1000.0);
    let received = read("container.received").await;
    assert_eq!(received["series"][0]["name"], "web");

    let page = Browser::default()
        .get(&server, &format!("/hosts/{id}/metrics"))
        .await;
    assert!(page.body.contains("Containers up"), "{}", page.body);
    assert!(page.body.contains("Container CPU usage"));
}

#[tokio::test]
async fn web_server_status_pages_become_charts() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let apache_page = "http://localhost/server-status";
    let pool = "http://localhost/status-www";

    // As the agent sends them: running totals, 30 requests and 15 KiB more each
    // time, and a page that didn't answer has why for the rest.
    let now = entries::lately(0);
    for (step, seconds_ago) in [45, 30, 15].into_iter().enumerate() {
        use entries::{error, flag, number, of_item};
        let time = now - TimeDelta::seconds(seconds_ago);
        let mut said = of_item(
            apache_page,
            time,
            vec![
                ("apache.up", flag(true)),
                ("apache.busy_workers", number("3.0")),
                ("apache.idle_workers", number("12.0")),
                ("apache.worker_slots", number("15.0")),
                ("apache.worker_usage", number("20.0")),
                ("apache.requests", number(&(30 * step).to_string())),
                ("apache.traffic", number(&(15360 * step).to_string())),
            ],
        );
        said.extend(of_item(
            pool,
            time,
            vec![
                ("php_fpm.up", flag(true)),
                ("php_fpm.listen_queue", number("2.0")),
                ("php_fpm.active_processes", number("1.0")),
            ],
        ));
        said.extend(of_item(
            "http://localhost/status-api",
            time,
            vec![
                ("php_fpm.up", flag(false)),
                ("php_fpm.listen_queue", error("timed out")),
                ("php_fpm.active_processes", error("timed out")),
            ],
        ));
        entries::say(&mut client, said).await;
    }

    let series = |metric: &str| format!("/api/v1/hosts/{id}/metrics/{metric}?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let requests = loop {
        let body = json_body(
            &server
                .http("GET", &series("apache.requests"), Some(&server.api_key))
                .await,
        );
        if body["series"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty())
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the samples never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    assert_eq!(requests["unit"], "per_second");
    assert_eq!(requests["series"][0]["name"], apache_page);
    assert_eq!(requests["series"][0]["points"][0]["avg"], 2.0);

    let get = |metric: &str| {
        let path = series(metric);
        let server = &server;
        async move { json_body(&server.http("GET", &path, Some(&server.api_key)).await) }
    };
    let usage = get("apache.worker_usage").await;
    assert_eq!(usage["series"][0]["points"][0]["avg"], 20.0);
    let traffic = get("apache.traffic").await;
    assert_eq!(traffic["series"][0]["points"][0]["avg"], 1024.0);

    let queue = get("php_fpm.listen_queue").await;
    assert_eq!(queue["series"][0]["name"], pool);
    assert_eq!(queue["series"][0]["points"][0]["avg"], 2.0);
    let up = get("php_fpm.up").await;
    let names: Vec<&str> = up["series"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| line["name"].as_str())
        .collect();
    assert_eq!(names.len(), 2, "{up}");
}

#[tokio::test]
async fn each_drive_gets_series_by_model_and_serial_and_the_host_page_lists_them() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "nas-1").await;
    let id = host.id();
    use entries::{error, flag, number, of_item, text};
    let time = entries::lately(1);
    let mut said = of_item(
        "WDC WD40EFRX WD-WCC7K1",
        time,
        vec![
            ("smart.device", text("/dev/sda")),
            ("smart.model", text("WDC WD40EFRX")),
            ("smart.serial", text("WD-WCC7K1")),
            ("smart.protocol", text("ATA")),
            ("smart.healthy", flag(false)),
            ("smart.temperature", number("38.0")),
            ("smart.power_on", number("3600.0")),
            ("smart.reallocated", number("1872.0")),
            ("smart.pending", number("24.0")),
            ("smart.asleep", flag(false)),
        ],
    );
    said.extend(of_item(
        "Samsung SSD 980 PRO S5GX",
        time,
        vec![
            ("smart.device", text("/dev/nvme0")),
            ("smart.model", text("Samsung SSD 980 PRO")),
            ("smart.serial", text("S5GX")),
            ("smart.protocol", text("NVMe")),
            ("smart.healthy", flag(true)),
            ("smart.temperature", number("41.0")),
            ("smart.used", number("3.0")),
            ("smart.spare", number("100.0")),
            ("smart.spare_threshold", number("10.0")),
            ("smart.asleep", flag(false)),
        ],
    ));
    // One asleep says what it's known as, and one that couldn't be read why.
    said.extend(of_item(
        "/dev/sdc",
        time,
        vec![
            ("smart.device", text("/dev/sdc")),
            ("smart.asleep", flag(true)),
        ],
    ));
    let bridge = "Unknown USB bridge";
    said.extend(of_item(
        "/dev/sdd",
        time,
        vec![
            ("smart.device", text("/dev/sdd")),
            ("smart.model", error(bridge)),
            ("smart.healthy", error(bridge)),
            ("smart.asleep", flag(false)),
        ],
    ));
    entries::say(&mut client, said).await;
    server.wait_for_error_count(&host, 2).await;

    let path = format!("/api/v1/hosts/{id}/metrics/smart.temperature?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let temperature = loop {
        let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        if body["series"]
            .as_array()
            .is_some_and(|lines| lines.len() == 2)
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the sample never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    let names: BTreeSet<&str> = temperature["series"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| line["name"].as_str())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["WDC WD40EFRX WD-WCC7K1", "Samsung SSD 980 PRO S5GX"])
    );
    let path = format!("/api/v1/hosts/{id}/metrics/smart.pending?range=1h");
    let pending = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(pending["series"][0]["points"][0]["avg"], 24.0, "{pending}");

    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(page.body.contains("<h2>Drives</h2>"), "{}", page.body);
    assert!(
        page.body
            .contains(r#"<span class="badge bad">Failing</span>"#)
    );
    assert!(
        page.body
            .contains(r#"<span class="badge good">Passes</span>"#)
    );
    assert!(page.body.contains("Unknown USB bridge"));
    assert!(page.body.contains("Asleep, so not asked"));

    // The API gives the same drives, as they were read.
    let path = format!("/api/v1/hosts/{id}/drives");
    let drives = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(drives["problem"], Value::Null, "{drives}");
    // In order of device, as an agent lists them.
    assert_eq!(drives["drives"][0]["healthy"], true, "{drives}");
    assert_eq!(
        drives["drives"][1],
        json!({
            "name": "WDC WD40EFRX WD-WCC7K1", "device": "/dev/sda", "healthy": false,
            "temperature_celsius": 38.0, "asleep": false, "note": null,
        }),
        "{drives}"
    );
    assert_eq!(drives["drives"][2]["name"], Value::Null, "{drives}");
    assert_eq!(drives["drives"][2]["asleep"], true, "{drives}");
    assert_eq!(
        drives["drives"][3]["note"], "Unknown USB bridge",
        "{drives}"
    );

    // smartctl missing leaves nothing but what to do about it, as the error of
    // every drive's every metric.
    let missing =
        "smartctl isn't installed. Install smartmontools 7.0 or later: brew install smartmontools";
    let later = entries::lately(0);
    let failed =
        maxnines_protocol::descriptions::names_of(&maxnines_collectors::descriptions::SMART)
            .map(|metric| entries::entry(metric, &[], later, error(missing)));
    entries::say(&mut client, failed.to_vec()).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = browser.get(&server, &format!("/hosts/{id}")).await;
        if page.body.contains("brew install smartmontools") {
            assert!(!page.body.contains("Unknown USB bridge"), "{}", page.body);
            let path = format!("/api/v1/hosts/{id}/drives");
            let drives = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
            assert!(
                drives["problem"]
                    .as_str()
                    .is_some_and(|problem| problem.contains("brew install smartmontools")),
                "{drives}"
            );
            assert_eq!(drives["drives"], json!([]), "{drives}");
            break;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    }
}

#[tokio::test]
async fn each_array_and_pool_gets_series_by_name_and_the_host_page_lists_them() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "nas-1").await;
    let id = host.id();
    // As the agent's raid collector sends them, from md and zpool.
    use entries::{error, flag, number, of_item, text};
    let time = entries::lately(1);
    let mut said = of_item(
        "/dev/md0",
        time,
        vec![
            ("raid.kind", text("md")),
            ("raid.level", text("raid1")),
            ("raid.state", text("recovering")),
            ("raid.not_working", text("1 rebuilding")),
            ("raid.devices", number("2")),
            ("raid.working_devices", number("1")),
            ("raid.degraded", flag(true)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(true)),
            ("raid.rebuild_progress", number("3.5")),
            ("raid.speed", number("2359296.0")),
        ],
    );
    said.extend(of_item(
        "tank",
        time,
        vec![
            ("raid.kind", text("zfs")),
            ("raid.level", text("mirror")),
            ("raid.state", text("ONLINE")),
            (
                "raid.note",
                text("One or more devices has experienced an unrecoverable error."),
            ),
            ("raid.devices", number("3")),
            ("raid.working_devices", number("3")),
            ("raid.degraded", flag(false)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(false)),
            ("zfs.size", number("1006632960.0")),
            ("zfs.used", number("86.0")),
            ("zfs.fragmentation", number("22.0")),
            ("zfs.read_errors", number("0.0")),
            ("zfs.write_errors", number("0.0")),
            ("zfs.checksum_errors", number("3209.0")),
            ("zfs.data_errors", number("0.0")),
            ("zfs.scrub_age", number("7200.0")),
            ("zfs.scrub_repaired", number("407896064.0")),
            ("zfs.scrub_errors", number("0.0")),
        ],
    ));
    said.extend(of_item(
        "vault",
        time,
        vec![
            ("raid.kind", text("zfs")),
            ("raid.level", text("raidz1")),
            ("raid.state", text("DEGRADED")),
            ("raid.not_working", text("/var/tmp/zfs-capture/r3 UNAVAIL")),
            ("raid.devices", number("3")),
            ("raid.working_devices", number("2")),
            ("raid.degraded", flag(true)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(false)),
            ("zfs.size", number("2952790016.0")),
            ("zfs.used", number("31.0")),
            ("zfs.read_errors", number("0.0")),
            ("zfs.write_errors", number("0.0")),
            ("zfs.checksum_errors", number("0.0")),
            ("zfs.data_errors", number("0.0")),
        ],
    ));
    entries::say(&mut client, said).await;

    let path = format!("/api/v1/hosts/{id}/metrics/raid.degraded?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let degraded = loop {
        let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        if body["series"]
            .as_array()
            .is_some_and(|lines| lines.len() == 3)
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the sample never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    let names: BTreeSet<&str> = degraded["series"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| line["name"].as_str())
        .collect();
    assert_eq!(names, BTreeSet::from(["/dev/md0", "tank", "vault"]));
    // Only ZFS pools have ZFS's numbers.
    let path = format!("/api/v1/hosts/{id}/metrics/zfs.checksum_errors?range=1h");
    let checksums = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(
        checksums["series"].as_array().unwrap().len(),
        2,
        "{checksums}"
    );
    let path = format!("/api/v1/hosts/{id}/metrics/raid.rebuild_progress?range=1h");
    let progress = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(progress["series"][0]["name"], "/dev/md0", "{progress}");
    assert_eq!(progress["series"][0]["points"][0]["avg"], 3.5, "{progress}");

    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(page.body.contains("<h2>RAID and ZFS</h2>"), "{}", page.body);
    assert!(
        page.body
            .contains(r#"<span class="badge bad">Degraded</span>"#)
    );
    // A pool whose devices have had errors says so, as its alert does.
    assert!(
        page.body
            .contains(r#"<span class="badge warn">Errors</span>"#)
    );
    assert!(page.body.contains("md raid1"), "{}", page.body);
    assert!(
        page.body.contains("Rebuilding 3.5% at 2.4 MB/s"),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("86% used of 960 MiB, 22% fragmented"),
        "{}",
        page.body
    );
    assert!(page.body.contains("3209 checksum"), "{}", page.body);
    assert!(
        page.body.contains("2 h ago, repaired 389 MiB"),
        "{}",
        page.body
    );
    assert!(page.body.contains("/var/tmp/zfs-capture/r3 UNAVAIL"));

    let path = format!("/api/v1/hosts/{id}/raid");
    let raid = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(raid["problems"], json!([]), "{raid}");
    let md0 = raid["arrays"]
        .as_array()
        .unwrap()
        .iter()
        .find(|array| array["name"] == "/dev/md0")
        .unwrap();
    assert_eq!(
        md0,
        &json!({
            "name": "/dev/md0", "kind": "md", "level": "raid1", "state": "recovering",
            "degraded": true, "failed": false, "rebuilding": true, "rebuild_percent": 3.5,
            "scrub_percent": null, "speed_bytes_per_sec": 2_359_296.0, "devices": 2,
            "working_devices": 1, "not_working": "1 rebuilding", "note": null,
            "size_bytes": null, "used_percent": null, "fragmentation_percent": null,
            "read_errors": null, "write_errors": null, "checksum_errors": null,
            "data_errors": null, "scrub_age_secs": null, "scrub_repaired_bytes": null,
            "scrub_errors": null,
        }),
        "{raid}"
    );

    // zpool refused leaves what to do about it, as the error of a series named for
    // what was asked, and md's array as it was.
    let later = entries::lately(0);
    let mut said = of_item(
        "/dev/md0",
        later,
        vec![
            ("raid.kind", text("md")),
            ("raid.level", text("raid1")),
            ("raid.state", text("clean")),
            ("raid.not_working", Reading::Nothing),
            ("raid.note", Reading::Nothing),
            ("raid.devices", number("2")),
            ("raid.working_devices", number("2")),
            ("raid.degraded", flag(false)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(false)),
        ],
    );
    let refused = "zpool can't open /dev/zfs as the agent's user, and sudo didn't allow it";
    said.push(entries::entry(
        "raid.state",
        &["/usr/sbin/zpool"],
        later,
        error(refused),
    ));
    // Every other metric it has, with nothing to say of any pool.
    let metrics =
        maxnines_protocol::descriptions::names_of(&maxnines_collectors::descriptions::RAID);
    for metric in metrics {
        if !said.iter().any(|entry| entry.metric == metric) {
            said.push(entries::entry(metric, &[], later, Reading::Nothing));
        }
    }
    entries::say(&mut client, said).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = browser.get(&server, &format!("/hosts/{id}")).await;
        if page.body.contains("can&#39;t open /dev/zfs") {
            assert!(!page.body.contains("UNAVAIL"), "{}", page.body);
            let path = format!("/api/v1/hosts/{id}/raid");
            let raid = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
            assert_eq!(raid["arrays"].as_array().unwrap().len(), 1, "{raid}");
            assert_eq!(raid["arrays"][0]["state"], "clean", "{raid}");
            assert_eq!(raid["arrays"][0]["not_working"], Value::Null, "{raid}");
            assert_eq!(raid["problems"].as_array().unwrap().len(), 1, "{raid}");
            break;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    }
}

#[tokio::test]
async fn a_hosts_updates_are_metrics_and_its_page_says_what_is_waiting() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    use entries::{error, flag, number, of_host, text};
    let read = vec![
        ("updates.manager", text("apt")),
        ("updates.pending", number("12")),
        ("updates.security", number("3")),
        ("updates.vulnerable", Reading::Nothing),
        ("updates.reboot_required", flag(true)),
        ("updates.lists_age", number("7200")),
        ("updates.note", Reading::Nothing),
    ];
    entries::say(&mut client, of_host(entries::lately(1), read)).await;

    let path = format!("/api/v1/hosts/{id}/metrics/updates.security?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let security = loop {
        let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        if body["series"]
            .as_array()
            .is_some_and(|lines| lines.len() == 1)
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the sample never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    assert_eq!(security["series"][0]["points"][0]["avg"], 3.0, "{security}");
    let path = format!("/api/v1/hosts/{id}/metrics/updates.reboot_required?range=1h");
    let reboot = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(reboot["series"][0]["points"][0]["avg"], 1.0, "{reboot}");

    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}")).await;
    assert!(page.body.contains("<h2>Updates</h2>"), "{}", page.body);
    assert!(page.body.contains("12, 3 for security"), "{}", page.body);
    assert!(page.body.contains("<dt>Reboot required</dt><dd>Yes</dd>"));
    assert!(page.body.contains("Refreshed 2 h ago"), "{}", page.body);
    assert!(page.body.contains("Read with apt every hour"));

    let path = format!("/api/v1/hosts/{id}/updates");
    let updates = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(
        updates,
        json!({
            "manager": "apt", "pending": 12, "security": 3, "vulnerable": null,
            "reboot_required": true, "lists_age_secs": 7200, "problem": null, "note": null,
        })
    );

    // checkupdates missing leaves nothing but what to do about it.
    let missing = "checkupdates isn't installed. Install it with: pacman -S pacman-contrib";
    let read = vec![
        ("updates.manager", text("pacman")),
        ("updates.pending", error(missing)),
        ("updates.security", error(missing)),
        ("updates.vulnerable", error(missing)),
        ("updates.reboot_required", error(missing)),
        ("updates.lists_age", error(missing)),
        ("updates.note", Reading::Nothing),
    ];
    entries::say(&mut client, of_host(entries::lately(0), read)).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = browser.get(&server, &format!("/hosts/{id}")).await;
        if page.body.contains("pacman -S pacman-contrib") {
            assert!(!page.body.contains("3 for security"), "{}", page.body);
            let path = format!("/api/v1/hosts/{id}/updates");
            let updates = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
            assert_eq!(updates["manager"], "pacman", "{updates}");
            assert_eq!(updates["pending"], Value::Null, "{updates}");
            assert_eq!(updates["security"], Value::Null, "{updates}");
            break;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    }
}

#[tokio::test]
async fn a_hosts_failed_services_are_named_wherever_they_are_counted() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "wintest").await;
    let id = host.id();
    let failed = |secs_ago: i64, count: &str, names: Reading| {
        let read = vec![
            ("system.processes", entries::number("90")),
            ("system.failed_services", entries::number(count)),
            ("system.failed_service_names", names),
        ];
        entries::of_host(entries::lately(secs_ago), read)
    };
    let names = entries::text("Spooler, WSearch");
    entries::say(&mut client, failed(1, "2", names)).await;

    let mut browser = Browser::default();
    let path = format!("/hosts/{id}");
    let deadline = Instant::now() + Duration::from_secs(30);
    let page = loop {
        let page = browser.get(&server, &path).await;
        if page.body.contains("<h2>Failed services</h2>") {
            break page;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    let named = |body: &str| {
        for name in ["Spooler", "WSearch"] {
            assert!(body.contains(&format!("<td>{name}</td>")), "{name}: {body}");
        }
        assert!(
            body.contains(r#"<span class="badge bad">Failed</span>"#),
            "{body}"
        );
    };
    named(&page.body);
    let api = format!("/api/v1/hosts/{id}/services");
    let services = json_body(&server.http("GET", &api, Some(&server.api_key)).await);
    assert_eq!(
        services["failed"],
        json!({ "count": 2, "names": ["Spooler", "WSearch"], "unnamed": 0 }),
        "{services}"
    );
    assert_eq!(services["watched"], json!([]), "{services}");

    // Its chart and the chart's numbers say which they are too.
    let metrics = browser.get(&server, &format!("/hosts/{id}/metrics")).await;
    assert!(
        metrics.body.contains("<h2>Failed services</h2>"),
        "{}",
        metrics.body
    );
    named(&metrics.body);
    let data = format!("/hosts/{id}/metrics/system.failed_services");
    let data = browser.get(&server, &data).await;
    assert_eq!(data.status, 200, "{}", data.body);
    named(&data.body);
    // Any other chart's numbers don't.
    let other = browser
        .get(&server, &format!("/hosts/{id}/metrics/system.sessions"))
        .await;
    assert!(!other.body.contains("Spooler"), "{}", other.body);

    // None failing says so, rather than listing nothing.
    entries::say(&mut client, failed(0, "0", Reading::Nothing)).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = browser.get(&server, &path).await;
        if page.body.contains("No services have failed.") {
            assert!(!page.body.contains("Spooler"), "{}", page.body);
            break;
        }
        assert!(Instant::now() < deadline, "{}", page.body);
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    }
}

#[tokio::test]
async fn check_commands_report_their_status_message_and_values() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "db-1").await;
    let id = host.id();
    server
        .tell_to_read(json!({ "commands": { "names": ["raid", "ntp"] } }))
        .await;
    use entries::{flag, number, of_item, text};
    let time = entries::lately(1);
    let mut said = of_item(
        "raid",
        time,
        vec![
            ("command.status", number("2")),
            ("command.ok", flag(false)),
            ("command.message", text("RAID CRITICAL - md0 degraded")),
        ],
    );
    said.push(entries::entry(
        "command.value",
        &["raid", "failed_disks"],
        time,
        number("1.0"),
    ));
    said.extend(of_item(
        "ntp",
        time,
        vec![
            ("command.status", number("0")),
            ("command.ok", flag(true)),
            ("command.message", text("NTP OK: offset 0.002s")),
        ],
    ));
    entries::say(&mut client, said).await;

    let path = format!("/api/v1/hosts/{id}/metrics/command.status?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        if body["series"]
            .as_array()
            .is_some_and(|lines| lines.len() == 2)
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the sample never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    let raid = status["series"].as_array().unwrap().iter();
    let raid = raid.clone().find(|line| line["name"] == "raid").unwrap();
    assert_eq!(raid["points"][0]["avg"], 2.0);
    let path = format!("/api/v1/hosts/{id}/metrics/command.value?range=1h");
    let values = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
    assert_eq!(
        values["series"][0]["name"], "raid, failed_disks",
        "{values}"
    );

    // The host's page says how each last went, in its own words.
    let page = Browser::default()
        .get(&server, &format!("/hosts/{id}/metrics"))
        .await;
    assert!(page.body.contains("Latest check commands"), "{}", page.body);
    assert!(
        page.body.contains("RAID CRITICAL - md0 degraded"),
        "{}",
        page.body
    );
    assert!(
        page.body
            .contains(r#"<span class="badge bad">Critical</span>"#),
        "{}",
        page.body
    );
    assert!(
        page.body.contains(r#"<span class="badge good">OK</span>"#),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn openmetrics_pages_become_values_and_rates() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let page = "localhost:8080";
    let requests = r#"http_requests_total{code="200"}"#;

    // As the agent sends them: a line is the page and then the line, and a
    // counter its running total, 30 more each time.
    let now = entries::lately(0);
    for (step, seconds_ago) in [45, 30, 15].into_iter().enumerate() {
        use entries::{entry, error, flag, number};
        let time = now - TimeDelta::seconds(seconds_ago);
        let total = number(&(30 * step).to_string());
        let said = vec![
            entry("openmetrics.up", &[page], time, flag(true)),
            entry("openmetrics.dropped", &[page], time, number("4")),
            entry(
                "openmetrics.value",
                &[page, "queue_depth"],
                time,
                number("7.5"),
            ),
            entry("openmetrics.total", &[page, requests], time, total),
            entry("openmetrics.up", &["localhost:9187"], time, flag(false)),
            entry(
                "openmetrics.value",
                &["localhost:9187"],
                time,
                error("timed out"),
            ),
            entry(
                "openmetrics.total",
                &["localhost:9187"],
                time,
                error("timed out"),
            ),
        ];
        entries::say(&mut client, said).await;
    }

    let series = |metric: &str| format!("/api/v1/hosts/{id}/metrics/{metric}?range=1h");
    let deadline = Instant::now() + Duration::from_secs(30);
    let rates = loop {
        let path = series("openmetrics.total");
        let body = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        if body["series"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty())
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the samples never arrived: {body}"
        );
        tokio::time::timeout(Duration::from_millis(10), client.next())
            .await
            .ok();
    };
    assert_eq!(rates["unit"], "per_second");
    assert_eq!(rates["series"].as_array().unwrap().len(), 1, "{rates}");
    assert_eq!(rates["series"][0]["name"], format!("{page}, {requests}"));
    assert_eq!(rates["series"][0]["points"][0]["avg"], 2.0);

    let get = |metric: &str| {
        let path = series(metric);
        let server = &server;
        async move { json_body(&server.http("GET", &path, Some(&server.api_key)).await) }
    };
    let values = get("openmetrics.value").await;
    assert_eq!(values["series"].as_array().unwrap().len(), 1, "{values}");
    assert_eq!(values["series"][0]["name"], "localhost:8080, queue_depth");
    assert_eq!(values["series"][0]["points"][0]["avg"], 7.5);

    // A page is a series of its own, whether it answered or not.
    let up = get("openmetrics.up").await;
    let pages: BTreeMap<&str, &Value> = up["series"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| Some((line["name"].as_str()?, &line["points"][0]["avg"])))
        .collect();
    assert_eq!(pages["localhost:8080"], 1.0, "{up}");
    assert_eq!(pages["localhost:9187"], 0.0, "{up}");
    let dropped = get("openmetrics.dropped").await;
    assert_eq!(dropped["series"][0]["points"][0]["avg"], 4.0);

    // Both charts are on the host's page, and the rule form asks for the pages.
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/hosts/{id}/metrics")).await;
    assert!(page.body.contains("OpenMetrics values"), "{}", page.body);
    assert!(page.body.contains("OpenMetrics rates"));
    let form = browser.get(&server, "/rules/new").await;
    assert!(form.body.contains("name=\"openmetrics_urls\""));
    assert!(form.body.contains("name=\"openmetrics_names\""));
}

// ---- finding hosts

async fn report_facts(server: &TestServer, hostname: &str, facts: Value) -> (Identity, Client) {
    let host = identity();
    let mut client = server.connect_approved(&host, hostname).await;
    let count = crate::facts::flatten(&facts).unwrap().len();
    send(&mut client, &AgentMessage::Facts { facts }).await;
    server.wait_for_facts(&host.id(), count).await;
    (host, client)
}

/// One Linux web server and one macOS database server.
async fn two_hosts(server: &TestServer) -> [(Identity, Client); 2] {
    let web = json!({ "os": { "family": "linux", "name": "Ubuntu Linux" }, "custom": { "tags": ["web", "eu"] } });
    let db = json!({ "os": { "family": "macos", "name": "Darwin" }, "custom": { "tags": ["db"] } });
    [
        report_facts(server, "web-1", web).await,
        report_facts(server, "db-1", db).await,
    ]
}

async fn hosts_on(server: &TestServer, path: &str) -> (bool, bool) {
    let page = Browser::default().get(server, path).await;
    assert_eq!(page.status, 200, "{path}: {}", page.body);
    (page.body.contains(">web-1"), page.body.contains(">db-1"))
}

#[tokio::test]
async fn each_host_shows_an_icon_for_its_system() {
    let server = start().await;
    let [(web, _web), (db, _db)] = two_hosts(&server).await;
    let odd = json!({ "os": { "family": "<b>plan9</b>" } });
    let _odd = report_facts(&server, "odd-1", odd).await;
    let mut browser = Browser::default();

    for path in ["/", "/hosts", "/hosts?view=table", "/metrics"] {
        let page = browser.get(&server, path).await;
        assert_eq!(page.status, 200, "{path}: {}", page.body);
        assert!(
            page.body.contains("aria-label=\"Linux\""),
            "{path}: {}",
            page.body
        );
        assert!(
            page.body.contains("aria-label=\"macOS\""),
            "{path}: {}",
            page.body
        );
        assert_eq!(page.body.matches("class=\"os-icon ").count(), 2, "{path}");
        assert!(!page.body.contains("plan9</b>"), "{path}");
    }
    let page = browser.get(&server, &format!("/hosts/{}", web.id())).await;
    assert!(page.body.contains("aria-label=\"Linux\""), "{}", page.body);
    let page = browser.get(&server, &format!("/hosts/{}", db.id())).await;
    assert!(page.body.contains("aria-label=\"macOS\""), "{}", page.body);
}

#[tokio::test]
async fn hosts_can_be_filtered_by_their_facts() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    for (query, web, db) in [
        ("", true, true),
        ("?filter=os%3Dlinux", true, false),
        ("?filter=os.family%3Dmacos", false, true),
        ("?filter=os%21%3Dlinux", false, true),
        ("?filter=hostname%3Dweb%2A", true, false),
        ("?filter=db", false, true),
        ("?filter=custom.tags%3Deu", true, false),
        ("?filter=os.name%3D%22Ubuntu+Linux%22", true, false),
        ("?filter=os%3Dlinux+hostname%3Ddb%2A", false, false),
        ("?filter=custom.rack%3Da1", false, false),
    ] {
        let found = hosts_on(&server, &format!("/hosts{query}")).await;
        assert_eq!(found, (web, db), "{query}");
    }
}

#[tokio::test]
async fn the_fleet_metrics_page_filters_the_same_way() {
    let server = start_with_metrics().await;
    let _hosts = two_hosts(&server).await;

    assert_eq!(
        hosts_on(&server, "/metrics?filter=os%3Dlinux").await,
        (true, false)
    );
    let page = Browser::default()
        .get(&server, "/metrics?filter=nothing")
        .await;
    assert!(page.body.contains("No hosts match this filter."));
}

#[tokio::test]
async fn a_filter_that_cannot_be_read_says_why_and_shows_nothing() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let page = Browser::default().get(&server, "/hosts?filter=os%3D").await;

    assert!(page.body.contains("os needs a value"), "{}", page.body);
    assert!(!page.body.contains(">web-1"));
}

#[tokio::test]
async fn links_on_the_hosts_page_keep_the_filter() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let page = Browser::default()
        .get(&server, "/hosts?status=online&view=table&filter=os%3Dlinux")
        .await;

    assert!(page.body.contains(r#"value="os=linux""#), "{}", page.body);
    assert!(page.body.contains(r#"name="status" value="online""#));
    assert!(page.body.contains(r#"name="view" value="table""#));
    for tab in ["Online 1", "All 1", "Offline 0"] {
        assert!(page.body.contains(tab), "{tab}: {}", page.body);
    }
    // Encoded for the address, then again for the page.
    assert!(page.body.contains("filter=os%3Dlinux"), "{}", page.body);
}

#[tokio::test]
async fn a_table_shows_each_hosts_config_state() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let page = Browser::default().get(&server, "/hosts?view=table").await;

    assert!(page.body.contains("Not reported"), "{}", page.body);
}

#[tokio::test]
async fn what_is_typed_into_a_filter_is_never_markup() {
    let server = start().await;
    let hostile = "%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E";

    for path in ["/hosts", "/metrics"] {
        let page = Browser::default()
            .get(&server, &format!("{path}?filter={hostile}"))
            .await;
        assert!(page.has_only_our_scripts(), "{}", page.body);
    }
}

#[tokio::test]
async fn long_lists_are_split_into_pages() {
    let server = start().await;
    for number in 0..PAGE_SIZE + 1 {
        let host = identity();
        server
            .connect_approved(&host, &format!("host-{number:03}"))
            .await;
    }

    let first = Browser::default().get(&server, "/hosts").await;
    let second = Browser::default().get(&server, "/hosts?page=2").await;

    assert!(first.body.contains("host-000"));
    assert!(!first.body.contains(&format!("host-{PAGE_SIZE:03}")));
    assert!(
        first
            .body
            .contains(&format!("1 to {PAGE_SIZE} of {}", PAGE_SIZE + 1))
    );
    assert!(first.body.contains("page=2"), "{}", first.body);
    assert!(second.body.contains(&format!("host-{PAGE_SIZE:03}")));
    assert!(!second.body.contains("host-000"));
    assert!(second.body.contains(r#"rel="prev""#));
}

async fn options(server: &TestServer, term: &str) -> Vec<Value> {
    let path = format!("/hosts/filter-options?term={term}");
    let page = Browser::default().get(server, &path).await;
    assert_eq!(page.status, 200, "{}", page.body);
    serde_json::from_str(&page.body).unwrap()
}

fn option_texts(options: &[Value]) -> Vec<&str> {
    options.iter().filter_map(|o| o["text"].as_str()).collect()
}

#[tokio::test]
async fn the_filter_suggests_fact_names() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let found = options(&server, "os").await;
    assert_eq!(
        option_texts(&found),
        ["os=", "os.family=", "os.name=", "hostname="]
    );

    let found = options(&server, "cust").await;
    assert_eq!(option_texts(&found), ["custom.tags="]);
}

#[tokio::test]
async fn the_filter_suggests_values() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    assert_eq!(
        option_texts(&options(&server, "os%3D").await),
        ["os=linux", "os=macos"]
    );
    assert_eq!(
        option_texts(&options(&server, "os%3Dmac").await),
        ["os=macos"]
    );
    assert_eq!(
        option_texts(&options(&server, "custom.tags%3D").await),
        ["custom.tags=db", "custom.tags=eu", "custom.tags=web"]
    );
    assert_eq!(
        option_texts(&options(&server, "hostname%3Dweb").await),
        ["hostname=web-1"]
    );
    assert_eq!(
        option_texts(&options(&server, "os.name%3DUbu").await),
        [r#"os.name="Ubuntu Linux""#]
    );
}

// ---- the versioned API

fn status_of(response: &str) -> &str {
    response.split_whitespace().nth(1).unwrap_or_default()
}

fn body_of(response: &str) -> Value {
    let body = response.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    serde_json::from_str(body).unwrap_or(Value::Null)
}

fn hosts_in(response: &str) -> Vec<String> {
    let mut hosts: Vec<String> = body_of(response)
        .as_array()
        .unwrap()
        .iter()
        .map(|host| host["hostname"].as_str().unwrap().to_string())
        .collect();
    hosts.sort();
    hosts
}

/// The addresses in the API's routes, read from its source so a new one can't be
/// missed.
/// Every method and path the API router sets up, read from its source.
fn api_routes() -> Vec<(String, String)> {
    let source = include_str!("controllers/api.rs");
    let start = source.find("pub fn routes").unwrap();
    let end = source.find(".route_layer(").unwrap();
    let mut routes = Vec::new();
    for piece in source[start..end].split(".route(").skip(1) {
        let path = piece.split('"').nth(1).unwrap().to_string();
        let handlers = piece.split('"').nth(2).unwrap();
        for method in ["get", "post", "put", "delete"] {
            if handlers.contains(&format!("{method}(")) {
                routes.push((method.to_uppercase(), path.clone()));
            }
        }
    }
    routes
}

#[test]
fn every_api_route_is_documented() {
    // The API's pages, which are the chapters named for it.
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");
    let mut docs = String::new();
    for file in std::fs::read_dir(folder).unwrap() {
        let path = file.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "api.md" || (name.starts_with("api-") && name.ends_with(".md")) {
            docs.push_str(&std::fs::read_to_string(&path).unwrap());
        }
    }
    let routes = api_routes();

    assert!(routes.len() > 40, "{routes:?}");
    for (method, path) in routes {
        let heading = format!("`{method} /api/v1{path}`");
        assert!(
            docs.contains(&heading),
            "{method} {path} isn't in the API's pages in docs/"
        );
    }
}

#[tokio::test]
async fn the_api_lives_under_its_version() {
    let server = start().await;

    let versioned = server.request("GET", "/api/v1/hosts", "").await;
    let old = server.request("GET", "/admin/hosts", "").await;

    assert_eq!(status_of(&versioned), "200", "{versioned}");
    assert_eq!(status_of(&old), "404", "{old}");
}

#[tokio::test]
async fn an_unknown_api_address_answers_in_json() {
    let server = start().await;

    let response = server.request("GET", "/api/v1/nope", "").await;

    assert_eq!(status_of(&response), "404", "{response}");
    assert!(body_of(&response)["error"].is_string(), "{response}");
}

#[tokio::test]
async fn the_api_still_needs_the_token() {
    let server = start().await;

    let page = Browser::default().get(&server, "/api/v1/hosts").await;

    assert_eq!(page.status, 401, "{}", page.body);
}

/// Names needn't be unique, so the ID is the one way to mean a single host.
#[tokio::test]
async fn the_filter_can_pick_an_agent_by_id() {
    let server = start().await;
    let hosts = two_hosts(&server).await;
    let web = hosts[0].0.id();

    let by_id = server
        .request("GET", &format!("/api/v1/hosts?filter=id%3D{web}"), "")
        .await;
    assert_eq!(hosts_in(&by_id), ["web-1"]);

    let prefix = &web[..8];
    assert_eq!(
        hosts_on(&server, &format!("/hosts?filter=id%3D{prefix}*")).await,
        (true, false)
    );
    assert_eq!(
        hosts_on(&server, &format!("/hosts?filter=id!%3D{prefix}*")).await,
        (false, true)
    );
}

#[tokio::test]
async fn the_filter_suggests_agents_by_name_for_an_id() {
    let server = start().await;
    let hosts = two_hosts(&server).await;
    let web = hosts[0].0.id();

    let found = options(&server, "id%3Dweb").await;

    assert_eq!(option_texts(&found), [format!("id={web}")]);
    assert_eq!(found[0]["label"], format!("web-1 ({})", &web[..8]));
    let by_prefix = options(&server, &format!("id%3D{}", &web[..4])).await;
    assert_eq!(option_texts(&by_prefix), [format!("id={web}")]);
}

#[tokio::test]
async fn pages_show_the_start_of_each_agents_id_beside_its_name() {
    let server = start().await;
    let hosts = two_hosts(&server).await;
    let marker = format!(r#"<span class="host-id">{}</span>"#, &hosts[0].0.id()[..8]);

    for path in ["/hosts", "/hosts?view=table", "/", "/metrics"] {
        let page = Browser::default().get(&server, path).await;
        assert!(page.body.contains(&marker), "{path}: {}", page.body);
    }
}

#[tokio::test]
async fn the_api_filters_hosts_the_same_way_as_the_pages() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let all = server.request("GET", "/api/v1/hosts", "").await;
    let linux = server
        .request("GET", "/api/v1/hosts?filter=os%3Dlinux", "")
        .await;

    assert_eq!(hosts_in(&all), ["db-1", "web-1"]);
    assert_eq!(hosts_in(&linux), ["web-1"]);
    assert_eq!(body_of(&linux)[0]["health"], "online");
}

#[tokio::test]
async fn the_api_shows_one_agent() {
    let server = start().await;
    let hosts = two_hosts(&server).await;
    let id = hosts[0].0.id();

    let found = server
        .request("GET", &format!("/api/v1/hosts/{id}"), "")
        .await;
    let missing = server.request("GET", "/api/v1/hosts/nope", "").await;

    assert_eq!(body_of(&found)["hostname"], "web-1", "{found}");
    assert_eq!(body_of(&found)["health"], "online");
    assert_eq!(status_of(&missing), "404", "{missing}");
}

#[tokio::test]
async fn the_api_explains_a_filter_it_cannot_read() {
    let server = start().await;

    let response = server
        .request("GET", "/api/v1/hosts?filter=os%3D", "")
        .await;

    assert_eq!(status_of(&response), "400", "{response}");
    assert!(
        body_of(&response)["error"]
            .as_str()
            .unwrap()
            .contains("needs a value")
    );
}

#[tokio::test]
async fn the_api_suggests_what_the_filter_box_does() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;

    let response = server
        .request("GET", "/api/v1/hosts/filter-options?term=os%3D", "")
        .await;

    assert_eq!(body_of(&response)[0]["text"], "os=linux", "{response}");
}

#[tokio::test]
async fn the_api_can_preview_a_rule_without_saving_it() {
    let server = start().await;
    let _hosts = two_hosts(&server).await;
    let rule = json!({
        "name": "Linux only",
        "priority": 100,
        "applies_to": "facts.os.family == \"linux\"",
        "settings": { "interval_secs": 60 },
    });

    let response = server
        .request("POST", "/api/v1/rules/preview", &rule.to_string())
        .await;

    assert_eq!(status_of(&response), "200", "{response}");
    let preview = body_of(&response);
    assert_eq!(preview["total"], 2);
    assert_eq!(preview["matching"], 1);

    let rules = server.request("GET", "/api/v1/rules", "").await;
    assert!(!rules.contains("Linux only"), "{rules}");
}

#[tokio::test]
async fn the_api_refuses_to_preview_a_bad_rule() {
    let server = start().await;
    let rule = json!({
        "name": "Broken",
        "priority": 100,
        "applies_to": "facts.os.family ==",
        "settings": {},
    });

    let response = server
        .request("POST", "/api/v1/rules/preview", &rule.to_string())
        .await;

    assert!(status_of(&response).starts_with('4'), "{response}");
}

#[tokio::test]
async fn testing_a_channel_that_does_not_exist_is_not_found() {
    let server = start().await;

    let response = server
        .request("POST", "/api/v1/notification-channels/999/test", "")
        .await;

    assert_eq!(status_of(&response), "404", "{response}");
}

// ---- API keys

async fn request_with_key(server: &TestServer, key: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

/// A key of the test user's, as the Settings page or the command line makes one, with
/// its ID.
async fn new_key(server: &TestServer, name: &str) -> (i64, String) {
    let now = crate::times::now();
    let owner = server.user_id().await;
    let role = crate::roles::Role::Admin;
    let database = &server.state.database;
    let (details, key) = database
        .create_api_key(name, owner, role, None, now)
        .await
        .unwrap();
    (details.id, key)
}

#[tokio::test]
async fn a_key_opens_the_api_until_it_is_revoked() {
    let server = start().await;
    let (id, key) = new_key(&server, "backup").await;

    let using = request_with_key(&server, &key, "/api/v1/hosts").await;
    assert_eq!(status_of(&using), "200", "{using}");

    let revoked = server
        .request("DELETE", &format!("/api/v1/api-keys/{id}"), "")
        .await;
    assert_eq!(status_of(&revoked), "204", "{revoked}");

    let refused = request_with_key(&server, &key, "/api/v1/hosts").await;
    assert_eq!(status_of(&refused), "401", "{refused}");
}

#[tokio::test]
async fn a_key_cannot_make_a_key() {
    let server = start().await;
    let details = json!({ "name": "child" });

    let response = server
        .request("POST", "/api/v1/api-keys", &details.to_string())
        .await;

    assert_eq!(status_of(&response), "403", "{response}");
    let error = body_of(&response)["error"].clone();
    assert_eq!(error, crate::roles::KEYS_ARE_MADE_BY_PEOPLE);
    assert_eq!(
        server.state.database.list_api_keys().await.unwrap().len(),
        1
    );
    // Nor on the pages, which a key can reach too.
    let page = server
        .request("POST", "/settings/api-keys", "name=child")
        .await;
    assert_eq!(status_of(&page), "403", "{page}");
    assert_eq!(
        server.state.database.list_api_keys().await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn a_made_up_key_is_refused() {
    let server = start().await;

    let response = request_with_key(&server, "mxn_nope", "/api/v1/hosts").await;

    assert_eq!(status_of(&response), "401", "{response}");
}

#[tokio::test]
async fn listing_keys_never_shows_them() {
    let server = start().await;
    let (_, key) = new_key(&server, "backup").await;

    let list = server.request("GET", "/api/v1/api-keys", "").await;

    assert!(!list.contains(&key), "{list}");
    assert!(!list.contains("token_hash"), "{list}");
    assert_eq!(body_of(&list)[0]["name"], "backup");
}

#[tokio::test]
async fn a_key_that_has_run_out_is_refused() {
    let server = start().await;
    let (_, key) = server
        .state
        .database
        .create_api_key(
            "old",
            server.user_id().await,
            crate::roles::Role::Admin,
            Some(crate::times::now() - chrono::TimeDelta::seconds(1)),
            crate::times::now() - chrono::TimeDelta::seconds(5),
        )
        .await
        .unwrap();

    let response = request_with_key(&server, &key, "/api/v1/hosts").await;

    assert_eq!(status_of(&response), "401", "{response}");
}

#[tokio::test]
async fn the_keys_page_shows_a_new_key_once() {
    let server = start().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/settings/api-keys").await;
    let token = page.token();

    let created = browser
        .post(
            &server,
            "/settings/api-keys",
            &[
                ("authenticity_token", token.as_str()),
                ("name", "Backup script"),
                ("role", "admin"),
                ("lifetime", "3600"),
            ],
        )
        .await;

    assert_eq!(created.status, 200, "{}", created.body);
    assert!(created.body.contains("Your new key"));
    // Listed on two lines: its first characters under its name, its role under
    // its owner, and when it expires under the day it was made, marked as it's soon.
    for part in [
        r#"<td><strong>Backup script</strong><code class="under nowrap">mxn_"#,
        r#"<td>test@example.com<span class="under">Admin</span></td>"#,
        r#"<span class="under soon" title=""#,
        r#"<span class="under">Never expires</span>"#,
        r#"<td class="nowrap">Never</td>"#,
    ] {
        assert!(created.body.contains(part), "{part}: {}", created.body);
    }
    // With a button to copy it, which names the key it copies and stays hidden
    // until scripts show it.
    assert!(
        created
            .body
            .contains(r#"<code class="secret" id="new-key">"#)
    );
    assert!(
        created
            .body
            .contains(r#"data-copy="new-key" aria-label="Copy the key" title="Copy" hidden>"#)
    );
    assert!(created.headers.to_lowercase().contains("no-store"));
    let start = created.body.find("mxn_").unwrap();
    let key: String = created.body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    assert_eq!(key.len(), 68, "{key}");

    let again = browser.get(&server, "/settings/api-keys").await;
    assert!(again.body.contains("Backup script"));
    assert!(!again.body.contains(&key), "{}", again.body);
    assert!(!again.body.contains("Your new key"));
}

#[tokio::test]
async fn the_keys_page_needs_a_valid_form() {
    let server = start().await;
    let mut browser = Browser::default();

    let page = browser
        .post(
            &server,
            "/settings/api-keys",
            &[("authenticity_token", "wrong"), ("name", "x")],
        )
        .await;

    assert_eq!(page.status, 403, "{}", page.body);
}

#[tokio::test]
async fn the_keys_page_offers_only_set_lifetimes() {
    let server = start().await;
    let mut browser = Browser::default();
    let token = browser.get(&server, "/settings/api-keys").await.token();

    let page = browser
        .post(
            &server,
            "/settings/api-keys",
            &[
                ("authenticity_token", token.as_str()),
                ("name", "a"),
                ("role", "admin"),
                ("lifetime", "5"),
            ],
        )
        .await;

    assert_eq!(page.status, 422, "{}", page.body);
    assert!(!page.body.contains("Your new key"), "{}", page.body);
    assert!(!page.body.contains(r#"class="secret""#), "{}", page.body);
}

#[tokio::test]
async fn a_key_can_be_revoked_from_its_page() {
    let server = start().await;
    let (id, key) = new_key(&server, "old").await;
    let mut browser = Browser::default();
    let token = browser.get(&server, "/settings/api-keys").await.token();

    browser
        .post(
            &server,
            &format!("/settings/api-keys/{id}/revoke"),
            &[("authenticity_token", token.as_str())],
        )
        .await;

    let response = request_with_key(&server, &key, "/api/v1/hosts").await;
    assert_eq!(status_of(&response), "401", "{response}");
    let page = browser.get(&server, "/settings/api-keys").await;
    assert!(page.body.contains("Revoked"), "{}", page.body);
}

// ---- the map

const LEEDS: [(&str, &str); 6] = [
    ("name", "Leeds office"),
    ("filter", "hostname=web*"),
    ("place", "Leeds, England, United Kingdom"),
    ("latitude", "53.79648"),
    ("longitude", "-1.54785"),
    ("priority", "0"),
];

#[tokio::test]
async fn the_map_puts_hosts_where_their_rules_say() {
    let server = start().await;
    let web = identity();
    let db = identity();
    let _web = server.connect_approved(&web, "web-1").await;
    let _db = server.connect_approved(&db, "db-1").await;
    let mut browser = Browser::default();

    let saved = browser
        .submit(&server, "/map/rules/new", "/map/rules", &LEEDS)
        .await;
    assert_eq!(saved.status, 303, "{}", saved.body);

    let page = browser.get(&server, "/map").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("Leeds office"), "{}", page.body);
    assert!(page.body.contains("1 site · 2 hosts"), "{}", page.body);
    // The host no rule covers is listed to be placed.
    let place_db = format!("/map/rules/new?host={}", db.id());
    assert!(page.body.contains(&place_db), "{}", page.body);
    assert!(
        !page.body.contains(&format!("host={}", web.id())),
        "{}",
        page.body
    );

    let map = body_of(&server.request("GET", "/api/v1/map", "").await);
    assert_eq!(map["sites"][0]["name"], "Leeds office");
    assert_eq!(map["sites"][0]["counts"]["online"], 1);
    assert_eq!(map["sites"][0]["hosts"][0]["hostname"], "web-1");
    assert_eq!(map["sites"][0]["hosts"][0]["short_id"], &web.id()[..8]);
    assert_eq!(map["unplaced"][0]["hostname"], "db-1");

    let rules = browser.get(&server, "/map/rules").await;
    assert!(rules.body.contains("hostname=web*"), "{}", rules.body);
}

#[tokio::test]
async fn a_host_placed_from_its_page_outranks_a_broader_rule() {
    let server = start().await;
    let web = identity();
    server.connect_approved(&web, "web-1").await;
    let mut browser = Browser::default();
    browser
        .submit(&server, "/map/rules/new", "/map/rules", &LEEDS)
        .await;

    let host_page = format!("/hosts/{}", web.id());
    let page = browser.get(&server, &host_page).await;
    assert!(page.body.contains("Leeds office"), "{}", page.body);
    assert!(page.body.contains("Place it by itself"), "{}", page.body);

    let form = format!("/map/rules/new?host={}", web.id());
    let page = browser.get(&server, &form).await;
    let filter = format!("id={}", web.id());
    assert!(page.body.contains(&filter), "{}", page.body);
    assert!(
        page.body.contains(r#"name="priority" value="100""#),
        "{}",
        page.body
    );

    let saved = browser
        .submit(
            &server,
            &form,
            "/map/rules",
            &[
                ("name", "Rack 4"),
                ("filter", &filter),
                ("place", "Wetherby, England, United Kingdom"),
                ("latitude", "53.92"),
                ("longitude", "-1.38"),
                ("priority", "100"),
            ],
        )
        .await;
    assert_eq!(saved.status, 303, "{}", saved.body);

    let page = browser.get(&server, &host_page).await;
    assert!(page.body.contains("Rack 4"), "{}", page.body);
    assert!(!page.body.contains("Place it by itself"), "{}", page.body);
    let map = body_of(&server.request("GET", "/api/v1/map", "").await);
    assert_eq!(map["sites"].as_array().unwrap().len(), 1);
    assert_eq!(map["sites"][0]["name"], "Rack 4");
}

#[tokio::test]
async fn a_location_with_a_mistake_is_shown_again_with_the_reason() {
    let server = start().await;
    let mut browser = Browser::default();

    let mut fields = LEEDS.to_vec();
    fields[3] = ("latitude", "91");
    let page = browser
        .submit(&server, "/map/rules/new", "/map/rules", &fields)
        .await;
    assert_eq!(page.status, 422, "{}", page.body);
    assert!(page.body.contains("between -90 and 90"), "{}", page.body);
    assert!(page.body.contains("Leeds office"), "{}", page.body);

    fields[3] = ("latitude", "");
    let page = browser
        .submit(&server, "/map/rules/new", "/map/rules", &fields)
        .await;
    assert_eq!(page.status, 422, "{}", page.body);
    assert!(page.body.contains("Choose a place"), "{}", page.body);
    assert!(
        server
            .state
            .database
            .list_location_rules()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_location_can_be_changed_and_deleted_from_its_page() {
    let server = start().await;
    let mut browser = Browser::default();
    browser
        .submit(&server, "/map/rules/new", "/map/rules", &LEEDS)
        .await;
    let id = server.state.database.list_location_rules().await.unwrap()[0].id;
    let edit = format!("/map/rules/{id}/edit");

    let mut fields = LEEDS.to_vec();
    fields[0] = ("name", "Leeds data centre");
    let saved = browser
        .submit(&server, &edit, &format!("/map/rules/{id}"), &fields)
        .await;
    assert_eq!(saved.status, 303, "{}", saved.body);
    let rule = server
        .state
        .database
        .get_location_rule(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rule.rule.name, "Leeds data centre");

    let deleted = browser
        .submit(&server, &edit, &format!("/map/rules/{id}/delete"), &[])
        .await;
    assert_eq!(deleted.status, 303, "{}", deleted.body);
    assert_eq!(browser.get(&server, &edit).await.status, 404);
}

#[tokio::test]
async fn location_rules_can_be_managed_through_the_api() {
    let server = start().await;

    let body = json!({
        "name": "Leeds office",
        "filter": "networking.addresses=10.1.*",
        "latitude": 53.8,
        "longitude": -1.55
    });
    let created = server
        .request("POST", "/api/v1/location-rules", &body.to_string())
        .await;
    assert_eq!(status_of(&created), "201", "{created}");
    let path = format!("/api/v1/location-rules/{}", body_of(&created)["id"]);

    let shown = body_of(&server.request("GET", &path, "").await);
    assert_eq!(shown["priority"], 0);
    assert_eq!(shown["place"], Value::Null);

    let changed = json!({ "name": "Leeds", "latitude": 53.8, "longitude": -1.55, "priority": 5 });
    let updated = server.request("PUT", &path, &changed.to_string()).await;
    assert_eq!(status_of(&updated), "204", "{updated}");
    let listed = body_of(&server.request("GET", "/api/v1/location-rules", "").await);
    assert_eq!(listed[0]["name"], "Leeds");
    assert_eq!(listed[0]["filter"], Value::Null);

    for (bad, reason) in [
        (
            json!({ "name": "", "latitude": 1, "longitude": 1 }),
            "needs a name",
        ),
        (
            json!({ "name": "a", "latitude": 1, "longitude": 200 }),
            "longitude",
        ),
        (
            json!({ "name": "a", "filter": "\"open", "latitude": 1, "longitude": 1 }),
            "quote",
        ),
    ] {
        let response = server
            .request("POST", "/api/v1/location-rules", &bad.to_string())
            .await;
        assert_eq!(status_of(&response), "422", "{bad}: {response}");
        assert!(response.contains(reason), "{bad}: {response}");
    }

    let deleted = server.request("DELETE", &path, "").await;
    assert_eq!(status_of(&deleted), "204", "{deleted}");
    assert_eq!(status_of(&server.request("GET", &path, "").await), "404");
    assert_eq!(status_of(&server.request("DELETE", &path, "").await), "404");
}

#[tokio::test]
async fn places_can_be_looked_up_from_the_form_and_the_api() {
    let server = start().await;
    let mut browser = Browser::default();

    let page = browser.get(&server, "/map/places?q=leeds").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let found: Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(found[0]["label"], "Leeds, England, United Kingdom");

    let found = body_of(
        &server
            .request("GET", "/api/v1/places?q=portland,%20maine", "")
            .await,
    );
    assert_eq!(found[0]["label"], "Portland, Maine, United States");
    assert_eq!(found.as_array().unwrap().len(), 1);

    let near = body_of(
        &server
            .request("GET", "/api/v1/places/nearest?lat=53.93&lon=-1.39", "")
            .await,
    );
    assert_eq!(near["label"], "Wetherby, England, United Kingdom");

    let page = browser.get(&server, "/map/nearest?lat=x&lon=1").await;
    assert_eq!(page.status, 400);
    let anonymous = Browser::anonymous()
        .get(&server, "/map/places?q=leeds")
        .await;
    assert_ne!(anonymous.status, 200);
}

#[tokio::test]
async fn names_on_the_map_stay_text() {
    let server = start().await;
    let host = identity();
    server.connect_approved(&host, "<i>web</i>").await;
    let mut browser = Browser::default();
    let mut fields = LEEDS.to_vec();
    fields[0] = ("name", "<b>Leeds</b>");
    fields[1] = ("filter", "");
    browser
        .submit(&server, "/map/rules/new", "/map/rules", &fields)
        .await;

    let page = browser.get(&server, "/map").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(!page.body.contains("<b>Leeds"), "{}", page.body);
    assert!(!page.body.contains("<i>web"), "{}", page.body);
    assert!(page.has_only_our_scripts(), "{}", page.body);
    let page = browser.get(&server, &format!("/hosts/{}", host.id())).await;
    assert!(!page.body.contains("<b>Leeds"), "{}", page.body);
}

#[tokio::test]
async fn a_revoked_agent_still_connected_is_never_shown_online() {
    let server = start().await;
    let now = crate::times::now();
    server
        .state
        .registry
        .insert_for_test(crate::registration::HostRecord {
            id: "revoked".to_string(),
            kind: crate::registration::HostKind::Agent,
            public_key: Some("ab".repeat(32)),
            hostname: "web-1".to_string(),
            state: HostState::Revoked,
            decided_by: Some("admin".to_string()),
            first_seen_at: now,
            decided_at: Some(now),
            refusal: Default::default(),
        })
        .await;
    // Its connection closes a moment after it's revoked.
    server
        .state
        .presence
        .connected("revoked", "127.0.0.1".parse().unwrap());

    let facts = server
        .request("GET", "/api/v1/hosts/revoked/facts", "")
        .await;
    assert_eq!(body_of(&facts)["trusted"]["online"], false, "{facts}");
    let page = Browser::default().get(&server, "/hosts/revoked").await;
    assert!(page.body.contains("<dt>Online</dt><dd>No"), "{}", page.body);
}

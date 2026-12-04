//! The simulated agents. Each holds a connection and behaves as a real one does: the
//! same handshake, a sample of what it's read since the last on a timer that starts
//! at a random point, live samples ahead of saved ones, and the same retry timing
//! after losing the connection.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use maxnines_protocol::actions::{ActionOutcome, ActionResult, NOT_DEFINED};
use maxnines_protocol::auth::Identity;
use maxnines_protocol::entries::Sample;
use maxnines_protocol::{AgentConfig, AgentMessage, Backoff, RegistrationStatus, ServerMessage};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{
    Instant, Interval, MissedTickBehavior, interval_at, sleep, sleep_until, timeout,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};

use crate::sample::{Readings, Shape, facts};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(30);

/// What every agent adds to.
#[derive(Default)]
pub struct Counters {
    pub online: AtomicU64,
    pub attempts: AtomicU64,
    pub connected: AtomicU64,
    pub lost: AtomicU64,
    pub live_samples: AtomicU64,
    pub saved_samples: AtomicU64,
    pub bytes: AtomicU64,
    /// Agents that have had the config with the load test's rule change in it.
    pub changed_configs: AtomicU64,
    /// How long connecting took, from opening the socket to having a config.
    pub connect_times: Mutex<Vec<Duration>>,
    pub errors: Mutex<BTreeMap<String, u64>>,
}

impl Counters {
    pub fn samples(&self) -> u64 {
        self.live_samples.load(Relaxed) + self.saved_samples.load(Relaxed)
    }

    fn failed(&self, error: String) {
        let mut errors = self.errors.lock().unwrap_or_else(PoisonError::into_inner);
        *errors.entry(error).or_default() += 1;
    }
}

/// What all agents share.
pub struct Plan {
    pub url: String,
    pub interval: Duration,
    pub shape: Shape,
    pub backlog: usize,
    pub backlog_gap: Duration,
    pub churn_percent: f64,
    pub facts_every: Duration,
    pub fact_change_percent: f64,
    pub hot_percent: f64,
    /// How often the run's rule change has facts reported.
    pub changed_facts_interval: Duration,
    /// The config each agent starts with: the built-in Host rule's, as a real agent
    /// has it kept from before until the server sends it one.
    pub first_config: AgentConfig,
    /// How to check the server's certificate, when it's not against the public roots.
    pub connector: Option<Connector>,
    pub counters: Counters,
}

/// Ways for a session to end.
enum End {
    Stopped,
    Outage,
    Churn,
    Failed(String),
}

fn chance(percent: f64) -> bool {
    rand::random::<f64>() * 100.0 < percent
}

/// When an agent next reconnects. Each is independent, at the average rate asked for.
fn next_churn(percent_per_minute: f64) -> Option<Instant> {
    (percent_per_minute > 0.0).then(|| {
        let average_secs = 60.0 / (percent_per_minute / 100.0);
        let wait = -rand::random::<f64>().max(f64::MIN_POSITIVE).ln() * average_secs;
        Instant::now() + Duration::from_secs_f64(wait)
    })
}

async fn read(socket: &mut Socket) -> Option<ServerMessage> {
    loop {
        match socket.next().await? {
            Ok(Message::Text(text)) => return serde_json::from_str(&text).ok(),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// What a simulated agent says back, at once, to a message that needs nothing
/// more of it than an answer.
fn answer(message: ServerMessage) -> Option<AgentMessage> {
    match message {
        // So the server can compare clocks, which it can only do with an answer
        // sent the moment it's asked.
        ServerMessage::AskTime { nonce } => Some(AgentMessage::Time {
            nonce,
            answered_at: maxnines_protocol::time::now(),
        }),
        // A simulated agent has no actions, so it says so, as a real one does of
        // an action it hasn't got.
        ServerMessage::RunAction { id, .. } => Some(AgentMessage::ActionResult(ActionResult {
            id,
            outcome: ActionOutcome::NotDefined,
            exit_code: None,
            error: Some(NOT_DEFINED.to_string()),
            output: String::new(),
            truncated: false,
            duration: Duration::ZERO,
        })),
        _ => None,
    }
}

/// Answers the server's challenge, as far as the registration status.
async fn introduce(
    socket: &mut Socket,
    identity: &Identity,
    hostname: &str,
    url: &str,
) -> Result<RegistrationStatus> {
    let Some(ServerMessage::Challenge { nonce, .. }) = read(socket).await else {
        bail!("no challenge from the server");
    };
    let hello = AgentMessage::Hello {
        hostname: hostname.to_string(),
        public_key: identity.public_key(),
        signature: identity.sign(url, &nonce),
        token: None,
        protocol: maxnines_protocol::PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    socket
        .send(Message::text(serde_json::to_string(&hello)?))
        .await?;
    match read(socket).await {
        Some(ServerMessage::Registration { status }) => Ok(status),
        Some(ServerMessage::Refused { reason }) => {
            bail!("the server refused the agents: {reason}")
        }
        _ => bail!("no registration status from the server"),
    }
}

/// Connects once, so the server knows about an agent and it can be approved.
pub async fn register(
    url: &str,
    connector: Option<Connector>,
    identity: &Identity,
    hostname: &str,
) -> Result<RegistrationStatus> {
    let (mut socket, _) = connect_async_tls_with_config(url, None, false, connector)
        .await
        .with_context(|| format!("connecting to {url}"))?;
    timeout(
        HANDSHAKE_LIMIT,
        introduce(&mut socket, identity, hostname, url),
    )
    .await
    .context("the server didn't finish the handshake")?
}

/// A sample that's yet to reach the server: what was read after `after`, up to
/// when it was taken.
#[derive(Clone, Copy)]
struct Waiting {
    after: DateTime<Utc>,
    /// When it was put together, which is the time it's sent with.
    taken_at: DateTime<Utc>,
    /// Going again because the connection ended before it was confirmed, so it's
    /// already been counted.
    resend: bool,
}

pub struct SimulatedAgent {
    index: usize,
    identity: Identity,
    hostname: String,
    readings: Readings,
    ticker: Interval,
    /// When the last sample was taken, as the next holds what was read after it.
    read_until: DateTime<Utc>,
    /// Samples to send from before, oldest first.
    saved: VecDeque<Waiting>,
    next_saved: Instant,
    /// Samples the server hasn't confirmed yet.
    unconfirmed: Vec<Waiting>,
    /// The saved one on its way, as they go one at a time.
    saved_unconfirmed: Option<Waiting>,
    next_churn: Option<Instant>,
    build: u64,
    /// Whether it's had the config with the rule change in it.
    changed: bool,
}

/// How often a run's rule change has facts reported: an odd number of seconds no
/// rule is likely to have already, picked afresh for each run, so every agent's
/// config changes and it can be told, even with a rule left by a run that was
/// stopped part way.
pub fn changed_facts_interval() -> Duration {
    Duration::from_secs(3001 + 2 * rand::random_range(0..500))
}

impl SimulatedAgent {
    pub fn new(index: usize, identity: Identity, hostname: String, plan: &Plan) -> Self {
        let first = Instant::now() + plan.interval.mul_f64(rand::random());
        let mut ticker = interval_at(first, plan.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let shape: Shape = plan.shape;
        let started = maxnines_protocol::time::now();
        Self {
            index,
            identity,
            hostname,
            readings: Readings::new(shape, chance(plan.hot_percent), &plan.first_config),
            ticker,
            read_until: started,
            // The newest taken as this one starts, which live samples carry on from.
            saved: (0..plan.backlog)
                .rev()
                .map(|age| {
                    let taken_at = started - plan.interval.mul_f64(age as f64);
                    Waiting {
                        after: taken_at - plan.interval,
                        taken_at,
                        resend: false,
                    }
                })
                .collect(),
            next_saved: Instant::now(),
            unconfirmed: Vec::new(),
            saved_unconfirmed: None,
            next_churn: next_churn(plan.churn_percent),
            build: 0,
            changed: false,
        }
    }

    /// A sample of what's been read since the last was taken.
    fn take(&mut self) -> Waiting {
        let taken_at = maxnines_protocol::time::now();
        let after = std::mem::replace(&mut self.read_until, taken_at);
        Waiting {
            after,
            taken_at,
            resend: false,
        }
    }

    /// A sample as it's sent, or nothing when nothing was read in its time, as an
    /// agent sends nothing then.
    fn sample_text(&mut self, waiting: &Waiting) -> Result<Option<String>> {
        let entries = self.readings.read_between(waiting.after, waiting.taken_at);
        if entries.is_empty() {
            return Ok(None);
        }
        let sample = AgentMessage::Sample(Sample {
            time: waiting.taken_at,
            entries,
            refused: Vec::new(),
        });
        Ok(Some(serde_json::to_string(&sample)?))
    }

    fn facts_text(&self) -> Result<String> {
        let facts = facts(self.index, &self.hostname, self.build);
        Ok(serde_json::to_string(&AgentMessage::Facts { facts })?)
    }

    /// What a real agent does on losing a connection.
    fn requeue_unconfirmed(&mut self) {
        let saved = self.saved_unconfirmed.take();
        let live = self.unconfirmed.drain(..);
        for waiting in saved.into_iter().chain(live) {
            self.saved.push_back(Waiting {
                resend: true,
                ..waiting
            });
        }
    }

    async fn serve(
        &mut self,
        socket: &mut Socket,
        plan: &Plan,
        began: Instant,
        stop: &mut watch::Receiver<bool>,
        outage: &mut watch::Receiver<bool>,
    ) -> Result<End> {
        let counters = &plan.counters;
        let mut timed = false;
        socket.send(Message::text(self.facts_text()?)).await?;
        let mut facts_timer = interval_at(Instant::now() + plan.facts_every, plan.facts_every);

        loop {
            let saved_due = !self.saved.is_empty() && self.saved_unconfirmed.is_none();
            let churn = self.next_churn;
            tokio::select! {
                _ = stop.changed() => return Ok(End::Stopped),
                // A closed switch answers at once every time, so it's left alone.
                Ok(()) = outage.changed() => {
                    if *outage.borrow() {
                        return Ok(End::Outage);
                    }
                }
                () = sleep_until(churn.unwrap_or_else(Instant::now)), if churn.is_some() => {
                    self.next_churn = next_churn(plan.churn_percent);
                    return Ok(End::Churn);
                }
                _ = self.ticker.tick() => {
                    let waiting = self.take();
                    if let Some(text) = self.sample_text(&waiting)? {
                        counters.bytes.fetch_add(text.len() as u64, Relaxed);
                        self.unconfirmed.push(waiting);
                        counters.live_samples.fetch_add(1, Relaxed);
                        socket.send(Message::text(text)).await?;
                    }
                }
                () = sleep_until(self.next_saved), if saved_due => {
                    if let Some(waiting) = self.saved.pop_front()
                        && let Some(text) = self.sample_text(&waiting)?
                    {
                        counters.bytes.fetch_add(text.len() as u64, Relaxed);
                        self.saved_unconfirmed = Some(waiting);
                        if !waiting.resend {
                            counters.saved_samples.fetch_add(1, Relaxed);
                        }
                        socket.send(Message::text(text)).await?;
                    }
                }
                _ = facts_timer.tick() => {
                    if chance(plan.fact_change_percent) {
                        self.build += 1;
                    }
                    socket.send(Message::text(self.facts_text()?)).await?;
                }
                message = socket.next() => match message {
                    Some(Ok(Message::Text(text))) => match serde_json::from_str(&text) {
                        Ok(ServerMessage::Ack { time }) => {
                            if self.saved_unconfirmed.is_some_and(|saved| saved.taken_at == time) {
                                self.saved_unconfirmed = None;
                                self.next_saved = Instant::now() + plan.backlog_gap;
                            } else {
                                self.unconfirmed.retain(|waiting| waiting.taken_at != time);
                            }
                        }
                        Ok(ServerMessage::Config { version, config }) => {
                            if !timed {
                                timed = true;
                                counters
                                    .connect_times
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push(began.elapsed());
                            }
                            // Once for each agent, however often it reconnects.
                            if !self.changed && config.facts_interval == plan.changed_facts_interval {
                                self.changed = true;
                                counters.changed_configs.fetch_add(1, Relaxed);
                            }
                            let result = AgentMessage::ConfigResult {
                                version,
                                error: None,
                                skipped_collectors: self.readings.follow(&config),
                            };
                            socket
                                .send(Message::text(serde_json::to_string(&result)?))
                                .await?;
                        }
                        Ok(other) => {
                            if let Some(answer) = answer(other) {
                                socket
                                    .send(Message::text(serde_json::to_string(&answer)?))
                                    .await?;
                            }
                        }
                        Err(_) => {}
                    }
                    Some(Ok(Message::Close(_))) | None => bail!("the server closed the connection"),
                    Some(Err(error)) => bail!("the connection failed: {error}"),
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    async fn session(
        &mut self,
        plan: &Plan,
        stop: &mut watch::Receiver<bool>,
        outage: &mut watch::Receiver<bool>,
    ) -> End {
        let counters = &plan.counters;
        let began = Instant::now();
        counters.attempts.fetch_add(1, Relaxed);

        let connected = timeout(HANDSHAKE_LIMIT, async {
            let connector = plan.connector.clone();
            let (mut socket, _) =
                connect_async_tls_with_config(&plan.url, None, false, connector).await?;
            let status = introduce(&mut socket, &self.identity, &self.hostname, &plan.url).await?;
            anyhow::Ok((socket, status))
        })
        .await;
        let mut socket = match connected {
            Ok(Ok((socket, RegistrationStatus::Approved))) => socket,
            Ok(Ok((_, status))) => return End::Failed(format!("the server said {status:?}")),
            Ok(Err(error)) => return End::Failed(format!("{error:#}")),
            Err(_) => return End::Failed("the handshake timed out".to_string()),
        };

        counters.connected.fetch_add(1, Relaxed);
        counters.online.fetch_add(1, Relaxed);
        let end = self.serve(&mut socket, plan, began, stop, outage).await;
        counters.online.fetch_sub(1, Relaxed);
        self.requeue_unconfirmed();
        match end {
            Ok(end) => end,
            Err(error) => {
                counters.lost.fetch_add(1, Relaxed);
                End::Failed(format!("{error:#}"))
            }
        }
    }

    /// Runs until stopped. Samples due while disconnected are saved for later.
    pub async fn run(
        mut self,
        plan: Arc<Plan>,
        start_after: Duration,
        mut stop: watch::Receiver<bool>,
        mut outage: watch::Receiver<bool>,
    ) {
        tokio::select! {
            () = sleep(start_after) => {}
            _ = stop.changed() => return,
        }

        let mut backoff = Backoff::new();
        loop {
            let tried = Instant::now();
            if !*outage.borrow() {
                match self.session(&plan, &mut stop, &mut outage).await {
                    End::Stopped => return,
                    End::Outage => {}
                    End::Churn => backoff.reset(),
                    End::Failed(error) => plan.counters.failed(error),
                }
            }
            if tried.elapsed() > Backoff::MAX {
                backoff.reset();
            }

            let retry = Instant::now() + backoff.next_wait(rand::random());
            loop {
                tokio::select! {
                    () = sleep_until(retry) => break,
                    _ = self.ticker.tick() => {
                        let waiting = self.take();
                        self.saved.push_back(waiting);
                    }
                    _ = stop.changed() => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn churn_averages_out_to_the_rate_asked_for() {
        let now = Instant::now();
        let count = 5000;
        let total: f64 = (0..count)
            .map(|_| (next_churn(10.0).unwrap() - now).as_secs_f64())
            .sum();

        let average = total / f64::from(count);

        assert!((500.0..700.0).contains(&average), "{average}");
    }

    #[test]
    fn no_churn_means_no_reconnecting() {
        assert!(next_churn(0.0).is_none());
    }

    #[test]
    fn chance_follows_the_percentage() {
        assert!(!chance(0.0));
        assert!(chance(100.0));
    }

    #[tokio::test]
    async fn a_starting_backlog_goes_back_in_time_oldest_first() {
        let plan = Plan {
            url: String::new(),
            interval: Duration::from_secs(15),
            shape: Shape {
                cores: 1,
                disks: 1,
                interfaces: 1,
            },
            backlog: 3,
            backlog_gap: Duration::from_secs(1),
            churn_percent: 0.0,
            facts_every: Duration::from_secs(3600),
            fact_change_percent: 0.0,
            hot_percent: 0.0,
            changed_facts_interval: changed_facts_interval(),
            first_config: crate::sample::host_rule().unwrap(),
            connector: None,
            counters: Counters::default(),
        };
        let identity = Identity::from_pkcs8(&Identity::generate().unwrap()).unwrap();

        let agent = SimulatedAgent::new(0, identity, "h".to_string(), &plan);

        let saved: Vec<DateTime<Utc>> = agent.saved.iter().map(|sample| sample.taken_at).collect();
        assert_eq!(saved.len(), 3);
        assert_eq!(saved[1] - saved[0], chrono::TimeDelta::seconds(15));
        // Each holds what was read since the one before, and the newest everything
        // up to when live samples begin.
        assert_eq!(agent.saved[1].after, saved[0]);
        assert_eq!(
            agent.saved[0].after,
            saved[0] - chrono::TimeDelta::seconds(15)
        );
        assert_eq!(saved[2], agent.read_until);
    }

    #[tokio::test]
    async fn each_sample_holds_what_was_read_since_the_last_and_nothing_twice() {
        let plan = Plan {
            url: String::new(),
            interval: Duration::from_secs(5),
            shape: Shape {
                cores: 1,
                disks: 1,
                interfaces: 1,
            },
            backlog: 0,
            backlog_gap: Duration::from_secs(1),
            churn_percent: 0.0,
            facts_every: Duration::from_secs(3600),
            fact_change_percent: 0.0,
            hot_percent: 0.0,
            changed_facts_interval: changed_facts_interval(),
            first_config: crate::sample::host_rule().unwrap(),
            connector: None,
            counters: Counters::default(),
        };
        let identity = Identity::from_pkcs8(&Identity::generate().unwrap()).unwrap();
        let mut agent = SimulatedAgent::new(0, identity, "h".to_string(), &plan);
        let started = agent.read_until;

        let first = agent.take();
        let second = agent.take();

        assert_eq!(first.after, started);
        assert_eq!(second.after, first.taken_at);
        assert_eq!(agent.read_until, second.taken_at);

        // One taken after ten minutes away has ten minutes of CPU, read every 15
        // seconds as the built-in Host rule has it.
        let away = Waiting {
            after: started - chrono::TimeDelta::minutes(10),
            taken_at: started,
            resend: false,
        };
        let text = agent.sample_text(&away).unwrap().unwrap();
        let AgentMessage::Sample(sample) = serde_json::from_str(&text).unwrap() else {
            panic!("{text}");
        };
        assert_eq!(sample.time, started);
        let cpu = sample
            .entries
            .iter()
            .filter(|entry| entry.metric == "cpu.usage");
        assert_eq!(cpu.count(), 40);
        // And one taken a moment after the last has nothing, so isn't sent.
        let moment = Waiting {
            after: started,
            taken_at: started,
            resend: false,
        };
        assert_eq!(agent.sample_text(&moment).unwrap(), None);
    }

    #[test]
    fn the_clock_and_actions_are_answered_as_a_real_agent_answers_them() {
        let before = maxnines_protocol::time::now();
        let asked = ServerMessage::AskTime {
            nonce: "n1".to_string(),
        };
        let Some(AgentMessage::Time { nonce, answered_at }) = answer(asked) else {
            panic!("no time");
        };
        assert_eq!(nonce, "n1");
        assert!(answered_at >= before);

        let run = ServerMessage::RunAction {
            id: "7".to_string(),
            action: "restart".to_string(),
            variables: BTreeMap::new(),
            timeout: Duration::from_secs(30),
        };
        let Some(AgentMessage::ActionResult(result)) = answer(run) else {
            panic!("no result");
        };
        assert_eq!(result.id, "7");
        assert_eq!(result.outcome, ActionOutcome::NotDefined);

        let ack = ServerMessage::Ack { time: before };
        assert!(answer(ack).is_none());
    }

    #[test]
    fn errors_are_counted_by_what_went_wrong() {
        let counters = Counters::default();
        counters.failed("a".to_string());
        counters.failed("a".to_string());
        counters.failed("b".to_string());

        let errors = counters.errors.lock().unwrap();
        assert_eq!(errors["a"], 2);
        assert_eq!(errors["b"], 1);
    }
}

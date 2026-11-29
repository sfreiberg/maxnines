use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use axum::extract::FromRef;
use axum_csrf::CsrfConfig;
use tokio::sync::mpsc;

use crate::actions::Actions;
use crate::agent_configs::AgentConfigs;
use crate::alert_conditions::{Conditions, Names};
use crate::alerting::{self, AlertRuleInput};
use crate::calculations::Sources;
use crate::catalog::Catalog;
use crate::controllers::host_list::HostSearch;
use crate::events::EventInput;
use crate::facts::unflatten;
use crate::maintenance::{self, MaintenanceWindowInput};
use crate::metric_errors::CollectorErrors;
use crate::metric_errors::MetricErrors;
use crate::metrics::{Metric, Metrics};
use crate::metrics_pages::{self, MetricsPageInput, PageReads, SignIn};
use crate::models::{Database, NewEvent, RuleInput};
use crate::notifier::Senders;
use crate::passwords::SignInThrottle;
use crate::presence::Presence;
use crate::registration::{HostRecord, HostState, Registry};
use crate::remote_checks::{self, LatestResults, RemoteCheckInput};
use crate::rule_engine::ResolvedConfig;
use crate::rule_preview::{self, Preview, PreviewHost};
use crate::server_stats::ServerStatus;
use crate::silences::{self, SilenceInput};
use crate::store::{self, WriterCommand};
use crate::times::Timestamp;
use crate::views::Views;

/// What came of deleting an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDeletion {
    Deleted,
    NoSuchHost,
    /// Only a revoked agent can be deleted, so it always takes two steps, and one
    /// that's sending can't be deleted halfway through a report.
    NotRevoked,
}

#[derive(Debug, Clone, Copy)]
pub struct Heartbeat {
    pub interval: Duration,
    pub timeout: Duration,
    /// How often an agent is asked what its clock says.
    pub clock_every: Duration,
}

/// The host a check that's being added is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckHost {
    /// A host with no agent that's already there, by its ID.
    Existing(String),
    /// A new host with no agent, made for the check, by the name it'll have.
    New(String),
}

/// What every request and connection shares.
#[derive(Clone)]
pub struct AppState {
    pub presence: Arc<Presence>,
    pub registry: Arc<Registry>,
    pub database: Database,
    /// Asks agents to run actions, and records how they went.
    pub actions: Arc<Actions>,
    /// What each agent should be running, and telling live connections when that
    /// changes.
    pub configs: Arc<AgentConfigs>,
    pub writer: mpsc::Sender<WriterCommand>,
    pub metrics: Metrics,
    /// What's going wrong reading each host's metrics, worked out from what
    /// agents say and what the server reads itself.
    pub metric_errors: Arc<MetricErrors>,
    /// What sending notifications needs.
    pub senders: Senders,
    /// How the checks the server runs itself last went.
    pub check_results: Arc<LatestResults>,
    /// How the metrics pages the server reads itself last went.
    pub page_reads: Arc<PageReads>,
    pub status: Arc<ServerStatus>,
    pub heartbeat: Heartbeat,
    /// The URL agents must have signed.
    pub audience: Arc<str>,
    /// Proxies in front of the server, trusted and not.
    pub proxies: Arc<crate::proxies::Proxies>,
    pub views: Arc<Views>,
    pub csrf: CsrfConfig,
    /// Where people reach the site, for links they're given.
    pub web_url: Arc<str>,
    /// Where people reach the site, when the config's `public_url` says. Without it,
    /// what the site calls itself to apps comes from the address they asked for.
    pub public_web_url: Option<Arc<str>>,
    pub sign_ins: Arc<SignInThrottle>,
    /// Turns away heartbeat pings that come too fast.
    pub pings: Arc<crate::heartbeats::PingLimiter>,
    /// Whether everyone has to set up two-factor before using the pages. Kept
    /// here so each request doesn't ask the database.
    pub require_two_factor: Arc<std::sync::atomic::AtomicBool>,
    /// Apps approved in the browser, waiting to collect their tokens.
    pub pending_sign_ins: Arc<crate::app_sign_ins::PendingSignIns>,
    /// Apps' client metadata documents, read as they sign in.
    pub client_documents: Arc<crate::app_sign_ins::ClientDocuments>,
    /// How long the health check waits on each database before calling it failing.
    pub health_limit: std::time::Duration,
    /// The built-in templates an upgrade changed, which admins are told of on every
    /// page until one of them dismisses it. Kept here so each page doesn't ask the
    /// database.
    pub template_upgrades: Arc<std::sync::Mutex<Vec<String>>>,
}

impl FromRef<AppState> for CsrfConfig {
    fn from_ref(state: &AppState) -> Self {
        state.csrf.clone()
    }
}

/// Why an event couldn't be recorded, in words for whoever sent it, or a failure.
pub enum EventRefusal {
    Invalid(String),
    Failed(anyhow::Error),
}

impl AppState {
    /// Records an annotation, as `by`, happening now, for the approved hosts its
    /// filter picks. It stays on those, and isn't put on hosts added or changed
    /// later, as it's about what happened to the hosts there were. One that picks
    /// none is refused.
    pub async fn record_event(
        &self,
        mut input: EventInput,
        by: &str,
        now: Timestamp,
    ) -> Result<i64, EventRefusal> {
        input.tidy();
        let kind = input.check().map_err(EventRefusal::Invalid)?;
        let search = HostSearch::from_database(&self.database, input.filter.as_deref())
            .await
            .map_err(EventRefusal::Failed)?;
        if let Some(error) = search.error {
            return Err(EventRefusal::Invalid(error));
        }
        let hosts: Vec<String> = self
            .registry
            .list()
            .await
            .into_iter()
            .filter(|host| {
                host.state == HostState::Approved
                    && !host.is_local()
                    && search.includes(&host.id, &host.hostname)
            })
            .map(|host| host.id)
            .collect();
        let nothing = || {
            let why = match input.filter {
                Some(_) => "This filter matches no hosts.",
                None => "There are no hosts to mark yet.",
            };
            EventRefusal::Invalid(why.to_string())
        };
        if hosts.is_empty() {
            return Err(nothing());
        }
        let new = NewEvent {
            kind,
            occurred_at: now,
            title: &input.title,
            detail: input.detail.as_deref(),
            filter: input.filter.as_deref(),
            hosts: &hosts,
        };
        match self.database.record_event(&new, by, now).await {
            Ok(Some(id)) => Ok(id),
            // Its hosts were deleted since they were picked.
            Ok(None) => Err(nothing()),
            Err(error) => Err(EventRefusal::Failed(error)),
        }
    }

    /// Deletes a revoked agent and everything kept about it. Metrics go first: if
    /// anything fails, the agent is still listed, revoked, to try again. A host
    /// without an agent needn't be revoked, so its checks and pages can still be
    /// running: the metrics writer drops what the server records about a host once
    /// it has deleted it, so one that finishes afterwards can't put it back.
    pub async fn delete_host(&self, id: &str) -> Result<HostDeletion> {
        match self.registry.get(id).await {
            None => return Ok(HostDeletion::NoSuchHost),
            Some(host) if host.is_local() => return Ok(HostDeletion::NoSuchHost),
            // Revoking stops an agent connecting, and there's none to stop.
            Some(host) if host.state != HostState::Revoked && !host.is_agentless() => {
                return Ok(HostDeletion::NotRevoked);
            }
            Some(_) => {}
        }
        store::delete_host(&self.writer, id).await?;
        self.database.delete_host(id).await?;
        self.metric_errors.forget(id);
        self.registry.forget(id).await;
        self.presence.forget(id);
        tracing::info!(host_id = id, "deleted a host and its metrics");
        Ok(HostDeletion::Deleted)
    }

    /// Deletes the agents that waited for approval and stopped trying to connect, as
    /// [`Registry::clear_stale_pending`](crate::registration::Registry::clear_stale_pending)
    /// says.
    pub async fn clear_stale_pending(&self, now: Timestamp) -> Result<()> {
        for id in self.registry.clear_stale_pending(now).await? {
            self.presence.forget(&id);
        }
        Ok(())
    }

    /// Where calculations get their answers.
    pub fn sources(&self) -> Sources<'_> {
        Sources {
            database: &self.database,
            registry: &self.registry,
            metrics: &self.metrics,
        }
    }

    /// Works out what an agent should be running right now.
    pub async fn config_for(&self, host_id: &str) -> Result<ResolvedConfig> {
        self.configs.config_for(host_id).await
    }

    /// Works out what saving `rule` would do, without saving it. `id` is the
    /// saved rule it would replace. Only approved agents are ever sent a config.
    pub async fn preview_rule(&self, id: Option<i64>, rule: RuleInput) -> Result<Preview> {
        let rules = self.database.list_rules().await?;
        let mut facts = self.database.all_current_facts().await?;
        let hosts: Vec<PreviewHost> = self
            .registry
            .list()
            .await
            .into_iter()
            // Config rules are for agents, so a host with none never matches one.
            .filter(|host| {
                host.state == HostState::Approved && !host.is_local() && !host.is_agentless()
            })
            .map(|host| PreviewHost {
                online: self.presence.get(&host.id).is_some_and(|p| p.online),
                facts: unflatten(&facts.remove(&host.id).unwrap_or_default()),
                id: host.id,
                hostname: host.hostname,
            })
            .collect();

        // Evaluating every agent can take a while, and a panic stays in here.
        tokio::task::spawn_blocking(move || rule_preview::preview(&rules, id, &rule, &hosts))
            .await
            .context("working out the preview")?
    }

    /// Everything that has to be true for an alert rule to be saved, giving its
    /// conditions, read.
    pub async fn check_alert_rule(&self, input: &AlertRuleInput) -> Result<Conditions> {
        self.check_alert_rule_in(input, None).await
    }

    /// The metrics there are now.
    pub fn catalog(&self) -> Arc<Catalog> {
        self.database.catalog()
    }

    /// What's going wrong reading a host's collectors, by collector, for what the
    /// host is still told to run.
    pub async fn collector_errors(&self, host_id: &str) -> Result<Vec<CollectorErrors>> {
        let errors = self.database.metric_errors(host_id).await?;
        if errors.is_empty() {
            return Ok(Vec::new());
        }
        let told = self.metrics.reporting().items(host_id).await?;
        let runs = |collector: &str, series: &[String]| told.runs(collector, series);
        Ok(crate::metric_errors::by_collector(&errors, runs))
    }

    /// The metrics a host has said that nothing describes, each to be read as it
    /// was said, in order of name.
    pub async fn undescribed_metrics(&self, host_id: &str) -> Result<Vec<Arc<Metric>>> {
        let stored = self.metrics.stored_metrics(host_id).await?;
        let catalog = self.catalog();
        let undescribed = stored
            .into_iter()
            .filter(|stored| !catalog.describes(&stored.name))
            .filter_map(|stored| Catalog::raw(&stored.name, stored.kind));
        Ok(undescribed.map(Arc::new).collect())
    }

    /// The metric of this name to read for a host: one that's listed, or one the
    /// host has said that nothing describes.
    pub async fn metric_for(&self, host_id: &str, name: &str) -> Result<Option<Arc<Metric>>> {
        if let Some(listed) = self.catalog().find(name) {
            return Ok(Some(listed.clone()));
        }
        let undescribed = self.undescribed_metrics(host_id).await?;
        Ok(undescribed.into_iter().find(|metric| metric.name == name))
    }

    /// The same, for a rule that's already saved: one of a template's alerts is
    /// checked with the template's own metrics known, and can't be a calculation.
    pub async fn check_saved_alert_rule(
        &self,
        id: i64,
        input: &AlertRuleInput,
    ) -> Result<Conditions> {
        match self.database.template_rule(id).await? {
            Some(found) => {
                let stored = found.template;
                ensure!(
                    !input.is_calculation(),
                    "a template's alert is about each host, so it can't have a calculation"
                );
                self.check_alert_rule_in(input, Some(&stored.template.key))
                    .await
            }
            None => self.check_alert_rule(input).await,
        }
    }

    /// A real host's facts, for trying conditions on, so a fact used the wrong way
    /// shows, when there's a host with an agent to take them from.
    pub async fn example_facts(&self) -> Result<serde_json::Value> {
        let hosts = self.registry.list().await;
        let example = hosts.iter().find(|host| {
            host.state == HostState::Approved && !host.is_agentless() && !host.is_local()
        });
        Ok(match example {
            Some(host) => {
                let mut facts = self.database.facts_of(&[host.id.as_str()]).await?;
                unflatten(&facts.remove(&host.id).unwrap_or_default())
            }
            // With no host yet, conditions are tried on a host with no facts, so any
            // fact they use is missing, as a host's are until its agent says.
            None => serde_json::Value::Object(serde_json::Map::new()),
        })
    }

    /// Everything wrong with a template, with its conditions tried on a real host's
    /// facts.
    pub async fn check_template(
        &self,
        template: &maxnines_protocol::templates::Template,
    ) -> Result<Vec<maxnines_protocol::templates::Problem>> {
        let facts = self.example_facts().await?;
        Ok(crate::templates::check(template, &facts, &self.catalog()))
    }

    /// Takes the notice of what an upgrade changed in the built-in templates down.
    pub async fn dismiss_template_upgrades(&self) -> Result<()> {
        self.database.dismiss_template_upgrades().await?;
        self.template_upgrades
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        Ok(())
    }

    async fn check_alert_rule_in(
        &self,
        input: &AlertRuleInput,
        template: Option<&str>,
    ) -> Result<Conditions> {
        let facts = self.example_facts().await?;
        let catalog = self.catalog();
        let names = Names {
            catalog: &catalog,
            template,
        };
        let conditions = alerting::check_rule_in(input, &facts, &names)?;
        if !input.actions.is_empty() {
            let known = self.database.known_actions().await?;
            crate::actions::check_against_hosts(input, &conditions, &known, &catalog)?;
        }

        // A name another rule has is refused as the rule is saved, as only the
        // database can tell for certain.
        let live = self.database.live_channel_ids(&input.channels).await?;
        if let Some(wanted) = input.channels.iter().find(|id| !live.contains(id)) {
            bail!("there's no notification channel {wanted}");
        }
        Ok(conditions)
    }

    /// Everything that has to be true for a maintenance window to be saved.
    pub async fn check_maintenance_window(&self, input: &MaintenanceWindowInput) -> Result<()> {
        maintenance::check_window(input)?;
        if let Some(id) = input.rule_id {
            ensure!(
                self.database.get_alert_rule(id).await?.is_some(),
                "there's no alert rule {id}"
            );
        }
        Ok(())
    }

    /// Everything that has to be true for a silence to start.
    pub async fn check_silence(&self, input: &SilenceInput) -> Result<()> {
        silences::check_silence(input)?;
        if let Some(id) = input.rule_id {
            ensure!(
                self.database.get_alert_rule(id).await?.is_some(),
                "there's no alert rule {id}"
            );
        }
        Ok(())
    }

    /// Everything that has to be true for a change to a check to be saved. A name
    /// another check about the same host has is refused as the check is saved, as
    /// only the database can tell for certain.
    pub async fn check_remote_check(&self, input: &RemoteCheckInput) -> Result<()> {
        remote_checks::check_input(input)?;
        self.check_host_of_check(&input.host_id).await
    }

    /// A check is about a host with no agent, never the server or a host with one.
    async fn check_host_of_check(&self, id: &str) -> Result<()> {
        ensure!(
            self.agentless_host(id).await.is_some(),
            "a check is about a host with no agent: give the ID of one, or leave it out \
             for a new host to be made for the check"
        );
        Ok(())
    }

    /// Where a check that's being added goes, or why it can't be added: the host
    /// `host_id` names, or else a new host with no agent called `hostname`, or named
    /// after the host the check reaches when that's left out too. Hostnames needn't
    /// be unique, so a new host is never one already there by the same name.
    pub async fn check_new_remote_check(
        &self,
        host_id: Option<&str>,
        hostname: Option<&str>,
        input: &RemoteCheckInput,
    ) -> Result<CheckHost> {
        remote_checks::check_input(input)?;
        match host_id {
            Some(id) => {
                ensure!(
                    hostname.is_none(),
                    "a hostname is only for a new host, made when there's no host_id"
                );
                self.check_host_of_check(id).await?;
                Ok(CheckHost::Existing(id.to_string()))
            }
            None => {
                let name = hostname.map_or_else(
                    || maxnines_checks::host_reached(&input.check),
                    str::to_string,
                );
                Ok(CheckHost::New(crate::registration::checked_hostname(
                    &name,
                )?))
            }
        }
    }

    /// Adds a check, first adding its host, as Hosts → Add a host does and by `by`,
    /// if it's a new one. Gives the check's ID and its host's.
    pub async fn add_remote_check(
        &self,
        host: CheckHost,
        mut input: RemoteCheckInput,
        by: &str,
    ) -> Result<(i64, String)> {
        match host {
            CheckHost::Existing(host_id) => {
                input.host_id = host_id;
                let id = self.database.create_remote_check(&input).await?;
                Ok((id, input.host_id))
            }
            // The host and its check are saved together, so a check that can't be
            // saved leaves no host behind.
            CheckHost::New(hostname) => {
                let database = self.database.clone();
                let saving = async move |host: &HostRecord| {
                    let input = RemoteCheckInput {
                        host_id: host.id.clone(),
                        ..input
                    };
                    database.create_host_with_check(host, &input).await
                };
                let (host, id) = self
                    .registry
                    .add_agentless_with(&hostname, by, saving)
                    .await?;
                Ok((id, host.id))
            }
        }
    }

    /// A host with no agent, which is the only kind the server reads pages for.
    pub async fn agentless_host(&self, id: &str) -> Option<HostRecord> {
        let host = self.registry.get(id).await?;
        (host.is_agentless() && host.state == HostState::Approved).then_some(host)
    }

    /// A metrics page as it would be saved for a host, or why it can't be. `id` is
    /// the saved page it would replace, whose password or token it keeps unless
    /// given another, and `sign_in` how the change says to sign in, when it says.
    pub async fn checked_metrics_page(
        &self,
        host_id: &str,
        id: Option<i64>,
        input: MetricsPageInput,
        sign_in: Option<SignIn>,
    ) -> Result<MetricsPageInput> {
        let pages = self.database.metrics_pages_of(host_id).await?;
        let saved = pages.iter().find(|page| Some(page.id) == id);
        let input = match saved {
            Some(saved) => input.keeping_secrets_of(&saved.input, sign_in),
            None => input,
        };
        metrics_pages::check_input(&input)?;
        metrics_pages::check_sign_in(&input, sign_in)?;
        let others = pages.iter().filter(|page| Some(page.id) != id);
        metrics_pages::check_names(others.map(|page| &page.input).chain([&input]))?;
        Ok(input)
    }

    /// Tells live connections that rules changed.
    pub fn config_changed(&self) {
        self.configs.changed();
    }
}

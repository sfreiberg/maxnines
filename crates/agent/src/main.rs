mod actions;
mod background;
mod builtin_actions;
mod checks;
mod collector;
mod commands;
mod config;
#[cfg(any(windows, test))]
mod configure;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod connections;
#[cfg(target_os = "linux")]
mod containers;
mod custom;
mod databases;
mod disk_space;
mod facts;
mod files;
mod identity;
mod openmetrics;
mod own_usage;
mod privileges;
mod programs;
mod raid;
mod running;
mod saved_config;
mod services;
mod smart;
mod spool;
mod status_pages;
mod system_collector;
mod templates;
mod updates;
mod websocket;

use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use maxnines_protocol::AgentConfig;
use maxnines_protocol::auth::Identity;
use maxnines_protocol::logging;
#[cfg(windows)]
use maxnines_protocol::service::{self, Service, ServiceCommand};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tracing::{info, warn};

use background::jitter;
use collector::{Collector, Local, Made};
use config::Config;
use maxnines_protocol::stopping::StopSignal;
use own_usage::OwnUsageCollector;
use running::{Read, Running};
use templates::TemplateCollector;
use websocket::{ConfigUpdate, ServerLink, ServerTrust};

#[cfg(windows)]
static SERVICE: Service = Service {
    name: "MaxNinesAgent",
    display_name: "MaxNines Agent",
    description: "Reports system metrics to a MaxNines server.",
    log_name: "agent",
};

#[derive(Debug, Parser)]
#[command(version, about = "Reports system metrics to a MaxNines server")]
struct Cli {
    /// Path to the config file
    #[arg(short, long, global = true, default_value = "agent.hcl")]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, PartialEq, Subcommand)]
enum Command {
    /// Run the agent (the default)
    Run,
    /// Manage this agent's key and ID
    #[command(subcommand)]
    Identity(IdentityCommand),
    /// Print the facts this agent reports
    Facts,
    /// Run one of this agent's actions as the server would, and print the result
    Action {
        /// The action's name, built in or from the config file
        name: String,
        /// Values for its variables, like disk=/var
        #[arg(value_name = "NAME=VALUE", value_parser = parse_variable)]
        variables: Vec<(String, String)>,
        /// How long it gets, in seconds. Without it, as long as the server gives
        #[arg(long = "timeout-secs", value_name = "SECONDS", value_parser = parse_seconds)]
        timeout: Option<Duration>,
    },
    /// Print this agent's version, and exactly which build it is
    Version,
    /// What Windows starts the agent's service with
    #[cfg(windows)]
    #[command(subcommand, hide = true)]
    Service(ServiceCommand),
    /// Set the server to report to, creating the config file if there isn't one,
    /// and restart the service if it's running
    #[cfg(windows)]
    Configure {
        /// The server's address as opened in a browser, such as
        /// https://monitor.example.com, or its public_url
        #[arg(long)]
        server_url: String,
        /// Enrollment token, for servers with automatic approval rules. Leave it
        /// out to keep the one there is
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Debug, PartialEq, Subcommand)]
enum IdentityCommand {
    /// Create this agent's key
    Generate {
        /// Replace an existing key, creating a new identity to approve
        #[arg(long)]
        force: bool,
    },
    /// Show this agent's ID and public key
    Show,
}

fn parse_variable(text: &str) -> Result<(String, String), String> {
    let (name, value) = text
        .split_once('=')
        .ok_or("a variable is written as name=value, like disk=/var")?;
    Ok((name.to_string(), value.to_string()))
}

fn parse_seconds(text: &str) -> Result<Duration, String> {
    text.parse()
        .map(Duration::from_secs)
        .map_err(|_| "a time limit is a whole number of seconds, like 30".to_string())
}

/// Runs an action exactly as it would for the server, so it can be tried out on
/// the host, as the user the agent runs as.
fn try_action(
    config: &Config,
    name: &str,
    variables: Vec<(String, String)>,
    timeout: Duration,
) -> Result<()> {
    #[cfg(unix)]
    privileges::split(config)?;
    let runner = actions::Runner::new(
        config.actions.clone(),
        config.built_in_actions,
        &config.state_dir,
    );
    let variables = variables.into_iter().collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(runner.run("try".to_string(), name, &variables, timeout));

    print!("{}", result.output);
    if result.truncated {
        eprintln!("(the rest was cut off)");
    }
    let took = result.duration.as_secs_f64();
    let outcome = result.outcome.as_str().replace('_', " ");
    match (result.error, result.exit_code) {
        (Some(error), _) => eprintln!("{outcome} after {took:.1}s: {error}"),
        (None, Some(code)) => eprintln!("{outcome} after {took:.1}s, exit status {code}"),
        (None, None) => eprintln!("{outcome} after {took:.1}s"),
    }
    anyhow::ensure!(
        result.outcome == maxnines_protocol::actions::ActionOutcome::Succeeded,
        "the action didn't succeed"
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Run) {
        // A service logs to files, which it sets up once it knows where it is.
        #[cfg(windows)]
        Command::Service(ServiceCommand::Run) => service::run(&SERVICE, &cli.config, |path| {
            remember_for_installer(&path);
            run(path)
        }),
        // Anything else says what went wrong where it was typed.
        command => {
            logging::to_stderr();
            run_command(command, cli.config)
        }
    }
}

/// Runs what was typed, rather than what Windows starts.
fn run_command(command: Command, path: PathBuf) -> Result<()> {
    match command {
        Command::Run => run(path),
        #[cfg(windows)]
        Command::Service(ServiceCommand::Run) => {
            anyhow::bail!("only Windows starts the service this way")
        }
        #[cfg(windows)]
        Command::Configure { server_url, token } => {
            configure::write(&path, &server_url, token.as_deref())?;
            remember_for_installer(&path);
            service::restart_if_running(&SERVICE)
        }
        Command::Version => {
            let build = maxnines_protocol::build_info!();
            println!("{}", build.describe(env!("CARGO_PKG_NAME")));
            Ok(())
        }
        Command::Facts => {
            let config = Config::load(&path)?;
            let facts = facts::gather(
                &config.facts,
                &config.allowed(),
                &config.actions,
                config.built_in_actions,
            )?;
            println!("{}", serde_json::to_string_pretty(&facts)?);
            Ok(())
        }
        Command::Action {
            name,
            variables,
            timeout,
        } => {
            let config = Config::load(&path)?;
            let timeout = timeout.unwrap_or(maxnines_protocol::actions::DEFAULT_ACTION_TIMEOUT);
            try_action(&config, &name, variables, timeout)
        }
        Command::Identity(command) => {
            let config = Config::load(&path)?;
            let identity = match command {
                IdentityCommand::Generate { force } => {
                    identity::generate(&config.key_file(), force)?
                }
                IdentityCommand::Show => identity::load(&config.key_file())?,
            };
            print_identity(&identity);
            Ok(())
        }
    }
}

/// Saves the server for the installer to show in Modify, from the config, so it
/// stays right after the file's edited by hand.
#[cfg(windows)]
fn remember_for_installer(path: &Path) {
    use maxnines_protocol::config_file;

    let saved = Config::load(path).and_then(|config| {
        let address = config_file::browser_address(&config.server.url);
        config_file::remember_for_installer("Agent", &[("SERVER_URL", &address)])
    });
    if let Err(error) = saved {
        warn!(
            error = format!("{error:#}"),
            "couldn't save the settings for the installer"
        );
    }
}

fn print_identity(identity: &Identity) {
    println!("host id:    {}", identity.id());
    println!("public key: {}", identity.public_key());
}

/// What a config built: what each of its collectors is made from, each built
/// unless one made the same is running already, and the collectors it named that
/// this agent doesn't know, which a newer server can send.
struct Built {
    plan: collector::Plan,
    skipped_collectors: Vec<String>,
}

/// Builds what a config turns on that isn't running already, `keeping` being what
/// the collectors running now were made from. It fails without side effects, so a
/// bad config leaves the old one running. Everything that could go wrong with a
/// config happens in here, so a bad one is refused rather than taking the agent
/// down. What this agent doesn't know is left out, and the rest runs.
fn build(config: &AgentConfig, local: Local<'_>, keeping: &[Made]) -> Result<Built> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut config = config.clone();
        let skipped_collectors = config.remove_unknown_collectors();
        if !skipped_collectors.is_empty() {
            warn!(
                skipped = skipped_collectors.join(", "),
                "the server asked for collectors this agent doesn't know, upgrade it to run them"
            );
        }
        config.validate_sent()?;
        let mut plan = collector::build_all(&config, local, keeping)?;
        let own: Option<Vec<Box<dyn Collector>>> = match keeping.contains(&Made::OwnUsage) {
            true => None,
            false => Some(vec![Box::new(OwnUsageCollector::new()?)]),
        };
        plan.push((Made::OwnUsage, own));
        anyhow::Ok(Built {
            plan,
            skipped_collectors,
        })
    }))
    .map_err(|_| anyhow!("building collectors panicked"))?
}

/// Builds what a config turns on, apart from the connection, as reading the system
/// can block, and the agent's one thread also keeps the connection alive.
async fn build_apart(
    update: ConfigUpdate,
    config: &Arc<Config>,
    keeping: Vec<Made>,
) -> Result<(ConfigUpdate, Built)> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        let built = build(&update.config, config.local(), &keeping)?;
        Ok((update, built))
    })
    .await
    .context("building collectors stopped")?
}

/// Saves a config that's running, so monitoring carries on with it through a
/// server outage.
async fn save_apart(update: ConfigUpdate, config: &Arc<Config>) {
    let path = config.saved_config_file();
    let saved = tokio::task::spawn_blocking(move || saved_config::save(&path, &update)).await;
    if let Err(error) = saved.map_err(anyhow::Error::from).and_then(|saved| saved) {
        warn!(error = format!("{error:#}"), "saving the config failed");
    }
}

/// Starts a plan's collectors: those it built, and for the rest, the ones running
/// now made the same, taken from `old`, which carry on with whatever they hold,
/// such as connections and running totals. What templates read is changed in
/// place. None if one the plan keeps isn't running, or can't be changed.
async fn assemble(
    plan: collector::Plan,
    old: &mut Running,
    config: &AgentConfig,
    local: &Arc<Config>,
) -> Result<Option<Running>> {
    let mut running = Running::new(config.interval);
    for (made, built) in plan {
        match built {
            Some(collectors) => {
                for collector in collectors {
                    running.start(made.clone(), collector)?;
                }
            }
            None => match old.take(&made) {
                Some(taken) => running.keep(made, taken)?,
                None => return Ok(None),
            },
        }
    }
    for templates in running.shared(&Made::Templates) {
        let (agent, local) = (config.clone(), local.clone());
        // Changing what templates read can block on Windows' performance counters.
        let changed = tokio::task::spawn_blocking(move || {
            let mut collector = templates.blocking_lock();
            let changed = catch_unwind(AssertUnwindSafe(|| {
                match collector
                    .as_any_mut()
                    .and_then(|any| any.downcast_mut::<TemplateCollector>())
                {
                    Some(templates) => templates
                        .update(&agent.templates, local.local().databases, agent.interval)
                        .map_err(|error| format!("{error:#}")),
                    None => Err("it isn't what templates are read with".to_string()),
                }
            }));
            changed.unwrap_or_else(|_| Err("changing it panicked".to_string()))
        })
        .await
        .unwrap_or_else(|error| Err(error.to_string()));
        if let Err(error) = changed {
            warn!(error, "changing what templates read failed");
            return Ok(None);
        }
    }
    Ok(Some(running))
}

/// How often the agent sends what's been read since it last sent, if anything
/// has been.
const SEND_EVERY: Duration = Duration::from_secs(5);

/// The monitoring the agent is currently doing.
struct Monitoring {
    version: String,
    running: Running,
    /// When what's been read is sent.
    sending: Interval,
}

impl Monitoring {
    fn new(version: String, running: Running) -> Self {
        // At a random point, so agents a config reaches at once don't all send
        // together.
        let mut sending = interval_at(Instant::now() + jitter(SEND_EVERY), SEND_EVERY);
        sending.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            version,
            running,
            sending,
        }
    }
}

/// Reads the config and, if started as root, gives that up before anything else
/// happens. The config, the enrollment token and the CA file are read first, while
/// they're still certain to be readable.
fn run(path: PathBuf) -> Result<()> {
    let config = Config::load(&path)?;
    let trust = ServerTrust::read(&config)?;
    #[cfg(unix)]
    privileges::split(&config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run_agent(path, Arc::new(config), trust));
    // A round stuck on a hung drive mustn't keep the agent from stopping.
    runtime.shutdown_background();
    result
}

async fn run_agent(path: PathBuf, config: Arc<Config>, trust: ServerTrust) -> Result<()> {
    let identity = identity::load_or_create(&config.key_file())?;
    let mut link = ServerLink::start(&config, trust, &collector::host_name(), identity)?;
    info!(config = %path.display(), "agent started");

    // The last good config means monitoring carries on through a server outage.
    let mut monitoring = None;
    if let Some(update) = saved_config::load(&config.saved_config_file()) {
        match build_apart(update, &config, Vec::new()).await {
            Ok((update, built)) => {
                info!(version = update.version, "using the saved config");
                link.set_facts_interval(update.config.facts_interval);
                let assembled =
                    assemble(built.plan, &mut Running::default(), &update.config, &config).await;
                match assembled {
                    Ok(Some(running)) => {
                        monitoring = Some(Monitoring::new(update.version, running))
                    }
                    Ok(None) => warn!("the saved config's collectors couldn't be put together"),
                    Err(error) => warn!(error = format!("{error:#}"), "saved config is unusable"),
                }
            }
            Err(error) => warn!(error = format!("{error:#}"), "saved config is unusable"),
        }
    }

    let mut stop = StopSignal::listen().context("listening for being asked to stop")?;
    loop {
        tokio::select! {
            Some(read) = next_send(&mut monitoring) => send(&link, read)?,
            Some(update) = link.next_config() => {
                apply(update, &config, &mut monitoring, &link).await?;
            }
            result = stop.wait() => {
                result?;
                info!("shutting down");
                link.save_unconfirmed().await;
                return Ok(());
            }
        }
    }
}

/// Sends what was read: its entries as a sample, and what discovery found in a
/// message of its own.
fn send(link: &ServerLink, read: Read) -> Result<()> {
    if !read.entries.is_empty() {
        link.send_sample(read.entries)?;
    }
    if !read.found.is_empty() {
        link.send_found(read.found);
    }
    Ok(())
}

/// Every [`SEND_EVERY`], what's been read since anything was last sent. Nothing is
/// sent when nothing was read. Waits forever until there's a config, because only
/// the server says what to do.
async fn next_send(monitoring: &mut Option<Monitoring>) -> Option<Read> {
    let Some(active) = monitoring else {
        return std::future::pending().await;
    };
    loop {
        active.sending.tick().await;
        let read = active.running.read();
        if !read.is_empty() {
            return Some(read);
        }
    }
}

/// Swaps in a new config, or keeps the current one and tells the server why not.
/// Collectors whose settings are the same carry on, with whatever they hold, such
/// as connections and running totals, and templates take their new work in place.
/// A config that can't be put together that way has everything built again, and
/// one that can't be built at all leaves the one running as it was. Only a config
/// that runs is saved.
async fn apply(
    update: ConfigUpdate,
    config: &Arc<Config>,
    monitoring: &mut Option<Monitoring>,
    link: &ServerLink,
) -> Result<()> {
    let already_running = monitoring
        .as_ref()
        .is_some_and(|active| active.version == update.version);
    if already_running {
        let mut config = update.config;
        let skipped_collectors = config.remove_unknown_collectors();
        return link.report_config(&update.version, None, skipped_collectors);
    }

    let version = update.version.clone();
    let rejected = |error: anyhow::Error| {
        let error = format!("{error:#}");
        warn!(version, error, "config rejected");
        link.report_config(&version, Some(error), Vec::new())
    };
    let keeping = monitoring
        .as_ref()
        .map(|active| active.running.keeping())
        .unwrap_or_default();
    let (update, built) = match build_apart(update, config, keeping).await {
        Ok(built) => built,
        Err(error) => return rejected(error),
    };
    let mut started: Vec<String> = built
        .plan
        .iter()
        .filter(|(_, built)| built.is_some())
        .map(|(made, _)| made.name().to_string())
        .collect();
    let skipped_collectors = built.skipped_collectors.clone();
    let mut old = match monitoring.take() {
        Some(active) => {
            // What's been read goes now, whatever becomes of what read it.
            if let Err(error) = send(link, active.running.read()) {
                warn!(error = format!("{error:#}"), "keeping what was read failed");
            }
            active.running
        }
        None => Running::default(),
    };
    let running = match assemble(built.plan, &mut old, &update.config, config).await {
        Ok(Some(running)) => running,
        // What was to be kept isn't there, so everything's built again.
        Ok(None) | Err(_) => {
            let (_, built) = match build_apart(update.clone(), config, Vec::new()).await {
                Ok(built) => built,
                Err(error) => return rejected(error),
            };
            started = built
                .plan
                .iter()
                .map(|(made, _)| made.name().to_string())
                .collect();
            match assemble(built.plan, &mut Running::default(), &update.config, config).await {
                Ok(Some(running)) => running,
                Ok(None) => return rejected(anyhow!("putting its collectors together failed")),
                Err(error) => return rejected(error),
            }
        }
    };
    // Whatever of the old config isn't kept stops here.
    drop(old);
    info!(
        version = update.version,
        collectors = running.len(),
        interval_secs = update.config.interval.as_secs(),
        started = started.join(", "),
        "config applied"
    );
    *monitoring = Some(Monitoring::new(update.version.clone(), running));
    link.set_facts_interval(update.config.facts_interval);
    save_apart(update.clone(), config).await;
    link.report_config(&update.version, None, skipped_collectors)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn update(version: &str, config: Value) -> ConfigUpdate {
        ConfigUpdate::read(version.to_string(), config).unwrap()
    }

    fn parse(text: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("maxnines-agent").chain(text.split_whitespace()))
    }

    #[test]
    fn the_cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn running_is_the_default() {
        let cli = parse("").unwrap();
        assert_eq!(cli.command, None);
        assert_eq!(cli.config, PathBuf::from("agent.hcl"));
    }

    #[test]
    fn parses_identity_commands() {
        let cli = parse("identity generate --force --config my.hcl").unwrap();
        assert_eq!(
            cli.command,
            Some(Command::Identity(IdentityCommand::Generate { force: true }))
        );
        assert_eq!(cli.config, PathBuf::from("my.hcl"));

        let cli = parse("facts").unwrap();
        assert_eq!(cli.command, Some(Command::Facts));

        let cli = parse("version").unwrap();
        assert_eq!(cli.command, Some(Command::Version));

        let cli = parse("-c my.hcl identity show").unwrap();
        assert_eq!(cli.command, Some(Command::Identity(IdentityCommand::Show)));
        assert_eq!(cli.config, PathBuf::from("my.hcl"));
    }

    #[cfg(windows)]
    #[test]
    fn parses_what_windows_starts_a_service_with() {
        let cli = parse(r"--config C:\agent.hcl service run").unwrap();
        assert_eq!(cli.command, Some(Command::Service(ServiceCommand::Run)));
        assert_eq!(cli.config, PathBuf::from(r"C:\agent.hcl"));
    }

    #[cfg(windows)]
    #[test]
    fn parses_what_the_installer_configures_with() {
        let cli = parse(
            r"--config C:\agent.hcl configure --server-url https://m.example.com --token abc",
        )
        .unwrap();
        assert_eq!(
            cli.command,
            Some(Command::Configure {
                server_url: "https://m.example.com".to_string(),
                token: Some("abc".to_string()),
            })
        );
    }

    #[test]
    fn rejects_bad_commands() {
        for text in ["identity", "identity delete", "identity generate --forse"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_good_config_builds_its_collectors() {
        let config = update("v1", json!({ "collectors": { "cpu": {} } })).config;
        let built = build(&config, Local::none(), &[]).unwrap();

        // What was asked for, and the agent reporting on itself.
        assert_eq!(built.plan.len(), 2);
        assert!(built.skipped_collectors.is_empty());
    }

    #[test]
    fn a_bad_config_is_refused() {
        for config in [
            json!({ "interval_secs": 0 }),
            json!({ "collectors": { "processes": { "names": [""] } } }),
        ] {
            assert!(build(&update("v1", config).config, Local::none(), &[]).is_err());
        }
    }

    /// A newer server can add a collector without older agents turning down every
    /// config it sends from then on.
    #[test]
    fn a_collector_this_agent_does_not_know_is_skipped_and_the_rest_run() {
        let config = json!({ "collectors": { "cpu": {}, "zfs": { "pools": ["tank"] } } });
        let built = build(&update("v1", config).config, Local::none(), &[]).unwrap();

        assert_eq!(built.plan.len(), 2);
        assert_eq!(built.skipped_collectors, ["zfs"]);
    }

    /// What's made the same carries on, with what it holds, and only what's new is
    /// built.
    #[tokio::test]
    async fn a_new_config_keeps_the_collectors_it_says_the_same_of() {
        let local = Arc::new(
            Config::parse(
                "server {\n  url = \"wss://maxnines.test\"\n}\n",
                Path::new(""),
            )
            .unwrap(),
        );
        let before = update("v1", json!({ "collectors": { "cpu": {}, "memory": {} } })).config;
        let built = build(&before, Local::none(), &[]).unwrap();
        let mut old = assemble(built.plan, &mut Running::default(), &before, &local)
            .await
            .unwrap()
            .unwrap();
        let keeping = old.keeping();
        assert_eq!(keeping.len(), 3);

        // Memory goes, cpu and the agent's report on itself carry on.
        let after = update("v2", json!({ "collectors": { "cpu": {} } })).config;
        let built = build(&after, Local::none(), &keeping).unwrap();
        assert!(built.plan.iter().all(|(_, built)| built.is_none()));
        let running = assemble(built.plan, &mut old, &after, &local)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(running.len(), 2);
        // What it didn't keep is left behind.
        assert_eq!(old.len(), 1);

        // One that isn't running any more can't be kept.
        let built = build(&after, Local::none(), &keeping).unwrap();
        let none = assemble(built.plan, &mut Running::default(), &after, &local).await;
        assert!(none.unwrap().is_none());
    }
}

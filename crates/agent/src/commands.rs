//! Check commands: monitoring plugins in the Nagios style, defined in the agent's
//! config file. Thousands of these exist for software MaxNines doesn't know,
//! and most teams have a few of their own.
//!
//! As with custom metrics, the commands stay in that file, and the server only
//! chooses which names to run, so it can never make a host run anything new.
//! Commands run directly, without a shell.
//!
//! A plugin says how things are by how it exits: 0 OK, 1 warning, 2 critical and
//! 3 unknown. The first line it prints says why, and anything after a `|` on it,
//! or on a later line, is performance data: `label=value[unit];warn;crit;min;max`,
//! separated by spaces. The status, that first line and the values are reported.

use std::collections::BTreeMap;
use std::process::ExitStatus;
use std::time::Duration;

use crate::collector::Collector;
use crate::custom::run_command;
use anyhow::{Result, anyhow, ensure};
use chrono::{DateTime, Utc};
use maxnines_collectors::descriptions::COMMAND;
use maxnines_collectors::entries::Entries;
use maxnines_collectors::{Reading, Schedule};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::Entry;
use maxnines_protocol::is_custom_metric_name;
use maxnines_protocol::suffix::{self, Suffixed};
use serde::Deserialize;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_DEFINITIONS: usize = 64;

/// What's read of a plugin's output, as Nagios itself reads no more.
const MAX_OUTPUT_BYTES: usize = 8192;

/// How much of the first line is kept to say why.
const MAX_MESSAGE_CHARS: usize = 256;

/// What a plugin's levels are said as, and its counters.
const VALUE: &str = "command.value";
const TOTAL: &str = "command.total";

/// How many values one plugin can report. Each one is a series on the server.
const MAX_VALUES: usize = 32;

/// How long a plugin gets to be cleaned up once its own time limit is up.
const GRACE: Duration = Duration::from_secs(1);

const OK: u8 = 0;
#[cfg(test)]
const WARNING: u8 = 1;
#[cfg(all(test, unix))]
const CRITICAL: u8 = 2;
const UNKNOWN: u8 = 3;

const NOT_DEFINED: &str = "not defined on this agent";

/// One `check_command` block in the agent's config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCommand {
    /// The program, then its arguments.
    pub command: Vec<String>,
    #[serde(
        rename = "timeout_secs",
        default,
        with = "maxnines_protocol::time::optional_seconds"
    )]
    pub timeout: Option<Duration>,
}

impl CheckCommand {
    fn limit(&self) -> Duration {
        self.timeout.unwrap_or(DEFAULT_TIMEOUT)
    }
}

/// Everything the agent's config defines, by name.
pub type CheckCommands = BTreeMap<String, CheckCommand>;

pub fn check_commands(commands: &CheckCommands) -> Result<()> {
    ensure!(
        commands.len() <= MAX_DEFINITIONS,
        "at most {MAX_DEFINITIONS} check commands can be defined"
    );
    for (name, command) in commands {
        ensure!(
            is_custom_metric_name(name),
            "check command name {name:?} can only use letters, digits, ., - and _"
        );
        ensure!(
            command
                .command
                .first()
                .is_some_and(|program| !program.is_empty()),
            "check command {name:?} needs a command"
        );
        ensure!(
            command
                .timeout
                .is_none_or(|timeout| (Duration::from_secs(1)..=MAX_TIMEOUT).contains(&timeout)),
            "check command {name:?} needs a timeout_secs from 1 to {}",
            MAX_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

/// One plugin, run on the interval under its own name.
pub struct CommandCollector {
    name: String,
    /// None for a name the agent's config doesn't define.
    command: Option<CheckCommand>,
}

impl CommandCollector {
    /// One for each name, whether or not the config defines it.
    pub fn each(names: Vec<String>, commands: &CheckCommands) -> Vec<Box<dyn Collector>> {
        names
            .into_iter()
            .map(|name| {
                let command = commands.get(&name).cloned();
                Box::new(Self { name, command }) as Box<dyn Collector>
            })
            .collect()
    }
}

impl Collector for CommandCollector {
    fn name(&self) -> &'static str {
        "commands"
    }

    fn descriptions(&self) -> &'static [Description] {
        &COMMAND
    }

    fn series(&self) -> Vec<String> {
        vec![self.name.clone()]
    }

    fn schedule(&self) -> Schedule {
        match &self.command {
            // It stops the plugin at its own limit, and says so.
            Some(command) => Schedule::INTERVAL.limit(command.limit() + GRACE),
            None => Schedule::INTERVAL,
        }
    }

    fn read(&mut self, time: DateTime<Utc>) -> Reading<'_> {
        Box::pin(async move {
            let command = self.command.as_ref().ok_or_else(|| anyhow!(NOT_DEFINED))?;
            let outcome = run(&command.command, command.limit()).await;
            Ok(ran(&self.name, &outcome, time))
        })
    }
}

/// One plugin's run, under the plugin's own name only, as each runs apart from
/// the others: its status, and each of its values as a series under the plugin's,
/// the plugin then the value's label.
fn ran(name: &str, outcome: &Outcome, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &COMMAND);
    // One that couldn't be run is unknown, which is a status like any other, and
    // its message says why.
    entries.count("command.status", &[name], Some(outcome.status));
    entries.flag("command.ok", &[name], Some(outcome.status == OK));
    entries.text("command.message", &[name], Some(&outcome.message));
    // A label that's only spaces couldn't name a series.
    let values: Vec<(&String, &Suffixed)> = outcome
        .values
        .iter()
        .filter(|(label, _)| !label.trim().is_empty())
        .collect();
    // Why it couldn't be run is the error of the values it didn't give, which the
    // plugin's own series speaks for. One that ran says each of its values, or
    // that it has none, so the error ends either way. A counter, which `c` says,
    // is a running total, and the rest are levels.
    let why = Some(outcome.message.as_str()).filter(|why| outcome.failed && !why.trim().is_empty());
    for (metric, counters) in [(VALUE, false), (TOTAL, true)] {
        let of_kind = values.iter().any(|(_, value)| value.counter == counters);
        match why {
            Some(why) => entries.error(metric, &[name], why),
            None if of_kind => {}
            None => entries.nothing(metric, &[name]),
        }
    }
    for (label, value) in values {
        let metric = if value.counter { TOTAL } else { VALUE };
        entries.number_in(metric, &[name, label], value.value, value.unit);
    }
    entries.done()
}

/// How a plugin's run went.
#[derive(Debug, Clone, PartialEq)]
struct Outcome {
    status: u8,
    /// The first line it printed, or what went wrong running it.
    message: String,
    /// Its performance data, by label, in seconds and bytes where it gave a unit
    /// of time or size, each with what it's in.
    values: BTreeMap<String, Suffixed>,
    /// Whether it couldn't be run at all, where a plugin that ran and said
    /// something is wrong, or that it doesn't know, did its job.
    failed: bool,
}

impl Outcome {
    /// It couldn't be run, which says nothing about what it checks.
    fn problem(message: &str) -> Self {
        Self {
            status: UNKNOWN,
            message: message.to_string(),
            values: BTreeMap::new(),
            failed: true,
        }
    }
}

/// Runs a plugin, reading as much of what it prints as Nagios itself would.
async fn run(command: &[String], limit: Duration) -> Outcome {
    match run_command(command, limit, MAX_OUTPUT_BYTES as u64).await {
        Ok((status, output)) => interpret(status, &output),
        Err(failure) => Outcome::problem(&failure.to_string()),
    }
}

fn interpret(status: ExitStatus, output: &[u8]) -> Outcome {
    let text = String::from_utf8_lossy(output);
    let (message, values) = parse_output(&text);
    let status = match status.code() {
        Some(code @ 0..=3) => code as u8,
        // Anything else, or being stopped by a signal, is unknown, as for Nagios.
        _ => UNKNOWN,
    };
    Outcome {
        status,
        message,
        values,
        failed: false,
    }
}

/// The first line's text, and the performance data from it and any later lines.
fn parse_output(text: &str) -> (String, BTreeMap<String, Suffixed>) {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let (message, first_data) = first.split_once('|').unwrap_or((first, ""));
    let mut data = vec![first_data];
    // Long output: performance data starts after a `|` on a later line, and runs
    // to the end.
    let mut rest_data = false;
    for line in lines {
        if rest_data {
            data.push(line);
        } else if let Some((_, after)) = line.split_once('|') {
            rest_data = true;
            data.push(after);
        }
    }
    let mut values = BTreeMap::new();
    for chunk in data {
        // A label given twice, as from unquoted spaces the guidelines don't allow,
        // keeps its first value rather than the two being mixed up as one series.
        for (label, value) in performance_data(chunk) {
            if values.len() < MAX_VALUES {
                values.entry(label).or_insert(value);
            }
        }
    }
    let message: String = message.trim().chars().take(MAX_MESSAGE_CHARS).collect();
    (message, values)
}

/// `label=value[unit];warn;crit;min;max`, separated by spaces. A label with spaces
/// is quoted with `'`, and `''` inside the quotes is one quote. Anything that
/// doesn't fit is left out.
fn performance_data(text: &str) -> Vec<(String, Suffixed)> {
    let mut found = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let (label, after) = if let Some(quoted) = rest.strip_prefix('\'') {
            let mut label = String::new();
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((index, c)) = chars.next() {
                if c == '\'' {
                    if quoted[index + 1..].starts_with('\'') {
                        label.push('\'');
                        chars.next();
                    } else {
                        end = Some(index + 1);
                        break;
                    }
                } else {
                    label.push(c);
                }
            }
            let Some(end) = end else { break };
            (label, &quoted[end..])
        } else {
            let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            match rest[..token_end].find('=') {
                Some(at) => (rest[..at].to_string(), &rest[at..]),
                // A word with no value isn't part of the next one's label.
                None => {
                    rest = rest[token_end..].trim_start();
                    continue;
                }
            }
        };
        // A quoted label with no value is left out up to the next space, as a word
        // is, so what follows a quote closed too early isn't read as its own value.
        let Some(after) = after.strip_prefix('=') else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            rest = after[end..].trim_start();
            continue;
        };
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        let field = &after[..end];
        rest = after[end..].trim_start();
        let reading = field.split(';').next().unwrap_or_default();
        if let Some(value) = suffix::read(reading)
            && is_label(&label)
        {
            found.push((label, value));
        }
    }
    found
}

/// A label that can be part of a series' name.
fn is_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 128 && label.chars().all(|c| !c.is_control() && c != '=')
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use crate::custom::Failure;
    use maxnines_collectors::entries::testing::{
        every_metric_has_an_entry, said, time, try_read_now,
    };
    use maxnines_protocol::descriptions::Unit;
    use serde_json::{Value, json};

    use super::*;
    use crate::running::testing::each_is_for_a_series;

    /// A value with no suffix.
    fn level(value: f64) -> Suffixed {
        Suffixed {
            value,
            unit: None,
            counter: false,
        }
    }

    /// Each value's number, by label.
    fn numbers<'a>(
        values: impl IntoIterator<Item = (&'a String, &'a Suffixed)>,
    ) -> BTreeMap<String, f64> {
        values
            .into_iter()
            .map(|(label, value)| (label.clone(), value.value))
            .collect()
    }

    /// Each label and number, in order.
    fn pairs(values: Vec<(String, Suffixed)>) -> Vec<(String, f64)> {
        values
            .into_iter()
            .map(|(label, value)| (label, value.value))
            .collect()
    }

    /// One that runs nothing, as the config defines no plugin.
    fn running_nothing() -> CommandCollector {
        CommandCollector {
            name: "load".to_string(),
            command: None,
        }
    }

    /// A plugin's run, under its name.
    fn plugin(name: &str, status: u8, message: &str, values: &[(&str, f64)]) -> (String, Outcome) {
        let outcome = Outcome {
            status,
            message: message.to_string(),
            values: values
                .iter()
                .map(|(label, value)| (label.to_string(), level(*value)))
                .collect(),
            failed: false,
        };
        (name.to_string(), outcome)
    }

    /// What each of these runs says.
    fn entries_of(runs: &[(String, Outcome)]) -> Vec<Entry> {
        runs.iter()
            .flat_map(|(name, outcome)| ran(name, outcome, time()))
            .collect()
    }

    #[test]
    fn command_entries_have_a_series_for_each_plugin_and_each_of_its_values() {
        let collector = running_nothing();
        let runs = [
            plugin("load", WARNING, "LOAD WARNING", &[("load1", 4.5)]),
            // It printed nothing to say why.
            plugin("raid", OK, "", &[]),
            // One that couldn't be run is unknown, and says why.
            ("backup".to_string(), Outcome::problem("timed out")),
            // One that ran and said it doesn't know did its job.
            plugin("ups", UNKNOWN, "UPS UNKNOWN", &[]),
            // A name can hold dots, and so can a label.
            plugin("app.v2", OK, "OK", &[("jobs.waiting", 3.0)]),
        ];
        let entries = entries_of(&runs);
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of("command.status[load]"), json!(1)),
                (of("command.ok[load]"), json!(false)),
                (of("command.message[load]"), json!("LOAD WARNING")),
                // Its values are under it, and it says nothing of them itself, but
                // it has no counters.
                (of("command.total[load]"), Value::Null),
                (of("command.value[load, load1]"), json!(4.5)),
                // One that ran and gave no values has none.
                (of("command.status[raid]"), json!(0)),
                (of("command.ok[raid]"), json!(true)),
                (of("command.message[raid]"), Value::Null),
                (of("command.value[raid]"), Value::Null),
                (of("command.total[raid]"), Value::Null),
                // Why is the error of the values it didn't give, too.
                (of("command.status[backup]"), json!(3)),
                (of("command.ok[backup]"), json!(false)),
                (of("command.message[backup]"), json!("timed out")),
                (of("command.value[backup]"), json!({ "error": "timed out" })),
                (of("command.total[backup]"), json!({ "error": "timed out" })),
                (of("command.status[ups]"), json!(3)),
                (of("command.ok[ups]"), json!(false)),
                (of("command.message[ups]"), json!("UPS UNKNOWN")),
                (of("command.value[ups]"), Value::Null),
                (of("command.total[ups]"), Value::Null),
                (of("command.status[app.v2]"), json!(0)),
                (of("command.ok[app.v2]"), json!(true)),
                (of("command.message[app.v2]"), json!("OK")),
                (of("command.total[app.v2]"), Value::Null),
                (of("command.value[app.v2, jobs.waiting]"), json!(3.0)),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
        each_is_for_a_series(&entries);
    }

    /// Each name is read on its own, under its own series, so one plugin's failure
    /// speaks for it alone.
    #[test]
    fn each_plugin_is_a_collector_of_its_own() {
        let names = vec!["load".to_string(), "gone".to_string()];
        let collectors = CommandCollector::each(names, &CheckCommands::new());
        let series: Vec<Vec<String>> = collectors.iter().map(|one| one.series()).collect();
        assert_eq!(series, [["load"], ["gone"]]);
    }

    /// Which is an error on everything it would have read, under its own name.
    #[test]
    fn a_plugin_the_config_does_not_define_cannot_be_read() {
        let mut collector = running_nothing();
        let error = try_read_now(&mut collector, time()).unwrap_err();
        assert_eq!(error.to_string(), NOT_DEFINED);
        assert_eq!(collector.series(), ["load"]);
    }

    #[test]
    fn what_a_plugin_reports_becomes_entries() {
        let collector = running_nothing();
        let worked = Outcome {
            status: OK,
            message: "DISK OK".to_string(),
            values: BTreeMap::from([("/".to_string(), level(2048.0))]),
            failed: false,
        };
        let entries = entries_of(&[("disk".to_string(), worked)]);
        let of = |name: &str| name.to_string();
        assert_eq!(
            said(&entries),
            [
                (of("command.status[disk]"), json!(0)),
                (of("command.ok[disk]"), json!(true)),
                (of("command.message[disk]"), json!("DISK OK")),
                (of("command.total[disk]"), Value::Null),
                (of("command.value[disk, /]"), json!(2048.0)),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);
        each_is_for_a_series(&entries);
    }

    /// A label that's only spaces couldn't name a series, so it has no entry, and
    /// a plugin with no other value says it has none: an error from before on the
    /// plugin's own series still ends.
    #[test]
    fn a_value_with_a_blank_label_is_not_one_of_the_plugins_values() {
        let of = |name: &str| name.to_string();
        let (_, values) = parse_output("LOAD OK | ' '=1");
        assert_eq!(numbers(&values), BTreeMap::from([(" ".to_string(), 1.0)]));
        let worked = |values| Outcome {
            status: OK,
            message: "LOAD OK".to_string(),
            values,
            failed: false,
        };
        assert_eq!(
            said(&ran("load", &worked(values), time())),
            [
                (of("command.status[load]"), json!(0)),
                (of("command.ok[load]"), json!(true)),
                (of("command.message[load]"), json!("LOAD OK")),
                (of("command.value[load]"), Value::Null),
                (of("command.total[load]"), Value::Null),
            ]
        );
        // Beside one that can, the plugin says nothing of its values itself.
        let values = BTreeMap::from([
            (" ".to_string(), level(1.0)),
            ("load1".to_string(), level(0.5)),
        ]);
        assert_eq!(
            said(&ran("load", &worked(values), time()))[3..],
            [
                (of("command.total[load]"), Value::Null),
                (of("command.value[load, load1]"), json!(0.5))
            ]
        );
    }

    fn command(command: &[&str]) -> CheckCommand {
        CheckCommand {
            command: command.iter().map(ToString::to_string).collect(),
            timeout: None,
        }
    }

    #[test]
    fn the_first_line_says_why_and_performance_data_gives_values() {
        let (message, values) = parse_output(
            "DISK OK - free space: / 3326 MB (56%); | /=2643MB;5948;5958;0;5968 'root inodes'=12%;80;90\n",
        );
        assert_eq!(message, "DISK OK - free space: / 3326 MB (56%);");
        assert_eq!(
            numbers(&values),
            BTreeMap::from([
                ("/".to_string(), 2643.0 * 1024.0 * 1024.0),
                ("root inodes".to_string(), 12.0),
            ])
        );
        assert_eq!(values["/"].unit, Some(Unit::Bytes));
        assert_eq!(values["root inodes"].unit, Some(Unit::Percent));
    }

    #[test]
    fn long_output_can_carry_more_performance_data() {
        let output = "PING OK - loss 0% | rta=0.5ms\nline two\nline three | pl=0%\nloss=1;2\n";
        let (message, values) = parse_output(output);
        assert_eq!(message, "PING OK - loss 0%");
        assert_eq!(values["rta"].value, 0.0005);
        assert_eq!(values["pl"].value, 0.0);
        assert_eq!(values["loss"].value, 1.0);
    }

    #[test]
    fn odd_performance_data_is_left_out_but_the_rest_kept() {
        let values = pairs(performance_data(
            "a=U b=12xyz c= 'it''s'=3s d=-1.5 'unclosed=4",
        ));
        assert_eq!(values, [("it's".to_string(), 3.0), ("d".to_string(), -1.5)]);
        // A word without a value is left out alone, not joined to the next label.
        let values = pairs(performance_data("junk pl=5% rta=0.1ms"));
        assert_eq!(
            values,
            [("pl".to_string(), 5.0), ("rta".to_string(), 0.0001)]
        );
        let values = pairs(performance_data("'some note' pl=5%"));
        assert_eq!(values, [("pl".to_string(), 5.0)]);
        let values = pairs(performance_data("'disk /'used=5 pl=5%"));
        assert_eq!(values, [("pl".to_string(), 5.0)]);
        assert!(performance_data("no values here").is_empty());
        // Unquoted spaces give one label twice, which keeps its first value.
        let (_, values) = parse_output("OK | Total Memory=5MB Free Memory=3MB");
        assert_eq!(
            numbers(&values),
            BTreeMap::from([("Memory".to_string(), 5.0 * 1024.0 * 1024.0)])
        );
    }

    /// A counter is a running total, said apart from the levels, and each level
    /// says what it's in.
    #[test]
    fn a_counter_is_its_own_metric_and_a_level_says_its_unit() {
        let (_, values) = parse_output("OK | rta=250ms errors=1200c used=2KB");
        let outcome = Outcome {
            status: OK,
            message: "OK".to_string(),
            values,
            failed: false,
        };
        let read = ran("net", &outcome, time());
        let of = |metric: &str, label: &str| {
            read.iter()
                .find(|entry| entry.metric == metric && entry.series == ["net", label])
                .map(|entry| entry.unit)
        };
        assert_eq!(of("command.value", "rta"), Some(Some(Unit::Seconds)));
        assert_eq!(of("command.value", "used"), Some(Some(Unit::Bytes)));
        assert_eq!(of("command.total", "errors"), Some(None));
        assert_eq!(of("command.value", "errors"), None);
    }

    #[test]
    fn a_long_message_is_cut_short() {
        let (message, _) = parse_output(&"x".repeat(1000));
        assert_eq!(message.chars().count(), MAX_MESSAGE_CHARS);
    }

    #[test]
    fn definitions_are_checked() {
        let defined = |name: &str, definition: CheckCommand| {
            check_commands(&CheckCommands::from([(name.to_string(), definition)]))
        };
        defined("raid", command(&["/usr/lib/nagios/plugins/check_raid"])).unwrap();
        assert!(defined("raid", command(&[])).is_err());
        assert!(defined("two words", command(&["/bin/true"])).is_err());
        let slow = CheckCommand {
            timeout: Some(MAX_TIMEOUT + Duration::from_secs(1)),
            ..command(&["/bin/true"])
        };
        assert!(defined("raid", slow).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_plugins_exit_code_is_its_status() {
        let script = |code: u8| {
            command(&[
                "/bin/sh",
                "-c",
                &format!("echo 'THING CRITICAL - broke | errors=3'; exit {code}"),
            ])
        };
        for (code, status) in [
            (0, OK),
            (1, WARNING),
            (2, CRITICAL),
            (3, UNKNOWN),
            (7, UNKNOWN),
        ] {
            let script = script(code);
            let outcome = run(&script.command, script.limit()).await;
            assert_eq!(outcome.status, status, "{code}");
            assert_eq!(outcome.message, "THING CRITICAL - broke");
            assert_eq!(outcome.values["errors"].value, 3.0);
        }
    }

    /// More than is kept, which is read to the end rather than the pipe closed on
    /// it, so it ends as it means to and not by the signal that closing sends.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_plugin_that_prints_a_lot_keeps_its_status() {
        let script = command(&[
            "/bin/sh",
            "-c",
            "echo 'BIG CRITICAL - broke'; head -c 200000 /dev/zero | tr '\\0' a; echo; exit 2",
        ]);
        let outcome = run(&script.command, script.limit()).await;
        assert_eq!(outcome.status, CRITICAL, "{}", outcome.message);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_plugin_that_cannot_run_or_takes_too_long_is_unknown() {
        let missing = command(&["/no/such/plugin"]);
        let missing = run(&missing.command, missing.limit()).await;
        assert!(missing.failed);
        assert_eq!(
            (missing.status, missing.message),
            (UNKNOWN, Failure::NotStarted.to_string())
        );
        let slow = CheckCommand {
            timeout: Some(Duration::from_secs(1)),
            ..command(&["/bin/sleep", "30"])
        };
        let started = std::time::Instant::now();
        let outcome = run(&slow.command, slow.limit()).await;
        assert_eq!(
            (outcome.status, outcome.message),
            (UNKNOWN, Failure::TimedOut.to_string())
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

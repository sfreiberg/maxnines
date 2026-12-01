//! Alerting from end to end: real rules in a real database, agents on real
//! sockets, and webhooks and email delivered to local servers. Readings are
//! scripted so each test decides what the metrics say, and time is passed in.

use std::sync::Mutex;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{any, post};
use chrono::TimeDelta;
use tokio::io::{AsyncBufReadExt, BufReader};

use super::*;
use crate::alert_evaluator::Evaluator;
use crate::alerting::{
    AlertRuleInput, Channel, ChannelInput, ChannelKind, Delivery, Event, Mail, MailSecurity,
    MailServer, NameTaken, NewAlert, Severity, check_rule,
};
use crate::channels::slack::{ACKNOWLEDGE_ACTION, SILENCE_HOUR_ACTION};
use crate::metrics::{Metric, NewestReading};
use crate::notifier::{Notice, Notifier, Senders};
use crate::slack_actions::SlackActions;
use crate::tests::entries::{entry, error, flag, lately, number, of_host, of_item, say, text};
use crate::times::Timestamp;
use hyper_util::client::legacy::connect::HttpConnector;
use slack_morphism::SlackClient;
use slack_morphism::prelude::{SlackClientHyperConnector, SlackInteractionBlockActionsEvent};

const MINUTE: TimeDelta = TimeDelta::minutes(1);

/// What the metrics store will say next.
#[derive(Clone, Default)]
struct Script {
    readings: Arc<Mutex<Vec<NewestReading>>>,
    /// What calculations answer, if they're answered at all.
    calculated: Arc<Mutex<Option<Vec<crate::metrics::Series>>>>,
    /// What's stored over time, by metric, for charts and trying rules on the past.
    stored: Arc<Mutex<BTreeMap<String, Vec<crate::metrics::Series>>>>,
    /// Readings for one metric in particular, where every other has `readings`.
    by_metric: Arc<Mutex<BTreeMap<String, Vec<NewestReading>>>>,
    trends: Arc<Mutex<Vec<crate::metrics::Trend>>>,
    /// What each series of a metric was last read as, of every metric not read
    /// as a number, such as what state a service is in.
    current: Arc<Mutex<Vec<crate::store::Current>>>,
    /// When each host last said anything, or nothing to go by its readings.
    last_reports: Arc<Mutex<Option<Vec<crate::metrics::LastSample>>>>,
    broken: Arc<Mutex<bool>>,
}

impl Script {
    fn set(&self, readings: Vec<NewestReading>) {
        *self.readings.lock().unwrap() = readings;
    }

    /// What `metric` says, while every other says what [`Self::set`] gave.
    fn set_metric(&self, metric: &str, readings: Vec<NewestReading>) {
        let mut by_metric = self.by_metric.lock().unwrap();
        by_metric.insert(metric.to_string(), readings);
    }

    /// What's current of metrics that aren't numbers, in place of what was.
    fn set_current(&self, current: Vec<crate::store::Current>) {
        *self.current.lock().unwrap() = current;
    }

    fn set_broken(&self, broken: bool) {
        *self.broken.lock().unwrap() = broken;
    }

    /// Says `host_id` last said anything at `time`, or has said nothing, whatever
    /// its readings say.
    fn set_last_sample(&self, host_id: &str, time: Option<Timestamp>) {
        let samples = time.map(|time| crate::metrics::LastSample {
            host_id: host_id.to_string(),
            time,
        });
        *self.last_reports.lock().unwrap() = Some(samples.into_iter().collect());
    }
}

impl MetricsReader for Script {
    /// What [`Script::set_last_sample`] said, or else when each host's newest
    /// reading was read, as a store has it.
    fn last_reports(&self, until: Timestamp) -> anyhow::Result<Vec<crate::metrics::LastSample>> {
        if *self.broken.lock().unwrap() {
            anyhow::bail!("deliberate test failure");
        }
        if let Some(last) = self.last_reports.lock().unwrap().clone() {
            return Ok(last);
        }
        let mut newest: BTreeMap<String, Timestamp> = BTreeMap::new();
        let readings = self.readings.lock().unwrap().clone();
        let by_metric = self.by_metric.lock().unwrap().clone();
        let read = readings
            .into_iter()
            .chain(by_metric.into_values().flatten());
        for reading in read.filter(|reading| reading.time <= until) {
            let time = newest.entry(reading.host_id).or_insert(reading.time);
            *time = (*time).max(reading.time);
        }
        Ok(newest
            .into_iter()
            .map(|(host_id, time)| crate::metrics::LastSample { host_id, time })
            .collect())
    }

    fn current(
        &self,
        host_id: &str,
        metrics: &[&crate::metrics::Metric],
    ) -> anyhow::Result<Vec<crate::store::Current>> {
        let current = self.current.lock().unwrap().clone();
        let of_these = |current: &crate::store::Current| {
            metrics.iter().any(|metric| metric.name == current.metric)
        };
        // The readings are what's current of every other metric.
        let readings = self.readings.lock().unwrap().clone();
        let by_metric = self.by_metric.lock().unwrap().clone();
        let mut numbers = Vec::new();
        let others = metrics
            .iter()
            .filter(|metric| !current.iter().any(|said| said.metric == metric.name));
        for metric in others {
            let read = by_metric.get(&metric.name).unwrap_or(&readings);
            for reading in read.iter().filter(|reading| reading.host_id == host_id) {
                numbers.push(crate::store::Current {
                    metric: metric.name.clone(),
                    series: crate::metrics::series_values(&reading.series),
                    time: reading.time,
                    value: crate::store::CurrentValue::Number(reading.value),
                    unit: None,
                });
            }
        }
        Ok(numbers
            .into_iter()
            .chain(current.into_iter().filter(of_these))
            .collect())
    }

    fn stored_metrics(&self, _host_id: &str) -> anyhow::Result<Vec<crate::store::StoredMetric>> {
        Ok(Vec::new())
    }

    fn points(
        &self,
        query: &crate::store::PointsQuery,
    ) -> anyhow::Result<crate::store::StoredPoints> {
        Ok(crate::store::StoredPoints::none(query.from))
    }

    fn latest_points(
        &self,
        _query: &crate::store::LatestQuery,
    ) -> anyhow::Result<Vec<crate::store::LatestPoint>> {
        Ok(Vec::new())
    }

    fn series(
        &self,
        query: &crate::metrics::SeriesQuery,
    ) -> anyhow::Result<crate::metrics::SeriesResult> {
        let stored = self.stored.lock().unwrap();
        Ok(crate::metrics::SeriesResult {
            series: stored
                .get(query.metric.name.as_str())
                .cloned()
                .unwrap_or_default(),
            hidden: 0,
        })
    }

    fn newest(&self, metric: &Metric, _until: Timestamp) -> anyhow::Result<Vec<NewestReading>> {
        if *self.broken.lock().unwrap() {
            anyhow::bail!("deliberate test failure");
        }
        if let Some(readings) = self.by_metric.lock().unwrap().get(metric.name.as_str()) {
            return Ok(readings.clone());
        }
        Ok(self.readings.lock().unwrap().clone())
    }

    fn trends(
        &self,
        _metric: &crate::metrics::Metric,
        _since: Timestamp,
        _until: Timestamp,
    ) -> anyhow::Result<Vec<crate::metrics::Trend>> {
        if *self.broken.lock().unwrap() {
            anyhow::bail!("deliberate test failure");
        }
        Ok(self.trends.lock().unwrap().clone())
    }

    fn stats(&self, _hour_ago: Timestamp) -> anyhow::Result<crate::store::StoreStats> {
        Ok(Default::default())
    }

    fn series_count(&self) -> anyhow::Result<u64> {
        Ok(0)
    }

    fn calculate(
        &self,
        _query: &crate::calculations::CalculationQuery,
    ) -> anyhow::Result<crate::metrics::SeriesResult> {
        match self.calculated.lock().unwrap().clone() {
            Some(series) => Ok(crate::metrics::SeriesResult { series, hidden: 0 }),
            None => anyhow::bail!("deliberate test failure"),
        }
    }
}

/// A server with one connected agent, and an evaluator that started an hour ago.
struct Harness {
    server: TestServer,
    script: Script,
    evaluator: Evaluator,
    host: Identity,
    client: Option<Client>,
    /// A time to count from. Later than any presence change in the test.
    now: Timestamp,
}

impl Harness {
    async fn start() -> Self {
        let script = Script::default();
        let saved = Saved::default();
        let store = Box::new(crate::store::testing::MemoryStore(saved.clone()));
        let server = start_on("", store, Arc::new(script.clone()), saved, None).await;

        let host = identity();
        let client = server.connect_approved(&host, "web-1").await;
        let now = crate::times::now() + MINUTE;
        let evaluator = evaluator(&server, now - MINUTE * 60);
        Self {
            server,
            script,
            evaluator,
            host,
            client: Some(client),
            now,
        }
    }

    fn database(&self) -> &Database {
        &self.server.state.database
    }

    fn id(&self) -> String {
        self.host.id()
    }

    fn reading(&self, series: &str, time: Timestamp, value: f64) -> NewestReading {
        NewestReading {
            host_id: self.id(),
            series: series.to_string(),
            time,
            value,
        }
    }

    /// Checks rules `offset` after [`Self::now`] with a new CPU reading.
    async fn cpu(&mut self, offset: TimeDelta, value: f64) {
        let time = self.now + offset;
        self.script.set(vec![self.reading("", time, value)]);
        self.evaluate(offset).await;
    }

    async fn evaluate(&mut self, offset: TimeDelta) {
        self.evaluator.evaluate(self.now + offset).await.unwrap();
    }

    async fn open(&self) -> Vec<crate::alerting::Alert> {
        self.database().open_alerts().await.unwrap()
    }

    async fn resolved(&self) -> Vec<crate::alerting::Alert> {
        self.database().resolved_alerts(100).await.unwrap()
    }

    async fn go_offline(&mut self) {
        self.client.take();
        self.server.wait_for_online(&self.id(), false).await;
    }
}

fn evaluator(server: &TestServer, started: Timestamp) -> Evaluator {
    Evaluator::new(&server.state, started)
}

pub(super) fn cpu_rule() -> AlertRuleInput {
    AlertRuleInput {
        hold: TimeDelta::seconds(120),
        ..AlertRuleInput::with_conditions("High CPU", None, Some("cpu.usage > 90"))
    }
}

fn offline_rule() -> AlertRuleInput {
    AlertRuleInput {
        summary: Some("{{ hostname }} is offline".to_string()),
        resolved_summary: Some("{{ hostname }} is back online".to_string()),
        hold: TimeDelta::seconds(60),
        ..AlertRuleInput::with_conditions("Gone", None, Some("!online"))
    }
}

// ---- when alerts start and end

#[tokio::test]
async fn a_metric_alert_fires_once_and_resolves_when_it_clears() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();

    test.cpu(TimeDelta::zero(), 95.0).await;
    test.cpu(MINUTE, 95.0).await;
    assert!(test.open().await.is_empty(), "it hasn't lasted long enough");

    test.cpu(MINUTE * 2, 96.5).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].value, Some(96.5));
    assert_eq!(open[0].hostname, "web-1");
    assert_eq!(open[0].severity, Severity::Critical);
    assert_eq!(open[0].summary, "High CPU on web-1: CPU usage is 96.5%");

    test.cpu(MINUTE * 3, 97.0).await;
    assert_eq!(
        test.open().await.len(),
        1,
        "one alert, however long it lasts"
    );

    // It resolves with the first reading that's clear, without waiting, saying
    // what the reading is now.
    test.cpu(MINUTE * 4, 10.0).await;
    assert!(test.open().await.is_empty());
    let resolved = test.resolved().await;
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        resolved[0].resolve_reason.as_deref(),
        Some("The problem cleared")
    );
    assert_eq!(
        resolved[0].resolved_summary.as_deref(),
        Some("High CPU on web-1: CPU usage is now 10%")
    );
    assert_eq!(resolved[0].resolved_at, Some(test.now + MINUTE * 4));

    // Back over, it has to last all over again, and then it's a new alert.
    test.cpu(MINUTE * 5, 95.0).await;
    assert!(test.open().await.is_empty());
    test.cpu(MINUTE * 7, 95.0).await;
    assert_eq!(test.open().await.len(), 1);
    assert_eq!(test.resolved().await.len(), 1);
}

#[tokio::test]
async fn a_short_spike_does_not_alert() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();

    test.cpu(TimeDelta::zero(), 95.0).await;
    test.cpu(MINUTE, 10.0).await;
    test.cpu(MINUTE * 2, 95.0).await;
    test.cpu(MINUTE * 3, 95.0).await;
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn the_same_sample_is_not_counted_twice() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();

    test.cpu(TimeDelta::zero(), 95.0).await;
    // Time passes, but the agent hasn't reported anything new.
    test.evaluate(MINUTE * 5).await;
    assert!(test.open().await.is_empty());

    test.cpu(MINUTE * 6, 95.0).await;
    assert_eq!(test.open().await.len(), 1);
}

#[tokio::test]
async fn below_rules_fire_on_low_readings() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("cpu.usage < 5".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    test.cpu(TimeDelta::zero(), 6.0).await;
    assert!(test.open().await.is_empty());
    test.cpu(MINUTE, 4.0).await;
    assert_eq!(test.open().await.len(), 1);
}

#[tokio::test]
async fn each_series_alerts_separately() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let readings = vec![
        test.reading("/", test.now, 95.0),
        test.reading("/data", test.now, 96.0),
        test.reading("/tmp", test.now, 5.0),
    ];
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;

    let mut series: Vec<String> = test
        .open()
        .await
        .into_iter()
        .filter_map(|a| a.series)
        .collect();
    series.sort();
    assert_eq!(series, ["/", "/data"]);
}

#[tokio::test]
async fn a_rule_can_be_limited_to_some_series() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("series.startsWith('/data') && disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let readings = vec![
        test.reading("/", test.now, 95.0),
        test.reading("/data/logs", test.now, 96.0),
    ];
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;

    let open = test.open().await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].series.as_deref(), Some("/data/logs"));
}

/// Checks rules at `minute` with these readings of each metric, and gives what's
/// open then.
async fn readings_at(
    test: &mut Harness,
    minute: i32,
    metrics: &[(&str, &[(&str, f64)])],
) -> Vec<crate::alerting::Alert> {
    let offset = MINUTE * minute;
    for (metric, series) in metrics {
        let readings = series
            .iter()
            .map(|(series, value)| test.reading(series, test.now + offset, *value))
            .collect();
        test.script.set_metric(metric, readings);
    }
    test.evaluate(offset).await;
    test.open().await
}

#[tokio::test]
async fn metrics_with_a_series_for_each_disk_pair_up_by_disk() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        summary: Some(
            "{{ series }} is {{ disk.usage }} full with {{ disk.inodes }} of its inodes used"
                .to_string(),
        ),
        hold: TimeDelta::zero(),
        ..AlertRuleInput::with_conditions(
            "Disk full",
            Some("series != '/boot' && disk.usage > 80"),
            Some("disk.usage > 90 && disk.inodes > 80"),
        )
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let open = readings_at(
        &mut test,
        0,
        &[
            (
                "disk.usage",
                &[("/", 95.0), ("/data", 85.0), ("/boot", 99.0)],
            ),
            ("disk.inodes", &[("/", 85.0), ("/data", 95.0)]),
        ],
    )
    .await;
    let mut said: Vec<(String, Severity, String)> = open
        .iter()
        .map(|alert| {
            (
                alert.series.clone().unwrap(),
                alert.severity,
                alert.summary.clone(),
            )
        })
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            (
                "/".to_string(),
                Severity::Critical,
                "/ is 95% full with 85% of its inodes used".to_string()
            ),
            (
                "/data".to_string(),
                Severity::Warning,
                "/data is 85% full with 95% of its inodes used".to_string()
            ),
        ],
        "/boot has no inodes reading, so it isn't checked, and is left out of the warning"
    );
    assert!(open.iter().all(|alert| alert.value.is_some()));

    // A metric that stops being reported says nothing either way: what's open stays.
    let open = readings_at(&mut test, 1, &[("disk.inodes", &[])]).await;
    assert_eq!(open.len(), 2, "{open:?}");
}

#[tokio::test]
async fn brackets_pick_one_series_and_alerts_are_about_the_host() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::zero(),
        ..AlertRuleInput::with_conditions("Loaded", Some("cpu.load['5 minutes'] > 4.0 * 1.0"), None)
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let load = |five: f64| [("1 minute", 9.0), ("5 minutes", five), ("15 minutes", 1.0)];
    assert!(
        readings_at(&mut test, 0, &[("cpu.load", &load(3.0))])
            .await
            .is_empty()
    );
    let open = readings_at(&mut test, 1, &[("cpu.load", &load(5.0))]).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].series, None);
    assert_eq!(open[0].value, Some(5.0));
    assert_eq!(
        open[0].summary,
        "Loaded on web-1: Load average (5 minutes) is 5"
    );
}

#[tokio::test]
async fn lengths_of_time_and_sizes_are_compared_in_their_units() {
    let mut test = Harness::start().await;
    for (name, critical) in [
        ("Clock", "clock.difference > duration('30s')"),
        ("Hungry", "process.memory > gib(2)"),
    ] {
        let rule = AlertRuleInput {
            hold: TimeDelta::zero(),
            ..AlertRuleInput::with_conditions(name, None, Some(critical))
        };
        test.database().create_alert_rule(&rule).await.unwrap();
    }

    let gib = 1024.0 * 1024.0 * 1024.0;
    let open = readings_at(
        &mut test,
        0,
        &[
            ("clock.difference", &[("Difference", 29.0)]),
            ("process.memory", &[("java", gib), ("postgres", 3.0 * gib)]),
        ],
    )
    .await;
    let said: Vec<&str> = open.iter().map(|alert| alert.summary.as_str()).collect();
    assert_eq!(said, ["Hungry on web-1: postgres is 3 GiB"], "{open:?}");

    let open = readings_at(
        &mut test,
        1,
        &[("clock.difference", &[("Difference", 31.0)])],
    )
    .await;
    let clock = open
        .iter()
        .find(|alert| alert.rule_name == "Clock")
        .unwrap();
    assert_eq!(
        clock.summary,
        "Clock on web-1: Clock difference from the server is 31 s"
    );
}

#[tokio::test]
async fn a_rule_can_be_tried_on_the_last_day_before_it_is_saved() {
    let test = Harness::start().await;
    // Every ten minutes of the last hour: the root disk fills past 80% and then 90%
    // once, and the data disk never.
    let stored = |percents: &[f64]| {
        percents
            .iter()
            .enumerate()
            .map(|(step, avg)| crate::metrics::Point {
                time: test.now - MINUTE * 60 + MINUTE * 10 * step as i32,
                avg: *avg,
                min: *avg,
                max: *avg,
            })
            .collect()
    };
    let disks = vec![
        crate::metrics::Series {
            name: "/".to_string(),
            points: stored(&[50.0, 85.0, 95.0, 95.0, 50.0, 85.0]),
        },
        crate::metrics::Series {
            name: "/data".to_string(),
            points: stored(&[10.0, 10.0, 10.0, 10.0, 10.0, 10.0]),
        },
    ];
    test.script
        .stored
        .lock()
        .unwrap()
        .insert("disk.usage".to_string(), disks);

    let fields = [
        ("name", "Disk"),
        ("warning", "disk.usage > 80"),
        ("critical", "disk.usage > 90"),
        ("calculation", ""),
        ("metric", "cpu.usage"),
        ("for_secs", "0"),
        ("enabled", "on"),
        ("form_action", "replay"),
    ];
    let mut browser = Browser::default();
    let page = browser
        .submit(&test.server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body
            .contains("this would have warned 2 times and gone critical 1 time"),
        "{}",
        page.body
    );
    assert!(
        page.body
            .contains("<tr><td>web-1</td><td>2</td><td>1</td></tr>"),
        "{}",
        page.body
    );
    assert!(test.database().list_alert_rules().await.unwrap().is_empty());

    // A rule with a mistake says so instead.
    let mut wrong = fields.to_vec();
    wrong[2] = ("critical", "disk.usag > 90");
    let page = browser
        .submit(&test.server, "/alerts/rules/new", "/alerts/rules", &wrong)
        .await;
    assert!(
        page.body.contains("did you mean disk.usage?"),
        "{}",
        page.body
    );
}

/// Points every ten minutes through the last hour.
fn last_hour(test: &Harness, values: &[f64]) -> Vec<crate::metrics::Point> {
    values
        .iter()
        .enumerate()
        .map(|(step, avg)| crate::metrics::Point {
            time: test.now - MINUTE * 60 + MINUTE * 10 * step as i32,
            avg: *avg,
            min: *avg,
            max: *avg,
        })
        .collect()
}

#[tokio::test]
async fn a_rule_can_be_tried_on_the_last_day_through_the_api() {
    let test = Harness::start().await;
    let disks = vec![crate::metrics::Series {
        name: "/".to_string(),
        points: last_hour(&test, &[50.0, 85.0, 95.0, 95.0, 50.0, 85.0]),
    }];
    test.script
        .stored
        .lock()
        .unwrap()
        .insert("disk.usage".to_string(), disks);
    let path = "/api/v1/alert-rules/replay";
    let rule = json!({
        "name": "Disk", "warning": "disk.usage > 80", "critical": "disk.usage > 90",
        "for_secs": 0,
    });
    let (status, body) = api(&test.server, "POST", path, &rule).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["warned"], 2, "{body}");
    assert_eq!(body["critical"], 1, "{body}");
    assert_eq!(body["alerted"][0]["name"], "web-1", "{body}");
    assert!(test.database().list_alert_rules().await.unwrap().is_empty());

    // A forecast is tried on the line through the steps before each.
    let rising = vec![crate::metrics::Series {
        name: "/".to_string(),
        points: last_hour(&test, &[70.0, 71.0, 72.0, 73.0, 74.0, 75.0, 76.0]),
    }];
    test.script
        .stored
        .lock()
        .unwrap()
        .insert("disk.usage".to_string(), rising);
    let rule = json!({
        "name": "Filling", "critical": "forecast(disk.usage, duration('4h')) >= 100",
        "window_secs": 3600, "for_secs": 0,
    });
    let (status, body) = api(&test.server, "POST", path, &rule).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["critical"], 1, "{body}");

    // A rule that couldn't be tried on anything says so.
    let rule = json!({ "name": "Nothing", "critical": "cpu.usage > 90", "for_secs": 0 });
    let (_, body) = api(&test.server, "POST", path, &rule).await;
    assert_eq!(body["tried"], 0, "{body}");

    let wrong = json!({ "name": "Bad", "critical": "disk.usag > 1", "for_secs": 0 });
    let (status, body) = api(&test.server, "POST", path, &wrong).await;
    assert_eq!(status, 422, "{body}");
}

#[tokio::test]
async fn a_calculation_is_tried_over_its_window_and_counts_nothing_as_none() {
    let test = Harness::start().await;
    let path = "/api/v1/alert-rules/replay";
    // Nothing reporting is a count of 0, as it is live.
    *test.script.calculated.lock().unwrap() = Some(Vec::new());
    let counting = json!({
        "name": "Nobody", "calculation": "count", "metric": "cpu.usage",
        "critical": "value < 1", "for_secs": 0,
    });
    let (status, body) = api(&test.server, "POST", path, &counting).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["critical"], 1, "{body}");
    assert_eq!(body["alerted"][0]["name"], "Fleet", "{body}");

    let line = crate::metrics::Series {
        name: String::new(),
        points: last_hour(&test, &[50.0, 85.0, 85.0, 50.0]),
    };
    *test.script.calculated.lock().unwrap() = Some(vec![line]);
    let busy = json!({
        "name": "Busy", "calculation": "avg", "metric": "cpu.usage",
        "warning": "value > 80", "for_secs": 0,
    });
    let (_, body) = api(&test.server, "POST", path, &busy).await;
    assert_eq!(body["warned"], 1, "{body}");
}

#[tokio::test]
async fn a_condition_using_facts_can_be_saved_before_there_are_hosts() {
    let server = start().await;
    let rule = json!({
        "name": "Loaded",
        "warning": "cpu.load['5 minutes'] > facts.cpu.logical_cores",
        "for_secs": 0,
    });
    let (status, body) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 201, "{body}");
}

#[tokio::test]
async fn conditions_are_tried_on_a_real_hosts_facts_when_saved() {
    let test = Harness::start().await;
    let facts = FlatFacts::from([("cpu.logical_cores".to_string(), json!(8))]);
    test.database()
        .record_facts(&test.id(), &facts, crate::times::now())
        .await
        .unwrap();
    let state = &test.server.state;
    let fine = AlertRuleInput::with_conditions(
        "Load",
        None,
        Some("cpu.load['5 minutes'] > facts.cpu.logical_cores"),
    );
    state.check_alert_rule(&fine).await.unwrap();
    let wrong = AlertRuleInput::with_conditions(
        "Load",
        None,
        Some("facts.cpu.logical_cores > duration('1m')"),
    );
    let error = format!("{:#}", state.check_alert_rule(&wrong).await.unwrap_err());
    assert!(
        error.contains("can't compare a number with a length of time"),
        "{error}"
    );
}

#[tokio::test]
async fn a_condition_limits_which_agents_a_rule_watches() {
    let mut test = Harness::start().await;
    let other = identity();
    let _client = test.server.connect_approved(&other, "db-1").await;
    let facts = |role: &str| FlatFacts::from([("custom.role".to_string(), json!(role))]);
    let now = crate::times::now();
    test.database()
        .record_facts(&test.id(), &facts("web"), now)
        .await
        .unwrap();
    test.database()
        .record_facts(&other.id(), &facts("db"), now)
        .await
        .unwrap();

    let rule = AlertRuleInput {
        applies_to: Some(r#"facts.custom.role == "db""#.to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let mut readings = vec![test.reading("", test.now, 95.0)];
    readings.push(NewestReading {
        host_id: other.id(),
        ..test.reading("", test.now, 95.0)
    });
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;

    let open = test.open().await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].hostname, "db-1");
}

#[tokio::test]
async fn a_disabled_rule_watches_nothing_and_closes_its_alerts() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    let id = test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    assert_eq!(test.open().await.len(), 1);

    let disabled = AlertRuleInput {
        enabled: false,
        ..rule
    };
    test.database()
        .update_alert_rule(id, &disabled)
        .await
        .unwrap();
    test.cpu(MINUTE, 96.0).await;

    assert!(test.open().await.is_empty());
    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("The rule was deleted or disabled")
    );
}

#[tokio::test]
async fn deleting_a_rule_closes_its_alerts_and_keeps_the_history_pointing_at_it() {
    use crate::maintenance::MaintenanceWindowInput;
    use crate::silences::SilenceInput;

    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    let id = test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    let silence = SilenceInput {
        rule_id: Some(id),
        filter: None,
        all_alerts: false,
        series: None,
        reason: "Upgrading".to_string(),
        duration: TimeDelta::seconds(3600),
    };
    let database = test.database();
    database
        .create_silence(&silence, "sam", test.now - HOUR * 2)
        .await
        .unwrap();
    database
        .create_silence(&silence, "sam", test.now)
        .await
        .unwrap();
    let window = MaintenanceWindowInput {
        name: "Patching".to_string(),
        rule_id: Some(id),
        filter: None,
        all_alerts: false,
        days: vec!["sun".to_string()],
        start_time: "02:00".to_string(),
        duration: TimeDelta::seconds(3600),
        time_zone: "UTC".to_string(),
    };
    database.create_maintenance_window(&window).await.unwrap();

    assert!(database.delete_alert_rule(id, test.now).await.unwrap());
    test.evaluate(MINUTE).await;

    assert!(test.open().await.is_empty());
    let resolved = test.resolved().await;
    assert_eq!(resolved[0].rule_id, id, "it still says which rule");
    assert_eq!(resolved[0].rule_name, "High CPU");

    let database = test.database();
    assert!(database.get_alert_rule(id).await.unwrap().is_none());
    assert!(
        database
            .list_alert_rules()
            .await
            .unwrap()
            .iter()
            .all(|r| r.id != id)
    );
    assert!(database.active_silences(test.now).await.unwrap().is_empty());
    assert!(
        database
            .list_maintenance_windows()
            .await
            .unwrap()
            .is_empty()
    );
    let ended = database.ended_silences(test.now, 10).await.unwrap();
    assert_eq!(ended.len(), 1, "a silence that ended is history");
    assert_eq!(ended[0].rule_id, Some(id));
    let page = Browser::default()
        .get(&test.server, "/alerts/silences")
        .await;
    assert!(page.body.contains("High CPU (deleted)"), "{}", page.body);

    // Its name is free for a new rule.
    test.database().create_alert_rule(&rule).await.unwrap();
    let again = test.database().create_alert_rule(&rule).await.unwrap_err();
    assert_eq!(
        again.to_string(),
        "an alert rule named \"High CPU\" already exists",
        "but only once"
    );
}

#[tokio::test]
async fn a_rule_that_stops_matching_closes_its_alerts() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    let id = test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    let narrowed = AlertRuleInput {
        applies_to: Some("false".to_string()),
        ..rule
    };
    test.database()
        .update_alert_rule(id, &narrowed)
        .await
        .unwrap();
    test.cpu(MINUTE, 96.0).await;

    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("The rule no longer applies to this host")
    );
}

#[tokio::test]
async fn revoking_an_agent_closes_its_alerts() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    let id = test.id();
    test.server
        .state
        .registry
        .decide(&id, HostState::Revoked)
        .await
        .unwrap();
    test.cpu(MINUTE, 96.0).await;

    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("The host is no longer approved")
    );
}

#[tokio::test]
async fn missing_data_does_not_close_an_alert() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    test.script.set(Vec::new());
    test.evaluate(MINUTE * 10).await;
    assert_eq!(test.open().await.len(), 1);
}

#[tokio::test]
async fn a_failed_metrics_read_changes_nothing() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    test.script.set_broken(true);
    test.evaluate(MINUTE).await;
    assert_eq!(test.open().await.len(), 1);

    test.script.set_broken(false);
    test.cpu(MINUTE * 2, 10.0).await;
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn a_series_that_disappears_closes_its_alert() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let readings = vec![
        test.reading("/mnt/usb", test.now, 95.0),
        test.reading("/", test.now, 5.0),
    ];
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;
    assert_eq!(test.open().await.len(), 1);

    // The agent is still reporting, so the disk really has gone.
    let time = test.now + MINUTE;
    let readings = vec![test.reading("/", time, 5.0)];
    test.script.set(readings);
    test.evaluate(MINUTE).await;

    assert!(test.open().await.is_empty());
    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("This series is no longer reported")
    );
}

/// The disk is still there; the rule was changed to leave it out, which is the
/// problem clearing for it.
#[tokio::test]
async fn a_series_the_rule_stops_watching_clears() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    let id = test.database().create_alert_rule(&rule).await.unwrap();
    test.script
        .set(vec![test.reading("/mnt/usb", test.now, 95.0)]);
    test.evaluate(TimeDelta::zero()).await;
    assert_eq!(test.open().await.len(), 1);

    let narrowed = AlertRuleInput {
        critical: Some("series.startsWith('/data') && disk.usage > 90".to_string()),
        ..rule.clone()
    };
    test.database()
        .update_alert_rule(id, &narrowed)
        .await
        .unwrap();
    let time = test.now + MINUTE;
    test.script.set(vec![test.reading("/mnt/usb", time, 95.0)]);
    test.evaluate(MINUTE).await;
    assert!(test.open().await.is_empty());
    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("The problem cleared")
    );

    // A rule changed to pick one disk out is about the host as a whole, so what
    // was open for each disk closes, saying why.
    test.database().update_alert_rule(id, &rule).await.unwrap();
    let time = test.now + MINUTE * 2;
    test.script.set(vec![test.reading("/mnt/usb", time, 95.0)]);
    test.evaluate(MINUTE * 2).await;
    assert_eq!(test.open().await.len(), 1);
    let picked = AlertRuleInput {
        critical: Some("disk.usage['/'] > 90".to_string()),
        ..rule
    };
    test.database()
        .update_alert_rule(id, &picked)
        .await
        .unwrap();
    let time = test.now + MINUTE * 3;
    test.script.set(vec![test.reading("/mnt/usb", time, 95.0)]);
    test.evaluate(MINUTE * 3).await;
    assert!(test.open().await.is_empty());
    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("The rule changed")
    );
}

#[tokio::test]
async fn a_restart_does_not_repeat_an_open_alert() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    test.evaluator = evaluator(&test.server, test.now);
    test.cpu(MINUTE, 95.0).await;
    assert_eq!(test.open().await.len(), 1);
    assert!(test.resolved().await.is_empty());

    test.cpu(MINUTE * 2, 10.0).await;
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn a_long_wait_carries_on_through_a_restart() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::hours(1),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    test.cpu(MINUTE * 30, 95.0).await;
    assert_eq!(test.database().alert_holds().await.unwrap().len(), 1);

    test.evaluator = evaluator(&test.server, test.now + MINUTE * 35);
    test.cpu(MINUTE * 40, 95.0).await;
    assert!(test.open().await.is_empty(), "not an hour yet");
    test.cpu(MINUTE * 61, 95.0).await;
    let open = test.open().await;
    assert_eq!(
        open.len(),
        1,
        "an hour since it began, counting before the restart"
    );
    assert_eq!(open[0].breached_at, test.now);
}

#[tokio::test]
async fn a_calculations_long_wait_carries_on_through_a_restart() {
    let mut test = Harness::start().await;
    // Nobody reporting counts nothing, which is the problem.
    *test.script.calculated.lock().unwrap() = Some(Vec::new());
    let body = json!({
        "name": "Nobody", "calculation": "count", "metric": "cpu.usage",
        "critical": "value < 1", "for_secs": 3600,
    });
    let path = "/api/v1/alert-rules";
    let (status, made) = api(&test.server, "POST", path, &body).await;
    assert_eq!(status, 201, "{made}");
    test.evaluate(TimeDelta::zero()).await;
    assert_eq!(test.database().alert_holds().await.unwrap().len(), 1);

    // A restart, and a pass while agents are still coming back, which doesn't
    // work the rule out but keeps what it held.
    test.evaluator = evaluator(&test.server, test.now + MINUTE * 35);
    test.evaluate(MINUTE * 36).await;
    assert_eq!(test.database().alert_holds().await.unwrap().len(), 1);
    test.evaluate(MINUTE * 40).await;
    assert!(test.open().await.is_empty(), "not an hour yet");
    test.evaluate(MINUTE * 61).await;
    assert_eq!(
        test.open().await.len(),
        1,
        "an hour, counting before the restart"
    );
}

/// A group a calculation no longer reports, such as a host that's gone, ends its
/// alert, while the others carry on.
#[tokio::test]
async fn a_calculations_line_that_is_no_longer_reported_ends_its_alert() {
    let mut test = Harness::start().await;
    let points = last_hour(&test, &[95.0, 95.0, 95.0, 95.0]);
    let line = |name: &str| crate::metrics::Series {
        name: name.to_string(),
        points: points.clone(),
    };
    *test.script.calculated.lock().unwrap() = Some(vec![line("web-1"), line("web-2")]);
    let body = json!({
        "name": "Busy hosts", "calculation": "avg", "metric": "cpu.usage",
        "group_by": "host", "critical": "value > 90", "for_secs": 0,
    });
    let (status, made) = api(&test.server, "POST", "/api/v1/alert-rules", &body).await;
    assert_eq!(status, 201, "{made}");
    test.evaluate(TimeDelta::zero()).await;
    assert_eq!(test.open().await.len(), 2);

    *test.script.calculated.lock().unwrap() = Some(vec![line("web-1")]);
    test.evaluate(MINUTE).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    let resolved = test.resolved().await;
    assert_eq!(
        resolved[0].resolve_reason.as_deref(),
        Some("This line is no longer reported")
    );
    assert!(test.database().alert_holds().await.unwrap().len() <= 1);
}

#[tokio::test]
async fn a_wait_whose_problem_cleared_meanwhile_starts_over_after_a_restart() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::hours(1),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    test.evaluator = evaluator(&test.server, test.now + MINUTE * 45);
    test.cpu(MINUTE * 50, 10.0).await;
    assert!(test.database().alert_holds().await.unwrap().is_empty());
    test.cpu(MINUTE * 55, 95.0).await;
    test.cpu(MINUTE * 70, 95.0).await;
    assert!(test.open().await.is_empty(), "only 15 minutes of this one");
    test.cpu(MINUTE * 116, 95.0).await;
    assert_eq!(test.open().await.len(), 1);
}

#[tokio::test]
async fn a_wait_for_a_rule_deleted_while_the_server_was_down_is_dropped() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::hours(1),
        ..cpu_rule()
    };
    let id = test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    assert_eq!(test.database().alert_holds().await.unwrap().len(), 1);

    test.database()
        .delete_alert_rule(id, test.now + MINUTE)
        .await
        .unwrap();
    test.evaluator = evaluator(&test.server, test.now + MINUTE * 2);
    test.cpu(MINUTE * 3, 95.0).await;
    assert!(test.database().alert_holds().await.unwrap().is_empty());
}

#[tokio::test]
async fn names_agents_choose_are_cleaned_before_they_are_kept() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let long = format!("/evil\r\nBcc: x@example.com\0{}", "x".repeat(400));
    let readings = vec![test.reading(&long, test.now, 95.0)];
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;
    let readings = vec![test.reading(&long, test.now + TimeDelta::milliseconds(1), 95.0)];
    test.script.set(readings);
    test.evaluate(TimeDelta::milliseconds(1)).await;

    let open = test.open().await;
    assert_eq!(open.len(), 1, "the cleaned name still matches itself");
    let series = open[0].series.as_deref().unwrap();
    assert!(!series.chars().any(char::is_control));
    assert!(!open[0].summary.chars().any(char::is_control));
    assert_eq!(series.chars().count(), 255);
}

#[tokio::test]
async fn an_agent_cannot_flood_alerts_by_inventing_series() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();

    let readings = (0..500)
        .map(|index| test.reading(&format!("/m{index:03}"), test.now, 95.0))
        .collect();
    test.script.set(readings);
    test.evaluate(TimeDelta::zero()).await;

    assert_eq!(test.open().await.len(), 64);
}

#[tokio::test]
async fn an_agent_going_offline_alerts_after_the_wait() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();

    test.evaluate(TimeDelta::zero()).await;
    assert!(test.open().await.is_empty(), "it's online");

    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;

    test.evaluator
        .evaluate(gone + TimeDelta::seconds(59))
        .await
        .unwrap();
    assert!(test.open().await.is_empty());

    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();
    let open = test.open().await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].summary, "web-1 is offline");
    assert_eq!(open[0].series, None);

    // The pages say how long, and since when in the viewer's time zone, which is
    // UTC here. The clock hasn't moved on as far as the test pretends.
    let since = format!(
        "title=\"Since {}\">for less than a minute<",
        crate::times::format_moment(gone, chrono_tz::Tz::UTC)
    );
    for path in ["/".to_string(), format!("/hosts/{}", test.id())] {
        let page = Browser::default().get(&test.server, &path).await;
        assert!(
            page.body.contains("web-1 is offline"),
            "{path}: {}",
            page.body
        );
        assert!(page.body.contains(&since), "{path}: {}", page.body);
    }
}

/// The rules every server starts with, from the built-in host template.
async fn built_in_rules() -> Vec<AlertRuleInput> {
    let fresh = Database::for_test().await;
    let shipped = crate::templates::built_in::all().unwrap();
    fresh
        .sync_templates(&shipped, crate::times::now())
        .await
        .unwrap();
    let rules = fresh.list_alert_rules().await.unwrap();
    rules.into_iter().map(|rule| rule.rule).collect()
}

/// The built-in rule of this name.
async fn built_in(name: &str) -> AlertRuleInput {
    let rules = built_in_rules().await;
    let found = rules.into_iter().find(|rule| rule.name == name);
    found.unwrap_or_else(|| panic!("no built-in rule {name:?}"))
}

async fn built_in_offline_rule() -> AlertRuleInput {
    built_in("Host offline").await
}

#[tokio::test]
async fn every_server_starts_with_rules_for_agents_going_offline_and_disks_filling() {
    let mut names: Vec<String> = built_in_rules()
        .await
        .into_iter()
        .map(|rule| rule.name)
        .collect();
    // As the databases sort names differently.
    names.sort();
    assert_eq!(
        names,
        [
            "Check command not OK",
            "ClickHouse data lost on a replica",
            "ClickHouse down",
            "ClickHouse memory running out",
            "ClickHouse mutations failing",
            "ClickHouse parts piling up",
            "ClickHouse refusing inserts",
            "ClickHouse replicated tables read only",
            "ClickHouse replication stuck",
            "Clock is wrong",
            "Container down",
            "Database account can do more than read",
            "Disk filling up",
            "Disk running out of inodes",
            "Disk will be full soon",
            "Drive failing",
            "Drive has reallocated sectors",
            "Drive has unreadable sectors",
            "Drive nearly worn out",
            "Drive running out of spare",
            "Drive too hot",
            "Galera node not in the primary component",
            "Host offline",
            "Host sending no metrics",
            "MongoDB connections running out",
            "MongoDB down",
            "MongoDB oplog window short",
            "MongoDB replica lagging",
            "MongoDB replica set has no primary",
            "MongoDB replica set member unhealthy",
            "MongoDB replication stopped",
            "MySQL connections running out",
            "MySQL down",
            "MySQL group member offline",
            "MySQL long-running transaction",
            "MySQL replica lagging",
            "MySQL replication stopped",
            "Package lists not refreshed",
            "Packages with known vulnerabilities",
            "PostgreSQL WAL archiving failing",
            "PostgreSQL connections running out",
            "PostgreSQL data checksum failures",
            "PostgreSQL down",
            "PostgreSQL long-running transaction",
            "PostgreSQL replica lagging",
            "PostgreSQL replica not receiving",
            "PostgreSQL replication slot holding WAL",
            "PostgreSQL replication slot lost",
            "PostgreSQL replication slot unused",
            "PostgreSQL standby falling behind",
            "PostgreSQL subscription stopped",
            "PostgreSQL too few standbys",
            "PostgreSQL transaction IDs running out",
            "RAID degraded",
            "RAID failed",
            "RAID rebuilding",
            "Reboot required",
            "Redis background save failed",
            "Redis down",
            "Redis evicting keys",
            "Redis memory near its limit",
            "Redis refusing connections",
            "Redis replica not receiving",
            "Security updates waiting",
            "Service stopped",
            "Time not synced",
            "Time sync stopped",
            "UniFi device CPU high",
            "UniFi device memory high",
            "UniFi firmware update available",
            "ZFS pool has errors",
            "ZFS pool nearly full",
            "ZFS pool not scrubbed"
        ]
    );
}

#[tokio::test]
async fn every_server_starts_with_a_rule_for_failing_containers() {
    let rule = built_in("Container down").await;
    assert_eq!(rule.warning, None);
    assert_eq!(rule.critical.as_deref(), Some("!container.up"));
    let stored = crate::alerting::AlertRule::new(
        1,
        rule.clone(),
        None,
        &crate::catalog::Catalog::built_in(),
    );
    // A yes or no has no line to draw on a chart.
    assert!(stored.thresholds().is_empty());
    assert_eq!(rule.hold, TimeDelta::seconds(60));
    assert!(rule.all_channels);
    check_rule(&rule).unwrap();
}

#[tokio::test]
async fn a_stopped_service_alerts_in_its_service_managers_words() {
    let mut test = Harness::start().await;
    let rule = built_in("Service stopped").await;
    assert_eq!(rule.critical.as_deref(), Some("!service.running"));
    assert_eq!(rule.hold, TimeDelta::seconds(60));
    test.database().create_alert_rule(&rule).await.unwrap();
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    test.database().create_channel(&channel).await.unwrap();

    let services = |time: Timestamp, state: &str| {
        let said = |series: &str, state: &str| crate::store::Current {
            metric: "service.state".to_string(),
            series: vec![series.to_string()],
            time,
            value: crate::store::CurrentValue::Text(state.to_string()),
            unit: None,
        };
        vec![said("nginx.service", state), said("sshd.service", "active")]
    };
    let report = async |test: &mut Harness, minute: i32, state: &str| {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("nginx.service", test.now + offset, 0.0),
            test.reading("sshd.service", test.now + offset, 1.0),
        ];
        test.script.set(readings);
        test.script.set_current(services(test.now + offset, state));
        test.evaluate(offset).await;
        test.open().await
    };

    assert!(report(&mut test, 0, "activating").await.is_empty());
    let open = report(&mut test, 1, "activating").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(
        open[0].summary,
        "Service nginx.service on web-1 is activating"
    );
    let told = test
        .database()
        .due_deliveries(everything_due(), 10)
        .await
        .unwrap();
    assert_eq!(told.len(), 1);

    // Its state changing while it's still down rewords the alert and tells nobody.
    let open = report(&mut test, 2, "failed").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].summary, "Service nginx.service on web-1 is failed");
    let told = test
        .database()
        .due_deliveries(everything_due(), 10)
        .await
        .unwrap();
    assert_eq!(told.len(), 1);
}

#[tokio::test]
async fn a_failing_container_alerts_after_a_minute() {
    let mut test = Harness::start().await;
    let rule = built_in("Container down").await;
    test.database().create_alert_rule(&rule).await.unwrap();

    for minute in [0, 5] {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("web", test.now + offset, 0.0),
            test.reading("db", test.now + offset, 1.0),
        ];
        test.script.set(readings);
        test.evaluate(offset).await;
    }

    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("web"));
    assert_eq!(open[0].severity, Severity::Critical);
}

#[tokio::test]
async fn a_clock_not_synced_is_only_not_synced_and_a_synced_one_left_to_drift_has_stopped() {
    let mut test = Harness::start().await;
    for name in ["Time not synced", "Time sync stopped"] {
        let rule = built_in(name).await;
        check_rule(&rule).unwrap();
        test.database().create_alert_rule(&rule).await.unwrap();
    }
    let rules = |open: &[crate::alerting::Alert]| {
        let mut names: Vec<String> = open.iter().map(|alert| alert.rule_name.clone()).collect();
        names.sort();
        names
    };
    let clock = |synced: f64, max_error: f64| {
        [
            ("time_sync.synced", [("Synced", synced)]),
            ("time_sync.max_error", [("Largest error", max_error)]),
        ]
    };

    // Never synced, with Linux's 16 seconds: not synced, and nothing more.
    for minute in [0, 35] {
        let [synced, error] = clock(0.0, 16.0);
        let open = readings_at(
            &mut test,
            minute,
            &[(synced.0, &synced.1), (error.0, &error.1)],
        )
        .await;
        if minute == 35 {
            assert_eq!(rules(&open), ["Time not synced"]);
        }
    }

    // Synced, then left to drift.
    for minute in [40, 75] {
        let [synced, error] = clock(1.0, 8.0);
        let open = readings_at(
            &mut test,
            minute,
            &[(synced.0, &synced.1), (error.0, &error.1)],
        )
        .await;
        if minute == 75 {
            assert_eq!(rules(&open), ["Time sync stopped"]);
        }
    }
}

#[tokio::test]
async fn a_drive_failing_its_own_assessment_is_critical_after_a_minute() {
    let mut test = Harness::start().await;
    let rule = built_in("Drive failing").await;
    assert_eq!(rule.critical.as_deref(), Some("!smart.healthy"));
    check_rule(&rule).unwrap();
    test.database().create_alert_rule(&rule).await.unwrap();

    for minute in [0, 5] {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("WDC WD40EFRX WD-1", test.now + offset, 0.0),
            test.reading("Samsung SSD 980 S5G", test.now + offset, 1.0),
        ];
        test.script.set(readings);
        test.evaluate(offset).await;
    }

    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("WDC WD40EFRX WD-1"));
    assert_eq!(open[0].severity, Severity::Critical);
}

#[tokio::test]
async fn a_degraded_array_is_critical_after_a_minute() {
    let mut test = Harness::start().await;
    let rule = built_in("RAID degraded").await;
    assert_eq!(rule.critical.as_deref(), Some("raid.degraded"));
    check_rule(&rule).unwrap();
    test.database().create_alert_rule(&rule).await.unwrap();

    for minute in [0, 5] {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("/dev/md0", test.now + offset, 1.0),
            test.reading("tank", test.now + offset, 0.0),
        ];
        test.script.set(readings);
        test.evaluate(offset).await;
    }

    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("/dev/md0"));
    assert_eq!(open[0].severity, Severity::Critical);
}

#[tokio::test]
async fn a_zfs_pool_past_80_percent_warns_and_past_90_is_critical() {
    let mut test = Harness::start().await;
    let rule = built_in("ZFS pool nearly full").await;
    assert_eq!(rule.warning.as_deref(), Some("zfs.used > 80"));
    assert_eq!(rule.critical.as_deref(), Some("zfs.used > 90"));
    check_rule(&rule).unwrap();
    test.database().create_alert_rule(&rule).await.unwrap();

    for minute in [0, 20] {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("tank", test.now + offset, 86.0),
            test.reading("vault", test.now + offset, 93.0),
            test.reading("backup", test.now + offset, 31.0),
        ];
        test.script.set(readings);
        test.evaluate(offset).await;
    }

    let mut open = test.open().await;
    open.sort_by(|a, b| a.series.cmp(&b.series));
    assert_eq!(open.len(), 2, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("tank"));
    assert_eq!(open[0].severity, Severity::Warning);
    assert_eq!(open[1].series.as_deref(), Some("vault"));
    assert_eq!(open[1].severity, Severity::Critical);
}

#[tokio::test]
async fn a_database_read_with_an_account_that_can_do_more_than_read_warns() {
    let mut test = Harness::start().await;
    let rule = built_in("Database account can do more than read").await;
    assert_eq!(
        rule.warning.as_deref(),
        Some("database_account.overprivileged")
    );
    assert_eq!(rule.critical, None);
    test.database().create_alert_rule(&rule).await.unwrap();

    for minute in [0, 5] {
        let offset = MINUTE * minute;
        let readings = vec![
            test.reading("orders", test.now + offset, 1.0),
            test.reading("reports", test.now + offset, 0.0),
        ];
        test.script.set(readings);
        test.evaluate(offset).await;
    }

    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("orders"));
    assert_eq!(open[0].severity, Severity::Warning);
}

#[tokio::test]
async fn every_server_starts_with_a_rule_for_agents_going_offline() {
    let rule = built_in_offline_rule().await;

    assert_eq!(rule.name, "Host offline");
    assert_eq!(rule.critical.as_deref(), Some("!online"));
    assert_eq!(rule.warning, None);
    assert_eq!(rule.hold, TimeDelta::seconds(60));
    assert_eq!(rule.summary.as_deref(), Some("{{ hostname }} is offline"));
    assert_eq!(
        rule.resolved_summary.as_deref(),
        Some("{{ hostname }} is back online")
    );
    assert!(rule.enabled);
    assert!(rule.all_channels);
    assert!(rule.channels.is_empty());
    check_rule(&rule).unwrap();
}

#[tokio::test]
async fn the_built_in_rule_tells_every_channel_once_an_agent_is_gone_a_minute() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&built_in_offline_rule().await)
        .await
        .unwrap();
    // Added after the rule, and told all the same.
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    let channel = test.database().create_channel(&channel).await.unwrap();

    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;
    test.evaluator
        .evaluate(gone + TimeDelta::seconds(59))
        .await
        .unwrap();
    assert!(test.open().await.is_empty());

    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();
    let open = test.open().await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].summary, "web-1 is offline");
    let deliveries = test
        .database()
        .due_deliveries(everything_due(), 10)
        .await
        .unwrap();
    let told: Vec<i64> = deliveries
        .iter()
        .map(|delivery| delivery.channel.id)
        .collect();
    assert_eq!(told, [channel]);
}

#[tokio::test]
async fn every_server_starts_with_a_warning_at_80_percent_full_and_critical_at_90() {
    let rule = built_in("Disk filling up").await;
    assert_eq!(rule.warning.as_deref(), Some("disk.usage > 80"));
    assert_eq!(rule.critical.as_deref(), Some("disk.usage > 90"));
    assert_eq!(
        crate::alerting::AlertRule::new(
            1,
            rule.clone(),
            None,
            &crate::catalog::Catalog::built_in()
        )
        .thresholds(),
        [(Severity::Warning, 80.0), (Severity::Critical, 90.0)]
    );
    assert_eq!(rule.hold, TimeDelta::seconds(300));
    assert!(rule.enabled);
    assert!(rule.all_channels);
    check_rule(&rule).unwrap();
}

#[tokio::test]
async fn every_server_starts_with_a_rule_for_inodes_running_out() {
    let rule = built_in("Disk running out of inodes").await;
    assert_eq!(rule.warning.as_deref(), Some("disk.inodes > 80"));
    assert_eq!(rule.critical.as_deref(), Some("disk.inodes > 90"));
    assert_eq!(rule.hold, TimeDelta::seconds(300));
    assert!(rule.enabled);
    assert!(rule.all_channels);
    check_rule(&rule).unwrap();
}

/// Marks everything due as sent, as if it had been delivered, and says what it was.
async fn deliver_all(test: &Harness) -> Vec<Event> {
    let due = test
        .database()
        .due_deliveries(everything_due(), 100)
        .await
        .unwrap();
    for delivery in &due {
        test.database()
            .delivery_sent(delivery.id, 1, test.now, None)
            .await
            .unwrap();
    }
    due.iter().map(|delivery| delivery.event).collect()
}

/// Checks rules after a reading of `/` at `minute`, and gives what's open.
async fn disk_at(test: &mut Harness, minute: i32, percent: f64) -> Vec<crate::alerting::Alert> {
    let offset = MINUTE * minute;
    let reading = test.reading("/", test.now + offset, percent);
    test.script.set(vec![reading]);
    test.evaluate(offset).await;
    test.open().await
}

#[tokio::test]
async fn one_disk_alert_is_a_warning_then_critical_then_a_warning_again_until_it_clears() {
    let mut test = Harness::start().await;
    // The test store gives every metric the same reading, so only the disk space
    // rule is added.
    for rule in built_in_rules().await {
        if rule.name == "Disk filling up" {
            test.database().create_alert_rule(&rule).await.unwrap();
        }
    }
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    test.database().create_channel(&channel).await.unwrap();

    disk_at(&mut test, 0, 85.0).await;
    let open = disk_at(&mut test, 5, 85.0).await;
    assert_eq!(open.len(), 1);
    let alert = &open[0];
    assert_eq!(alert.severity, Severity::Warning);
    assert_eq!(alert.summary, "Disk filling up on web-1: / is 85%");
    assert_eq!(deliver_all(&test).await, [Event::Firing]);
    test.database()
        .acknowledge_alert(alert.id, "sam", test.now)
        .await
        .unwrap();

    disk_at(&mut test, 6, 95.0).await;
    let open = disk_at(&mut test, 11, 95.0).await;
    assert_eq!(open.len(), 1, "one alert, not a warning and a critical one");
    assert_eq!(open[0].id, alert.id);
    assert_eq!(open[0].severity, Severity::Critical);
    assert_eq!(open[0].summary, "Disk filling up on web-1: / is 95%");
    assert_eq!(
        open[0].acknowledged_by, None,
        "worse needs acknowledging again"
    );
    assert_eq!(deliver_all(&test).await, [Event::Escalated]);

    disk_at(&mut test, 12, 85.0).await;
    let open = disk_at(&mut test, 17, 85.0).await;
    assert_eq!(open[0].severity, Severity::Warning);
    assert_eq!(deliver_all(&test).await, [Event::Eased]);

    disk_at(&mut test, 18, 50.0).await;
    assert!(disk_at(&mut test, 23, 50.0).await.is_empty());
    assert_eq!(deliver_all(&test).await, [Event::Resolved]);
}

#[tokio::test]
async fn a_channel_not_told_yet_hears_of_the_alert_as_it_is_when_it_does() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        warning: Some("disk.usage > 80".to_string()),
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        all_channels: true,
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    test.database().create_channel(&channel).await.unwrap();

    disk_at(&mut test, 0, 85.0).await;
    disk_at(&mut test, 1, 95.0).await;

    let due = test
        .database()
        .due_deliveries(everything_due(), 10)
        .await
        .unwrap();
    let events: Vec<Event> = due.iter().map(|delivery| delivery.event).collect();
    assert_eq!(events, [Event::Firing]);
    assert_eq!(due[0].alert.severity, Severity::Critical);
}

/// A webhook channel that only hears of critical alerts, like a pager.
fn pager(url: &str) -> ChannelInput {
    ChannelInput {
        name: "Pager".to_string(),
        severities: std::collections::BTreeSet::from([Severity::Critical]),
        ..webhook_channel(url)
    }
}

/// What's due for each channel, marked sent, by channel.
async fn deliver_by_channel(test: &Harness) -> Vec<(i64, Event)> {
    let due = test
        .database()
        .due_deliveries(everything_due(), 100)
        .await
        .unwrap();
    for delivery in &due {
        test.database()
            .delivery_sent(delivery.id, 1, test.now, None)
            .await
            .unwrap();
    }
    let mut told: Vec<(i64, Event)> = due
        .iter()
        .map(|delivery| (delivery.channel.id, delivery.event))
        .collect();
    told.sort_by_key(|(channel, _)| *channel);
    told
}

#[tokio::test]
async fn a_critical_only_channel_hears_of_an_alert_once_it_is_critical() {
    let mut test = Harness::start().await;
    // The test store gives every metric the same reading, so only the disk space
    // rule is added.
    for rule in built_in_rules().await {
        if rule.name == "Disk filling up" {
            test.database().create_alert_rule(&rule).await.unwrap();
        }
    }
    let chat = webhook_channel("http://127.0.0.1:9/chat");
    let chat = test.database().create_channel(&chat).await.unwrap();
    let pager = pager("http://127.0.0.1:9/pager");
    let pager = test.database().create_channel(&pager).await.unwrap();

    disk_at(&mut test, 0, 85.0).await;
    disk_at(&mut test, 5, 85.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(chat, Event::Firing)]);

    disk_at(&mut test, 6, 95.0).await;
    disk_at(&mut test, 11, 95.0).await;
    assert_eq!(
        deliver_by_channel(&test).await,
        [(chat, Event::Escalated), (pager, Event::Firing)]
    );

    disk_at(&mut test, 12, 85.0).await;
    disk_at(&mut test, 17, 85.0).await;
    assert_eq!(
        deliver_by_channel(&test).await,
        [(chat, Event::Eased), (pager, Event::Eased)]
    );

    disk_at(&mut test, 18, 50.0).await;
    disk_at(&mut test, 23, 50.0).await;
    assert_eq!(
        deliver_by_channel(&test).await,
        [(chat, Event::Resolved), (pager, Event::Resolved)]
    );
}

#[tokio::test]
async fn a_warnings_only_channel_follows_a_warning_that_goes_critical_but_not_one_critical_at_once()
{
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        warning: Some("disk.usage > 80".to_string()),
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        all_channels: true,
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let mail = ChannelInput {
        name: "Mail".to_string(),
        severities: std::collections::BTreeSet::from([Severity::Warning]),
        ..webhook_channel("http://127.0.0.1:9/mail")
    };
    let mail = test.database().create_channel(&mail).await.unwrap();

    disk_at(&mut test, 0, 85.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(mail, Event::Firing)]);
    disk_at(&mut test, 1, 95.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(mail, Event::Escalated)]);
    disk_at(&mut test, 2, 50.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(mail, Event::Resolved)]);

    disk_at(&mut test, 3, 95.0).await;
    assert_eq!(test.open().await[0].severity, Severity::Critical);
    assert_eq!(deliver_by_channel(&test).await, []);
}

#[tokio::test]
async fn a_pager_is_not_sent_an_alert_that_eased_before_it_went() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        warning: Some("disk.usage > 80".to_string()),
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        all_channels: true,
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let chat = webhook_channel("http://127.0.0.1:9/chat");
    let chat = test.database().create_channel(&chat).await.unwrap();
    let pager = pager("http://127.0.0.1:9/pager");
    test.database().create_channel(&pager).await.unwrap();

    disk_at(&mut test, 0, 85.0).await;
    disk_at(&mut test, 1, 95.0).await;
    disk_at(&mut test, 2, 85.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(chat, Event::Firing)]);

    disk_at(&mut test, 3, 50.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(chat, Event::Resolved)]);
}

#[tokio::test]
async fn a_critical_alert_reaches_a_critical_only_channel_straight_away() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        all_channels: true,
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let pager = pager("http://127.0.0.1:9/pager");
    let pager = test.database().create_channel(&pager).await.unwrap();

    test.cpu(TimeDelta::zero(), 99.0).await;
    assert_eq!(deliver_by_channel(&test).await, [(pager, Event::Firing)]);
}

#[tokio::test]
async fn alerts_lead_with_the_host_and_keep_its_id_for_hovering() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let client = test.client.as_mut().unwrap();
    send(client, &facts("24.04")).await;
    test.server.wait_for_facts(&test.id(), 2).await;
    test.cpu(TimeDelta::zero(), 95.0).await;
    let short = crate::registration::short_id(&test.id()).to_string();

    let mut browser = Browser::default();
    let alerts = browser.get(&test.server, "/alerts").await;
    assert!(
        alerts.body.contains(&format!(
            r#"title="Host {short}"><span class="os-icon os-linux""#
        )),
        "{}",
        alerts.body
    );
    assert!(
        !alerts
            .body
            .contains(&format!(r#"<span class="host-id">{short}"#))
    );

    let overview = browser.get(&test.server, "/").await;
    let hostname = overview
        .body
        .find(r#"class="host-name problem-host""#)
        .unwrap();
    let summary = overview
        .body
        .find("High CPU on web-1: CPU usage is 95%")
        .unwrap();
    assert!(hostname < summary, "{}", overview.body);
    assert!(overview.body.contains("os-linux"));
}

#[tokio::test]
async fn a_rule_can_not_have_every_channel_and_some_of_them() {
    let rule = AlertRuleInput {
        all_channels: true,
        channels: vec![1],
        ..offline_rule()
    };
    let error = check_rule(&rule).unwrap_err().to_string();
    assert!(error.contains("not both"), "{error}");
}

#[tokio::test]
async fn an_agent_coming_back_resolves_at_once() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();
    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;
    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();
    assert_eq!(test.open().await.len(), 1);

    let mut client = test.server.connect().await;
    let status = handshake(&mut client, &test.host, "web-1", None).await;
    assert_eq!(status, RegistrationStatus::Approved);
    test.server.wait_for_online(&test.id(), true).await;
    let back = test.server.state.presence.get(&test.id()).unwrap().since;

    test.evaluator.evaluate(back).await.unwrap();
    assert!(test.open().await.is_empty());
    let resolved = test.resolved().await;
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        resolved[0].resolved_summary.as_deref(),
        Some("web-1 is back online")
    );
}

#[tokio::test]
async fn an_agent_coming_back_just_after_a_restart_resolves_at_once() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();
    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;
    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();
    assert_eq!(test.open().await.len(), 1);

    let mut client = test.server.connect().await;
    handshake(&mut client, &test.host, "web-1", None).await;
    test.server.wait_for_online(&test.id(), true).await;
    let back = test.server.state.presence.get(&test.id()).unwrap().since;

    // Still within the grace period after the restart.
    let mut restarted = evaluator(&test.server, back);
    restarted
        .evaluate(back + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn the_running_evaluator_resolves_a_reconnected_agent_within_moments() {
    use std::time::{Duration, Instant};

    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();
    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;
    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();
    assert_eq!(test.open().await.len(), 1);

    // Its first pass runs at once. After that only the agent coming back can make
    // it check again before the next pass, 15 seconds later.
    let status = test.server.state.status.clone();
    let before = status.last_alert_pass();
    let running = evaluator(&test.server, gone - MINUTE * 10).spawn();
    while status.last_alert_pass() == before {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(test.open().await.len(), 1);

    let mut client = test.server.connect().await;
    handshake(&mut client, &test.host, "web-1", None).await;
    let back = Instant::now();
    while !test.open().await.is_empty() {
        assert!(back.elapsed() < Duration::from_secs(10), "still open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    running.abort();
}

#[tokio::test]
async fn a_restart_does_not_look_like_the_fleet_going_down() {
    let test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();

    // As after a restart: nothing has connected yet, as far as this knows.
    let server = start().await;
    let host = identity();
    server
        .state
        .database
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();
    server.connect_approved(&host, "web-1").await;
    server.wait_for_online(&host.id(), false).await;

    let started = crate::times::now() + MINUTE;
    let mut restarted = evaluator(&server, started);
    restarted
        .evaluate(started + TimeDelta::seconds(119))
        .await
        .unwrap();
    assert!(
        server
            .state
            .database
            .open_alerts()
            .await
            .unwrap()
            .is_empty()
    );

    // The grace period is over, and it really is gone.
    restarted
        .evaluate(started + TimeDelta::minutes(2))
        .await
        .unwrap();
    assert_eq!(server.state.database.open_alerts().await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_open_offline_alert_survives_the_grace_period_after_a_restart() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();
    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;
    test.evaluator
        .evaluate(gone + TimeDelta::minutes(1))
        .await
        .unwrap();

    let restart = gone + TimeDelta::minutes(2);
    let mut restarted = evaluator(&test.server, restart);
    restarted
        .evaluate(restart + TimeDelta::seconds(1))
        .await
        .unwrap();

    assert_eq!(test.open().await.len(), 1);
    assert!(test.resolved().await.is_empty());
}

#[tokio::test]
async fn a_problem_held_back_just_after_a_restart_alerts_once_the_wait_is_over() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::zero(),
        ..AlertRuleInput::with_conditions("Gone", None, Some("!online"))
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.go_offline().await;
    let gone = test.server.state.presence.get(&test.id()).unwrap().since;

    let restart = gone + TimeDelta::minutes(1);
    let mut restarted = evaluator(&test.server, restart);
    restarted
        .evaluate(restart + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert!(
        test.open().await.is_empty(),
        "agents may still be coming back"
    );

    restarted
        .evaluate(restart + TimeDelta::minutes(3))
        .await
        .unwrap();
    assert_eq!(test.open().await.len(), 1);
}

#[tokio::test]
async fn an_agent_never_seen_since_a_restart_counts_as_offline() {
    let server = start().await;
    let host = identity();
    let mut client = server.connect().await;
    assert_eq!(
        handshake(&mut client, &host, "quiet-1", None).await,
        RegistrationStatus::Pending
    );
    server.approve(&host).await;
    drop(client);

    // A fresh presence table, as after a restart, for an agent that stays away.
    let mut state = server.state.clone();
    state.presence = Arc::new(Presence::default());
    state
        .database
        .create_alert_rule(&offline_rule())
        .await
        .unwrap();

    let started = crate::times::now();
    let mut restarted = Evaluator::new(&state, started);
    restarted
        .evaluate(started + TimeDelta::minutes(2))
        .await
        .unwrap();

    let open = state.database.open_alerts().await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].hostname, "quiet-1");
}

#[tokio::test]
async fn a_stopped_process_alerts_from_what_an_agent_really_sends() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let rule = AlertRuleInput {
        name: "nginx down".to_string(),
        critical: Some("series == 'nginx' && process.count < 1".to_string()),
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    server
        .state
        .database
        .create_alert_rule(&rule)
        .await
        .unwrap();

    let sample = |secs_ago: i64, count: &str| {
        use crate::tests::entries::{lately, number, of_item};
        let time = lately(secs_ago);
        let process = |count: &str| {
            vec![
                ("process.count", number(count)),
                ("process.cpu", number("0.0")),
                ("process.memory", number("0")),
            ]
        };
        let mut said = of_item("nginx", time, process(count));
        said.extend(of_item("sshd", time, process("0")));
        said
    };

    let mut evaluator = evaluator(&server, crate::times::now() - MINUTE * 60);
    say(&mut client, sample(2, "2")).await;
    evaluator.evaluate(crate::times::now()).await.unwrap();
    assert!(
        server
            .state
            .database
            .open_alerts()
            .await
            .unwrap()
            .is_empty()
    );

    say(&mut client, sample(1, "0")).await;
    evaluator.evaluate(crate::times::now()).await.unwrap();

    let open = server.state.database.open_alerts().await.unwrap();
    assert_eq!(open.len(), 1, "only the rule's own process");
    assert_eq!(open[0].summary, "nginx down on web-1: nginx is 0");
}

#[tokio::test]
async fn process_charts_only_appear_for_agents_that_report_processes() {
    let server = start_with_metrics().await;
    let (plain, _plain_client) = report_samples(&server, "/").await;

    let watching = identity();
    let mut client = server.connect_approved(&watching, "web-2").await;
    let read = vec![
        ("process.count", number("2")),
        ("process.cpu", number("1.0")),
        ("process.memory", number("1024")),
    ];
    say(&mut client, of_item("nginx", lately(1), read)).await;

    let mut browser = Browser::default();
    let page = browser
        .get(&server, &format!("/hosts/{}/metrics", plain.id()))
        .await;
    assert!(page.body.contains("CPU usage"));
    assert!(!page.body.contains("Running processes"), "{}", page.body);

    let page = browser
        .get(&server, &format!("/hosts/{}/metrics", watching.id()))
        .await;
    assert!(page.body.contains("Running processes"), "{}", page.body);
    assert!(page.body.contains("Process CPU usage"));
    assert!(page.body.contains("nginx"));
}

#[tokio::test]
async fn a_metric_for_alerts_only_gets_no_chart_but_can_still_be_read() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let read = vec![
        ("network.received", number("0")),
        ("network.transmitted", number("0")),
        ("network.link", flag(true)),
    ];
    say(&mut client, of_item("en0", lately(1), read)).await;
    let metric = crate::metrics::find("network.link").unwrap();
    let newest = server.state.metrics.newest(&metric, crate::times::now());
    assert_eq!(newest.await.unwrap().len(), 1, "it can still be read");

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert!(!page.body.contains("Network link up"), "{}", page.body);
}

#[tokio::test]
async fn an_hosts_page_shows_how_its_checks_last_went() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let script = "<script>alert(1)</script>";
    server
        .tell_to_read(json!({ "checks": { "checks": [
            { "name": "site", "kind": "http", "target": "https://example.com" },
            { "name": script, "kind": "tcp", "target": "localhost:5432" },
        ] } }))
        .await;
    let time = lately(1);
    let mut said = of_item(
        "site",
        time,
        vec![
            ("check.kind", text("http")),
            ("check.up", flag(true)),
            ("check.error", Reading::Nothing),
            ("check.response", number("0.1205")),
            ("check.first_byte", number("0.08025")),
            ("check.status", number("200")),
            ("check.protocol", text("HTTP/2.0")),
            ("check.tls_version", text("TLS 1.3")),
            ("check.cert_days", number("42")),
        ],
    );
    said.extend(of_item(
        script,
        time,
        vec![
            ("check.kind", text("tcp")),
            ("check.up", flag(false)),
            ("check.error", text("<b>couldn't connect</b>")),
            ("check.response", Reading::Nothing),
        ],
    ));
    say(&mut client, said).await;

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("Latest checks"));
    for text in ["120.5 ms", "80.2 ms", "HTTP/2.0", "TLS 1.3", ">42<", "Down"] {
        assert!(page.body.contains(text), "{text}: {}", page.body);
    }
    assert!(!page.body.contains("<script>alert"), "{}", page.body);
    assert!(!page.body.contains("<b>couldn"), "{}", page.body);
}

#[tokio::test]
async fn an_hosts_page_shows_its_custom_metrics_without_trusting_them() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let script = "<script>alert(1)</script>";
    server
        .tell_to_read(json!({ "custom": { "names": ["queue", "many", script] } }))
        .await;
    let time = lately(1);
    say(
        &mut client,
        vec![
            entry("custom.ok", &["queue"], time, flag(true)),
            entry("custom.value", &["queue"], time, number("12.5")),
            entry("custom.ok", &["many"], time, flag(true)),
            entry("custom.value", &["many", "depth"], time, number("3")),
            entry("custom.ok", &[script], time, flag(false)),
            entry("custom.value", &[script], time, error("<b>timed out</b>")),
        ],
    )
    .await;
    server.wait_for_error_count(&host, 1).await;

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("Latest custom metrics"));
    assert_eq!(page.body.matches("badge good").count(), 3, "{}", page.body);
    assert_eq!(page.body.matches("badge bad").count(), 1, "{}", page.body);
    assert!(page.body.contains(">12.5<"), "{}", page.body);
    assert!(!page.body.contains("<script>alert"), "{}", page.body);
    assert!(!page.body.contains("<b>timed"), "{}", page.body);
}

#[tokio::test]
async fn a_windows_hosts_page_shows_its_performance_counters() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "win-1").await;
    let (memory, disks, missing) = (
        r"\Memory\Available MBytes",
        r"\PhysicalDisk(*)\Disk Reads/sec",
        r"\No Such\Thing",
    );
    server
        .tell_to_read(json!({ "counters": { "names": [memory, disks, missing] } }))
        .await;
    let time = lately(1);
    say(
        &mut client,
        vec![
            entry("counter.ok", &[memory], time, flag(true)),
            entry("counter.value", &[memory], time, number("2048.0")),
            entry("counter.ok", &[disks], time, flag(true)),
            entry("counter.value", &[disks, "0 C:"], time, number("7.5")),
            entry("counter.ok", &[missing], time, flag(false)),
            entry(
                "counter.value",
                &[missing],
                time,
                error("not found on this machine"),
            ),
        ],
    )
    .await;
    server.wait_for_error_count(&host, 1).await;

    let metric = crate::metrics::find("counter.value").unwrap();
    let newest = server.state.metrics.newest(&metric, crate::times::now());
    let newest = newest.await.unwrap();
    let mut series: Vec<&str> = newest
        .iter()
        .map(|reading| reading.series.as_str())
        .collect();
    series.sort_unstable();
    // Each instance of a counter with a wildcard is the counter and then the
    // instance.
    assert_eq!(
        series,
        [
            crate::metrics::series_name([memory]),
            crate::metrics::series_name([disks, "0 C:"]),
        ]
    );

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("Latest performance counters"));
    assert!(
        page.body.contains("<h2>Performance counters</h2>"),
        "{}",
        page.body
    );
    assert!(page.body.contains(">2048<"), "{}", page.body);
    assert!(page.body.contains("not found on this machine"));
    assert!(!page.body.contains("Latest custom metrics"));
}

#[tokio::test]
async fn a_rule_can_only_choose_counters_by_their_paths() {
    let server = start().await;
    let rule = |names: Value| {
        json!({
            "name": "Windows",
            "priority": 100,
            "settings": { "collectors": { "counters": { "names": names } } },
        })
    };
    let (status, body) = api(
        &server,
        "POST",
        "/api/v1/rules",
        &rule(json!([r"\Memory\Available MBytes"])),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    for names in [
        json!(["Memory"]),
        json!([r"\\server\Memory\Available MBytes"]),
    ] {
        let (status, body) = api(&server, "POST", "/api/v1/rules", &rule(names)).await;
        assert!((400..500).contains(&status), "{status}: {body}");
    }
}

#[tokio::test]
async fn a_rule_can_choose_custom_metrics_by_name_but_not_commands() {
    let server = start().await;
    for settings in [
        json!({ "names": ["/bin/sh -c id"] }),
        json!({ "command": ["/bin/sh"] }),
    ] {
        let rule = json!({
            "name": "Bad",
            "priority": 100,
            "settings": { "collectors": { "custom": settings } },
        });
        let (status, body) = api(&server, "POST", "/api/v1/rules", &rule).await;
        assert!((400..500).contains(&status), "{status}: {body}");
    }
}

#[tokio::test]
async fn charts_keep_the_catalog_order_however_their_queries_finish() {
    let server = start_with_metrics().await;
    let (host, _client) = report_samples(&server, "/").await;

    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    let position = |title: &str| page.body.find(&format!("<h2>{title}</h2>")).unwrap();
    // What every agent reads comes first, and then each collector's in turn.
    assert!(position("CPU usage") < position("Memory usage"));
    assert!(position("Memory usage") < position("Disk usage"));
    assert!(position("Disk usage") < position("Network received"));
    assert!(position("Network received") < position("Network sent"));
    assert!(position("Network sent") < position("Load average"));
}

// ---- agents connected but sending no metrics

fn no_metrics_rule() -> AlertRuleInput {
    AlertRuleInput {
        name: "Silent".to_string(),
        critical: Some("!reporting".to_string()),
        summary: Some("{{ hostname }} is connected but sending no metrics".to_string()),
        resolved_summary: Some("{{ hostname }} is sending metrics again".to_string()),
        hold: TimeDelta::minutes(5),
        ..offline_rule()
    }
}

impl Harness {
    /// When the agent connected, which a host that's sent nothing since counts from.
    fn connected_at(&self) -> Timestamp {
        self.server.state.presence.get(&self.id()).unwrap().since
    }

    /// Checks rules at `at`, with the store saying the host's newest current sample
    /// was taken at `sent`, or that it has none.
    async fn evaluate_at(&mut self, at: Timestamp, sent: Option<Timestamp>) {
        self.script.set_last_sample(&self.id(), sent);
        self.evaluator.evaluate(at).await.unwrap();
    }
}

#[tokio::test]
async fn a_connected_agent_sending_no_metrics_alerts_after_the_wait() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();

    test.evaluate_at(connected + TimeDelta::seconds(299), None)
        .await;
    assert!(test.open().await.is_empty(), "it hasn't been long enough");

    test.evaluate_at(connected + TimeDelta::minutes(5), None)
        .await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].summary, "web-1 is connected but sending no metrics");
    assert_eq!((open[0].series.as_deref(), open[0].value), (None, None));
    // It's sent nothing at all, so the silence began when it connected.
    assert_eq!(open[0].breached_at, connected);
}

#[tokio::test]
async fn an_agent_whose_samples_keep_arriving_does_not_alert() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();

    for minute in 1..=20 {
        let now = connected + MINUTE * minute;
        test.evaluate_at(now, Some(now - TimeDelta::seconds(15)))
            .await;
    }

    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn a_no_metrics_alert_counts_from_the_newest_sample_and_resolves_once_they_resume() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();
    let last = connected + MINUTE;
    test.evaluate_at(last + TimeDelta::seconds(5), Some(last))
        .await;

    // A sample is only current for a few minutes, after which the store says nothing.
    test.evaluate_at(last + TimeDelta::seconds(299), None).await;
    assert!(test.open().await.is_empty(), "{:?}", test.open().await);
    test.evaluate_at(last + TimeDelta::minutes(5), None).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].breached_at, last);

    test.evaluate_at(last + MINUTE * 7, None).await;
    assert_eq!(test.open().await.len(), 1, "still nothing");

    let resumed = last + MINUTE * 8;
    test.evaluate_at(resumed + TimeDelta::seconds(5), Some(resumed))
        .await;
    assert!(test.open().await.is_empty());
    let resolved = test.resolved().await;
    assert_eq!(resolved.len(), 1, "{resolved:?}");
    assert_eq!(
        resolved[0].resolved_summary.as_deref(),
        Some("web-1 is sending metrics again")
    );
    assert_eq!(
        resolved[0].resolve_reason.as_deref(),
        Some("The problem cleared")
    );
}

#[tokio::test]
async fn a_restart_leaves_a_no_metrics_alert_open_until_a_sample_is_stored() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();
    test.evaluate_at(connected + MINUTE * 5, None).await;
    assert_eq!(test.open().await.len(), 1);

    // The server restarts, and the agent reconnects as it comes back.
    test.go_offline().await;
    let mut client = test.server.connect().await;
    handshake(&mut client, &test.host, "web-1", None).await;
    test.server.wait_for_online(&test.id(), true).await;
    let back = test.connected_at();
    test.evaluator = evaluator(&test.server, back - MINUTE * 10);
    test.evaluate_at(back + TimeDelta::seconds(30), None).await;
    assert_eq!(test.open().await.len(), 1, "{:?}", test.resolved().await);
    assert!(test.resolved().await.is_empty());

    test.evaluate_at(back + MINUTE, Some(back + TimeDelta::seconds(50)))
        .await;
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn an_offline_host_is_not_reporting_only_if_it_had_stopped_before_it_went() {
    let mut test = Harness::start().await;
    let either = AlertRuleInput {
        name: "Gone or quiet".to_string(),
        critical: Some("!online || !reporting".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    let busy = AlertRuleInput {
        name: "Busy while reporting".to_string(),
        critical: Some("reporting && cpu.usage > 90".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    for rule in [&either, &no_metrics_rule(), &busy] {
        test.database().create_alert_rule(rule).await.unwrap();
    }
    let connected = test.connected_at();
    test.script
        .set(vec![test.reading("", connected + MINUTE, 95.0)]);
    test.evaluate_at(connected + MINUTE, Some(connected + MINUTE))
        .await;
    let names = |alerts: Vec<crate::alerting::Alert>| {
        let mut names: Vec<String> = alerts.into_iter().map(|alert| alert.rule_name).collect();
        names.sort();
        names
    };
    assert_eq!(names(test.open().await), ["Busy while reporting"]);

    // Gone, it fires the rule about either, and the one about the host being quiet
    // leaves it to the offline rule. A host that isn't there has nothing current
    // for the CPU rule to go by, so that stays as it was.
    test.go_offline().await;
    let gone = test.connected_at();
    test.evaluate_at(gone + MINUTE, None).await;
    assert_eq!(
        names(test.open().await),
        ["Busy while reporting", "Gone or quiet"]
    );
}

/// After a restart, a host that's still sending isn't taken for a quiet one because
/// an open alert's rule uses `reporting`, which would end it and start it again.
#[tokio::test]
async fn a_restart_leaves_an_alert_about_a_reporting_host_alone() {
    let mut test = Harness::start().await;
    let busy = AlertRuleInput {
        name: "Busy while reporting".to_string(),
        critical: Some("reporting && cpu.usage > 90".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&busy).await.unwrap();
    let connected = test.connected_at();
    let sampled = connected + MINUTE;
    test.script.set(vec![test.reading("", sampled, 95.0)]);
    test.evaluate_at(sampled, Some(sampled)).await;
    assert_eq!(test.open().await.len(), 1);

    // A restart before its next sample.
    test.evaluator = evaluator(&test.server, sampled - MINUTE * 10);
    test.evaluate_at(sampled + TimeDelta::seconds(10), Some(sampled))
        .await;

    assert_eq!(test.open().await.len(), 1);
    assert!(
        test.resolved().await.is_empty(),
        "{:?}",
        test.resolved().await
    );
}

/// However long the server was down, a host that sent anything after its alert
/// began isn't taken for a quiet one when it starts again.
#[tokio::test]
async fn a_long_restart_leaves_an_alert_about_a_reporting_host_alone() {
    let mut test = Harness::start().await;
    let busy = AlertRuleInput {
        name: "Busy while reporting".to_string(),
        critical: Some("reporting && cpu.usage > 90".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&busy).await.unwrap();
    // An alert that began twenty minutes ago, and a sample since.
    let began = test.connected_at() - MINUTE * 20;
    test.script.set(vec![test.reading("", began, 95.0)]);
    test.evaluate_at(began, Some(began)).await;
    let later = began + MINUTE;
    test.script.set(vec![test.reading("", later, 95.0)]);
    test.evaluate_at(later, Some(later)).await;
    assert_eq!(test.open().await.len(), 1);

    // The server was down since, and the agent reconnects as it comes back, with
    // the samples it kept meanwhile still to send.
    test.go_offline().await;
    let mut client = test.server.connect().await;
    handshake(&mut client, &test.host, "web-1", None).await;
    test.server.wait_for_online(&test.id(), true).await;
    let back = test.connected_at();
    test.evaluator = evaluator(&test.server, back - MINUTE * 10);
    test.evaluate_at(back + TimeDelta::seconds(30), Some(later))
        .await;

    assert_eq!(test.open().await.len(), 1);
    assert!(
        test.resolved().await.is_empty(),
        "{:?}",
        test.resolved().await
    );
}

/// An offline host's last readings say nothing new, so a rule about them waits
/// for it to come back rather than finishing its wait on what it sent before.
#[tokio::test]
async fn an_offline_hosts_metric_rules_wait_for_it_to_come_back() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    test.cpu(MINUTE, 95.0).await;
    assert!(test.open().await.is_empty(), "it hasn't been two minutes");

    // Its going is looked at, but what it last sent isn't, however long ago that
    // started.
    test.go_offline().await;
    test.evaluate(MINUTE * 3).await;
    test.evaluate(MINUTE * 10).await;
    assert!(test.open().await.is_empty());
}

// ---- what a host says is going wrong, and how long ago it read something

impl Harness {
    /// Says what's going wrong reading `metric` on the host now, of each series in
    /// `series`, in place of what was.
    async fn set_errors(&self, metric: &str, series: &[&[&str]], message: &str) {
        use crate::models::{MetricError, MetricErrorChanges};
        let kept = self.database().metric_errors(&self.id()).await.unwrap();
        let now: Vec<MetricError> = series
            .iter()
            .map(|parts| MetricError {
                metric: metric.to_string(),
                series: parts.iter().map(|part| part.to_string()).collect(),
                message: message.to_string(),
                since: self.now,
            })
            .collect();
        let changes = MetricErrorChanges {
            started: now,
            changed: Vec::new(),
            ended: kept
                .into_iter()
                .map(|error| (error.metric, error.series))
                .collect(),
        };
        self.database()
            .apply_metric_errors(&self.id(), &changes)
            .await
            .unwrap();
    }

    /// Checks rules `offset` after [`Self::now`], with the disks `/` and `/data`
    /// read then, and something read for the host as a whole, so it's reporting.
    async fn disks(&mut self, offset: TimeDelta) {
        let time = self.now + offset;
        let disks = vec![
            self.reading("/", time, 40.0),
            self.reading("/data", time, 50.0),
        ];
        self.script.set_metric("disk.usage", disks);
        self.cpu(offset, 10.0).await;
    }
}

fn failing_disk_rule() -> AlertRuleInput {
    AlertRuleInput {
        summary: Some("{{ series }} can't be read: {{ error }}".to_string()),
        resolved_summary: Some("{{ series }} can be read again".to_string()),
        ..AlertRuleInput::with_conditions("Disk unreadable", None, Some("failing(disk.usage)"))
    }
}

#[tokio::test]
async fn a_metric_its_host_says_it_cannot_read_alerts_for_each_series() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&failing_disk_rule())
        .await
        .unwrap();
    test.disks(TimeDelta::zero()).await;
    assert!(test.open().await.is_empty());

    // Only the series it's said of, and the error is said.
    test.set_errors("disk.usage", &[&["/data"]], "permission denied")
        .await;
    test.disks(MINUTE).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("/data"));
    assert_eq!(open[0].summary, "/data can't be read: permission denied");

    // One said of the metric as a whole is of every series, and one of a series
    // nothing has been read of yet, such as a disk that never could be, is its own.
    test.set_errors("disk.usage", &[&[], &["/mnt"]], "no such file")
        .await;
    test.disks(MINUTE * 2).await;
    let mut open: Vec<Option<String>> = test.open().await.into_iter().map(|a| a.series).collect();
    open.sort();
    let series = |names: &[&str]| -> Vec<Option<String>> {
        names.iter().map(|name| Some(name.to_string())).collect()
    };
    assert_eq!(open, series(&["/", "/data", "/mnt"]));

    // Once nothing's going wrong, each ends, the one nothing names any more too.
    test.set_errors("disk.usage", &[], "").await;
    test.disks(MINUTE * 3).await;
    assert!(test.open().await.is_empty());
    let mut resolved: Vec<String> = test
        .resolved()
        .await
        .into_iter()
        .filter_map(|alert| alert.resolved_summary)
        .collect();
    resolved.sort();
    assert_eq!(
        resolved,
        [
            "/ can be read again",
            "/data can be read again",
            "/mnt can be read again"
        ]
    );
}

#[tokio::test]
async fn what_a_host_says_is_going_wrong_waits_while_it_is_offline() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&failing_disk_rule())
        .await
        .unwrap();
    test.set_errors("disk.usage", &[&["/data"]], "permission denied")
        .await;
    test.disks(TimeDelta::zero()).await;
    assert_eq!(test.open().await.len(), 1);

    // What's going wrong there can't be told, so the alert stays as it was.
    test.go_offline().await;
    test.set_errors("disk.usage", &[], "").await;
    test.evaluate(MINUTE).await;
    assert_eq!(test.open().await.len(), 1);
}

/// Nothing says an error is over for what the host no longer reads, so what's
/// said of a check it's no longer told to run doesn't alert.
#[tokio::test]
async fn an_error_on_what_the_host_no_longer_reads_does_not_alert() {
    let mut test = Harness::start().await;
    let checks = RuleInput {
        name: "checks".to_string(),
        priority: 100,
        applies_to: Some("true".to_string()),
        operating_systems: Vec::new(),
        enabled: true,
        settings: json!({ "collectors": { "checks": { "checks": [
            { "name": "site", "kind": "tcp", "target": "localhost:80" },
        ] } } }),
    };
    test.database().create_rule(&checks).await.unwrap();
    test.server.state.config_changed();
    let rule = AlertRuleInput::with_conditions("Check broken", None, Some("failing(check.up)"));
    test.database().create_alert_rule(&rule).await.unwrap();

    test.set_errors("check.up", &[&["site"], &["old"]], "no route to host")
        .await;
    test.cpu(TimeDelta::zero(), 10.0).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].series.as_deref(), Some("site"));
}

#[tokio::test]
async fn an_error_shows_in_any_rules_summary() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        summary: Some("{{ series }} is {{ disk.usage }}{{ error }}".to_string()),
        ..AlertRuleInput::with_conditions("Disk", None, Some("disk.usage > 45"))
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.set_errors("disk.usage", &[&["/data"]], ", and it's going bad")
        .await;
    test.disks(TimeDelta::zero()).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].summary, "/data is 50%, and it's going bad");
}

#[tokio::test]
async fn a_metric_not_read_for_too_long_alerts_while_its_host_reports() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput::with_conditions(
        "Updates not checked",
        None,
        Some("age(updates.pending) > duration('1h')"),
    );
    test.database().create_alert_rule(&rule).await.unwrap();
    let checked = |test: &Harness, at: TimeDelta| vec![test.reading("", test.now + at, 3.0)];
    test.script
        .set_metric("updates.pending", checked(&test, -MINUTE * 50));
    test.cpu(TimeDelta::zero(), 10.0).await;
    assert!(test.open().await.is_empty());

    // Nothing new is read of it, and the host carries on reporting.
    test.cpu(MINUTE * 11, 10.0).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");

    test.script
        .set_metric("updates.pending", checked(&test, MINUTE * 12));
    test.cpu(MINUTE * 12, 10.0).await;
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn an_offline_agent_is_left_to_the_offline_rule() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    test.go_offline().await;
    let gone = test.connected_at();

    test.evaluate_at(gone + TimeDelta::hours(1), None).await;

    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn a_no_metrics_alert_lasts_while_the_agent_is_away_and_after_it_reconnects() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();
    test.evaluate_at(connected + TimeDelta::minutes(5), None)
        .await;
    assert_eq!(test.open().await.len(), 1);

    // Going offline doesn't mean its samples arrive, so it isn't over.
    test.go_offline().await;
    test.evaluate_at(connected + TimeDelta::minutes(6), None)
        .await;
    assert_eq!(test.open().await.len(), 1);

    // Nor is connecting again, though a new connection starts the count again.
    let mut client = test.server.connect().await;
    handshake(&mut client, &test.host, "web-1", None).await;
    test.server.wait_for_online(&test.id(), true).await;
    let back = test.connected_at();
    test.evaluate_at(back + MINUTE, None).await;
    assert_eq!(test.open().await.len(), 1);

    test.evaluate_at(
        back + MINUTE * 2,
        Some(back + MINUTE + TimeDelta::seconds(30)),
    )
    .await;
    assert!(test.open().await.is_empty());
    assert_eq!(test.resolved().await.len(), 1);
}

#[tokio::test]
async fn hosts_without_an_agent_and_the_servers_own_never_alert_about_metrics() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let state = &test.server.state;
    let database = state
        .registry
        .add_agentless("orders-db", "test@example.com")
        .await
        .unwrap();
    state
        .presence
        .reached(&database.id, crate::presence::Reached::Check(1), true);
    assert!(state.presence.get(&database.id).unwrap().online);

    // web-1 keeps sending, and nothing at all is stored for the others.
    let now = test.connected_at() + TimeDelta::hours(1);
    test.evaluate_at(now, Some(now)).await;

    assert!(test.open().await.is_empty(), "{:?}", test.open().await);
}

#[tokio::test]
async fn a_store_that_can_not_be_read_does_not_look_like_silence() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    test.script.set_broken(true);

    test.evaluate_at(test.connected_at() + TimeDelta::hours(1), None)
        .await;

    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn nothing_about_missing_metrics_fires_just_after_a_start() {
    let test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: MINUTE,
        ..no_metrics_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let connected = test.connected_at();
    let mut restarted = evaluator(&test.server, connected);

    restarted
        .evaluate(connected + TimeDelta::seconds(119))
        .await
        .unwrap();
    assert!(test.open().await.is_empty(), "agents are still settling");

    restarted
        .evaluate(connected + TimeDelta::minutes(2))
        .await
        .unwrap();
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].breached_at, connected);
}

#[tokio::test]
async fn an_open_no_metrics_alert_outlasts_a_restart_and_ends_when_samples_come() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let connected = test.connected_at();
    test.evaluate_at(connected + TimeDelta::minutes(5), None)
        .await;
    assert_eq!(test.open().await.len(), 1);

    let restart = connected + TimeDelta::minutes(6);
    let mut restarted = evaluator(&test.server, restart);
    restarted
        .evaluate(restart + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert_eq!(test.open().await.len(), 1);

    // Still within the grace period, and a sample is plain enough.
    test.script
        .set_last_sample(&test.id(), Some(restart + TimeDelta::seconds(2)));
    restarted
        .evaluate(restart + TimeDelta::seconds(5))
        .await
        .unwrap();
    assert!(test.open().await.is_empty());
}

#[tokio::test]
async fn an_agent_that_sends_seldom_has_a_few_of_its_intervals_to_send_in() {
    let mut test = Harness::start().await;
    test.database()
        .create_alert_rule(&no_metrics_rule())
        .await
        .unwrap();
    let every_ten_minutes = RuleInput {
        name: "Every ten minutes".to_string(),
        priority: 10,
        applies_to: None,
        operating_systems: Vec::new(),
        enabled: true,
        settings: json!({ "interval_secs": 600 }),
    };
    test.database()
        .create_rule(&every_ten_minutes)
        .await
        .unwrap();
    test.server.state.config_changed();
    let sent = test.connected_at() + MINUTE;
    test.evaluate_at(sent + TimeDelta::seconds(5), Some(sent))
        .await;

    // Long after the sample stopped being current, the newest seen still counts.
    test.evaluate_at(sent + MINUTE * 29, None).await;
    assert!(
        test.open().await.is_empty(),
        "three intervals haven't passed"
    );

    test.evaluate_at(sent + MINUTE * 30, None).await;
    let open = test.open().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].breached_at, sent);
}

#[tokio::test]
async fn every_server_starts_with_a_rule_for_agents_sending_no_metrics() {
    let rule = built_in("Host sending no metrics").await;
    assert_eq!(rule.critical.as_deref(), Some("!reporting"));
    assert_eq!(rule.hold, TimeDelta::minutes(5));
    assert!(rule.enabled);
    assert!(rule.all_channels);
    assert_eq!(rule.applies_to, None);
    check_rule(&rule).unwrap();
}

/// Waits until a host has something stored of `metric`. The server's reading of a
/// host's clock isn't current while the host says nothing itself, so it's looked
/// for as stored.
async fn wait_for_stored(server: &TestServer, host_id: &str, metric: &str) {
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let stored = server.state.metrics.stored_metrics(host_id).await.unwrap();
        if stored.iter().any(|stored| stored.name == metric) {
            return;
        }
        assert!(Instant::now() < deadline, "{metric} was never stored");
        sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn an_agent_whose_samples_are_all_refused_alerts_until_they_are_stored_again() {
    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let rule = built_in("Host sending no metrics").await;
    server
        .state
        .database
        .create_alert_rule(&rule)
        .await
        .unwrap();
    let connected = server.state.presence.get(&host.id()).unwrap().since;
    let mut evaluator = evaluator(&server, connected - MINUTE * 10);

    // Samples in a shape this server doesn't read, as from an agent on the other
    // side of a change to them, are refused and never stored.
    let refused = json!({
        "type": "sample",
        "taken_at": connected + MINUTE,
        "metrics": { "cpu": { "usage_percent": 5.0 } },
    });
    client
        .send(Message::text(refused.to_string()))
        .await
        .unwrap();
    // The server still reads the host's clock, and saves that under the host, but
    // that's not the agent sending anything.
    let reading = crate::clock::Reading {
        offset: Some(TimeDelta::zero()),
        round_trip: std::time::Duration::from_millis(3),
    };
    let checked = connected + MINUTE * 4;
    let entries = reading.entries(checked);
    let sample = crate::clock::sample(&host.id(), "web-1", entries, checked);
    server
        .state
        .writer
        .send(crate::store::WriterCommand::Save(sample))
        .await
        .unwrap();
    wait_for_stored(&server, &host.id(), "clock.difference").await;

    evaluator
        .evaluate(connected + TimeDelta::seconds(299))
        .await
        .unwrap();
    assert!(
        server
            .state
            .database
            .open_alerts()
            .await
            .unwrap()
            .is_empty()
    );
    evaluator
        .evaluate(connected + TimeDelta::minutes(5))
        .await
        .unwrap();
    let open = server.state.database.open_alerts().await.unwrap();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].summary, "web-1 is connected but sending no metrics");
    assert_eq!(open[0].breached_at, connected);

    // What the agent sends being stored again ends it. It's stored here, as the
    // server refuses what an agent says it read further ahead than a minute, and
    // this is minutes ahead of the clock the server goes by.
    let taken = connected + MINUTE * 6;
    let read = vec![entry("cpu.usage", &[], taken, number("5.0"))];
    let sample = crate::clock::sample(&host.id(), "web-1", read, taken);
    server
        .state
        .writer
        .send(crate::store::WriterCommand::Save(sample))
        .await
        .unwrap();
    wait_for_stored(&server, &host.id(), "cpu.usage").await;
    evaluator
        .evaluate(taken + TimeDelta::seconds(15))
        .await
        .unwrap();
    assert!(
        server
            .state
            .database
            .open_alerts()
            .await
            .unwrap()
            .is_empty()
    );
    let resolved = server.state.database.resolved_alerts(10).await.unwrap();
    assert_eq!(
        resolved[0].resolved_summary.as_deref(),
        Some("web-1 is sending metrics again")
    );
}

// ---- delivery

/// A webhook that records what it's sent and answers with the next status.
#[derive(Clone, Default)]
struct Hook {
    received: Arc<Mutex<Vec<Value>>>,
    statuses: Arc<Mutex<Vec<StatusCode>>>,
}

impl Hook {
    async fn start(&self) -> String {
        let hook = self.clone();
        let router = Router::new()
            .route(
                "/secret-token",
                post(move |body: String| async move {
                    hook.received
                        .lock()
                        .unwrap()
                        .push(serde_json::from_str(&body).unwrap());
                    let mut statuses = hook.statuses.lock().unwrap();
                    if statuses.is_empty() {
                        StatusCode::OK
                    } else {
                        statuses.remove(0)
                    }
                }),
            )
            .route(
                "/moved",
                post(|| async {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [("location", "/secret-token")],
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}")
    }

    fn events(&self) -> Vec<String> {
        let received = self.received.lock().unwrap();
        received
            .iter()
            .map(|body| body["event"].as_str().unwrap().to_string())
            .collect()
    }
}

/// A time long enough from now that every notification queued is due by then.
fn everything_due() -> Timestamp {
    crate::times::now() + TimeDelta::days(365)
}

fn webhook_channel(url: &str) -> ChannelInput {
    ChannelInput {
        name: "Ops".to_string(),
        kind: ChannelKind::Webhook,
        target: url.to_string(),
        credential: None,
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    }
}

/// A firing alert with a channel, ready to deliver.
async fn firing_with_channel(test: &mut Harness, url: &str) -> Notifier {
    let database = test.database().clone();
    let channel = database
        .create_channel(&webhook_channel(url))
        .await
        .unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    database.create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    Notifier::new(database, Senders::default())
}

async fn due(test: &Harness, at: Timestamp) -> Vec<Delivery> {
    test.database().due_deliveries(at, 16).await.unwrap()
}

#[tokio::test]
async fn a_webhook_hears_about_an_alert_starting_and_ending_once_each() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();
    notifier
        .deliver_due(test.now + TimeDelta::milliseconds(1))
        .await
        .unwrap();
    assert_eq!(hook.events(), ["firing"]);

    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();
    assert_eq!(hook.events(), ["firing", "resolved"]);

    let received = hook.received.lock().unwrap();
    assert_eq!(received[0]["version"], 1);
    assert_eq!(received[0]["alert"]["hostname"], "web-1");
    assert_eq!(received[0]["alert"]["severity"], "critical");
    assert_eq!(received[0]["text"], "High CPU on web-1: CPU usage is 95%");
    assert_eq!(
        received[1]["text"],
        "Resolved: High CPU on web-1: CPU usage is now 10%"
    );
    assert_eq!(
        received[1]["alert"]["resolve_reason"],
        "The problem cleared"
    );
    assert_eq!(
        received[1]["alert"]["resolved_summary"],
        "High CPU on web-1: CPU usage is now 10%"
    );
    assert_eq!(
        received[1]["alert"]["summary"],
        "High CPU on web-1: CPU usage is 95%"
    );
    assert_ne!(received[0]["id"], received[1]["id"]);
}

#[tokio::test]
async fn a_discord_channel_gets_discords_message_format() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    let channel = ChannelInput {
        name: "Discord".to_string(),
        kind: ChannelKind::Discord,
        target: url,
        credential: None,
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    Notifier::new(test.database().clone(), Senders::default())
        .deliver_due(test.now)
        .await
        .unwrap();

    let received = hook.received.lock().unwrap();
    assert_eq!(
        received[0],
        json!({
            "content": "🔴 **CRITICAL** High CPU on web-1: CPU usage is 95%",
            "allowed_mentions": { "parse": [] },
        })
    );
}

#[tokio::test]
async fn a_channels_address_is_labelled_for_its_kind() {
    let server = start().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/alerts/channels/new").await;
    for label in [
        r#"<span class="for-pagerduty">Integration key</span>"#,
        r#"<span class="for-slack">Slack channel</span>"#,
        r#"<span class="for-telegram">Chat ID</span>"#,
        r#"<span class="for-any-webhook">URL</span>"#,
    ] {
        assert!(page.body.contains(label), "{label} in {}", page.body);
    }
    assert!(!page.body.contains("Sends to"), "{}", page.body);
}

#[tokio::test]
async fn a_discord_channel_can_be_made_from_the_form_and_keeps_its_url_hidden() {
    let server = start().await;
    let mut browser = Browser::default();
    let url = "https://discord.com/api/webhooks/123/secret-token";
    let fields = [
        ("name", "Team"),
        ("kind", "discord"),
        ("target", url),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];

    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let page = browser.get(&server, "/alerts/channels").await;
    assert!(page.body.contains("Discord"), "{}", page.body);
    assert!(page.body.contains("https://discord.com/…"));
    assert!(!page.body.contains("secret-token"));

    let id = server.state.database.list_channels().await.unwrap()[0].id;
    let page = browser
        .get(&server, &format!("/alerts/channels/{id}/edit"))
        .await;
    assert!(!page.body.contains("secret-token"), "{}", page.body);
    assert!(
        page.body.contains(r#"value="discord" selected"#),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn a_teams_channel_gets_an_adaptive_card() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let channel = ChannelInput {
        name: "Teams".to_string(),
        kind: ChannelKind::Teams,
        ..webhook_channel(&format!("{}/secret-token", hook.start().await))
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    Notifier::new(test.database().clone(), Senders::default())
        .deliver_due(test.now)
        .await
        .unwrap();

    let received = hook.received.lock().unwrap();
    let card = &received[0]["attachments"][0]["content"];
    assert_eq!(card["type"], "AdaptiveCard", "{}", received[0]);
    assert_eq!(
        card["body"][1]["text"],
        "High CPU on web-1: CPU usage is 95%"
    );
}

#[tokio::test]
async fn a_teams_channel_can_be_made_from_the_form_and_keeps_its_url_hidden() {
    let server = start().await;
    let mut browser = Browser::default();
    let url = "https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=secret-token";
    let fields = [
        ("name", "Ops in Teams"),
        ("kind", "teams"),
        ("target", url),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let page = browser.get(&server, "/alerts/channels").await;
    assert!(page.body.contains("Microsoft Teams"), "{}", page.body);
    assert!(!page.body.contains("secret-token"));
    let id = server.state.database.list_channels().await.unwrap()[0].id;
    let page = browser
        .get(&server, &format!("/alerts/channels/{id}/edit"))
        .await;
    assert!(
        page.body.contains(r#"value="teams" selected"#),
        "{}",
        page.body
    );
    assert!(!page.body.contains("secret-token"));

    let fields = [
        ("name", "Old connector"),
        ("kind", "teams"),
        ("target", "https://example.webhook.office.com/webhookb2/abc"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("Teams workflow"), "{}", page.body);
}

#[tokio::test]
async fn a_wrong_url_for_discord_is_refused_on_the_form() {
    let server = start().await;
    let fields = [
        ("name", "Team"),
        ("kind", "discord"),
        ("target", "https://hooks.slack.com/services/x"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = Browser::default()
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("Discord webhook URL"), "{}", page.body);
}

/// A stand-in for Slack's API. It keeps what it's sent, and answers each call with
/// the next error if there is one. `user` is who it says pressed a button, and
/// `connect_error` is what it says about an app-level token.
#[derive(Clone, Default)]
struct FakeSlack {
    calls: Arc<Mutex<Vec<(String, String, Value)>>>,
    errors: Arc<Mutex<Vec<&'static str>>>,
    user: Arc<Mutex<Value>>,
    connect_error: Arc<Mutex<Option<&'static str>>>,
    /// Where it's listening, once started.
    address: Arc<Mutex<String>>,
}

impl FakeSlack {
    async fn start(&self) -> String {
        let answer = |method: &'static str, slack: FakeSlack| {
            move |headers: axum::http::HeaderMap, body: String| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let body: Value =
                    serde_json::from_str(&body).unwrap_or_else(|_| Value::String(body.clone()));
                slack
                    .calls
                    .lock()
                    .unwrap()
                    .push((method.to_string(), auth, body));
                let refused = *slack.connect_error.lock().unwrap();
                if let (Some(code), "connect") = (refused, method) {
                    return axum::Json(json!({ "ok": false, "error": code }));
                }
                let mut errors = slack.errors.lock().unwrap();
                if errors.is_empty() {
                    let address = slack.address.lock().unwrap().clone();
                    axum::Json(json!({
                        "ok": true,
                        "channel": "C123",
                        "ts": "1700000000.000100",
                        "message": { "ts": "1700000000.000100", "text": "sent" },
                        "url": "wss://slack.invalid/link",
                        "user": slack.user.lock().unwrap().clone(),
                        "upload_url": format!("{address}/upload"),
                        "file_id": "F123",
                        "files": [],
                    }))
                } else {
                    axum::Json(json!({ "ok": false, "error": errors.remove(0) }))
                }
            }
        };
        let router = Router::new()
            .route("/api/chat.postMessage", post(answer("post", self.clone())))
            .route("/api/chat.update", post(answer("update", self.clone())))
            .route("/api/users.info", any(answer("users.info", self.clone())))
            .route(
                "/api/apps.connections.open",
                post(answer("connect", self.clone())),
            )
            .route("/respond", post(answer("respond", self.clone())))
            .route(
                "/api/files.getUploadURLExternal",
                any(answer("upload_url", self.clone())),
            )
            .route(
                "/api/files.completeUploadExternal",
                post(answer("complete", self.clone())),
            )
            .route("/upload", post(upload(self.clone())));
        // The file itself, which is kept as its size.
        fn upload(
            slack: FakeSlack,
        ) -> impl Fn(axum::body::Bytes) -> std::future::Ready<&'static str> + Clone {
            move |body: axum::body::Bytes| {
                slack.calls.lock().unwrap().push((
                    "upload".to_string(),
                    String::new(),
                    json!(body.len()),
                ));
                std::future::ready("OK")
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        *self.address.lock().unwrap() = format!("http://{address}");
        format!("http://{address}/api")
    }

    /// A client for the server's side of a Slack app, pointed here.
    fn client(&self) -> SlackClient<SlackClientHyperConnector<HttpConnector>> {
        let url = format!("{}/api", self.address.lock().unwrap());
        let connector = SlackClientHyperConnector::with_connector(HttpConnector::new())
            .with_slack_api_url(&url);
        SlackClient::new(connector)
    }

    /// The last thing a button press was answered with.
    fn answer(&self) -> Value {
        let calls = self.calls();
        let (_, _, body) = calls.iter().rev().find(|call| call.0 == "respond").unwrap();
        body.clone()
    }

    fn calls(&self) -> Vec<(String, String, Value)> {
        self.calls.lock().unwrap().clone()
    }

    fn methods(&self) -> Vec<String> {
        self.calls().into_iter().map(|call| call.0).collect()
    }
}

/// Stands in for an on-call service, and answers with these statuses in turn, then 202.
#[derive(Clone, Default)]
struct FakeOnCall {
    events: Arc<Mutex<Vec<Value>>>,
    statuses: Arc<Mutex<Vec<u16>>>,
}

impl FakeOnCall {
    async fn start(&self) -> String {
        let fake = self.clone();
        let router = Router::new().fallback(post(move |axum::Json(event): axum::Json<Value>| {
            let fake = fake.clone();
            async move {
                fake.events.lock().unwrap().push(event);
                let mut statuses = fake.statuses.lock().unwrap();
                if statuses.is_empty() {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::from_u16(statuses.remove(0)).unwrap()
                }
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}/v2/enqueue")
    }

    fn events(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }
}

const PAGERDUTY_KEY: &str = "abcdefghijklmnopqrstuvwxyz012345";

async fn firing_on_pagerduty(test: &mut Harness, pagerduty: &FakeOnCall) -> Notifier {
    let url = pagerduty.start().await;
    let senders = Senders {
        web_url: Some("https://monitor.example.com".to_string()),
        pagerduty_url: Some(url),
        ..Senders::default()
    };
    firing_on(test, ChannelKind::PagerDuty, PAGERDUTY_KEY, senders).await
}

async fn firing_on(
    test: &mut Harness,
    kind: ChannelKind,
    target: &str,
    senders: Senders,
) -> Notifier {
    let channel = ChannelInput {
        name: "On call".to_string(),
        kind,
        target: target.to_string(),
        credential: None,
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    Notifier::new(test.database().clone(), senders)
}

fn with_web_url() -> Senders {
    Senders {
        web_url: Some("https://monitor.example.com".to_string()),
        ..Senders::default()
    }
}

#[tokio::test]
async fn an_alert_opens_and_closes_in_alertops() {
    let mut test = Harness::start().await;
    let alertops = FakeOnCall::default();
    let url = alertops.start().await;
    let notifier = firing_on(&mut test, ChannelKind::AlertOps, &url, with_web_url()).await;

    notifier.deliver_due(test.now).await.unwrap();
    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    let events = alertops.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["status"], "open");
    assert_eq!(events[0]["subject"], "High CPU");
    assert_eq!(events[0]["message"], "High CPU on web-1: CPU usage is 95%");
    assert_eq!(events[0]["severity"], "critical");
    assert_eq!(events[0]["hostname"], "web-1");
    assert!(is_alert_link(&events[0]["link"]), "{}", events[0]);
    assert_eq!(events[1]["status"], "closed");
    assert_eq!(events[1]["alert_id"], events[0]["alert_id"]);
}

#[tokio::test]
async fn an_alert_opens_and_closes_in_signl4() {
    let mut test = Harness::start().await;
    let signl4 = FakeOnCall::default();
    let url = signl4.start().await;
    let notifier = firing_on(&mut test, ChannelKind::Signl4, &url, with_web_url()).await;

    notifier.deliver_due(test.now).await.unwrap();
    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    let events = signl4.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["X-S4-Status"], "new");
    assert_eq!(events[0]["Title"], "High CPU");
    assert_eq!(events[0]["Message"], "High CPU on web-1: CPU usage is 95%");
    assert_eq!(events[0]["Severity"], "critical");
    assert!(is_alert_link(&events[0]["Link"]), "{}", events[0]);
    assert_eq!(events[1]["X-S4-Status"], "resolved");
    assert_eq!(events[1]["X-S4-ExternalID"], events[0]["X-S4-ExternalID"]);
}

#[tokio::test]
async fn a_failure_names_the_service_without_its_secret_url() {
    for (kind, name) in [
        (ChannelKind::AlertOps, "AlertOps"),
        (ChannelKind::Signl4, "SIGNL4"),
    ] {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        service.statuses.lock().unwrap().push(404);
        let url = format!("{}/secret-token", service.start().await);
        let notifier = firing_on(&mut test, kind, &url, Senders::default()).await;

        notifier.deliver_due(test.now).await.unwrap();

        let problems = test.database().delivery_problems(10).await.unwrap();
        assert_eq!(problems[0].error, format!("{name} returned status 404"));
    }
}

#[tokio::test]
async fn a_test_opens_an_incident_and_closes_it_again_on_every_service() {
    for (kind, status, id) in [
        (ChannelKind::AlertOps, "status", "alert_id"),
        (ChannelKind::Signl4, "X-S4-Status", "X-S4-ExternalID"),
    ] {
        let service = FakeOnCall::default();
        let channel = Channel {
            id: 1,
            channel: ChannelInput {
                name: "On call".to_string(),
                kind,
                target: service.start().await,
                credential: None,
                app_token: None,
                severities: crate::alerting::every_severity(),
                mail: None,
                request: None,
                region: None,
            },
        };

        crate::notifier::send(channel, Notice::test(), None, Senders::default())
            .await
            .unwrap();

        let events = service.events();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(["open", "new"].contains(&events[0][status].as_str().unwrap()));
        assert!(["closed", "resolved"].contains(&events[1][status].as_str().unwrap()));
        assert_eq!(events[0][id], events[1][id]);
    }
}

#[tokio::test]
async fn a_service_url_is_set_but_never_shown_again() {
    let server = start().await;
    for (kind, name, target, preview) in [
        (
            "alertops",
            "AlertOps",
            "https://notify.alertops.com/POSTAlert/secret-token/Custom",
            "https://notify.alertops.com/…",
        ),
        (
            "signl4",
            "SIGNL4",
            "https://connect.signl4.com/webhook/secret-token",
            "https://connect.signl4.com/…",
        ),
    ] {
        let body = json!({ "name": name, "kind": kind, "target": target });
        let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
        assert_eq!(status, 201, "{made}");
        assert!(!made.to_string().contains("secret-token"), "{made}");

        let id = made["id"].as_i64().unwrap();
        let (_, listed) = api(
            &server,
            "GET",
            "/api/v1/notification-channels",
            &Value::Null,
        )
        .await;
        assert!(!listed.to_string().contains("secret-token"), "{listed}");
        let saved = listed.as_array().unwrap().iter().find(|c| c["id"] == id);
        assert_eq!(saved.unwrap()["target_preview"], preview);

        let mut browser = Browser::default();
        let edit = browser
            .get(&server, &format!("/alerts/channels/{id}/edit"))
            .await;
        assert!(!edit.body.contains("secret-token"), "{}", edit.body);
        let list = browser.get(&server, "/alerts/channels").await;
        assert!(!list.body.contains("secret-token"), "{}", list.body);
        assert!(list.body.contains(name), "{}", list.body);
    }
}

#[tokio::test]
async fn the_channel_form_offers_what_alertops_needs_to_map_from() {
    let server = start().await;
    let mut browser = Browser::default();
    let form = browser.get(&server, "/alerts/channels/new").await;

    for choice in ["pagerduty", "alertops", "signl4"] {
        assert!(
            form.body.contains(&format!("value=\"{choice}\"")),
            "{choice}"
        );
    }
    let sample = crate::channels::alertops::sample();
    let docs = include_str!("../../../../docs/notifications.md");
    for line in sample.lines() {
        assert!(
            docs.contains(line),
            "the docs' sample is out of date: {line}"
        );
    }
    let sample: Value = serde_json::from_str(&sample).unwrap();
    for key in ["alert_id", "status", "subject", "message", "link"] {
        assert!(!sample[key].is_null(), "{key}");
        assert!(form.body.contains(key), "{key}");
    }
}

#[tokio::test]
async fn an_alert_opens_a_pagerduty_incident() {
    let mut test = Harness::start().await;
    let pagerduty = FakeOnCall::default();
    let notifier = firing_on_pagerduty(&mut test, &pagerduty).await;

    notifier.deliver_due(test.now).await.unwrap();

    let events = pagerduty.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["routing_key"], PAGERDUTY_KEY);
    assert_eq!(event["event_action"], "trigger");
    assert_eq!(
        event["payload"]["summary"],
        "High CPU on web-1: CPU usage is 95%"
    );
    assert_eq!(event["payload"]["source"], "web-1");
    assert_eq!(event["payload"]["severity"], "critical");
    assert!(is_alert_link(&event["client_url"]), "{event}");
    assert!(
        event["dedup_key"]
            .as_str()
            .unwrap()
            .starts_with("maxnines-alert-")
    );
}

#[tokio::test]
async fn resolving_closes_the_same_pagerduty_incident() {
    let mut test = Harness::start().await;
    let pagerduty = FakeOnCall::default();
    let notifier = firing_on_pagerduty(&mut test, &pagerduty).await;
    notifier.deliver_due(test.now).await.unwrap();

    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    let events = pagerduty.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1]["event_action"], "resolve");
    assert_eq!(events[1]["dedup_key"], events[0]["dedup_key"]);
    assert_eq!(events[1]["routing_key"], PAGERDUTY_KEY);
}

#[tokio::test]
async fn pagerduty_being_busy_is_tried_again_with_the_same_incident() {
    let mut test = Harness::start().await;
    let pagerduty = FakeOnCall::default();
    pagerduty.statuses.lock().unwrap().push(429);
    let notifier = firing_on_pagerduty(&mut test, &pagerduty).await;

    notifier.deliver_due(test.now).await.unwrap();
    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(problems[0].error, "PagerDuty returned status 429");

    notifier
        .deliver_due(test.now + TimeDelta::minutes(1))
        .await
        .unwrap();

    let events = pagerduty.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["dedup_key"], events[1]["dedup_key"]);
    // Once it's arrived it's no longer a problem, though its last error is kept.
    let problems = test.database().delivery_problems(10).await.unwrap();
    assert!(problems.is_empty(), "{problems:?}");
}

#[tokio::test]
async fn a_pagerduty_key_never_appears_in_a_saved_error() {
    let mut test = Harness::start().await;
    let pagerduty = FakeOnCall::default();
    pagerduty.statuses.lock().unwrap().push(400);
    let notifier = firing_on_pagerduty(&mut test, &pagerduty).await;

    notifier.deliver_due(test.now).await.unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert!(
        !problems[0].error.contains(PAGERDUTY_KEY),
        "{}",
        problems[0].error
    );
}

#[tokio::test]
async fn a_pagerduty_test_opens_an_incident_and_closes_it_again() {
    let pagerduty = FakeOnCall::default();
    let url = pagerduty.start().await;
    let channel = Channel {
        id: 1,
        channel: ChannelInput {
            name: "On call".to_string(),
            kind: ChannelKind::PagerDuty,
            target: PAGERDUTY_KEY.to_string(),
            credential: None,
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        },
    };
    let senders = Senders {
        pagerduty_url: Some(url),
        ..Senders::default()
    };

    crate::notifier::send(channel, Notice::test(), None, senders)
        .await
        .unwrap();

    let events = pagerduty.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event_action"], "trigger");
    assert_eq!(events[0]["payload"]["severity"], "info");
    assert_eq!(events[1]["event_action"], "resolve");
    assert_eq!(events[0]["dedup_key"], events[1]["dedup_key"]);
}

#[tokio::test]
async fn a_pagerduty_key_is_set_but_never_shown_again() {
    let server = start().await;
    let body = json!({
        "name": "On call", "kind": "pagerduty", "target": PAGERDUTY_KEY,
    });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");

    let (_, listed) = api(
        &server,
        "GET",
        "/api/v1/notification-channels",
        &Value::Null,
    )
    .await;
    assert!(!listed.to_string().contains(PAGERDUTY_KEY), "{listed}");
    assert_eq!(listed[0]["target_preview"], "Key ending 2345");

    let id = made["id"].as_i64().unwrap();
    let mut browser = Browser::default();
    let edit = browser
        .get(&server, &format!("/alerts/channels/{id}/edit"))
        .await;
    assert!(!edit.body.contains(PAGERDUTY_KEY), "{}", edit.body);
    let list = browser.get(&server, "/alerts/channels").await;
    assert!(!list.body.contains(PAGERDUTY_KEY), "{}", list.body);
    assert!(list.body.contains("PagerDuty"), "{}", list.body);
}

#[tokio::test]
async fn a_change_through_the_api_keeps_a_channels_secrets_as_the_page_does() {
    let server = start().await;
    let body = json!({
        "name": "Hooks", "kind": "custom_webhook", "target": "https://hooks.example.com/T0K3N",
        "credential": "Authorization: Bearer s3cret",
        "request": { "content_type": "application/json", "body": "{}" },
    });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");
    let id = made["id"].as_i64().unwrap();
    let path = format!("/api/v1/notification-channels/{id}");
    let saved = || async {
        server
            .state
            .database
            .get_channel(id)
            .await
            .unwrap()
            .unwrap()
    };

    // Renamed with what a read gives back, which has neither.
    let renamed = json!({
        "name": "Hooks for ops", "kind": "custom_webhook",
        "request": { "content_type": "application/json", "body": "{}" },
    });
    assert_eq!(api(&server, "PUT", &path, &renamed).await.0, 204);
    let channel = saved().await.channel;
    assert_eq!(channel.name, "Hooks for ops");
    assert_eq!(channel.target, "https://hooks.example.com/T0K3N");
    assert_eq!(
        channel.credential.as_deref(),
        Some("Authorization: Bearer s3cret")
    );

    // Never for another server.
    let mut moved = renamed.clone();
    moved["target"] = json!("https://hooks.evil.example/x");
    assert_eq!(api(&server, "PUT", &path, &moved).await.0, 204);
    assert_eq!(saved().await.channel.credential, None);

    // An empty one removes it.
    let mut with = renamed.clone();
    with["credential"] = json!("X-Key: 1");
    assert_eq!(api(&server, "PUT", &path, &with).await.0, 204);
    with["credential"] = json!("");
    assert_eq!(api(&server, "PUT", &path, &with).await.0, 204);
    assert_eq!(saved().await.channel.credential, None);
}

#[tokio::test]
async fn a_pagerduty_key_has_to_look_like_one() {
    let server = start().await;
    for target in ["too-short", "has spaces in it and is 32 long..", ""] {
        let body = json!({ "name": "x", "kind": "pagerduty", "target": target });
        let (status, answer) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
        assert_eq!(status, 422, "{target}: {answer}");
        assert!(!answer.to_string().contains("too-short"), "{answer}");
    }
}

/// A channel of `kind` on a stand-in for its service, with an alert firing on it.
async fn firing_on_service(
    test: &mut Harness,
    kind: ChannelKind,
    service: &FakeOnCall,
) -> Notifier {
    let url = service.start().await;
    match kind {
        ChannelKind::PagerDuty => {
            let senders = Senders {
                pagerduty_url: Some(url),
                ..Senders::default()
            };
            firing_on(test, kind, PAGERDUTY_KEY, senders).await
        }
        _ => firing_on(test, kind, &url, Senders::default()).await,
    }
}

/// What each service that can acknowledge calls it: the field saying what to do,
/// what it says to acknowledge, and the field naming the incident.
const ACKNOWLEDGING: [(ChannelKind, &str, &str, &str); 2] = [
    (
        ChannelKind::PagerDuty,
        "event_action",
        "acknowledge",
        "dedup_key",
    ),
    (
        ChannelKind::Signl4,
        "X-S4-Status",
        "acknowledged",
        "X-S4-ExternalID",
    ),
];

fn every_alert_for_an_hour() -> crate::silences::SilenceInput {
    crate::silences::SilenceInput {
        rule_id: None,
        filter: None,
        series: None,
        all_alerts: true,
        reason: "Upgrading".to_string(),
        duration: TimeDelta::hours(1),
    }
}

#[tokio::test]
async fn acknowledging_an_alert_acknowledges_its_incident() {
    for (kind, action, acknowledge, id) in ACKNOWLEDGING {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        let notifier = firing_on_service(&mut test, kind, &service).await;
        notifier.deliver_due(test.now).await.unwrap();
        let alert = test.open().await[0].id;

        let acknowledged = test
            .database()
            .acknowledge_alert(alert, "sam", test.now + MINUTE)
            .await;
        assert!(acknowledged.unwrap());
        notifier.deliver_due(test.now + MINUTE).await.unwrap();
        notifier.deliver_due(test.now + MINUTE * 2).await.unwrap();

        let events = service.events();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1][action], acknowledge, "{events:?}");
        assert_eq!(events[1][id], events[0][id], "{events:?}");
        assert!(
            test.database()
                .delivery_problems(10)
                .await
                .unwrap()
                .is_empty()
        );

        // It stays open until the alert resolves.
        test.cpu(MINUTE * 3, 10.0).await;
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        let events = service.events();
        assert_eq!(events.len(), 3, "{events:?}");
        assert!(["resolve", "resolved"].contains(&events[2][action].as_str().unwrap()));
    }
}

#[tokio::test]
async fn acknowledging_an_alert_tells_alertops_nothing_as_it_cannot_be_told() {
    let mut test = Harness::start().await;
    let alertops = FakeOnCall::default();
    let notifier = firing_on_service(&mut test, ChannelKind::AlertOps, &alertops).await;
    notifier.deliver_due(test.now).await.unwrap();
    let alert = test.open().await[0].id;

    let acknowledged = test
        .database()
        .acknowledge_alert(alert, "sam", test.now + MINUTE)
        .await;
    assert!(acknowledged.unwrap());
    let silence = every_alert_for_an_hour();
    test.database()
        .create_silence(&silence, "sam", test.now + MINUTE)
        .await
        .unwrap();
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    assert_eq!(alertops.events().len(), 1, "{:?}", alertops.events());
}

#[tokio::test]
async fn silencing_a_firing_alert_acknowledges_its_incident_once() {
    for (kind, action, acknowledge, id) in ACKNOWLEDGING {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        let notifier = firing_on_service(&mut test, kind, &service).await;
        notifier.deliver_due(test.now).await.unwrap();

        let silence = every_alert_for_an_hour();
        test.database()
            .create_silence(&silence, "sam", test.now + MINUTE)
            .await
            .unwrap();
        for pass in 1..4 {
            notifier
                .deliver_due(test.now + MINUTE * pass)
                .await
                .unwrap();
        }

        let events = service.events();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1][action], acknowledge, "{events:?}");
        assert_eq!(events[1][id], events[0][id], "{events:?}");
        // Silencing isn't acknowledging, in MaxNines.
        assert_eq!(test.open().await[0].acknowledged_at, None);

        // The silence ending, with nothing held back, sends nothing more.
        notifier
            .deliver_due(test.now + TimeDelta::hours(2))
            .await
            .unwrap();
        assert_eq!(service.events().len(), 2, "{:?}", service.events());
    }
}

#[tokio::test]
async fn an_alert_starting_under_a_silence_still_sends_nothing_to_an_on_call_service() {
    let mut test = Harness::start().await;
    let silence = every_alert_for_an_hour();
    test.database()
        .create_silence(&silence, "sam", test.now)
        .await
        .unwrap();
    let pagerduty = FakeOnCall::default();
    let notifier = firing_on_service(&mut test, ChannelKind::PagerDuty, &pagerduty).await;

    for pass in 0..3 {
        notifier
            .deliver_due(test.now + MINUTE * pass)
            .await
            .unwrap();
    }
    assert!(pagerduty.events().is_empty(), "{:?}", pagerduty.events());

    // Once it ends, the incident opens, and has had no acknowledgement.
    notifier
        .deliver_due(test.now + TimeDelta::hours(2))
        .await
        .unwrap();
    notifier
        .deliver_due(test.now + TimeDelta::hours(2) + MINUTE)
        .await
        .unwrap();
    let events = pagerduty.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event_action"], "trigger");
}

/// Acknowledged while a silence holds back its start, an alert's incident is opened
/// when the silence ends, and acknowledged after, never before.
#[tokio::test]
async fn an_acknowledgement_waits_for_the_incident_a_silence_is_holding_back() {
    let mut test = Harness::start().await;
    let silence = every_alert_for_an_hour();
    let silence = test
        .database()
        .create_silence(&silence, "sam", test.now)
        .await
        .unwrap();
    let pagerduty = FakeOnCall::default();
    let notifier = firing_on_service(&mut test, ChannelKind::PagerDuty, &pagerduty).await;
    notifier.deliver_due(test.now).await.unwrap();
    let alert = test.open().await[0].id;
    let acknowledged = test
        .database()
        .acknowledge_alert(alert, "sam", test.now + MINUTE)
        .await;
    assert!(acknowledged.unwrap());
    notifier.deliver_due(test.now + MINUTE).await.unwrap();
    assert!(pagerduty.events().is_empty(), "{:?}", pagerduty.events());

    let ended = test
        .database()
        .end_silence(silence, test.now + MINUTE * 2)
        .await;
    assert!(ended.unwrap());
    for pass in 2..5 {
        notifier
            .deliver_due(test.now + MINUTE * pass)
            .await
            .unwrap();
    }

    let events = pagerduty.events();
    let actions: Vec<&str> = events
        .iter()
        .map(|event| event["event_action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["trigger", "acknowledge"]);
    assert_eq!(events[0]["dedup_key"], events[1]["dedup_key"]);
}

/// An on-call channel of `kind` taking `severities`, on a stand-in for its service,
/// for a disk rule that's a warning above 80% and critical above 90%.
async fn disk_alerts_on(
    test: &mut Harness,
    kind: ChannelKind,
    severities: &[Severity],
    service: &FakeOnCall,
) -> Notifier {
    let url = service.start().await;
    let (target, senders) = match kind {
        ChannelKind::PagerDuty => {
            let senders = Senders {
                pagerduty_url: Some(url),
                ..Senders::default()
            };
            (PAGERDUTY_KEY.to_string(), senders)
        }
        _ => (url, Senders::default()),
    };
    let channel = ChannelInput {
        name: "On call".to_string(),
        kind,
        target,
        credential: None,
        app_token: None,
        severities: severities.iter().copied().collect(),
        mail: None,
        request: None,
        region: None,
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        warning: Some("disk.usage > 80".to_string()),
        critical: Some("disk.usage > 90".to_string()),
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    Notifier::new(test.database().clone(), senders)
}

/// The disk at `percent` at `minute`, with what that sends delivered.
async fn disk_sent(test: &mut Harness, notifier: &Notifier, minute: i32, percent: f64) {
    disk_at(test, minute, percent).await;
    notifier
        .deliver_due(test.now + MINUTE * minute)
        .await
        .unwrap();
}

/// What a service was told, as what to do and the incident's ID, in its own words:
/// the field saying what to do, and the one naming the incident.
fn told(service: &FakeOnCall, action: &str, id: &str) -> Vec<(String, String)> {
    service
        .events()
        .iter()
        .map(|event| {
            let said = |field: &str| event[field].as_str().unwrap_or_default().to_string();
            (said(action), said(id))
        })
        .collect()
}

fn pairs(said: &[(&str, &str)]) -> Vec<(String, String)> {
    said.iter()
        .map(|(action, id)| (action.to_string(), id.to_string()))
        .collect()
}

/// What PagerDuty and SIGNL4 call opening, closing and acknowledging an incident, and
/// the fields saying which to do and naming it.
const ON_CALL_WORDS: [(ChannelKind, &str, &str, [&str; 3]); 2] = [
    (
        ChannelKind::PagerDuty,
        "event_action",
        "dedup_key",
        ["trigger", "resolve", "acknowledge"],
    ),
    (
        ChannelKind::Signl4,
        "X-S4-Status",
        "X-S4-ExternalID",
        ["new", "resolved", "acknowledged"],
    ),
];

#[tokio::test]
async fn a_warning_that_becomes_critical_opens_a_new_incident_and_closes_the_warnings() {
    for (kind, action, id, [open, close, acknowledge]) in ON_CALL_WORDS {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        let both = [Severity::Warning, Severity::Critical];
        let notifier = disk_alerts_on(&mut test, kind, &both, &service).await;

        disk_sent(&mut test, &notifier, 0, 85.0).await;
        let alert = test.open().await[0].id;
        let warning = format!("maxnines-alert-{alert}-warning");
        let critical = format!("maxnines-alert-{alert}-critical");
        // Acknowledging the warning doesn't keep its getting worse from paging.
        let acknowledged = test.database().acknowledge_alert(alert, "sam", test.now);
        assert!(acknowledged.await.unwrap());
        notifier.deliver_due(test.now).await.unwrap();
        disk_sent(&mut test, &notifier, 1, 95.0).await;
        let acknowledged = test
            .database()
            .acknowledge_alert(alert, "sam", test.now + MINUTE);
        assert!(acknowledged.await.unwrap());
        notifier.deliver_due(test.now + MINUTE).await.unwrap();
        disk_sent(&mut test, &notifier, 2, 85.0).await;
        disk_sent(&mut test, &notifier, 3, 95.0).await;
        disk_sent(&mut test, &notifier, 4, 50.0).await;

        assert_eq!(
            told(&service, action, id),
            pairs(&[
                (open, &warning),
                (acknowledge, &warning),
                (open, &critical),
                (close, &warning),
                (acknowledge, &critical),
                (open, &critical),
                (open, &critical),
                (close, &critical),
            ]),
            "{kind:?}"
        );
        let severity = if kind == ChannelKind::PagerDuty {
            "/payload/severity"
        } else {
            "/Severity"
        };
        let severities: Vec<Value> = service
            .events()
            .iter()
            .filter(|event| event[action] == open)
            .map(|event| event.pointer(severity).unwrap().clone())
            .collect();
        assert_eq!(severities, ["warning", "critical", "warning", "critical"]);
        assert!(
            test.database()
                .delivery_problems(10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn a_critical_alert_that_eases_updates_its_incident_without_opening_another() {
    for (kind, action, id, [open, close, _]) in ON_CALL_WORDS {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        let both = [Severity::Warning, Severity::Critical];
        let notifier = disk_alerts_on(&mut test, kind, &both, &service).await;

        disk_sent(&mut test, &notifier, 0, 95.0).await;
        let critical = format!("maxnines-alert-{}-critical", test.open().await[0].id);
        disk_sent(&mut test, &notifier, 1, 85.0).await;
        disk_sent(&mut test, &notifier, 2, 50.0).await;

        assert_eq!(
            told(&service, action, id),
            pairs(&[(open, &critical), (open, &critical), (close, &critical)]),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn a_critical_only_channel_opens_an_incident_once_a_warning_is_critical() {
    let mut test = Harness::start().await;
    let pagerduty = FakeOnCall::default();
    let kind = ChannelKind::PagerDuty;
    let notifier = disk_alerts_on(&mut test, kind, &[Severity::Critical], &pagerduty).await;

    disk_sent(&mut test, &notifier, 0, 85.0).await;
    assert!(pagerduty.events().is_empty(), "{:?}", pagerduty.events());
    disk_sent(&mut test, &notifier, 1, 95.0).await;
    let critical = format!("maxnines-alert-{}-critical", test.open().await[0].id);
    disk_sent(&mut test, &notifier, 2, 85.0).await;
    disk_sent(&mut test, &notifier, 3, 50.0).await;

    assert_eq!(
        told(&pagerduty, "event_action", "dedup_key"),
        pairs(&[
            ("trigger", &critical),
            ("trigger", &critical),
            ("resolve", &critical),
        ])
    );
    assert_eq!(pagerduty.events()[0]["payload"]["severity"], "critical");
    assert_eq!(pagerduty.events()[1]["payload"]["severity"], "warning");
}

#[tokio::test]
async fn a_warning_that_becomes_critical_is_a_new_alert_in_alertops() {
    let mut test = Harness::start().await;
    let alertops = FakeOnCall::default();
    let both = [Severity::Warning, Severity::Critical];
    let notifier = disk_alerts_on(&mut test, ChannelKind::AlertOps, &both, &alertops).await;

    disk_sent(&mut test, &notifier, 0, 85.0).await;
    let alert = test.open().await[0].id;
    disk_sent(&mut test, &notifier, 1, 95.0).await;
    disk_sent(&mut test, &notifier, 2, 50.0).await;

    let (warning, critical) = (
        format!("maxnines-alert-{alert}-warning"),
        format!("maxnines-alert-{alert}-critical"),
    );
    assert_eq!(
        told(&alertops, "status", "alert_id"),
        pairs(&[
            ("open", &warning),
            ("open", &critical),
            ("closed", &warning),
            ("closed", &critical),
        ])
    );
}

#[tokio::test]
async fn a_silence_acknowledges_each_incident_an_alert_opens_once() {
    for (kind, action, id, [open, close, acknowledge]) in ON_CALL_WORDS {
        let mut test = Harness::start().await;
        let service = FakeOnCall::default();
        let both = [Severity::Warning, Severity::Critical];
        let notifier = disk_alerts_on(&mut test, kind, &both, &service).await;
        disk_sent(&mut test, &notifier, 0, 85.0).await;
        let alert = test.open().await[0].id;
        let warning = format!("maxnines-alert-{alert}-warning");
        let critical = format!("maxnines-alert-{alert}-critical");

        let silence = every_alert_for_an_hour();
        let silence = test.database().create_silence(&silence, "sam", test.now);
        let silence = silence.await.unwrap();
        for pass in 0..3 {
            notifier
                .deliver_due(test.now + MINUTE * pass)
                .await
                .unwrap();
        }
        let ended = test.database().end_silence(silence, test.now + MINUTE * 3);
        assert!(ended.await.unwrap());
        disk_sent(&mut test, &notifier, 4, 95.0).await;

        let silence = every_alert_for_an_hour();
        let silenced = test
            .database()
            .create_silence(&silence, "sam", test.now + MINUTE * 5);
        silenced.await.unwrap();
        for pass in 5..8 {
            notifier
                .deliver_due(test.now + MINUTE * pass)
                .await
                .unwrap();
        }

        assert_eq!(
            told(&service, action, id),
            pairs(&[
                (open, &warning),
                (acknowledge, &warning),
                (open, &critical),
                (close, &warning),
                (acknowledge, &critical),
            ]),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn an_eu_pagerduty_channel_sends_to_the_eu_address() {
    let (us, eu) = (FakeOnCall::default(), FakeOnCall::default());
    let senders = Senders {
        pagerduty_url: Some(us.start().await),
        pagerduty_eu_url: Some(eu.start().await),
        ..Senders::default()
    };
    let channel = Channel {
        id: 1,
        channel: ChannelInput {
            name: "On call".to_string(),
            kind: ChannelKind::PagerDuty,
            target: PAGERDUTY_KEY.to_string(),
            credential: None,
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: Some(crate::alerting::PagerDutyRegion::Eu),
        },
    };

    crate::notifier::send(channel, Notice::test(), None, senders)
        .await
        .unwrap();

    assert!(us.events().is_empty(), "{:?}", us.events());
    let events = eu.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["routing_key"], PAGERDUTY_KEY);
}

#[tokio::test]
async fn a_pagerduty_channel_keeps_its_region() {
    let server = start().await;
    let mut ids = Vec::new();
    for (name, region, expected) in [("US", None, "us"), ("EU", Some("eu"), "eu")] {
        let mut body = json!({ "name": name, "kind": "pagerduty", "target": PAGERDUTY_KEY });
        if let Some(region) = region {
            body["region"] = json!(region);
        }
        let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
        assert_eq!(status, 201, "{made}");
        let id = made["id"].as_i64().unwrap();
        let path = format!("/api/v1/notification-channels/{id}");
        let (_, shown) = api(&server, "GET", &path, &Value::Null).await;
        assert_eq!(shown["region"], expected, "{shown}");
        ids.push(id);
    }

    let mut browser = Browser::default();
    let edit = browser
        .get(&server, &format!("/alerts/channels/{}/edit", ids[1]))
        .await;
    assert!(
        edit.body.contains(r#"<option value="eu" selected>"#),
        "{}",
        edit.body
    );

    let body = json!({
        "name": "Ops", "kind": "webhook", "target": "https://hooks.example.com/x",
        "region": "eu",
    });
    let (status, answer) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 422, "{answer}");
}

/// A token pasted with a line break after it is kept without it, as the pages keep
/// what's typed, and one with a space inside, which no token has, is refused.
#[tokio::test]
async fn a_slack_token_is_kept_without_spaces_around_it_and_refused_with_one_inside() {
    let server = start().await;
    let body = json!({
        "name": "Chat", "kind": "slack", "target": "#alerts",
        "credential": "xoxb-1\n", "app_token": " xapp-1",
    });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");
    let channel = server
        .state
        .database
        .get_channel(made["id"].as_i64().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(channel.channel.credential.as_deref(), Some("xoxb-1"));
    assert_eq!(channel.channel.app_token.as_deref(), Some("xapp-1"));

    for (credential, app_token) in [("xoxb-1 2", None), ("xoxb-1", Some("xapp 1"))] {
        let body = json!({
            "name": "Other", "kind": "slack", "target": "#alerts",
            "credential": credential, "app_token": app_token,
        });
        let (status, answer) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
        assert_eq!(status, 422, "{answer}");
        assert!(answer.to_string().contains("no spaces"), "{answer}");
    }

    // One that's only spaces is refused, rather than read as removing the saved one.
    let id = made["id"].as_i64().unwrap();
    for (credential, app_token) in [(" ", None), (" \n", None), ("xoxb-1", Some(" "))] {
        let body = json!({
            "name": "Chat", "kind": "slack", "target": "#alerts",
            "credential": credential, "app_token": app_token,
        });
        let path = format!("/api/v1/notification-channels/{id}");
        let (status, answer) = api(&server, "PUT", &path, &body).await;
        assert_eq!(status, 422, "{credential:?} {app_token:?}: {answer}");
    }
    let kept = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.channel.credential.as_deref(), Some("xoxb-1"));
    assert_eq!(kept.channel.app_token.as_deref(), Some("xapp-1"));
}

/// A mail server's password is kept exactly as it's given, spaces and all, from the
/// API and from the form.
#[tokio::test]
async fn an_email_password_is_kept_with_the_spaces_around_it() {
    let server = start().await;
    let body = json!({
        "name": "Mail", "kind": "email", "target": "a@example.com",
        "credential": " pass word ",
        "mail": {
            "from": "alerts@example.com",
            "server": { "hostname": "mail.example.com", "username": "alerts" },
        },
    });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");
    let id = made["id"].as_i64().unwrap();
    let saved = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.channel.credential.as_deref(), Some(" pass word "));

    let mut browser = Browser::default();
    let edit = format!("/alerts/channels/{id}/edit");
    let fields = [
        ("name", "Mail"),
        ("kind", "email"),
        ("target", "a@example.com"),
        ("credential", "\tsecret "),
        ("mail_from", "alerts@example.com"),
        ("mail_hostname", "mail.example.com"),
        ("mail_security", "starttls"),
        ("mail_username", "alerts"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, &edit, &format!("/alerts/channels/{id}"), &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let saved = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.channel.credential.as_deref(), Some("\tsecret "));
}

#[tokio::test]
async fn an_on_call_channel_takes_critical_alerts_only_unless_told_otherwise() {
    let server = start().await;
    let mut taken = Vec::new();
    for body in [
        json!({ "name": "Pager", "kind": "pagerduty", "target": PAGERDUTY_KEY }),
        json!({
            "name": "Chat", "kind": "slack", "target": "#alerts", "credential": "xoxb-1",
        }),
        json!({
            "name": "Everything", "kind": "pagerduty", "target": PAGERDUTY_KEY,
            "severities": ["warning", "critical"],
        }),
    ] {
        let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
        assert_eq!(status, 201, "{made}");
        let path = format!("/api/v1/notification-channels/{}", made["id"]);
        let (_, shown) = api(&server, "GET", &path, &Value::Null).await;
        taken.push(shown["severities"].clone());
    }
    assert_eq!(
        taken,
        [
            json!(["critical"]),
            json!(["warning", "critical"]),
            json!(["warning", "critical"]),
        ]
    );

    let body = json!({
        "name": "Nothing", "kind": "pagerduty", "target": PAGERDUTY_KEY, "severities": [],
    });
    let (status, answer) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 422, "{answer}");
}

#[tokio::test]
async fn the_add_form_starts_an_on_call_channel_with_critical_alerts_only() {
    let server = start().await;
    let mut browser = Browser::default();
    let warnings = r#"name="sends_warnings" checked"#;
    let critical = r#"name="sends_critical" checked"#;
    for kind in ["pagerduty", "alertops", "signl4"] {
        let page = browser
            .get(&server, &format!("/alerts/channels/new?kind={kind}"))
            .await;
        assert!(
            page.body.contains(&format!(r#"value="{kind}" selected"#)),
            "{kind}"
        );
        assert!(!page.body.contains(warnings), "{kind}: {}", page.body);
        assert!(page.body.contains(critical), "{kind}: {}", page.body);
    }
    for path in [
        "/alerts/channels/new",
        "/alerts/channels/new?kind=slack",
        "/alerts/channels/new?kind=nonsense",
    ] {
        let page = browser.get(&server, path).await;
        assert!(page.body.contains(warnings), "{path}: {}", page.body);
        assert!(page.body.contains(critical), "{path}: {}", page.body);
    }

    // Choosing a kind fetches its alerts to send, which a saved channel never does.
    let page = browser.get(&server, "/alerts/channels/new").await;
    assert!(
        page.body.contains(r#"hx-get="/alerts/channels/new""#),
        "{}",
        page.body
    );
    let (_, made) = api(
        &server,
        "POST",
        "/api/v1/notification-channels",
        &json!({ "name": "Pager", "kind": "pagerduty", "target": PAGERDUTY_KEY }),
    )
    .await;
    let edit = browser
        .get(&server, &format!("/alerts/channels/{}/edit", made["id"]))
        .await;
    assert!(
        !edit.body.contains(r#"hx-get="/alerts/channels/new""#),
        "{}",
        edit.body
    );
    assert!(!edit.body.contains(warnings), "{}", edit.body);
}

const TELEGRAM_TOKEN: &str = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw";

/// A stand-in for Telegram's bot API. It keeps the path and body of each call,
/// and answers with the next queued status and body, or else a sent message.
#[derive(Clone, Default)]
struct FakeTelegram {
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    answers: Arc<Mutex<Vec<(u16, Value)>>>,
}

impl FakeTelegram {
    async fn start(&self) -> String {
        let fake = self.clone();
        // A photo comes as a form, which is kept as text.
        let router = Router::new().fallback(post(
            move |uri: axum::http::Uri, body: axum::body::Bytes| {
                let fake = fake.clone();
                async move {
                    let body = serde_json::from_slice(&body).unwrap_or_else(|_| {
                        Value::String(String::from_utf8_lossy(&body).into_owned())
                    });
                    let mut calls = fake.calls.lock().unwrap();
                    calls.push((uri.path().to_string(), body));
                    let mut answers = fake.answers.lock().unwrap();
                    let (status, answer) = if answers.is_empty() {
                        let id = 100 + calls.len();
                        (200, json!({ "ok": true, "result": { "message_id": id } }))
                    } else {
                        answers.remove(0)
                    };
                    (StatusCode::from_u16(status).unwrap(), axum::Json(answer))
                }
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}")
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

/// A firing alert with a Telegram channel, ready to deliver.
async fn firing_on_telegram(test: &mut Harness, telegram: &FakeTelegram) -> Notifier {
    let url = telegram.start().await;
    let channel = ChannelInput {
        name: "Telegram".to_string(),
        kind: ChannelKind::Telegram,
        target: "-1001234567890".to_string(),
        credential: Some(TELEGRAM_TOKEN.to_string()),
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    Notifier::new(
        test.database().clone(),
        Senders {
            web_url: Some("https://monitor.example.com".to_string()),
            telegram_api_url: Some(url),
            ..Senders::default()
        },
    )
}

#[tokio::test]
async fn an_alert_posts_to_telegram_and_resolving_replies_to_it() {
    let mut test = Harness::start().await;
    let telegram = FakeTelegram::default();
    let notifier = firing_on_telegram(&mut test, &telegram).await;
    notifier.deliver_due(test.now).await.unwrap();
    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    let calls = telegram.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let (path, firing) = &calls[0];
    assert_eq!(path, &format!("/bot{TELEGRAM_TOKEN}/sendMessage"));
    assert_eq!(firing["chat_id"], "-1001234567890");
    assert_eq!(firing["parse_mode"], "HTML");
    let text = firing["text"].as_str().unwrap();
    assert!(
        text.starts_with("<b>CRITICAL</b> High CPU on web-1: CPU usage is 95%"),
        "{text}"
    );
    assert!(firing.get("reply_parameters").is_none());

    let resolved = &calls[1].1;
    assert!(
        resolved["text"]
            .as_str()
            .unwrap()
            .starts_with("<b>RESOLVED</b>"),
        "{resolved}"
    );
    assert_eq!(resolved["reply_parameters"]["message_id"], 101);
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_telegram_error_is_retried_and_never_shows_the_token() {
    let mut test = Harness::start().await;
    let telegram = FakeTelegram::default();
    telegram.answers.lock().unwrap().push((
        400,
        json!({ "ok": false, "error_code": 400, "description": "Bad Request: chat not found" }),
    ));
    let notifier = firing_on_telegram(&mut test, &telegram).await;

    notifier.deliver_due(test.now).await.unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert!(
        problems[0]
            .error
            .starts_with("Telegram can't find that chat"),
        "{}",
        problems[0].error
    );
    assert_eq!(problems[0].state, "pending");
    let page = Browser::default().get(&test.server, "/alerts").await;
    assert!(page.body.contains("find that chat"), "{}", page.body);
    assert!(!page.body.contains("AAHdqTcv"), "{}", page.body);

    notifier
        .deliver_due(test.now + TimeDelta::seconds(30))
        .await
        .unwrap();
    assert_eq!(telegram.calls().len(), 2);
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn not_reaching_telegram_says_so_without_the_token() {
    let address = CLOSED_ADDRESS;
    let channel = Channel {
        id: 1,
        channel: ChannelInput {
            name: "Telegram".to_string(),
            kind: ChannelKind::Telegram,
            target: "-100123".to_string(),
            credential: Some(TELEGRAM_TOKEN.to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        },
    };
    let senders = Senders {
        telegram_api_url: Some(format!("http://{address}")),
        ..Senders::default()
    };

    let error = crate::notifier::send(channel, Notice::test(), None, senders)
        .await
        .unwrap_err();

    assert_eq!(format!("{error:#}"), "couldn't connect to Telegram");
}

#[tokio::test]
async fn a_telegram_channel_can_be_made_from_the_form_and_keeps_its_token_hidden() {
    let server = start().await;
    let mut browser = Browser::default();
    let fields = [
        ("name", "Team"),
        ("kind", "telegram"),
        ("target", "-1001234567890"),
        ("credential", TELEGRAM_TOKEN),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];

    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let saved = server.state.database.list_channels().await.unwrap();
    assert_eq!(saved[0].channel.credential.as_deref(), Some(TELEGRAM_TOKEN));

    let page = browser.get(&server, "/alerts/channels").await;
    assert!(page.body.contains("-1001234567890"), "{}", page.body);
    assert!(!page.body.contains("AAHdqTcv"));

    let page = browser
        .get(&server, &format!("/alerts/channels/{}/edit", saved[0].id))
        .await;
    assert!(!page.body.contains("AAHdqTcv"), "{}", page.body);
    assert!(
        page.body.contains(r#"value="telegram" selected"#),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn a_telegram_channel_needs_its_token_on_the_form() {
    let server = start().await;
    let fields = [
        ("name", "Team"),
        ("kind", "telegram"),
        ("target", "-1001234567890"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = Browser::default()
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(
        page.body.contains("bot token from BotFather"),
        "{}",
        page.body
    );
}

/// A firing alert with a Slack channel, ready to deliver.
async fn firing_on_slack(test: &mut Harness, slack: &FakeSlack) -> Notifier {
    firing_on_slack_app(test, slack, None).await
}

/// The same, for a Slack app the server listens to when it has an app-level token.
async fn firing_on_slack_app(
    test: &mut Harness,
    slack: &FakeSlack,
    app_token: Option<&str>,
) -> Notifier {
    let url = slack.start().await;
    let channel = ChannelInput {
        name: "Slack".to_string(),
        kind: ChannelKind::Slack,
        target: "#alerts".to_string(),
        credential: Some("xoxb-secret-token".to_string()),
        app_token: app_token.map(str::to_string),
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    Notifier::new(
        test.database().clone(),
        Senders {
            web_url: Some("https://monitor.example.com".to_string()),
            slack_api_url: Some(url),
            ..Senders::default()
        },
    )
}

const SLACK_MEMBER: &str = "sam@example.com";

/// A firing alert on a Slack channel with buttons, already posted, and a MaxNines
/// account for whoever Slack says is pressing them.
async fn slack_buttons(test: &mut Harness, slack: &FakeSlack) -> (SlackActions, i64) {
    let notifier = firing_on_slack_app(test, slack, Some("xapp-secret-token")).await;
    notifier.deliver_due(test.now).await.unwrap();
    test.database()
        .create_user(SLACK_MEMBER, "Sam", crate::roles::Role::Admin, test.now)
        .await
        .unwrap();
    *slack.user.lock().unwrap() = json!({ "id": "U1", "profile": { "email": "Sam@Example.com" } });
    let actions = SlackActions::new(
        test.database().clone(),
        Some("https://monitor.example.com".to_string()),
        "xoxb-secret-token",
    );
    (actions, test.open().await[0].id)
}

/// What Slack sends over Socket Mode when someone presses a button.
async fn press(slack: &FakeSlack, actions: &SlackActions, action: &str, alert_id: i64) {
    let event: SlackInteractionBlockActionsEvent = serde_json::from_value(json!({
        "team": { "id": "T1" },
        "user": { "id": "U1" },
        "api_app_id": "A1",
        "container": { "type": "message", "message_ts": "1700000000.000100", "channel_id": "C123" },
        "trigger_id": "1.2.3",
        "response_url": format!("{}/respond", slack.address.lock().unwrap()),
        "actions": [{ "type": "button", "action_id": action, "value": alert_id.to_string() }],
    }))
    .unwrap();
    actions.handle(&slack.client(), event).await;
}

/// The buttons a message still offers.
fn buttons(message: &Value) -> Vec<String> {
    message["attachments"][0]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|block| block["type"] == "actions")
        .flat_map(|block| block["elements"].as_array().unwrap().clone())
        .map(|button| button["action_id"].as_str().unwrap().to_string())
        .collect()
}

/// What a message says has been done about it.
fn status(message: &Value) -> String {
    message["attachments"][0]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|block| block["type"] == "context")
        .map(|block| block["elements"][0]["text"].as_str().unwrap().to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn slack_alerts_get_buttons_when_the_server_listens_to_the_app() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let notifier = firing_on_slack_app(&mut test, &slack, Some("xapp-1")).await;
    notifier.deliver_due(test.now).await.unwrap();

    let posted = &slack.calls()[0].2;
    assert_eq!(buttons(posted), [ACKNOWLEDGE_ACTION, SILENCE_HOUR_ACTION]);
    let alert_id = test.open().await[0].id.to_string();
    let first = &posted["attachments"][0]["blocks"][1]["elements"][0];
    assert_eq!(first["value"], alert_id);
    assert_eq!(first["style"], "primary");

    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();
    let update = &slack.calls()[1].2;
    assert!(buttons(update).is_empty(), "{update}");
}

#[tokio::test]
async fn a_slack_member_with_an_account_can_acknowledge() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;

    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    let alert = &test.open().await[0];
    assert_eq!(alert.acknowledged_by.as_deref(), Some(SLACK_MEMBER));
    let answer = slack.answer();
    assert_eq!(answer["replace_original"], true);
    assert_eq!(status(&answer), "Acknowledged by sam@example.com");
    assert_eq!(buttons(&answer), [SILENCE_HOUR_ACTION]);
    let (_, auth, _) = slack
        .calls()
        .into_iter()
        .find(|call| call.0 == "users.info")
        .unwrap();
    assert_eq!(auth, "Bearer xoxb-secret-token");
}

#[tokio::test]
async fn silencing_from_slack_covers_just_that_alert_for_an_hour() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;

    press(&slack, &actions, SILENCE_HOUR_ACTION, alert_id).await;
    press(&slack, &actions, SILENCE_HOUR_ACTION, alert_id).await;

    let silences = test
        .database()
        .active_silences(crate::times::now())
        .await
        .unwrap();
    assert_eq!(silences.len(), 1, "{silences:?}");
    let silence = &silences[0];
    assert_eq!(silence.rule_id, Some(test.open().await[0].rule_id));
    assert_eq!(
        silence.filter,
        Some(format!("id={}", test.open().await[0].host_id)),
        "by ID, as another machine could share the name"
    );
    assert_eq!(silence.created_by, SLACK_MEMBER);
    assert_eq!(silence.reason, "Silenced from Slack");
    assert_eq!(silence.ends_at - silence.starts_at, TimeDelta::hours(1));

    let answer = slack.answer();
    assert!(
        status(&answer).starts_with("Silenced by sam@example.com until "),
        "{answer}"
    );
    assert_eq!(buttons(&answer), [ACKNOWLEDGE_ACTION]);
}

#[tokio::test]
async fn someone_without_an_account_is_told_and_nothing_changes() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;
    *slack.user.lock().unwrap() =
        json!({ "id": "U1", "profile": { "email": "other@example.com" } });

    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    assert_eq!(test.open().await[0].acknowledged_by, None);
    let answer = slack.answer();
    assert_eq!(answer["replace_original"], false);
    let text = answer["text"].as_str().unwrap();
    assert!(
        text.contains("no MaxNines account for other@example.com"),
        "{text}"
    );
}

#[tokio::test]
async fn a_viewer_cannot_act_from_slack() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;
    let viewer = crate::roles::Role::Viewer;
    test.database()
        .create_user("viewer@example.com", "Viewer", viewer, test.now)
        .await
        .unwrap();
    *slack.user.lock().unwrap() =
        json!({ "id": "U1", "profile": { "email": "viewer@example.com" } });

    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    assert_eq!(test.open().await[0].acknowledged_by, None);
    let text = slack.answer()["text"].as_str().unwrap().to_string();
    assert!(text.contains("Responder role"), "{text}");
}

#[tokio::test]
async fn slack_guests_cannot_act() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;
    *slack.user.lock().unwrap() = json!({
        "id": "U1",
        "is_restricted": true,
        "profile": { "email": SLACK_MEMBER },
    });

    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    assert_eq!(test.open().await[0].acknowledged_by, None);
    let text = slack.answer()["text"].as_str().unwrap().to_string();
    assert!(text.contains("Only full members"), "{text}");
}

#[tokio::test]
async fn slack_is_asked_who_someone_is_only_once_in_a_while() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;

    press(&slack, &actions, SILENCE_HOUR_ACTION, alert_id).await;
    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    let lookups = slack
        .calls()
        .into_iter()
        .filter(|call| call.0 == "users.info")
        .count();
    assert_eq!(lookups, 1);
    assert_eq!(
        test.open().await[0].acknowledged_by.as_deref(),
        Some(SLACK_MEMBER)
    );
}

#[tokio::test]
async fn a_disabled_account_stops_working_at_once() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;
    press(&slack, &actions, SILENCE_HOUR_ACTION, alert_id).await;

    let user = test
        .database()
        .active_user_by_email(SLACK_MEMBER)
        .await
        .unwrap()
        .unwrap();
    test.database()
        .disable_user(user.id, crate::times::now())
        .await
        .unwrap();
    press(&slack, &actions, ACKNOWLEDGE_ACTION, alert_id).await;

    assert_eq!(test.open().await[0].acknowledged_by, None);
    assert_eq!(slack.answer()["replace_original"], false);
}

#[tokio::test]
async fn a_button_on_a_resolved_alert_shows_that_it_resolved() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let (actions, alert_id) = slack_buttons(&mut test, &slack).await;
    test.cpu(MINUTE, 10.0).await;

    press(&slack, &actions, SILENCE_HOUR_ACTION, alert_id).await;

    let answer = slack.answer();
    assert!(buttons(&answer).is_empty(), "{answer}");
    let text = answer["attachments"][0]["blocks"][0]["text"]["text"]
        .as_str()
        .unwrap();
    assert!(text.starts_with("*RESOLVED*"), "{text}");
    assert!(
        test.database()
            .active_silences(crate::times::now())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_slack_test_says_when_the_app_level_token_is_wrong() {
    let slack = FakeSlack::default();
    let url = slack.start().await;
    *slack.connect_error.lock().unwrap() = Some("invalid_auth");
    let channel = Channel {
        id: 1,
        channel: ChannelInput {
            name: "Slack".to_string(),
            kind: ChannelKind::Slack,
            target: "#alerts".to_string(),
            credential: Some("xoxb-secret-token".to_string()),
            app_token: Some("xapp-secret-token".to_string()),
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        },
    };
    let senders = Senders {
        slack_api_url: Some(url),
        ..Senders::default()
    };

    let error = crate::notifier::send(channel, Notice::test(), None, senders)
        .await
        .unwrap_err();

    assert_eq!(
        format!("{error:#}"),
        "the test message was sent, but the buttons won't work: Slack didn't accept the \
         app-level token (invalid_auth)"
    );
    let (_, auth, _) = slack
        .calls()
        .into_iter()
        .find(|call| call.0 == "connect")
        .unwrap();
    assert_eq!(auth, "Bearer xapp-secret-token");
}

#[tokio::test]
async fn an_app_level_token_can_be_set_on_the_form_and_stays_hidden() {
    let server = start().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/alerts/channels/new").await;
    assert!(page.body.contains("Create the Slack app"), "{}", page.body);
    assert!(
        page.body.contains("new_app=1&amp;manifest_json="),
        "{}",
        page.body
    );
    for id in ["slack-manifest", "alertops-sample"] {
        assert!(
            page.body.contains(&format!(r#"<pre id="{id}">"#)),
            "{}",
            page.body
        );
        assert!(
            page.body.contains(&format!(r#"data-copy="{id}""#)),
            "{}",
            page.body
        );
    }

    let fields = [
        ("name", "Team"),
        ("kind", "slack"),
        ("target", "#alerts"),
        ("credential", "xoxb-secret"),
        ("app_token", "xapp-secret"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let saved = server.state.database.list_channels().await.unwrap();
    assert_eq!(saved[0].channel.app_token.as_deref(), Some("xapp-secret"));

    let page = browser
        .get(&server, &format!("/alerts/channels/{}/edit", saved[0].id))
        .await;
    assert!(!page.body.contains("xapp-secret"), "{}", page.body);
    assert!(page.body.contains("remove_app_token"), "{}", page.body);

    let fields = [
        ("name", "Team"),
        ("kind", "slack"),
        ("target", "#alerts"),
        ("app_token", "not-a-token"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(
            &server,
            &format!("/alerts/channels/{}/edit", saved[0].id),
            &format!("/alerts/channels/{}", saved[0].id),
            &fields,
        )
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("starts with xapp-"), "{}", page.body);
}

#[tokio::test]
async fn an_alert_posts_to_slack_with_the_bot_token() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let notifier = firing_on_slack(&mut test, &slack).await;

    notifier.deliver_due(test.now).await.unwrap();

    let calls = slack.calls();
    let (method, auth, body) = &calls[0];
    assert_eq!(method, "post");
    assert_eq!(auth, "Bearer xoxb-secret-token");
    assert_eq!(body["channel"], "#alerts");
    assert_eq!(body["text"], "High CPU on web-1: CPU usage is 95%");
    assert_eq!(body["attachments"][0]["color"], "#b3261e");
    assert_eq!(body["unfurl_links"], false);
    assert_eq!(body["unfurl_media"], false);
    let text = body["attachments"][0]["blocks"][0]["text"]["text"]
        .as_str()
        .unwrap();
    assert!(body["attachments"][0]["blocks"][1].is_null(), "{body}");
    assert!(
        text.contains("<https://monitor.example.com/alerts/") && text.ends_with("|View alert>"),
        "{text}"
    );
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn resolving_updates_the_slack_message_and_replies_in_its_thread() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let notifier = firing_on_slack(&mut test, &slack).await;
    notifier.deliver_due(test.now).await.unwrap();

    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    assert_eq!(slack.methods(), ["post", "update", "post"]);
    let calls = slack.calls();
    let update = &calls[1].2;
    assert_eq!(update["channel"], "C123");
    assert_eq!(update["ts"], "1700000000.000100");
    assert_eq!(update["attachments"][0]["color"], "#0b6b4b");
    let reply = &calls[2].2;
    assert_eq!(reply["thread_ts"], "1700000000.000100");
    assert_eq!(reply["text"], "High CPU on web-1: CPU usage is now 10%");
}

#[tokio::test]
async fn a_deleted_slack_message_gets_a_new_one_when_resolving() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    let notifier = firing_on_slack(&mut test, &slack).await;
    notifier.deliver_due(test.now).await.unwrap();

    test.cpu(MINUTE, 10.0).await;
    slack.errors.lock().unwrap().push("message_not_found");
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    assert_eq!(slack.methods(), ["post", "update", "post"]);
    let calls = slack.calls();
    assert_eq!(calls[2].2["channel"], "#alerts");
    assert!(calls[2].2.get("thread_ts").is_none());
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_slack_error_is_retried_and_says_what_slack_said() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    slack.errors.lock().unwrap().push("not_in_channel");
    let notifier = firing_on_slack(&mut test, &slack).await;

    notifier.deliver_due(test.now).await.unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(
        problems[0].error,
        "the app isn't in that channel, so invite it (not_in_channel)"
    );
    assert_eq!(problems[0].state, "pending");

    notifier
        .deliver_due(test.now + TimeDelta::seconds(30))
        .await
        .unwrap();
    assert_eq!(slack.methods(), ["post", "post"]);
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn not_reaching_slack_says_so_without_any_detail() {
    let address = CLOSED_ADDRESS;
    let channel = crate::alerting::Channel {
        id: 1,
        channel: ChannelInput {
            name: "Slack".to_string(),
            kind: ChannelKind::Slack,
            target: "#alerts".to_string(),
            credential: Some("xoxb-secret-token".to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        },
    };
    let senders = Senders {
        slack_api_url: Some(format!("http://{address}/api")),
        ..Senders::default()
    };

    let error = crate::notifier::send(channel, Notice::test(), None, senders)
        .await
        .unwrap_err();

    assert_eq!(format!("{error:#}"), "couldn't reach Slack");
}

#[tokio::test]
async fn a_slack_token_never_appears_in_a_saved_error() {
    let mut test = Harness::start().await;
    let slack = FakeSlack::default();
    slack.errors.lock().unwrap().push("invalid_auth");
    let notifier = firing_on_slack(&mut test, &slack).await;
    notifier.deliver_due(test.now).await.unwrap();

    let page = Browser::default().get(&test.server, "/alerts").await;
    assert!(page.body.contains("(invalid_auth)"), "{}", page.body);
    assert!(!page.body.contains("xoxb"), "{}", page.body);
}

#[tokio::test]
async fn a_slack_channel_can_be_made_from_the_form_and_hides_its_token() {
    let server = start().await;
    let mut browser = Browser::default();
    let fields = [
        ("name", "Team"),
        ("kind", "slack"),
        ("target", "#alerts"),
        ("credential", "xoxb-secret-token"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let id = server.state.database.list_channels().await.unwrap()[0].id;
    let edit = format!("/alerts/channels/{id}/edit");
    for path in ["/alerts/channels", edit.as_str()] {
        let page = browser.get(&server, path).await;
        assert!(page.body.contains("#alerts"), "{path}");
        assert!(!page.body.contains("xoxb-secret"), "{path}: {}", page.body);
    }

    let (status, shown) = api(
        &server,
        "GET",
        &format!("/api/v1/notification-channels/{id}"),
        &Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert!(!shown.to_string().contains("xoxb"), "{shown}");

    // Saving without retyping it keeps it.
    let fields = [
        ("name", "Renamed"),
        ("kind", "slack"),
        ("target", "#ops"),
        ("credential", ""),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, &edit, &format!("/alerts/channels/{id}"), &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let channel = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        channel.channel.credential.as_deref(),
        Some("xoxb-secret-token")
    );
    assert_eq!(channel.channel.target, "#ops");
}

#[tokio::test]
async fn a_plain_webhook_into_slack_gets_a_warning() {
    let server = start().await;
    server
        .state
        .database
        .create_channel(&webhook_channel("https://hooks.slack.com/services/x"))
        .await
        .unwrap();
    let page = Browser::default().get(&server, "/alerts/channels").await;
    assert!(page.body.contains("Slack is moving away"), "{}", page.body);
}

#[tokio::test]
async fn an_alert_with_no_channels_sends_nothing() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    test.cpu(MINUTE, 10.0).await;
    assert!(due(&test, test.now + MINUTE * 2).await.is_empty());
}

#[tokio::test]
async fn a_failed_delivery_is_retried_later_and_shown_until_it_works() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    hook.statuses
        .lock()
        .unwrap()
        .push(StatusCode::INTERNAL_SERVER_ERROR);
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();
    assert_eq!(hook.events().len(), 1);

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(problems[0].error, "the webhook returned status 500");
    assert_eq!(problems[0].state, "pending");
    assert_eq!(problems[0].attempts, 1);

    assert!(
        due(&test, test.now + TimeDelta::milliseconds(29_999))
            .await
            .is_empty(),
        "too soon"
    );
    notifier
        .deliver_due(test.now + TimeDelta::seconds(30))
        .await
        .unwrap();
    assert_eq!(hook.events().len(), 2);
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(due(&test, test.now + MINUTE * 10).await.is_empty());
}

#[tokio::test]
async fn a_resolved_notice_waits_for_its_firing_notice() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    hook.statuses
        .lock()
        .unwrap()
        .push(StatusCode::SERVICE_UNAVAILABLE);
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();
    test.cpu(TimeDelta::seconds(1), 10.0).await;

    notifier
        .deliver_due(test.now + TimeDelta::seconds(2))
        .await
        .unwrap();
    assert_eq!(hook.events(), ["firing"], "only the failed attempt so far");

    notifier
        .deliver_due(test.now + TimeDelta::seconds(31))
        .await
        .unwrap();
    notifier
        .deliver_due(test.now + TimeDelta::milliseconds(31_001))
        .await
        .unwrap();
    assert_eq!(hook.events(), ["firing", "firing", "resolved"]);
}

/// Hundreds of alerts on a channel that's down sit in the queue being retried.
/// They mustn't hide what's queued for channels that work.
#[tokio::test]
async fn a_channel_that_is_down_does_not_hold_up_the_others() {
    let test = Harness::start().await;
    let address = CLOSED_ADDRESS;
    let nowhere = format!("http://{address}/hook");
    let channel = |name: &str, target: String| ChannelInput {
        name: name.to_string(),
        kind: ChannelKind::Webhook,
        target,
        credential: None,
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: None,
        request: None,
        region: None,
    };
    let dead = test
        .database()
        .create_channel(&channel("Dead", nowhere))
        .await
        .unwrap();
    let hook = FakeOnCall::default();
    let healthy = test
        .database()
        .create_channel(&channel("Healthy", hook.start().await))
        .await
        .unwrap();
    let rule = test
        .database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    // One alert per disk on the test's agent, as alerts belong to registered agents.
    let alert = |series: &str| NewAlert {
        rule_id: rule,
        severity: Severity::Critical,
        host_id: test.id(),
        series: Some(series.to_string()),
        value: Some(99.0),
        summary: format!("{series} on web-1 is 99% full"),
        started_at: test.now,
        breached_at: test.now,
    };
    for n in 0..600 {
        test.database()
            .fire_alert(&alert(&format!("/disk{n:03}")), &[dead])
            .await
            .unwrap();
    }
    test.database()
        .fire_alert(&alert("/lucky"), &[healthy])
        .await
        .unwrap();
    let notifier = Notifier::new(test.database().clone(), Senders::default());

    // Each pass takes a batch. The dead channel's rows fail at once and wait to be
    // retried, so the healthy channel's turn comes within a few dozen passes.
    for pass in 0..60 {
        notifier
            .deliver_due(test.now + TimeDelta::milliseconds(pass))
            .await
            .unwrap();
        if !hook.events().is_empty() {
            break;
        }
    }

    assert_eq!(hook.events().len(), 1, "the healthy channel was told");
    let problems = test.database().delivery_problems(1000).await.unwrap();
    assert_eq!(
        problems.len(),
        600,
        "every dead delivery is waiting to be retried"
    );
}

#[tokio::test]
async fn a_delivery_is_given_up_on_after_a_day_and_says_so() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    hook.statuses
        .lock()
        .unwrap()
        .extend([StatusCode::BAD_GATEWAY, StatusCode::BAD_GATEWAY]);
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();
    let day = TimeDelta::days(1);
    notifier.deliver_due(test.now + day).await.unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(problems[0].state, "failed");
    assert!(due(&test, test.now + day * 2).await.is_empty());

    let page = Browser::default().get(&test.server, "/alerts").await;
    assert!(page.body.contains(">Failed</span>"), "{}", page.body);
    assert!(page.body.contains("the webhook returned status 502"));

    // The channel never heard the alert start, so it doesn't hear it end.
    test.cpu(day * 2, 10.0).await;
    notifier
        .deliver_due(test.now + day * 2 + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert_eq!(hook.events(), ["firing", "firing"]);
    assert!(
        due(&test, test.now + day * 2 + TimeDelta::seconds(2))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn queued_notifications_survive_a_restart() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    firing_with_channel(&mut test, &url).await;

    let restarted = Notifier::new(test.database().clone(), Senders::default());
    restarted.deliver_due(test.now).await.unwrap();
    assert_eq!(hook.events(), ["firing"]);
}

#[tokio::test]
async fn resolved_notices_go_to_whoever_heard_it_fired_even_if_the_rule_is_gone() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;
    notifier.deliver_due(test.now).await.unwrap();

    let rule = test.database().list_alert_rules().await.unwrap()[0].id;
    test.database()
        .delete_alert_rule(rule, test.now)
        .await
        .unwrap();
    test.evaluate(MINUTE).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    assert_eq!(hook.events(), ["firing", "resolved"]);
}

#[tokio::test]
async fn resolving_an_alert_twice_only_tells_people_once() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;
    notifier.deliver_due(test.now).await.unwrap();

    let alert = test.open().await[0].id;
    let later = test.now + MINUTE;
    test.database()
        .resolve_alert(alert, later, "first", None)
        .await
        .unwrap();
    test.database()
        .resolve_alert(alert, later + TimeDelta::milliseconds(1), "second", None)
        .await
        .unwrap();
    notifier
        .deliver_due(later + TimeDelta::milliseconds(2))
        .await
        .unwrap();
    notifier
        .deliver_due(later + TimeDelta::milliseconds(3))
        .await
        .unwrap();

    assert_eq!(hook.events(), ["firing", "resolved"]);
    assert_eq!(
        test.resolved().await[0].resolve_reason.as_deref(),
        Some("first")
    );
}

#[tokio::test]
async fn deleting_a_channel_drops_what_was_queued_for_it() {
    let mut test = Harness::start().await;
    let notifier = firing_with_channel(&mut test, "http://127.0.0.1:1/x").await;

    let channel = test.database().list_channels().await.unwrap()[0].id;
    assert!(
        test.database()
            .delete_channel(channel, test.now)
            .await
            .unwrap()
    );

    notifier.deliver_due(test.now).await.unwrap();
    assert!(due(&test, test.now).await.is_empty());
    assert_eq!(test.open().await.len(), 1, "the alert itself stays");
    assert!(test.database().list_channels().await.unwrap().is_empty());
    assert!(
        test.database()
            .get_channel(channel)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_deleted_channel_keeps_what_it_sent_and_frees_its_name() {
    let mut test = Harness::start().await;
    let _notifier = firing_with_channel(&mut test, &format!("http://{CLOSED_ADDRESS}/x")).await;
    let channel = test.database().list_channels().await.unwrap()[0].clone();
    let waiting = due(&test, test.now).await;
    let sent = &waiting[0];
    test.database()
        .delivery_sent(sent.id, 1, test.now, None)
        .await
        .unwrap();
    assert_eq!(test.database().notifications_of(channel.id).await, 1);

    assert!(
        test.database()
            .delete_channel(channel.id, test.now)
            .await
            .unwrap()
    );

    assert_eq!(
        test.database().notifications_of(channel.id).await,
        1,
        "what was sent is history"
    );
    assert!(
        test.database()
            .delivery_problems(10)
            .await
            .unwrap()
            .is_empty()
    );
    let id = test
        .database()
        .create_channel(&channel.channel)
        .await
        .unwrap();
    assert_ne!(id, channel.id);
    let again = test
        .database()
        .create_channel(&channel.channel)
        .await
        .unwrap_err();
    assert_eq!(
        again.downcast_ref::<NameTaken>(),
        Some(&NameTaken::Channel("Ops".to_string())),
        "only one live channel can have a name"
    );
}

#[tokio::test]
async fn a_webhook_url_never_appears_in_a_saved_error() {
    let mut test = Harness::start().await;
    let address = CLOSED_ADDRESS;
    let url = format!("http://{address}/secret-token");
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(problems[0].error, "couldn't connect to the webhook");
    let page = Browser::default().get(&test.server, "/alerts").await;
    assert!(!page.body.contains("secret-token"));
}

#[tokio::test]
async fn webhook_redirects_are_not_followed() {
    let mut test = Harness::start().await;
    let hook = Hook::default();
    let url = format!("{}/moved", hook.start().await);
    let notifier = firing_with_channel(&mut test, &url).await;

    notifier.deliver_due(test.now).await.unwrap();

    assert!(hook.events().is_empty());
    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(problems[0].error, "the webhook returned status 307");
}

/// A mail server that accepts one message and hands back everything it heard.
async fn start_mail_server() -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        writer.write_all(b"220 test ESMTP\r\n").await.unwrap();

        let mut heard = String::new();
        let mut in_data = false;
        while let Some(line) = lines.next_line().await.unwrap() {
            heard.push_str(&line);
            heard.push('\n');
            let reply: &[u8] = if in_data {
                if line != "." {
                    continue;
                }
                in_data = false;
                b"250 ok\r\n"
            } else if line.starts_with("DATA") {
                in_data = true;
                b"354 go\r\n"
            } else if line.starts_with("QUIT") {
                writer.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                b"250 ok\r\n"
            };
            writer.write_all(reply).await.unwrap();
        }
        heard
    });
    (port, handle)
}

/// A channel sending through the fake mail server on `port`.
fn mail_channel(port: u16) -> ChannelInput {
    ChannelInput {
        name: "On call".to_string(),
        kind: ChannelKind::Email,
        target: "a@example.com, b@example.com".to_string(),
        credential: None,
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: Some(Mail {
            from: "MaxNines <alerts@example.com>".to_string(),
            server: Some(MailServer {
                hostname: "127.0.0.1".to_string(),
                port: Some(port),
                security: MailSecurity::None,
                username: None,
            }),
        }),
        request: None,
        region: None,
    }
}

#[tokio::test]
async fn email_channels_send_a_message_to_every_address() {
    let mut test = Harness::start().await;
    let (port, heard) = start_mail_server().await;
    let channel = test
        .database()
        .create_channel(&mail_channel(port))
        .await
        .unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    let notifier = Notifier::new(test.database().clone(), Senders::default());
    notifier.deliver_due(test.now).await.unwrap();

    let heard = heard.await.unwrap();
    assert!(heard.contains("MAIL FROM:<alerts@example.com>"), "{heard}");
    assert!(heard.contains("RCPT TO:<a@example.com>"), "{heard}");
    assert!(heard.contains("RCPT TO:<b@example.com>"), "{heard}");
    assert!(
        heard.contains("Subject: [MaxNines CRITICAL] High CPU on web-1: CPU usage is 95%"),
        "{heard}"
    );
    assert!(heard.contains("Rule: High CPU"), "{heard}");
    assert!(due(&test, test.now + MINUTE * 10).await.is_empty());
}

#[tokio::test]
async fn an_email_channel_from_before_mail_servers_were_per_channel_says_what_it_needs() {
    let mut test = Harness::start().await;
    let channel = ChannelInput {
        mail: None,
        request: None,
        ..mail_channel(25)
    };
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    Notifier::new(test.database().clone(), Senders::default())
        .deliver_due(test.now)
        .await
        .unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert_eq!(
        problems[0].error,
        "this channel needs a from address and a mail server"
    );
}

#[test]
fn an_unencrypted_mail_server_cannot_be_given_a_password() {
    let mut channel = mail_channel(25);
    channel.credential = Some("secret".to_string());
    if let Some(server) = channel.mail.as_mut().and_then(|mail| mail.server.as_mut()) {
        server.username = Some("alerts".to_string());
    }
    let error = format!(
        "{:#}",
        crate::alerting::check_channel(&channel).unwrap_err()
    );
    assert!(error.contains("without encryption"), "{error}");
    assert!(!error.contains("secret"), "{error}");
}

#[test]
fn a_username_needs_a_password_and_a_password_a_username() {
    let mut channel = mail_channel(25);
    if let Some(server) = channel.mail.as_mut().and_then(|mail| mail.server.as_mut()) {
        server.security = MailSecurity::Starttls;
        server.username = Some("alerts".to_string());
    }
    let error = format!(
        "{:#}",
        crate::alerting::check_channel(&channel).unwrap_err()
    );
    assert!(error.contains("add the password"), "{error}");

    let mut channel = mail_channel(25);
    channel.credential = Some("secret".to_string());
    let error = format!(
        "{:#}",
        crate::alerting::check_channel(&channel).unwrap_err()
    );
    assert!(error.contains("add the username"), "{error}");
}

/// A stand-in for Resend that keeps what it's sent and answers with `status`.
async fn start_resend(status: u16) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/emails", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 8192];
        // The whole request, headers and body, before answering.
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            request.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&request).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    break;
                }
            }
            if read == 0 {
                break;
            }
        }
        let reply = if status == 200 {
            r#"{"id":"49a3999c"}"#
        } else {
            r#"{"statusCode":403,"name":"validation_error","message":"The example.com domain is not verified"}"#
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&request).to_string()
    });
    (url, handle)
}

fn resend_channel() -> ChannelInput {
    ChannelInput {
        name: "Resend".to_string(),
        kind: ChannelKind::Resend,
        target: "a@example.com".to_string(),
        credential: Some("re_test_key".to_string()),
        app_token: None,
        severities: crate::alerting::every_severity(),
        mail: Some(Mail {
            from: "MaxNines <alerts@example.com>".to_string(),
            server: None,
        }),
        request: None,
        region: None,
    }
}

async fn resend_firing(test: &mut Harness) {
    let channel = test
        .database()
        .create_channel(&resend_channel())
        .await
        .unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
}

#[tokio::test]
async fn resend_channels_send_through_the_api_with_the_key() {
    let mut test = Harness::start().await;
    resend_firing(&mut test).await;
    let (url, heard) = start_resend(200).await;

    let senders = Senders {
        resend_url: Some(url),
        ..Senders::default()
    };
    Notifier::new(test.database().clone(), senders)
        .deliver_due(test.now)
        .await
        .unwrap();

    let heard = heard.await.unwrap();
    let lower = heard.to_lowercase();
    assert!(lower.starts_with("post /emails "), "{heard}");
    assert!(
        lower.contains("authorization: bearer re_test_key"),
        "{heard}"
    );
    assert!(lower.contains("idempotency-key: maxnines-"), "{heard}");
    assert!(lower.contains("user-agent: maxnines/"), "{heard}");
    assert!(heard.contains(r#""to":["a@example.com"]"#), "{heard}");
    assert!(
        heard.contains("[MaxNines CRITICAL] High CPU on web-1: CPU usage is 95%"),
        "{heard}"
    );
    assert!(due(&test, test.now + MINUTE * 10).await.is_empty());
}

#[tokio::test]
async fn a_resend_refusal_says_what_to_check_without_the_key() {
    let mut test = Harness::start().await;
    resend_firing(&mut test).await;
    let (url, _heard) = start_resend(403).await;

    let senders = Senders {
        resend_url: Some(url),
        ..Senders::default()
    };
    Notifier::new(test.database().clone(), senders)
        .deliver_due(test.now)
        .await
        .unwrap();

    let problems = test.database().delivery_problems(10).await.unwrap();
    assert!(
        problems[0].error.contains("verified in Resend"),
        "{}",
        problems[0].error
    );
    assert!(!problems[0].error.contains("re_test_key"));
}

// ---- pages

const ALERT_RULE_FIELDS: [(&str, &str); 7] = [
    ("name", "High CPU"),
    ("warning", ""),
    ("critical", "cpu.usage > 90"),
    ("calculation", ""),
    ("metric", "cpu.usage"),
    ("for_secs", "120"),
    ("enabled", "on"),
];

#[tokio::test]
async fn every_alert_page_renders() {
    let server = start().await;
    let rule = server
        .state
        .database
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    let channel = server
        .state
        .database
        .create_channel(&webhook_channel("https://example.com/x"))
        .await
        .unwrap();
    let mut browser = Browser::default();

    for path in [
        "/alerts".to_string(),
        "/alerts/rules".to_string(),
        "/alerts/rules/new".to_string(),
        format!("/alerts/rules/{rule}/edit"),
        "/alerts/channels".to_string(),
        "/alerts/channels/new".to_string(),
        format!("/alerts/channels/{channel}/edit"),
    ] {
        let page = browser.get(&server, &path).await;
        assert_eq!(page.status, 200, "{path}: {}", page.body);
        assert!(page.body.contains("MaxNines"), "{path}");
    }
}

#[tokio::test]
async fn missing_alert_things_are_not_found() {
    let server = start().await;
    let mut browser = Browser::default();
    for path in ["/alerts/rules/99/edit", "/alerts/channels/99/edit"] {
        assert_eq!(browser.get(&server, path).await.status, 404, "{path}");
    }
}

#[tokio::test]
async fn an_alert_rule_can_be_created_changed_and_deleted_from_the_form() {
    let server = start().await;
    let mut browser = Browser::default();

    let page = browser
        .submit(
            &server,
            "/alerts/rules/new",
            "/alerts/rules",
            &ALERT_RULE_FIELDS,
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(rules[0].rule, cpu_rule());
    let id = rules[0].id;

    let list = browser.get(&server, "/alerts/rules").await;
    assert!(
        list.body.contains(
            r#"<span class="badge bad">Critical</span> <code>cpu.usage &gt; 90</code></div><div class="hint">for 2 minutes</div>"#
        ),
        "{}",
        list.body
    );
    assert!(list.body.contains("Every host"));

    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields[2] = ("critical", "cpu.usage > 75.5");
    let path = format!("/alerts/rules/{id}");
    let edit = format!("/alerts/rules/{id}/edit");
    let page = browser.submit(&server, &edit, &path, &fields).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rule = server.state.database.get_alert_rule(id).await.unwrap();
    assert_eq!(
        rule.unwrap().rule.critical.as_deref(),
        Some("cpu.usage > 75.5")
    );

    let page = browser
        .submit(&server, &edit, &format!("/alerts/rules/{id}/delete"), &[])
        .await;
    assert_eq!(page.status, 303);
    assert!(
        server
            .state
            .database
            .list_alert_rules()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_rule_can_warn_first_and_go_critical_later_from_the_form() {
    let server = start().await;
    let mut browser = Browser::default();
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields[1] = ("warning", "cpu.usage > 80");

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(
        rules[0].thresholds(),
        [(Severity::Warning, 80.0), (Severity::Critical, 90.0)]
    );

    let list = browser.get(&server, "/alerts/rules").await;
    assert!(
        list.body.contains(
            r#"<span class="badge warn">Warning</span> <code>cpu.usage &gt; 80</code></div><div class="condition"><span class="badge bad">Critical</span> <code>cpu.usage &gt; 90</code>"#
        ),
        "{}",
        list.body
    );

    let edit = format!("/alerts/rules/{}/edit", rules[0].id);
    let form = browser.get(&server, &edit).await;
    assert!(
        form.body
            .contains(r#"name="warning" value="cpu.usage &gt; 80""#),
        "{}",
        form.body
    );
    assert!(
        form.body
            .contains(r#"name="critical" value="cpu.usage &gt; 90""#)
    );
}

#[tokio::test]
async fn an_offline_rule_can_be_made_from_the_form() {
    let server = start().await;
    let mut browser = Browser::default();
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields[0] = ("name", "Gone");
    fields[2] = ("critical", "!online");
    fields[5] = ("for_secs", "60");
    fields.push(("summary", "{{ hostname }} is offline"));
    fields.push(("resolved_summary", "{{ hostname }} is back online"));

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(rules[0].rule, offline_rule());
}

#[tokio::test]
async fn a_no_metrics_rule_can_be_made_from_the_form() {
    let server = start().await;
    let mut browser = Browser::default();
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields[0] = ("name", "Silent");
    fields[2] = ("critical", "!reporting");
    fields[5] = ("for_secs", "300");
    fields.push((
        "summary",
        "{{ hostname }} is connected but sending no metrics",
    ));
    fields.push((
        "resolved_summary",
        "{{ hostname }} is sending metrics again",
    ));

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(rules[0].rule, no_metrics_rule());

    let list = browser.get(&server, "/alerts/rules").await;
    assert!(
        list.body
            .contains(r#"<code>!reporting</code></div><div class="hint">for 5 minutes</div>"#),
        "{}",
        list.body
    );
    let edit = browser
        .get(&server, &format!("/alerts/rules/{}/edit", rules[0].id))
        .await;
    assert!(
        edit.body.contains(r#"name="critical" value="!reporting""#),
        "{}",
        edit.body
    );
}

#[tokio::test]
async fn a_rejected_rule_keeps_what_was_typed_and_says_why() {
    let server = start().await;
    let mut browser = Browser::default();
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields[0] = ("name", "Typed name");
    fields[2] = ("critical", "cpu.usag > 90");

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(
        page.body.contains(
            "the critical condition: there&#39;s no metric called cpu.usag: did you mean cpu.usage?"
        ),
        "{}",
        page.body
    );
    assert!(page.body.contains(r#"value="Typed name""#));
    assert!(page.body.contains(r#"value="cpu.usag &gt; 90""#));
    assert!(
        server
            .state
            .database
            .list_alert_rules()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn two_rules_cannot_share_a_name() {
    let server = start().await;
    server
        .state
        .database
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();

    let page = Browser::default()
        .submit(
            &server,
            "/alerts/rules/new",
            "/alerts/rules",
            &ALERT_RULE_FIELDS,
        )
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("already exists"), "{}", page.body);
}

#[tokio::test]
async fn the_condition_builder_works_on_alert_rules() {
    let server = start().await;
    let mut browser = Browser::default();
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields.extend([
        ("clause_fact_0", "custom.role"),
        ("clause_operator_0", "equals"),
        ("clause_value_0", "web"),
        ("clause_kind_0", "text"),
    ]);

    let mut pressed = fields.clone();
    pressed.push(("form_action", "add_clause"));
    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &pressed)
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("clause_fact_1"), "{}", page.body);
    assert!(
        server
            .state
            .database
            .list_alert_rules()
            .await
            .unwrap()
            .is_empty()
    );

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(
        rules[0].rule.applies_to.as_deref(),
        Some(r#"facts.custom.role == "web""#)
    );
}

#[tokio::test]
async fn a_rule_can_choose_its_channels_from_the_form() {
    let server = start().await;
    let channel = server
        .state
        .database
        .create_channel(&webhook_channel("https://example.com/x"))
        .await
        .unwrap();
    let box_name = format!("channel_{channel}");
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields.push((box_name.as_str(), "on"));

    let mut browser = Browser::default();
    let form = browser.get(&server, "/alerts/rules/new").await;
    assert!(form.body.contains(&box_name), "{}", form.body);

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert_eq!(rules[0].rule.channels, [channel]);

    let edit = format!("/alerts/rules/{}/edit", rules[0].id);
    let page = browser.get(&server, &edit).await;
    assert!(
        page.body.contains(&format!(r#"name="{box_name}" checked"#)),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn a_rule_can_tell_every_channel_from_the_form() {
    let server = start().await;
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields.push(("all_channels", "on"));
    let mut browser = Browser::default();

    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let rules = server.state.database.list_alert_rules().await.unwrap();
    assert!(rules[0].rule.all_channels);
    assert!(rules[0].rule.channels.is_empty());

    let page = browser.get(&server, "/alerts/rules").await;
    assert!(page.body.contains("Every channel"), "{}", page.body);
    let edit = format!("/alerts/rules/{}/edit", rules[0].id);
    let page = browser.get(&server, &edit).await;
    assert!(
        page.body.contains(r#"name="all_channels" checked"#),
        "{}",
        page.body
    );

    // Not both at once.
    let channel = server
        .state
        .database
        .create_channel(&webhook_channel("https://example.com/x"))
        .await
        .unwrap();
    let box_name = format!("channel_{channel}");
    fields.push((box_name.as_str(), "on"));
    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("not both"), "{}", page.body);

    let body = json!({
        "name": "Gone", "critical": "!online", "for_secs": 300,
        "all_channels": true,
    });
    let (status, created) = api(&server, "POST", "/api/v1/alert-rules", &body).await;
    assert_eq!(status, 201, "{created}");
    let path = format!("/api/v1/alert-rules/{}", created["id"]);
    let (_, rule) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(rule["all_channels"], true, "{rule}");
}

/// The database keeps names to one among rules and channels that aren't deleted,
/// and the API says so as it does for anything else it refuses.
#[tokio::test]
async fn the_api_refuses_a_name_another_rule_or_channel_has() {
    let server = start().await;
    let rule = json!({
        "name": "Gone", "critical": "!online", "for_secs": 300,
    });
    let (status, _) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 201);
    let (status, refused) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 422, "{refused}");
    assert_eq!(
        refused["error"],
        "an alert rule named \"Gone\" already exists"
    );

    let channel = json!({ "name": "Ops", "kind": "webhook", "target": "https://example.com/x" });
    let path = "/api/v1/notification-channels";
    let (status, first) = api(&server, "POST", path, &channel).await;
    assert_eq!(status, 201, "{first}");
    let (status, refused) = api(&server, "POST", path, &channel).await;
    assert_eq!(status, 422, "{refused}");
    assert_eq!(refused["error"], "a channel named \"Ops\" already exists");
}

#[tokio::test]
async fn a_rule_cannot_use_a_channel_that_does_not_exist() {
    let server = start().await;
    let mut fields = ALERT_RULE_FIELDS.to_vec();
    fields.push(("channel_99", "on"));

    let page = Browser::default()
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(
        page.body.contains("no notification channel 99"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn alert_forms_refuse_a_bad_csrf_token() {
    let server = start().await;
    let id = server
        .state
        .database
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    let channel = server
        .state
        .database
        .create_channel(&webhook_channel("https://example.com/x"))
        .await
        .unwrap();

    let mut browser = Browser::default();
    browser.get(&server, "/alerts/rules/new").await;
    for path in [
        "/alerts/rules".to_string(),
        format!("/alerts/rules/{id}"),
        format!("/alerts/rules/{id}/delete"),
        "/alerts/channels".to_string(),
        format!("/alerts/channels/{channel}"),
        format!("/alerts/channels/{channel}/delete"),
        format!("/alerts/channels/{channel}/test"),
    ] {
        let page = browser
            .post(&server, &path, &[("authenticity_token", "wrong")])
            .await;
        assert_eq!(page.status, 403, "{path}");
    }
    assert_eq!(
        server
            .state
            .database
            .list_alert_rules()
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        server.state.database.list_channels().await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn a_channel_can_take_warnings_critical_alerts_or_both_from_the_form_and_the_api() {
    let server = start().await;
    let mut browser = Browser::default();
    let fields = [
        ("name", "Pager"),
        ("kind", "pagerduty"),
        ("target", PAGERDUTY_KEY),
        ("region", "eu"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let channel = &server.state.database.list_channels().await.unwrap()[0];
    assert_eq!(
        channel.channel.severities,
        std::collections::BTreeSet::from([Severity::Critical])
    );
    assert_eq!(
        channel.channel.region,
        Some(crate::alerting::PagerDutyRegion::Eu)
    );

    let list = browser.get(&server, "/alerts/channels").await;
    assert!(list.body.contains("Critical alerts only"), "{}", list.body);
    let edit = format!("/alerts/channels/{}/edit", channel.id);
    let form = browser.get(&server, &edit).await;
    assert!(
        form.body
            .contains(r#"<input type="checkbox" name="sends_warnings"> Warnings"#)
    );
    assert!(
        form.body
            .contains(r#"<input type="checkbox" name="sends_critical" checked> Critical alerts"#)
    );

    let (_, listed) = api(
        &server,
        "GET",
        "/api/v1/notification-channels",
        &Value::Null,
    )
    .await;
    assert_eq!(listed[0]["severities"], json!(["critical"]));

    let body =
        json!({ "name": "Chat", "kind": "webhook", "target": "https://hooks.example.com/a" });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");
    let id = made["id"].as_i64().unwrap();
    let chat = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chat.channel.severities, crate::alerting::every_severity());

    let body = json!({
        "name": "Mail", "kind": "webhook", "target": "https://hooks.example.com/b",
        "severities": ["warning"],
    });
    let (status, made) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 201, "{made}");
    let list = browser.get(&server, "/alerts/channels").await;
    assert!(list.body.contains("Warnings only"), "{}", list.body);

    let body = json!({
        "name": "Nothing", "kind": "webhook", "target": "https://hooks.example.com/c",
        "severities": [],
    });
    let (status, answer) = api(&server, "POST", "/api/v1/notification-channels", &body).await;
    assert_eq!(status, 422, "{answer}");
    let fields = [
        ("name", "Odd"),
        ("kind", "webhook"),
        ("target", "https://hooks.example.com/d"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(
        page.body
            .contains("choose warnings, critical alerts or both")
    );
}

#[tokio::test]
async fn a_saved_webhook_url_is_never_shown_again() {
    let server = start().await;
    let mut browser = Browser::default();
    let url = "https://hooks.example.com/services/secret-token";

    let fields = [
        ("name", "Ops"),
        ("kind", "webhook"),
        ("target", url),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let id = server.state.database.list_channels().await.unwrap()[0].id;

    let edit = format!("/alerts/channels/{id}/edit");
    for path in ["/alerts/channels", edit.as_str(), "/alerts/rules/new"] {
        let page = browser.get(&server, path).await;
        assert!(!page.body.contains("secret-token"), "{path}");
    }
    let page = browser.get(&server, "/alerts/channels").await;
    assert!(
        page.body.contains("https://hooks.example.com/…"),
        "{}",
        page.body
    );

    // A failed save shows the form again, and mustn't bring it back either.
    let path = format!("/alerts/channels/{id}");
    let fields = [
        ("name", ""),
        ("kind", "webhook"),
        ("target", ""),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser.submit(&server, &edit, &path, &fields).await;
    assert_eq!(page.status, 422);
    assert!(!page.body.contains("secret-token"));

    // Saving without touching the box keeps it.
    let fields = [
        ("name", "Renamed"),
        ("kind", "webhook"),
        ("target", ""),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = browser.submit(&server, &edit, &path, &fields).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let channel = server
        .state
        .database
        .get_channel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(channel.channel.name, "Renamed");
    assert_eq!(channel.channel.target, url);

    let page = browser
        .submit(&server, &edit, &format!("{path}/delete"), &[])
        .await;
    assert_eq!(page.status, 303);
    assert!(
        server
            .state
            .database
            .list_channels()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_bad_channel_is_refused_without_repeating_the_url() {
    let server = start().await;
    let fields = [
        ("name", "Ops"),
        ("kind", "webhook"),
        ("target", "ftp://example.com/nope"),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ];
    let page = Browser::default()
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 422);
    assert!(page.body.contains("must start with http"), "{}", page.body);
}

#[tokio::test]
async fn the_test_button_says_how_it_went() {
    let server = start().await;
    let hook = Hook::default();
    let url = format!("{}/secret-token", hook.start().await);
    let id = server
        .state
        .database
        .create_channel(&webhook_channel(&url))
        .await
        .unwrap();
    let path = format!("/alerts/channels/{id}/test");
    let mut browser = Browser::default();

    let page = browser
        .submit(&server, "/alerts/channels", &path, &[])
        .await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("A test notification was sent to Ops."),
        "{}",
        page.body
    );
    assert_eq!(hook.events(), ["test"]);

    hook.statuses.lock().unwrap().push(StatusCode::FORBIDDEN);
    let page = browser
        .submit(&server, "/alerts/channels", &path, &[])
        .await;
    assert!(
        page.body.contains("the webhook returned status 403"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("secret-token"));
}

#[tokio::test]
async fn the_alerts_page_shows_what_is_firing_and_what_ended() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let mut browser = Browser::default();

    let page = browser.get(&test.server, "/alerts").await;
    assert!(page.body.contains("No alerts are open."), "{}", page.body);

    test.cpu(TimeDelta::zero(), 95.0).await;
    let page = browser.get(&test.server, "/alerts").await;
    assert!(!page.body.contains("No alerts are open."));
    assert!(page.body.contains("High CPU on web-1: CPU usage is 95%"));
    assert!(page.body.contains("Critical"));

    test.cpu(MINUTE, 10.0).await;
    let page = browser.get(&test.server, "/alerts").await;
    assert!(page.body.contains("No alerts are open."));
    assert!(
        page.body
            .contains("High CPU on web-1: CPU usage is now 10%"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn names_from_agents_are_escaped_on_the_alerts_page() {
    let server = start_with("").await;
    let host = identity();
    let hostname = "<script>alert(1)</script>";
    let _client = server.connect_approved(&host, hostname).await;
    let rule_id = server
        .state
        .database
        .create_alert_rule(&AlertRuleInput {
            name: "<b>rule</b>".to_string(),
            hold: TimeDelta::seconds(0),
            ..offline_rule()
        })
        .await
        .unwrap();
    server
        .state
        .database
        .fire_alert(
            &crate::alerting::NewAlert {
                rule_id,
                severity: Severity::Warning,
                host_id: host.id(),
                series: Some("<i>series</i>".to_string()),
                value: None,
                summary: format!("{hostname} is offline"),
                started_at: crate::times::from_ms(1000),
                breached_at: crate::times::from_ms(1000),
            },
            &[],
        )
        .await
        .unwrap();

    let page = Browser::default().get(&server, "/alerts").await;
    assert_eq!(page.status, 200);
    assert!(!page.body.contains("<script>alert"), "{}", page.body);
    assert!(!page.body.contains("<b>rule"), "{}", page.body);
    assert!(page.body.contains("&lt;script&gt;"), "{}", page.body);
}

#[tokio::test]
async fn alert_pages_keep_the_strict_security_policy() {
    let server = start().await;
    let mut browser = Browser::default();
    for path in ["/alerts", "/alerts/rules/new", "/alerts/channels/new"] {
        let page = browser.get(&server, path).await;
        let policy = page.header("content-security-policy").unwrap();
        assert!(policy.starts_with("default-src 'none'"), "{path}");
        assert!(page.has_only_our_scripts(), "{path}");
        assert!(!page.body.contains(" style="), "{path}");
    }
}

// ---- the API

async fn api(server: &TestServer, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let body = body.to_string();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        server.api_key,
        body.len()
    );
    let page = Browser::default().send(server, request).await;
    let body = page.body.lines().find(|line| line.starts_with(['{', '[']));
    (
        page.status,
        body.map_or(Value::Null, |text| serde_json::from_str(text).unwrap()),
    )
}

#[tokio::test]
async fn deleting_an_agent_takes_everything_about_it_once_it_is_revoked() {
    let mut test = Harness::start().await;
    let id = test.id();
    let other = identity();
    let _other_client = test.server.connect_approved(&other, "db-1").await;

    // An alert with a notification waiting to go, facts, and a place on the map.
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    let channel = test.database().create_channel(&channel).await.unwrap();
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    assert_eq!(test.open().await.len(), 1);
    let database = test.database().clone();
    let deliveries = || async { database.due_deliveries(everything_due(), 10).await.unwrap() };
    assert_eq!(deliveries().await.len(), 1);
    let client = test.client.as_mut().unwrap();
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "version": "1.0.0" } }),
    };
    send(client, &facts).await;
    test.server.wait_for_facts(&id, 1).await;
    for filter in [Some(crate::host_filter::only(&id)), None] {
        let place = crate::locations::LocationRuleInput {
            name: "Leeds".to_string(),
            filter,
            place: None,
            latitude: 53.8,
            longitude: -1.5,
            priority: 0,
        };
        test.database().create_location_rule(&place).await.unwrap();
    }
    let mut browser = Browser::default();
    let page = format!("/hosts/{id}");
    let api_path = format!("/api/v1/hosts/{id}");

    // Only once it's revoked.
    let response = browser
        .submit(&test.server, &page, &format!("{page}/delete"), &[])
        .await;
    assert_eq!(response.status, 409);
    let (status, body) = api(&test.server, "DELETE", &api_path, &Value::Null).await;
    assert_eq!(status, 409);
    assert_eq!(body["error"], "Revoke the host before deleting it");
    assert!(
        !browser
            .get(&test.server, &page)
            .await
            .body
            .contains("/delete\"")
    );

    let response = browser
        .submit(&test.server, &page, &format!("{page}/revoke"), &[])
        .await;
    assert_eq!(response.status, 303);
    assert!(
        browser
            .get(&test.server, &page)
            .await
            .body
            .contains(&format!("{page}/delete"))
    );
    let response = browser
        .submit(&test.server, &page, &format!("{page}/delete"), &[])
        .await;
    assert_eq!(response.status, 303);
    assert!(
        response.headers.contains("location: /hosts\r\n"),
        "{}",
        response.headers
    );

    assert!(test.server.state.registry.get(&id).await.is_none());
    assert!(test.server.state.presence.get(&id).is_none());
    assert!(database.current_facts(&id).await.unwrap().is_empty());
    assert!(database.config_status(&id).await.unwrap().is_none());
    assert!(test.open().await.is_empty());
    assert!(test.resolved().await.is_empty());
    assert!(deliveries().await.is_empty());
    let places = database.list_location_rules().await.unwrap();
    assert_eq!(places.len(), 1, "the one for every machine stays");
    assert_eq!(
        *test.server.saved.deleted.lock().unwrap(),
        std::slice::from_ref(&id)
    );
    assert_eq!(browser.get(&test.server, &page).await.status, 404);
    assert_eq!(
        api(&test.server, "GET", &api_path, &Value::Null).await.0,
        404
    );
    assert_eq!(
        api(&test.server, "DELETE", &api_path, &Value::Null).await.0,
        404
    );
    assert!(test.server.state.registry.get(&other.id()).await.is_some());

    // If the host still runs it, it's new, and waits to be approved.
    let mut again = test.server.connect().await;
    let status = handshake(&mut again, &test.host, "web-1", None).await;
    assert_eq!(status, RegistrationStatus::Pending);
}

#[tokio::test]
async fn the_servers_own_agents_can_not_be_deleted() {
    let server = start().await;
    for id in [
        crate::remote_checks::LOCAL_HOST_ID,
        crate::remote_checks::FLEET_HOST_ID,
    ] {
        let path = format!("/api/v1/hosts/{id}");
        assert_eq!(
            api(&server, "DELETE", &path, &Value::Null).await.0,
            404,
            "{id}"
        );
    }
}

#[tokio::test]
async fn the_alert_api_needs_an_api_key() {
    let server = start().await;
    for path in [
        "/api/v1/alerts",
        "/api/v1/alert-rules",
        "/api/v1/alert-rules/1",
        "/api/v1/notification-channels",
        "/api/v1/notification-channels/1",
    ] {
        let response = server.http("GET", path, None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{path}: {response}");
    }
}

#[tokio::test]
async fn alert_rules_can_be_managed_through_the_api() {
    let server = start().await;
    let rule = json!({
        "name": "High CPU",
        "critical": "cpu.usage > 90",
        "summary": "{{ hostname }} is busy",
        "for_secs": 120,
    });

    let (status, created) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 201, "{created}");
    let path = format!("/api/v1/alert-rules/{}", created["id"]);

    let (status, shown) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(shown["name"], "High CPU");
    assert_eq!(shown["enabled"], true);

    assert_eq!(shown["critical"], "cpu.usage > 90");
    assert_eq!(shown["warning"], Value::Null);
    assert_eq!(shown["summary"], "{{ hostname }} is busy");
    assert_eq!(shown["applies_to"], Value::Null);

    let mut changed = rule.clone();
    changed["warning"] = json!("cpu.usage > 50");
    assert_eq!(api(&server, "PUT", &path, &changed).await.0, 204);
    let (_, shown) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(shown["warning"], "cpu.usage > 50");

    let (status, list) = api(&server, "GET", "/api/v1/alert-rules", &Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    assert_eq!(api(&server, "DELETE", &path, &Value::Null).await.0, 204);
    assert_eq!(api(&server, "GET", &path, &Value::Null).await.0, 404);
    assert_eq!(api(&server, "DELETE", &path, &Value::Null).await.0, 404);
    assert_eq!(api(&server, "PUT", &path, &rule).await.0, 404);
    let (_, list) = api(&server, "GET", "/api/v1/alert-rules", &Value::Null).await;
    assert!(list.as_array().unwrap().is_empty());

    // A deleted rule's name can be used again.
    let (status, again) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 201, "{again}");
    assert_ne!(again["id"], created["id"]);
}

#[tokio::test]
async fn a_no_metrics_rule_can_be_managed_through_the_api() {
    let server = start().await;
    let rule = json!({
        "name": "Silent",
        "critical": "!reporting",
        "for_secs": 300,
    });

    let (status, created) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 201, "{created}");
    let path = format!("/api/v1/alert-rules/{}", created["id"]);
    let (_, shown) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(shown["critical"], "!reporting");
    assert_eq!(shown["for_secs"], 300);
    assert_eq!(shown["metric"], Value::Null);

    let mut with_metric = rule.clone();
    with_metric["name"] = json!("Silent CPU");
    with_metric["metric"] = json!("cpu.usage");
    let (status, body) = api(&server, "POST", "/api/v1/alert-rules", &with_metric).await;
    assert_eq!(status, 422);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("only a rule with a calculation takes a metric"),
        "{body}"
    );
}

#[tokio::test]
async fn the_api_refuses_bad_rules_and_says_why() {
    let server = start().await;
    let rule = json!({
        "name": "Bad",
        "warning": "nonsense.metric > 1",
        "for_secs": 0,
    });
    let (status, body) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 422);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("the warning condition: nonsense.metric isn't a metric"),
        "{body}"
    );
    let rule = json!({
        "name": "Bad",
        "warning": "clock.difference > 30",
        "for_secs": 0,
    });
    let (status, body) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 422);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("can't compare a length of time with a number"),
        "{body}"
    );

    let mut rule = rule;
    rule["warning"] = json!("cpu.usage > 1");
    rule["channels"] = json!([42]);
    let (status, body) = api(&server, "POST", "/api/v1/alert-rules", &rule).await;
    assert_eq!(status, 422);
    assert!(
        body["error"].as_str().unwrap().contains("channel 42"),
        "{body}"
    );
}

#[tokio::test]
async fn the_api_takes_a_webhook_url_but_never_gives_it_back() {
    let server = start().await;
    let channel = json!({
        "name": "Ops",
        "kind": "webhook",
        "target": "https://hooks.example.com/secret-token",
    });

    let (status, created) = api(&server, "POST", "/api/v1/notification-channels", &channel).await;
    assert_eq!(status, 201, "{created}");
    let path = format!("/api/v1/notification-channels/{}", created["id"]);

    let (status, shown) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(shown["target_preview"], "https://hooks.example.com/…");
    assert!(!shown.to_string().contains("secret-token"));

    let (_, list) = api(
        &server,
        "GET",
        "/api/v1/notification-channels",
        &Value::Null,
    )
    .await;
    assert!(!list.to_string().contains("secret-token"));

    let mut changed = channel.clone();
    changed["name"] = json!("Renamed");
    assert_eq!(api(&server, "PUT", &path, &changed).await.0, 204);
    assert_eq!(api(&server, "DELETE", &path, &Value::Null).await.0, 204);
    assert_eq!(api(&server, "GET", &path, &Value::Null).await.0, 404);
}

#[tokio::test]
async fn the_api_lists_open_and_resolved_alerts() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;

    let (status, alerts) = api(&test.server, "GET", "/api/v1/alerts", &Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(alerts["open"][0]["rule_name"], "High CPU");
    assert_eq!(alerts["resolved"].as_array().unwrap().len(), 0);

    test.cpu(MINUTE, 10.0).await;
    let (_, alerts) = api(&test.server, "GET", "/api/v1/alerts", &Value::Null).await;
    assert_eq!(alerts["open"].as_array().unwrap().len(), 0);
    assert_eq!(
        alerts["resolved"][0]["resolve_reason"],
        "The problem cleared"
    );
}

/// A long-running alert that just ended is among the latest to have ended, however
/// long ago it started.
#[tokio::test]
async fn ended_alerts_are_listed_by_when_they_ended() {
    let test = Harness::start().await;
    let rule = test
        .database()
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    let at = |minutes: i64| test.now + TimeDelta::minutes(minutes);
    let mut ids = Vec::new();
    for (series, started) in [("/long", at(0)), ("/short", at(10))] {
        let new = crate::alerting::NewAlert {
            rule_id: rule,
            severity: Severity::Critical,
            host_id: test.host.id(),
            series: Some(series.to_string()),
            value: None,
            summary: format!("{series} is full"),
            started_at: started,
            breached_at: started,
        };
        ids.push(
            test.database()
                .fire_alert(&new, &[])
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let (long, short) = (ids[0], ids[1]);
    let reason = "The problem cleared";
    let database = test.database();
    database
        .resolve_alert(short, at(11), reason, None)
        .await
        .unwrap();
    database
        .resolve_alert(long, at(60), reason, None)
        .await
        .unwrap();

    let latest = database.resolved_alerts(1).await.unwrap();
    assert_eq!(latest[0].id, long);
    let (_, alerts) = api(&test.server, "GET", "/api/v1/alerts", &Value::Null).await;
    let ended: Vec<i64> = alerts["resolved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|alert| alert["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ended, [long, short]);
}

#[tokio::test]
async fn the_api_lists_notifications_that_have_not_arrived() {
    let mut test = Harness::start().await;
    let hook = FakeOnCall::default();
    hook.statuses.lock().unwrap().push(500);
    let url = hook.start().await;
    let notifier = firing_on(&mut test, ChannelKind::Webhook, &url, Senders::default()).await;
    let path = "/api/v1/alerts/delivery-problems";

    let (status, problems) = api(&test.server, "GET", path, &Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(problems, json!([]));

    notifier.deliver_due(test.now).await.unwrap();
    let (_, problems) = api(&test.server, "GET", path, &Value::Null).await;
    assert_eq!(problems[0]["channel"], "On call");
    assert_eq!(problems[0]["event"], "firing");
    assert_eq!(problems[0]["state"], "pending");
    assert_eq!(problems[0]["attempts"], 1);
    assert_eq!(problems[0]["error"], "the webhook returned status 500");

    notifier
        .deliver_due(test.now + TimeDelta::seconds(30))
        .await
        .unwrap();
    let (_, problems) = api(&test.server, "GET", path, &Value::Null).await;
    assert_eq!(problems, json!([]), "sent, so no longer a problem");
}

#[test]
fn events_read_back_as_written() {
    assert_eq!(Event::parse(Event::Firing.as_str()).unwrap(), Event::Firing);
    assert_eq!(
        Event::parse(Event::Resolved.as_str()).unwrap(),
        Event::Resolved
    );
    assert!(Event::parse("test").is_err(), "tests are never queued");
}

// ---- checks the server runs itself

mod remote {
    use super::*;
    use crate::remote_checks::{LOCAL_HOST_ID, RemoteCheckInput, Scheduler};
    use maxnines_protocol::{Check, CheckKind};

    /// A server that knows about its built-in agent, as a real one does.
    async fn server() -> TestServer {
        let server = start_with_metrics().await;
        let local = server.state.database.load_hosts().await.unwrap();
        let local = local.into_iter().find(|a| a.id == LOCAL_HOST_ID).unwrap();
        server.state.registry.insert_for_test(local).await;
        server
    }

    fn scheduler(server: &TestServer) -> Scheduler {
        Scheduler::new(
            server.state.database.clone(),
            server.state.writer.clone(),
            server.state.registry.clone(),
            server.state.presence.clone(),
            server.state.check_results.clone(),
            server.state.metric_errors.clone(),
        )
    }

    fn tcp_input(host: &str, name: &str, target: &str) -> RemoteCheckInput {
        RemoteCheckInput {
            host_id: host.to_string(),
            check: Check::new(name, CheckKind::Tcp, target),
            interval: Duration::from_secs(60),
            enabled: true,
            read_stats: false,
            sign_in: Default::default(),
            grace: None,
        }
    }

    async fn run_due(scheduler: &mut Scheduler, now: Timestamp) -> usize {
        let started = scheduler.start_due(now).await.unwrap();
        let count = started.len();
        for task in started {
            task.await.unwrap();
        }
        count
    }

    fn open_port() -> (std::net::TcpListener, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap().to_string();
        (listener, target)
    }

    #[tokio::test]
    async fn a_check_runs_when_due_and_waits_for_its_interval() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let (_listener, target) = open_port();
        let input = tcp_input(&host, "db", &target);
        let created = server.state.database.create_remote_check(&input).await;
        let id = created.unwrap();
        let mut scheduler = scheduler(&server);

        let now = crate::times::now();
        assert_eq!(run_due(&mut scheduler, now).await, 1);
        assert_eq!(
            run_due(&mut scheduler, now + TimeDelta::seconds(59)).await,
            0
        );
        assert_eq!(
            run_due(&mut scheduler, now + TimeDelta::minutes(1)).await,
            1
        );
        assert_eq!(server.state.check_results.all()[&id]["up"], 1);
    }

    #[tokio::test]
    async fn a_changed_check_runs_at_once_and_then_on_its_new_interval() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let (_listener, target) = open_port();
        let input = RemoteCheckInput {
            interval: Duration::from_secs(86_400),
            ..tcp_input(&host, "db", &target)
        };
        let database = &server.state.database;
        let id = database.create_remote_check(&input).await.unwrap();
        let mut scheduler = scheduler(&server);
        let now = crate::times::now();
        assert_eq!(run_due(&mut scheduler, now).await, 1);
        let later = now + TimeDelta::seconds(10);
        assert_eq!(run_due(&mut scheduler, later).await, 0);

        let edited = RemoteCheckInput {
            interval: Duration::from_secs(10),
            ..input
        };
        assert!(database.update_remote_check(id, &edited).await.unwrap());

        assert_eq!(run_due(&mut scheduler, later).await, 1);
        let next = later + TimeDelta::seconds(10);
        assert_eq!(run_due(&mut scheduler, next).await, 1);
    }

    #[tokio::test]
    async fn checks_slower_than_their_interval_never_pile_up() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        // Connections are taken but never answered, so each check waits out its whole
        // time limit.
        let (_listener, target) = open_port();
        let address = format!("http://{target}/");
        let input = tcp_input(&host, "slow", &target);
        let database = &server.state.database;
        let checks = crate::remote_checks::MAX_RUNNING + 1;
        for number in 0..checks {
            let name = format!("slow {number}");
            let input = RemoteCheckInput {
                check: Check::new(&name, CheckKind::Http, &address),
                ..input.clone()
            };
            database.create_remote_check(&input).await.unwrap();
        }
        let mut scheduler = scheduler(&server);

        // The last has to wait for a slot, so this pass is still going.
        let pass = tokio::time::timeout(
            Duration::from_secs(1),
            scheduler.start_due(crate::times::now()),
        );
        assert!(
            pass.await.is_err(),
            "it started more than there are slots for"
        );
    }

    #[tokio::test]
    async fn a_disabled_check_does_not_run() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let (_listener, target) = open_port();
        let input = RemoteCheckInput {
            enabled: false,
            sign_in: Default::default(),
            ..tcp_input(&host, "db", &target)
        };
        server
            .state
            .database
            .create_remote_check(&input)
            .await
            .unwrap();

        assert_eq!(
            run_due(&mut scheduler(&server), crate::times::now()).await,
            0
        );
    }

    #[tokio::test]
    async fn a_deleted_checks_result_is_forgotten() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let (_listener, target) = open_port();
        let input = tcp_input(&host, "db", &target);
        let id = server
            .state
            .database
            .create_remote_check(&input)
            .await
            .unwrap();
        let mut scheduler = scheduler(&server);
        run_due(&mut scheduler, crate::times::now()).await;

        server.state.database.delete_remote_check(id).await.unwrap();
        run_due(&mut scheduler, crate::times::now()).await;
        assert!(server.state.check_results.all().is_empty());
    }

    #[tokio::test]
    async fn a_failing_server_check_can_alert_like_anything_else() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let target = CLOSED_ADDRESS.to_string();
        let input = tcp_input(&host, "db", &target);
        server
            .state
            .database
            .create_remote_check(&input)
            .await
            .unwrap();
        let rule = AlertRuleInput {
            name: "Check failing".to_string(),
            critical: Some("!check.up".to_string()),
            hold: TimeDelta::seconds(0),
            ..cpu_rule()
        };
        server
            .state
            .database
            .create_alert_rule(&rule)
            .await
            .unwrap();

        run_due(&mut scheduler(&server), crate::times::now()).await;

        let metric = crate::metrics::find("check.up").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server
            .state
            .metrics
            .newest(&metric, crate::times::now())
            .await
            .unwrap()
            .is_empty()
        {
            assert!(Instant::now() < deadline, "the result was never saved");
            sleep(Duration::from_millis(10)).await;
        }

        let mut evaluator = evaluator(&server, crate::times::now() - MINUTE * 60);
        evaluator.evaluate(crate::times::now()).await.unwrap();
        let open = server.state.database.open_alerts().await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].host_id, host);
        assert_eq!(open[0].summary, "Check failing on orders-db: db is no");
    }

    #[tokio::test]
    async fn the_built_in_agent_never_counts_as_offline() {
        let server = server().await;
        server
            .state
            .database
            .create_alert_rule(&offline_rule())
            .await
            .unwrap();

        let mut evaluator = evaluator(&server, crate::times::now() - MINUTE * 60);
        evaluator.evaluate(crate::times::now()).await.unwrap();
        assert!(
            server
                .state
                .database
                .open_alerts()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_built_in_agent_stays_out_of_lists_and_cannot_be_changed() {
        let server = server().await;
        let mut browser = Browser::default();

        for path in ["/hosts", "/metrics"] {
            let page = browser.get(&server, path).await;
            assert!(!page.body.contains("MaxNines server"), "{path}");
        }
        let page = browser.get(&server, "/hosts/server").await;
        assert_eq!(page.status, 404);
        let page = browser.get(&server, "/hosts/server/metrics").await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(!page.body.contains("Host details"));

        let response = server
            .http("GET", "/api/v1/hosts", Some(&server.api_key))
            .await;
        assert!(!response.contains("MaxNines server"));

        let revoked = server
            .state
            .registry
            .decide(LOCAL_HOST_ID, HostState::Revoked)
            .await;
        assert_eq!(revoked.unwrap(), None);
        assert!(server.state.registry.is_approved(LOCAL_HOST_ID).await);
    }

    const FIELDS: [(&str, &str); 6] = [
        ("name", "Site"),
        ("kind", "http"),
        ("target", "https://example.com/"),
        ("interval_secs", "120"),
        ("regex", "Welcome back"),
        ("enabled", "on"),
    ];

    #[tokio::test]
    async fn a_check_can_be_managed_from_its_form() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let mut browser = Browser::default();

        let mut fields = FIELDS.to_vec();
        fields.push(("host_id", &host));
        let page = browser
            .submit(&server, "/checks/new", "/checks", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);
        let saved = server.state.database.list_remote_checks().await.unwrap();
        assert_eq!(saved[0].input.check.regex.as_deref(), Some("Welcome back"));
        assert_eq!(saved[0].input.interval, Duration::from_secs(120));
        let id = saved[0].id;

        let page = browser.get(&server, "/checks").await;
        assert!(page.body.contains("Site"));
        assert!(page.body.contains("Waiting"), "{}", page.body);

        let edit = format!("/checks/{id}/edit");
        let page = browser.get(&server, &edit).await;
        assert!(
            page.body.contains(r#"value="Welcome back""#),
            "{}",
            page.body
        );

        fields[3] = ("interval_secs", "300");
        let page = browser
            .submit(&server, &edit, &format!("/checks/{id}"), &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);
        let saved = server.state.database.get_remote_check(id).await.unwrap();
        assert_eq!(saved.unwrap().input.interval, Duration::from_secs(300));

        // Its host stays, and is where it goes back to.
        let delete = format!("/checks/{id}/delete");
        let page = browser.submit(&server, &edit, &delete, &[]).await;
        assert_eq!(page.status, 303);
        let host_page = format!("/hosts/{host}");
        assert_eq!(page.header("location"), Some(host_page.as_str()));
        assert!(server.state.registry.get(&host).await.is_some());
        assert!(
            server
                .state
                .database
                .list_remote_checks()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_bad_check_keeps_what_was_typed_and_says_why() {
        let server = server().await;
        let mut fields = FIELDS.to_vec();
        fields[2] = ("target", "example.com");

        let page = Browser::default()
            .submit(&server, "/checks/new", "/checks", &fields)
            .await;
        assert_eq!(page.status, 422);
        assert!(page.body.contains("starting with http"), "{}", page.body);
        assert!(page.body.contains(r#"value="Site""#));
    }

    #[tokio::test]
    async fn two_checks_about_one_host_cannot_share_a_name() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let mut fields = FIELDS.to_vec();
        fields.push(("host_id", &host));
        let mut browser = Browser::default();
        browser
            .submit(&server, "/checks/new", "/checks", &fields)
            .await;
        let page = browser
            .submit(&server, "/checks/new", "/checks", &fields)
            .await;
        assert_eq!(page.status, 422);
        assert!(page.body.contains("already exists"), "{}", page.body);
    }

    #[tokio::test]
    async fn check_forms_refuse_a_bad_csrf_token() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let input = tcp_input(&host, "db", "example.com:80");
        let id = server
            .state
            .database
            .create_remote_check(&input)
            .await
            .unwrap();
        let mut browser = Browser::default();
        browser.get(&server, "/checks/new").await;

        for path in [
            "/checks".to_string(),
            format!("/checks/{id}"),
            format!("/checks/{id}/delete"),
        ] {
            let page = browser
                .post(&server, &path, &[("authenticity_token", "wrong")])
                .await;
            assert_eq!(page.status, 403, "{path}");
        }
        assert_eq!(
            server
                .state
                .database
                .list_remote_checks()
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn results_show_on_the_checks_page_and_the_checks_own_page() {
        let server = server().await;
        let host = host_without_agent(&server, "orders-db").await;
        let target = CLOSED_ADDRESS.to_string();
        let input = tcp_input(&host, "<b>db</b>", &target);
        let created = server.state.database.create_remote_check(&input).await;
        let id = created.unwrap();
        run_due(&mut scheduler(&server), crate::times::now()).await;

        let mut browser = Browser::default();
        let own = format!("/checks/{id}");
        for path in ["/checks", own.as_str()] {
            let page = browser.get(&server, path).await;
            assert_eq!(page.status, 200, "{path}");
            assert!(page.body.contains("Down"), "{path}: {}", page.body);
            assert!(page.body.contains("connect"), "{path}");
            assert!(!page.body.contains("<b>db"), "{path}");
        }

        // A chart's numbers can be asked for one check.
        let data = format!("/hosts/{host}/metrics/check.up?range=1h&series=nothing-called-this");
        let page = browser.get(&server, &data).await;
        assert_eq!(page.status, 200);
        assert!(page.body.contains("No data in this range"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_api_manages_checks_and_needs_the_token() {
        let server = server().await;
        let response = server.http("GET", "/api/v1/remote-checks", None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");

        let body = json!({
            "check": { "name": "db", "kind": "tcp", "target": "example.com:80" },
            "interval_secs": 60,
        });
        let (status, created) = api(&server, "POST", "/api/v1/remote-checks", &body).await;
        assert_eq!(status, 201, "{created}");
        let path = format!("/api/v1/remote-checks/{}", created["id"]);

        let (status, shown) = api(&server, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(shown["check"]["target"], "example.com:80");
        assert_eq!(shown["enabled"], true);

        let mut changed = body.clone();
        changed["interval_secs"] = json!(120);
        assert_eq!(api(&server, "PUT", &path, &changed).await.0, 204);

        changed["interval_secs"] = json!(1);
        let (status, refused) = api(&server, "PUT", &path, &changed).await;
        assert_eq!(status, 422);
        assert!(
            refused["error"].as_str().unwrap().contains("interval"),
            "{refused}"
        );

        assert_eq!(api(&server, "DELETE", &path, &Value::Null).await.0, 204);
        assert_eq!(api(&server, "GET", &path, &Value::Null).await.0, 404);
    }

    #[tokio::test]
    async fn check_pages_keep_the_strict_security_policy() {
        let server = server().await;
        let mut browser = Browser::default();
        for path in ["/checks", "/checks/new"] {
            let page = browser.get(&server, path).await;
            let policy = page.header("content-security-policy").unwrap();
            assert!(policy.starts_with("default-src 'none'"), "{path}");
            assert!(page.has_only_our_scripts(), "{path}");
            assert!(!page.body.contains(" style="), "{path}");
        }
    }
}

// ---- the redesigned pages

mod silences {
    use super::*;
    use crate::silences::SilenceInput;

    const HOUR: TimeDelta = TimeDelta::hours(1);

    fn silence(filter: &str) -> SilenceInput {
        SilenceInput {
            rule_id: None,
            filter: crate::text::non_blank(filter),
            all_alerts: filter.is_empty(),
            series: None,
            reason: "Upgrading".to_string(),
            duration: HOUR,
        }
    }

    /// Delivers notifications at `offset`, and says how many have arrived in all.
    async fn deliver(
        test: &Harness,
        notifier: &Notifier,
        hook: &FakeOnCall,
        offset: TimeDelta,
    ) -> usize {
        notifier.deliver_due(test.now + offset).await.unwrap();
        hook.events().len()
    }

    async fn on_a_webhook(test: &mut Harness, hook: &FakeOnCall) -> Notifier {
        let url = hook.start().await;
        firing_on(test, ChannelKind::Webhook, &url, Senders::default()).await
    }

    #[tokio::test]
    async fn a_silenced_alert_still_fires_but_nobody_is_told() {
        let mut test = Harness::start().await;
        test.database()
            .create_silence(&silence(""), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );
        assert_eq!(test.open().await.len(), 1);
    }

    /// Deleting a rule takes its silences with it. Its alerts have to end in the
    /// same step, or the notifications the silence was holding back would go out
    /// in the moments before the evaluator closed them.
    #[tokio::test]
    async fn deleting_a_silenced_rule_tells_nobody() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        let rule = test.open().await[0].rule_id;
        let silence = SilenceInput {
            rule_id: Some(rule),
            ..silence("")
        };
        test.database()
            .create_silence(&silence, "sam", test.now)
            .await
            .unwrap();
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );

        test.database()
            .delete_alert_rule(rule, test.now + TimeDelta::seconds(2))
            .await
            .unwrap();

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(3)).await,
            0
        );
        assert!(test.open().await.is_empty());
        assert_eq!(
            test.resolved().await[0].resolve_reason.as_deref(),
            Some("The rule was deleted or disabled")
        );
    }

    /// The evaluator can end an alert between the notifier reading the queue and
    /// holding a notification from it. Holding it anyway would send it as a new
    /// alert when the silence ended, with nothing ever closing it.
    #[tokio::test]
    async fn a_hold_decided_before_the_alert_ended_does_not_happen() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        let due = test.database().due_deliveries(test.now, 16).await.unwrap();
        assert_eq!(due.len(), 1);

        test.cpu(MINUTE, 10.0).await;
        test.database().hold_delivery(&due[0]).await.unwrap();

        assert!(test.database().held_deliveries().await.unwrap().is_empty());
        assert_eq!(
            deliver(&test, &notifier, &hook, MINUTE + TimeDelta::seconds(1)).await,
            0
        );
        assert_eq!(deliver(&test, &notifier, &hook, HOUR + MINUTE).await, 0);
    }

    #[tokio::test]
    async fn notifications_go_out_when_the_silence_ends_if_it_is_still_firing() {
        let mut test = Harness::start().await;
        test.database()
            .create_silence(&silence(""), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );

        assert_eq!(
            deliver(&test, &notifier, &hook, HOUR + TimeDelta::seconds(1)).await,
            1
        );
        assert_eq!(
            deliver(&test, &notifier, &hook, HOUR + TimeDelta::seconds(2)).await,
            1
        );
    }

    #[tokio::test]
    async fn ending_a_silence_early_lets_notifications_go() {
        let mut test = Harness::start().await;
        let id = test
            .database()
            .create_silence(&silence(""), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );

        let ended = test
            .database()
            .end_silence(id, test.now + TimeDelta::seconds(2))
            .await;
        assert!(ended.unwrap());

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(3)).await,
            1
        );
    }

    #[tokio::test]
    async fn an_alert_that_ends_during_a_silence_is_never_mentioned() {
        let mut test = Harness::start().await;
        test.database()
            .create_silence(&silence(""), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );

        let open = test.open().await;
        let resolved = test.database().resolve_alert(
            open[0].id,
            test.now + TimeDelta::seconds(2),
            "Fixed",
            None,
        );
        resolved.await.unwrap();

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(3)).await,
            0
        );
        assert_eq!(
            deliver(&test, &notifier, &hook, HOUR + TimeDelta::seconds(1)).await,
            0
        );
    }

    #[tokio::test]
    async fn an_alert_that_starts_and_ends_between_passes_is_never_mentioned() {
        let mut test = Harness::start().await;
        test.database()
            .create_silence(&silence(""), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;

        let open = test.open().await;
        let resolved = test.database().resolve_alert(
            open[0].id,
            test.now + TimeDelta::milliseconds(500),
            "Fixed",
            None,
        );
        resolved.await.unwrap();

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(2)).await,
            0
        );
        assert_eq!(
            deliver(&test, &notifier, &hook, HOUR + TimeDelta::seconds(1)).await,
            0
        );
    }

    #[tokio::test]
    async fn whoever_was_told_it_started_hears_it_ended_even_during_a_silence() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;
        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            1
        );

        test.database()
            .create_silence(&silence(""), "sam", test.now + TimeDelta::seconds(2))
            .await
            .unwrap();
        let open = test.open().await;
        let resolved = test.database().resolve_alert(
            open[0].id,
            test.now + TimeDelta::seconds(3),
            "Fixed",
            None,
        );
        resolved.await.unwrap();

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(4)).await,
            2
        );
    }

    #[tokio::test]
    async fn a_silence_only_covers_the_hosts_in_its_filter() {
        let mut test = Harness::start().await;
        test.database()
            .create_silence(&silence("hostname=db*"), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            1
        );
    }

    #[tokio::test]
    async fn a_silence_can_follow_a_fact() {
        let mut test = Harness::start().await;
        let facts = BTreeMap::from([("os.family".to_string(), json!("linux"))]);
        test.database()
            .record_facts(&test.id(), &facts, test.now)
            .await
            .unwrap();
        test.database()
            .create_silence(&silence("os=linux"), "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            0
        );
    }

    #[tokio::test]
    async fn a_silence_for_one_rule_leaves_the_others_alone() {
        let mut test = Harness::start().await;
        let other = AlertRuleInput {
            name: "Something else".to_string(),
            ..cpu_rule()
        };
        let other = test.database().create_alert_rule(&other).await.unwrap();
        let input = SilenceInput {
            rule_id: Some(other),
            ..silence("")
        };
        test.database()
            .create_silence(&input, "sam", test.now)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let notifier = on_a_webhook(&mut test, &hook).await;

        assert_eq!(
            deliver(&test, &notifier, &hook, TimeDelta::seconds(1)).await,
            1
        );
    }

    #[tokio::test]
    async fn deleting_a_rule_ends_its_silences_rather_than_widening_them() {
        let test = Harness::start().await;
        let rule = test.database().create_alert_rule(&cpu_rule()).await;
        let rule = rule.unwrap();
        let input = SilenceInput {
            rule_id: Some(rule),
            ..silence("")
        };
        let id = test
            .database()
            .create_silence(&input, "sam", test.now)
            .await;
        let id = id.unwrap();

        test.database()
            .delete_alert_rule(rule, test.now)
            .await
            .unwrap();

        assert_eq!(test.database().get_silence(id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_alerts_page_offers_a_silence_for_the_alert_and_shows_one_running() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        on_a_webhook(&mut test, &hook).await;

        let rule = test.database().list_alert_rules().await.unwrap()[0].id;
        let page = Browser::default().get(&test.server, "/alerts").await;
        assert!(
            page.body
                .contains(&format!("/alerts/silences/new?rule_id={rule}")),
            "{}",
            page.body
        );

        test.database()
            .create_silence(&silence(""), "sam", crate::times::now())
            .await
            .unwrap();
        let page = Browser::default().get(&test.server, "/alerts").await;
        assert!(page.body.contains("silenced until"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_form_starts_from_the_alert_and_saves_who_asked() {
        let test = Harness::start().await;
        let rule = test
            .database()
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let mut browser = Browser::default();
        let form = format!("/alerts/silences/new?rule_id={rule}&filter=hostname%3Dweb-1");
        let form = form.as_str();

        let page = browser.get(&test.server, form).await;
        assert!(
            page.body.contains("value=\"hostname=web-1\""),
            "{}",
            page.body
        );
        let chosen = format!("value=\"{rule}\" selected");
        assert!(page.body.contains(&chosen), "{}", page.body);

        let rule_id = rule.to_string();
        let fields = [
            ("reason", "Upgrading"),
            ("rule_id", rule_id.as_str()),
            ("filter", "hostname=web-1"),
            ("duration_secs", "3600"),
        ];
        let page = browser
            .submit(&test.server, form, "/alerts/silences", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);

        let silences = test
            .database()
            .active_silences(crate::times::now())
            .await
            .unwrap();
        assert_eq!(silences.len(), 1);
        assert_eq!(silences[0].rule_id, Some(rule));
        assert!(!silences[0].created_by.is_empty());

        let page = browser.get(&test.server, "/alerts/silences").await;
        assert!(page.body.contains("Upgrading"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_form_explains_what_is_wrong_and_keeps_what_was_typed() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let form = "/alerts/silences/new";
        let fields = [
            ("reason", "  "),
            ("rule_id", ""),
            ("filter", "hostname=db*"),
            ("duration_secs", "3600"),
        ];

        let page = browser
            .submit(&test.server, form, "/alerts/silences", &fields)
            .await;

        assert_eq!(page.status, 422);
        assert!(page.body.contains("needs a reason"), "{}", page.body);
        assert!(page.body.contains("hostname=db*"), "{}", page.body);
    }

    #[tokio::test]
    async fn a_silence_can_be_ended_from_its_page() {
        let test = Harness::start().await;
        let id = test
            .database()
            .create_silence(&silence(""), "sam", crate::times::now())
            .await;
        let id = id.unwrap();
        let mut browser = Browser::default();
        let path = format!("/alerts/silences/{id}/end");

        let page = browser
            .submit(&test.server, "/alerts/silences", &path, &[])
            .await;

        assert_eq!(page.status, 303, "{}", page.body);
        let active = test
            .database()
            .active_silences(crate::times::now() + TimeDelta::milliseconds(1))
            .await
            .unwrap();
        assert!(active.is_empty());
    }

    #[tokio::test]
    async fn the_api_starts_lists_and_ends_silences() {
        let test = Harness::start().await;
        let server = &test.server;

        let body =
            json!({ "filter": "hostname=web*", "reason": "Upgrading", "duration_secs": 3600 });
        let (status, created) = api(server, "POST", "/api/v1/silences", &body).await;
        assert_eq!(status, 201, "{created}");
        let id = created["id"].as_i64().unwrap();

        let (status, listed) = api(server, "GET", "/api/v1/silences", &Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(listed["active"][0]["id"], id);
        assert_eq!(listed["active"][0]["created_by"], "test@example.com");

        let path = format!("/api/v1/silences/{id}");
        let (status, shown) = api(server, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(shown["reason"], "Upgrading");

        let (status, _) = api(server, "POST", &format!("{path}/end"), &Value::Null).await;
        assert_eq!(status, 204);
        let (status, _) = api(server, "POST", &format!("{path}/end"), &Value::Null).await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn the_api_refuses_a_silence_for_a_rule_that_does_not_exist() {
        let test = Harness::start().await;
        let body = json!({ "rule_id": 99, "reason": "Upgrading", "duration_secs": 3600 });

        let (status, refused) = api(&test.server, "POST", "/api/v1/silences", &body).await;

        assert_eq!(status, 422);
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("no alert rule 99")
        );
    }

    #[tokio::test]
    async fn a_silence_for_every_alert_has_to_say_so() {
        let test = Harness::start().await;
        let server = &test.server;

        // Leaving everything out doesn't silence everything.
        let body = json!({ "reason": "Moving data centres", "duration_secs": 3600 });
        let (status, refused) = api(server, "POST", "/api/v1/silences", &body).await;
        assert_eq!(status, 422, "{refused}");
        let error = refused["error"].as_str().unwrap();
        assert!(error.contains("Choose what the silence covers"), "{error}");
        assert!(
            test.database()
                .active_silences(crate::times::now())
                .await
                .unwrap()
                .is_empty()
        );

        // Saying so does.
        let body =
            json!({ "all_alerts": true, "reason": "Moving data centres", "duration_secs": 3600 });
        let (status, created) = api(server, "POST", "/api/v1/silences", &body).await;
        assert_eq!(status, 201, "{created}");
        let path = format!("/api/v1/silences/{}", created["id"]);
        let (_, shown) = api(server, "GET", &path, &Value::Null).await;
        assert_eq!(shown["all_alerts"], true, "{shown}");

        // One that names something isn't for every alert, and can't say it is.
        let body = json!({
            "all_alerts": true,
            "filter": "hostname=web*",
            "reason": "Upgrading",
            "duration_secs": 3600
        });
        let (status, refused) = api(server, "POST", "/api/v1/silences", &body).await;
        assert_eq!(status, 422, "{refused}");
        let error = refused["error"].as_str().unwrap();
        assert!(error.contains("can't also name"), "{error}");
    }

    #[tokio::test]
    async fn the_form_silences_everything_only_when_every_alert_is_chosen() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let form = "/alerts/silences/new";
        let mut fields = vec![
            ("reason", "Moving data centres"),
            ("rule_id", ""),
            ("filter", ""),
            ("series", ""),
            ("duration_secs", "3600"),
        ];

        let page = browser
            .submit(&test.server, form, "/alerts/silences", &fields)
            .await;
        assert_eq!(page.status, 422);
        assert!(page.body.contains("choose every alert"), "{}", page.body);
        assert!(
            test.database()
                .active_silences(crate::times::now())
                .await
                .unwrap()
                .is_empty()
        );

        fields.push(("all_alerts", "on"));
        let page = browser
            .submit(&test.server, form, "/alerts/silences", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);
        let silences = test
            .database()
            .active_silences(crate::times::now())
            .await
            .unwrap();
        assert_eq!(silences.len(), 1);
        assert!(silences[0].all_alerts);
    }

    #[tokio::test]
    async fn the_alerts_page_offers_a_silence_for_just_that_series() {
        let test = Harness::start().await;
        let database = test.database();
        let rule = database.create_alert_rule(&cpu_rule()).await.unwrap();
        let new = crate::alerting::NewAlert {
            rule_id: rule,
            severity: crate::alerting::Severity::Critical,
            host_id: crate::remote_checks::FLEET_HOST_ID.to_string(),
            series: Some("nginx.service".to_string()),
            value: Some(0.0),
            summary: "Service nginx.service is failed".to_string(),
            started_at: crate::times::now() - TimeDelta::seconds(30),
            breached_at: crate::times::now() - TimeDelta::seconds(30),
        };
        database.fire_alert(&new, &[]).await.unwrap();

        let page = Browser::default().get(&test.server, "/alerts").await;
        assert!(
            page.body.contains(&format!(
                "/alerts/silences/new?rule_id={rule}&amp;series=nginx.service"
            )),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn the_api_says_which_silence_covers_an_alert() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        on_a_webhook(&mut test, &hook).await;
        let id = test
            .database()
            .create_silence(&silence(""), "sam", crate::times::now())
            .await;
        let id = id.unwrap();

        let (_, alerts) = api(&test.server, "GET", "/api/v1/alerts", &Value::Null).await;

        assert_eq!(alerts["open"][0]["silence_id"], id);
        assert_eq!(alerts["open"][0]["rule_name"], "High CPU");
    }
}

mod maintenance_windows {
    use super::*;
    use crate::maintenance::MaintenanceWindowInput;

    /// Every day from midnight UTC, so `test.now` falls inside it unless a test runs
    /// right at the end of the day.
    fn all_day() -> MaintenanceWindowInput {
        MaintenanceWindowInput {
            name: "Patching".to_string(),
            rule_id: None,
            filter: None,
            all_alerts: true,
            days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
                .map(String::from)
                .to_vec(),
            start_time: "00:00".to_string(),
            duration: TimeDelta::seconds(24 * 60 * 60),
            time_zone: "UTC".to_string(),
        }
    }

    #[tokio::test]
    async fn a_window_keeps_notifications_back_until_it_is_gone() {
        let mut test = Harness::start().await;
        let window = test.database().create_maintenance_window(&all_day()).await;
        let window = window.unwrap();
        let hook = FakeOnCall::default();
        let url = hook.start().await;
        let notifier = firing_on(&mut test, ChannelKind::Webhook, &url, Senders::default()).await;

        notifier.deliver_due(test.now).await.unwrap();
        assert!(hook.events().is_empty());
        assert_eq!(test.open().await.len(), 1);

        test.database()
            .delete_maintenance_window(window)
            .await
            .unwrap();
        notifier
            .deliver_due(test.now + TimeDelta::seconds(1))
            .await
            .unwrap();
        notifier
            .deliver_due(test.now + TimeDelta::seconds(2))
            .await
            .unwrap();
        assert_eq!(hook.events().len(), 1);
    }

    #[tokio::test]
    async fn a_window_only_covers_its_hosts() {
        let mut test = Harness::start().await;
        let input = MaintenanceWindowInput {
            filter: Some("hostname=db*".to_string()),
            ..all_day()
        };
        test.database()
            .create_maintenance_window(&input)
            .await
            .unwrap();
        let hook = FakeOnCall::default();
        let url = hook.start().await;
        let notifier = firing_on(&mut test, ChannelKind::Webhook, &url, Senders::default()).await;

        notifier.deliver_due(test.now).await.unwrap();

        assert_eq!(hook.events().len(), 1);
    }

    #[tokio::test]
    async fn deleting_a_rule_deletes_its_windows() {
        let test = Harness::start().await;
        let rule = test
            .database()
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let input = MaintenanceWindowInput {
            rule_id: Some(rule),
            ..all_day()
        };
        let id = test
            .database()
            .create_maintenance_window(&input)
            .await
            .unwrap();

        test.database()
            .delete_alert_rule(rule, test.now)
            .await
            .unwrap();

        let found = test.database().get_maintenance_window(id).await.unwrap();
        assert_eq!(found, None);
    }

    #[tokio::test]
    async fn the_api_manages_windows_and_says_which_covers_an_alert() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let url = hook.start().await;
        firing_on(&mut test, ChannelKind::Webhook, &url, Senders::default()).await;
        let server = &test.server;

        let mut body = serde_json::to_value(all_day()).unwrap();
        let (status, created) = api(server, "POST", "/api/v1/maintenance-windows", &body).await;
        assert_eq!(status, 201, "{created}");
        let id = created["id"].as_i64().unwrap();
        let path = format!("/api/v1/maintenance-windows/{id}");

        let (_, alerts) = api(server, "GET", "/api/v1/alerts", &Value::Null).await;
        assert_eq!(alerts["open"][0]["maintenance_window_id"], id);
        assert_eq!(alerts["open"][0]["silence_id"], Value::Null);

        body["name"] = json!("Renamed");
        let (status, _) = api(server, "PUT", &path, &body).await;
        assert_eq!(status, 204);
        let (status, shown) = api(server, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(shown["name"], "Renamed");
        let (_, listed) = api(server, "GET", "/api/v1/maintenance-windows", &Value::Null).await;
        assert_eq!(listed[0]["id"], id);

        // It covers every alert, said so when it was made and when it's shown, so what
        // comes back can be sent back.
        assert_eq!(shown["all_alerts"], true, "{shown}");
        body["all_alerts"] = json!(false);
        let (status, refused) = api(server, "PUT", &path, &body).await;
        assert_eq!(status, 422, "{refused}");
        let error = refused["error"].as_str().unwrap();
        assert!(
            error.contains("Choose what the maintenance window covers"),
            "{error}"
        );
        body["all_alerts"] = json!(true);

        body["time_zone"] = json!("Mars/Olympus");
        let (status, _) = api(server, "PUT", &path, &body).await;
        assert_eq!(status, 422);

        let (status, _) = api(server, "DELETE", &path, &Value::Null).await;
        assert_eq!(status, 204);
        let (status, _) = api(server, "GET", &path, &Value::Null).await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn windows_are_added_changed_and_deleted_on_the_pages() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let fields = [
            ("name", "Weekly patching"),
            ("rule_id", ""),
            ("filter", "env=staging"),
            ("day_sun", "on"),
            ("day_sat", "on"),
            ("start_time", "02:00"),
            ("duration_minutes", "120"),
            ("time_zone", "Europe/London"),
        ];

        let form = "/alerts/maintenance/new";
        // Its zone is chosen from a list by region, starting at UTC, as a profile's is.
        let page = browser.get(&test.server, form).await;
        assert!(page.body.contains(r#"<select name="time_zone" required>"#));
        assert!(page.body.contains(r#"<optgroup label="Europe">"#));
        assert!(
            page.body
                .contains(r#"<option value="UTC" selected>UTC</option>"#)
        );
        let page = browser
            .submit(&test.server, form, "/alerts/maintenance", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);

        let windows = test.database().list_maintenance_windows().await.unwrap();
        assert_eq!(windows[0].window.days, ["sat", "sun"]);
        let id = windows[0].id;

        let page = browser.get(&test.server, "/alerts/silences").await;
        assert!(page.body.contains("Weekly patching"), "{}", page.body);
        assert!(
            page.body.contains("Saturday, Sunday at 02:00"),
            "{}",
            page.body
        );

        let edit = format!("/alerts/maintenance/{id}/edit");
        let page = browser.get(&test.server, &edit).await;
        assert!(
            page.body
                .contains("<option value=\"Europe/London\" selected>Europe/London</option>"),
            "{}",
            page.body
        );
        assert!(
            page.body.contains("name=\"day_sun\" checked"),
            "{}",
            page.body
        );

        let changed = [
            ("name", "Monthly"),
            ("filter", "env=staging"),
            ("day_mon", "on"),
            ("start_time", "03:00"),
            ("duration_minutes", "60"),
            ("time_zone", "UTC"),
        ];
        let path = format!("/alerts/maintenance/{id}");
        let page = browser.submit(&test.server, &edit, &path, &changed).await;
        assert_eq!(page.status, 303, "{}", page.body);
        let found = test
            .database()
            .get_maintenance_window(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.window.name, "Monthly");

        let path = format!("/alerts/maintenance/{id}/delete");
        let page = browser.submit(&test.server, &edit, &path, &[]).await;
        assert_eq!(page.status, 303, "{}", page.body);
        assert!(
            test.database()
                .list_maintenance_windows()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_form_explains_what_is_wrong_and_keeps_what_was_typed() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let fields = [
            ("name", "Weekly patching"),
            ("start_time", "02:00"),
            ("duration_minutes", "120"),
            ("time_zone", "UTC"),
        ];
        let form = "/alerts/maintenance/new";

        let page = browser
            .submit(&test.server, form, "/alerts/maintenance", &fields)
            .await;

        assert_eq!(page.status, 422);
        assert!(page.body.contains("at least one day"), "{}", page.body);
        assert!(page.body.contains("Weekly patching"), "{}", page.body);
    }
}

mod reminders {
    use super::*;
    use crate::silences::SilenceInput;

    const HOUR: TimeDelta = TimeDelta::hours(1);

    /// A firing alert that's been delivered to a channel, on a rule with hourly reminders.
    async fn firing(
        test: &mut Harness,
        hook: &FakeOnCall,
        kind: ChannelKind,
        target: &str,
    ) -> Notifier {
        let url = hook.start().await;
        let target = if target.is_empty() {
            url.as_str()
        } else {
            target
        };
        let channel = ChannelInput {
            name: "Ops".to_string(),
            kind,
            target: target.to_string(),
            credential: None,
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        };
        let channel = test.database().create_channel(&channel).await.unwrap();
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(0),
            channels: vec![channel],
            remind_every: Some(TimeDelta::seconds(3600)),
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        test.cpu(TimeDelta::zero(), 95.0).await;
        let senders = Senders {
            pagerduty_url: Some(url),
            ..Senders::default()
        };
        let notifier = Notifier::new(test.database().clone(), senders);
        notifier.deliver_due(test.now).await.unwrap();
        notifier
    }

    async fn at(test: &Harness, notifier: &Notifier, offset: TimeDelta) {
        notifier.deliver_due(test.now + offset).await.unwrap();
    }

    #[tokio::test]
    async fn a_reminder_goes_out_each_time_the_wait_passes() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        assert_eq!(hook.events().len(), 1);

        at(&test, &notifier, HOUR - TimeDelta::seconds(1)).await;
        assert_eq!(hook.events().len(), 1, "it's too soon");

        at(&test, &notifier, HOUR).await;
        let events = hook.events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["event"], "reminder");
        assert!(
            events[1]["text"]
                .as_str()
                .unwrap()
                .starts_with("Still firing: ")
        );

        at(&test, &notifier, HOUR + TimeDelta::seconds(1)).await;
        assert_eq!(hook.events().len(), 2, "the wait starts again");

        at(&test, &notifier, HOUR * 2).await;
        assert_eq!(hook.events().len(), 3);
    }

    #[tokio::test]
    async fn no_reminders_without_the_setting_on_the_rule() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let url = hook.start().await;
        let notifier = firing_on(&mut test, ChannelKind::Webhook, &url, Senders::default()).await;
        notifier.deliver_due(test.now).await.unwrap();

        at(&test, &notifier, HOUR * 100).await;

        assert_eq!(hook.events().len(), 1);
    }

    #[tokio::test]
    async fn acknowledging_stops_reminders_and_undoing_it_starts_them_again() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let id = test.open().await[0].id;

        assert!(
            test.database()
                .acknowledge_alert(id, "sam", test.now)
                .await
                .unwrap()
        );
        at(&test, &notifier, HOUR * 2).await;
        assert_eq!(hook.events().len(), 1);

        assert!(test.database().unacknowledge_alert(id).await.unwrap());
        at(&test, &notifier, HOUR * 3).await;
        assert_eq!(hook.events().len(), 2);
    }

    #[tokio::test]
    async fn the_first_to_acknowledge_stays_on_it() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let id = test.open().await[0].id;

        test.database()
            .acknowledge_alert(id, "sam", test.now)
            .await
            .unwrap();
        test.database()
            .acknowledge_alert(id, "alex", test.now)
            .await
            .unwrap();

        let open = test.open().await;
        assert_eq!(open[0].acknowledged_by.as_deref(), Some("sam"));
        assert_eq!(open[0].acknowledged_at, Some(test.now));
    }

    #[tokio::test]
    async fn an_alert_that_has_ended_can_not_be_acknowledged() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let id = test.open().await[0].id;
        test.database()
            .resolve_alert(id, test.now, "Fixed", None)
            .await
            .unwrap();

        assert!(
            !test
                .database()
                .acknowledge_alert(id, "sam", test.now)
                .await
                .unwrap()
        );
        assert!(!test.database().unacknowledge_alert(id).await.unwrap());
    }

    #[tokio::test]
    async fn on_call_services_are_left_to_repeat_for_themselves() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = firing(&mut test, &hook, ChannelKind::PagerDuty, PAGERDUTY_KEY).await;
        assert_eq!(hook.events().len(), 1);

        at(&test, &notifier, HOUR * 5).await;

        assert_eq!(hook.events().len(), 1);
    }

    #[tokio::test]
    async fn a_silence_stops_reminders() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let input = SilenceInput {
            rule_id: None,
            filter: None,
            all_alerts: true,
            series: None,
            reason: "Upgrading".to_string(),
            duration: TimeDelta::seconds(3 * 3600),
        };
        test.database()
            .create_silence(&input, "sam", test.now)
            .await
            .unwrap();

        at(&test, &notifier, HOUR * 2).await;
        assert_eq!(hook.events().len(), 1);

        at(&test, &notifier, HOUR * 3).await;
        assert_eq!(
            hook.events().len(),
            2,
            "it's still firing once the silence is over"
        );
    }

    #[tokio::test]
    async fn a_reminder_still_waiting_when_the_alert_ends_is_dropped() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        let notifier = firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        hook.statuses.lock().unwrap().push(500);
        at(&test, &notifier, HOUR).await;
        assert_eq!(
            hook.events().len(),
            2,
            "the reminder failed and waits to retry"
        );

        let id = test.open().await[0].id;
        test.database()
            .resolve_alert(id, test.now + HOUR, "Fixed", None)
            .await
            .unwrap();
        at(&test, &notifier, HOUR * 2).await;
        at(&test, &notifier, HOUR * 2 + TimeDelta::seconds(1)).await;

        let events = hook.events();
        assert_eq!(events.len(), 3, "{events:?}");
        assert_eq!(events[2]["event"], "resolved");
    }

    #[tokio::test]
    async fn someone_can_acknowledge_from_the_alerts_page() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let id = test.open().await[0].id;
        let mut browser = Browser::default();

        let path = format!("/alerts/{id}/acknowledge");
        let page = browser.submit(&test.server, "/alerts", &path, &[]).await;
        assert_eq!(page.status, 303, "{}", page.body);

        let page = browser.get(&test.server, "/alerts").await;
        assert!(page.body.contains("acknowledged by"), "{}", page.body);
        assert!(page.body.contains("Undo"), "{}", page.body);

        let path = format!("/alerts/{id}/unacknowledge");
        browser.submit(&test.server, "/alerts", &path, &[]).await;
        assert_eq!(test.open().await[0].acknowledged_by, None);
    }

    #[tokio::test]
    async fn the_api_acknowledges_as_the_keys_owner() {
        let mut test = Harness::start().await;
        let hook = FakeOnCall::default();
        firing(&mut test, &hook, ChannelKind::Webhook, "").await;
        let id = test.open().await[0].id;
        let path = format!("/api/v1/alerts/{id}");

        let (status, _) = api(
            &test.server,
            "POST",
            &format!("{path}/acknowledge"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 204);
        let (_, alerts) = api(&test.server, "GET", "/api/v1/alerts", &Value::Null).await;
        assert_eq!(alerts["open"][0]["acknowledged_by"], "test@example.com");

        let (status, _) = api(
            &test.server,
            "POST",
            &format!("{path}/unacknowledge"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 204);
        let (status, _) = api(
            &test.server,
            "POST",
            "/api/v1/alerts/99/acknowledge",
            &Value::Null,
        )
        .await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn the_rule_form_sets_reminders_in_minutes() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let fields = [
            ("name", "Busy"),
            ("warning", "cpu.usage > 90"),
            ("for_secs", "60"),
            ("enabled", "on"),
            ("remind_every_minutes", "30"),
        ];
        let form = "/alerts/rules/new";

        let page = browser
            .submit(&test.server, form, "/alerts/rules", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);

        let rules = test.database().list_alert_rules().await.unwrap();
        assert_eq!(rules[0].rule.remind_every, Some(TimeDelta::minutes(30)));
        let edit = format!("/alerts/rules/{}/edit", rules[0].id);
        let page = browser.get(&test.server, &edit).await;
        assert!(
            page.body
                .contains("name=\"remind_every_minutes\" value=\"30\""),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn the_rule_form_refuses_reminders_that_are_too_often() {
        let test = Harness::start().await;
        let mut browser = Browser::default();
        let fields = [
            ("name", "Busy"),
            ("warning", "cpu.usage > 90"),
            ("for_secs", "60"),
            ("remind_every_minutes", "1"),
        ];

        let page = browser
            .submit(&test.server, "/alerts/rules/new", "/alerts/rules", &fields)
            .await;

        assert!(page.body.contains("every 5 minutes"), "{}", page.body);
    }
}

mod pages {
    use super::*;
    use crate::alerting::NewAlert;

    fn alert(rule_id: i64, host: &Identity, severity: Severity, summary: &str) -> NewAlert {
        NewAlert {
            rule_id,
            severity,
            host_id: host.id(),
            series: None,
            value: None,
            summary: summary.to_string(),
            started_at: crate::times::from_ms(1000),
            breached_at: crate::times::from_ms(1000),
        }
    }

    #[tokio::test]
    async fn the_overview_leads_with_problems_most_serious_first() {
        let test = Harness::start().await;
        let rule = test
            .database()
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let (warning, critical) = ("Disk is filling up", "Everything is on fire");
        // Newest comes first otherwise, so this has to be sorted to pass.
        let new = alert(rule, &test.host, Severity::Critical, critical);
        test.database().fire_alert(&new, &[]).await.unwrap();
        // A rule has one open alert about each series of a host.
        let mut new = alert(rule, &test.host, Severity::Warning, warning);
        new.series = Some("/".to_string());
        test.database().fire_alert(&new, &[]).await.unwrap();

        let page = Browser::default().get(&test.server, "/").await;
        assert!(
            page.body.contains("2 problems need attention"),
            "{}",
            page.body
        );
        let (first, second) = (page.body.find(critical), page.body.find(warning));
        assert!(first.unwrap() < second.unwrap(), "{}", page.body);
        assert!(!page.body.contains("All clear"));
        assert!(page.body.contains("1 critical"), "{}", page.body);
    }

    #[tokio::test]
    async fn one_problem_reads_as_one_problem() {
        let test = Harness::start().await;
        let rule = test
            .database()
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let new = alert(rule, &test.host, Severity::Warning, "Disk is filling up");
        test.database().fire_alert(&new, &[]).await.unwrap();

        let page = Browser::default().get(&test.server, "/").await;
        assert!(
            page.body.contains("1 problem needs attention"),
            "{}",
            page.body
        );
        assert!(page.body.contains("Warnings only"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_overview_shows_agents_checks_and_who_is_waiting() {
        let test = Harness::start().await;
        let input = crate::remote_checks::RemoteCheckInput {
            host_id: host_without_agent(&test.server, "orders-db").await,
            check: maxnines_protocol::Check::new("site", maxnines_protocol::CheckKind::Tcp, "a:1"),
            interval: Duration::from_secs(60),
            enabled: true,
            read_stats: false,
            sign_in: Default::default(),
            grace: None,
        };
        test.database().create_remote_check(&input).await.unwrap();
        let mut waiting = test.server.connect().await;
        let newcomer = identity();
        handshake(&mut waiting, &newcomer, "new-1", None).await;

        let page = Browser::default().get(&test.server, "/").await;
        assert!(page.body.contains("web-1"), "{}", page.body);
        // The tiles say online with a dot alone, which keeps its word for screen readers.
        let dot = r#"<span class="badge good dot-only" role="img" aria-label="Online" title="Online"></span>"#;
        assert!(page.body.contains(dot), "{}", page.body);
        assert!(
            !page
                .body
                .contains(r#"<span class="badge good">Online</span>"#)
        );
        assert!(page.body.contains("site"), "{}", page.body);
        assert!(page.body.contains("Waiting"), "{}", page.body);
        assert!(
            page.body.contains("1 host is waiting for approval"),
            "{}",
            page.body
        );
        assert!(page.body.contains("1 / 1"), "{}", page.body);
        assert!(page.body.contains("0 / 1"), "{}", page.body);
        assert!(page.body.contains("Waiting for results"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_navigation_marks_the_current_section_and_counts_what_is_firing() {
        let mut test = Harness::start().await;
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(0),
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        test.cpu(TimeDelta::zero(), 95.0).await;
        let mut browser = Browser::default();

        for (path, link) in [
            ("/", r#"class="rail-link on" href="/""#),
            ("/hosts", r#"class="rail-link on" href="/hosts""#),
            ("/metrics", r#"class="rail-link on" href="/metrics""#),
            ("/checks", r#"class="rail-link on" href="/checks""#),
            ("/alerts", r#"class="rail-link on" href="/alerts""#),
            ("/settings", r#"class="rail-link on" href="/settings""#),
            ("/rules", r#"class="rail-link on" href="/settings""#),
            ("/alerts/rules", r#"class="rail-link on" href="/settings""#),
            (
                "/alerts/channels",
                r#"class="rail-link on" href="/settings""#,
            ),
        ] {
            let page = browser.get(&test.server, path).await;
            assert!(page.body.contains(link), "{path}: {}", page.body);
            assert!(
                page.body.contains(r#"<span class="count">1</span>"#),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn nothing_firing_shows_no_count() {
        let server = start().await;
        let page = Browser::default().get(&server, "/").await;
        assert!(!page.body.contains(r#"class="count""#));
    }

    #[tokio::test]
    async fn agents_can_be_filtered_and_seen_as_a_table() {
        let test = Harness::start().await;
        let other = identity();
        let client = test.server.connect_approved(&other, "db-1").await;
        drop(client);
        test.server.wait_for_online(&other.id(), false).await;
        let mut browser = Browser::default();

        let page = browser.get(&test.server, "/hosts").await;
        assert!(page.body.contains("1 of 2 online"), "{}", page.body);
        for state in ["Online", "Offline"] {
            let dot =
                format!(r#"dot-only" role="img" aria-label="{state}" title="{state}"></span>"#);
            assert!(page.body.contains(&dot), "{state}: {}", page.body);
            assert!(!page.body.contains(&format!(">{state}</span>")), "{state}");
        }
        assert!(page.body.contains("All 2"), "{}", page.body);
        assert!(page.body.contains("class=\"tile"), "{}", page.body);

        let page = browser.get(&test.server, "/hosts?status=offline").await;
        assert!(page.body.contains("db-1"));
        assert!(!page.body.contains("web-1"), "{}", page.body);

        let page = browser.get(&test.server, "/hosts?status=online").await;
        assert!(page.body.contains("web-1"));
        assert!(!page.body.contains("db-1"), "{}", page.body);

        let page = browser.get(&test.server, "/hosts?view=table").await;
        assert!(page.body.contains("<table"), "{}", page.body);
        assert!(
            page.body.contains(r#"aria-label="Online""#),
            "{}",
            page.body
        );
        assert!(!page.body.contains(">Online</span>"));
        assert!(!page.body.contains("class=\"tile"));
    }

    #[tokio::test]
    async fn a_waiting_agent_can_be_approved_or_rejected_from_the_list() {
        let server = start().await;
        let newcomer = identity();
        let mut client = server.connect().await;
        handshake(&mut client, &newcomer, "new-1", None).await;
        let id = newcomer.id();

        let mut browser = Browser::default();
        let page = browser.get(&server, "/hosts").await;
        assert!(page.body.contains("Waiting for approval"), "{}", page.body);
        assert!(page.body.contains(&format!("/hosts/{id}/approve")));
        assert!(page.body.contains(&format!("/hosts/{id}/revoke")));

        let page = browser
            .submit(&server, "/hosts", &format!("/hosts/{id}/approve"), &[])
            .await;
        assert_eq!(page.status, 303, "{}", page.body);
        assert!(server.state.registry.is_approved(&id).await);

        let page = browser.get(&server, "/hosts").await;
        assert!(!page.body.contains("Waiting for approval"), "{}", page.body);
    }

    #[tokio::test]
    async fn an_hosts_page_shows_uptime_facts_and_firing_alerts() {
        let server = start_with_metrics().await;
        let host = identity();
        let mut client = server.connect_approved(&host, "web-1").await;
        let read = vec![
            ("host.uptime", number("4603242")),
            ("agent.uptime", number("7260")),
            ("agent.memory", number("9000000")),
            ("agent.cpu", number("0.1")),
        ];
        say(&mut client, of_host(lately(1), read)).await;
        let facts = FlatFacts::from([
            ("os.name".to_string(), json!("Ubuntu")),
            ("os.version".to_string(), json!("24.04")),
            ("cpu.logical_cores".to_string(), json!(16)),
        ]);
        server
            .state
            .database
            .record_facts(&host.id(), &facts, crate::times::now())
            .await
            .unwrap();
        let rule = server
            .state
            .database
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let new = alert(rule, &host, Severity::Warning, "Disk is filling up");
        server.state.database.fire_alert(&new, &[]).await.unwrap();

        let metric = crate::metrics::find("host.uptime").unwrap();
        assert!(
            !server
                .state
                .metrics
                .newest(&metric, crate::times::now())
                .await
                .unwrap()
                .is_empty()
        );

        let page = Browser::default()
            .get(&server, &format!("/hosts/{}", host.id()))
            .await;
        for text in [
            "53 days, 6 hours",
            "Agent uptime",
            "2 hours, 1 minute",
            "Ubuntu 24.04",
            "cpu.logical_cores",
            "Disk is filling up",
            "127.0.0.1",
        ] {
            assert!(page.body.contains(text), "{text}: {}", page.body);
        }
    }

    #[tokio::test]
    async fn a_reboot_can_be_alerted_on() {
        let server = start_with_metrics().await;
        let host = identity();
        let mut client = server.connect_approved(&host, "web-1").await;
        let rule = AlertRuleInput {
            name: "Rebooted".to_string(),
            critical: Some("host.uptime < duration('10m')".to_string()),
            hold: TimeDelta::seconds(0),
            ..cpu_rule()
        };
        server
            .state
            .database
            .create_alert_rule(&rule)
            .await
            .unwrap();
        say(
            &mut client,
            of_host(lately(1), vec![("host.uptime", number("90"))]),
        )
        .await;

        let metric = crate::metrics::find("host.uptime").unwrap();
        assert!(
            !server
                .state
                .metrics
                .newest(&metric, crate::times::now())
                .await
                .unwrap()
                .is_empty()
        );
        evaluator(&server, crate::times::now() - MINUTE * 60)
            .evaluate(crate::times::now())
            .await
            .unwrap();

        let open = server.state.database.open_alerts().await.unwrap();
        assert_eq!(open[0].summary, "Rebooted on web-1: Uptime is 1.5 m");
    }

    #[tokio::test]
    async fn an_agent_that_keeps_restarting_can_be_alerted_on() {
        let server = start_with_metrics().await;
        let host = identity();
        let mut client = server.connect_approved(&host, "web-1").await;
        let rule = AlertRuleInput {
            name: "Agent restarted".to_string(),
            critical: Some("agent.uptime < duration('10m')".to_string()),
            hold: TimeDelta::seconds(0),
            ..cpu_rule()
        };
        server
            .state
            .database
            .create_alert_rule(&rule)
            .await
            .unwrap();
        say(
            &mut client,
            of_host(lately(1), vec![("agent.uptime", number("90"))]),
        )
        .await;

        let metric = crate::metrics::find("agent.uptime").unwrap();
        assert!(
            !server
                .state
                .metrics
                .newest(&metric, crate::times::now())
                .await
                .unwrap()
                .is_empty()
        );
        evaluator(&server, crate::times::now() - MINUTE * 60)
            .evaluate(crate::times::now())
            .await
            .unwrap();

        let open = server.state.database.open_alerts().await.unwrap();
        assert_eq!(
            open[0].summary,
            "Agent restarted on web-1: Agent uptime is 1.5 m"
        );
    }

    #[tokio::test]
    async fn config_rules_say_how_many_agents_they_reach() {
        let test = Harness::start().await;
        let page = Browser::default().get(&test.server, "/rules").await;
        assert!(
            page.body.contains(r#"<td class="number">1</td>"#),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn checks_can_be_filtered() {
        let server = start().await;
        let host = host_without_agent(&server, "orders-db").await;
        let input = |name: &str, enabled| crate::remote_checks::RemoteCheckInput {
            host_id: host.clone(),
            check: maxnines_protocol::Check::new(name, maxnines_protocol::CheckKind::Tcp, "a:1"),
            interval: Duration::from_secs(60),
            enabled,
            read_stats: false,
            sign_in: Default::default(),
            grace: None,
        };
        let database = &server.state.database;
        database
            .create_remote_check(&input("on", true))
            .await
            .unwrap();
        database
            .create_remote_check(&input("paused", false))
            .await
            .unwrap();
        let mut browser = Browser::default();

        let page = browser.get(&server, "/checks?status=disabled").await;
        assert!(page.body.contains("paused"), "{}", page.body);
        assert!(!page.body.contains(">on<"), "{}", page.body);
        assert!(page.body.contains("All 2"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_font_is_served_from_the_binary_and_the_policy_allows_it() {
        let server = start().await;
        let mut browser = Browser::default();
        let page = browser.get(&server, "/assets/fonts/inter.woff2").await;
        assert_eq!(page.status, 200);
        assert_eq!(page.header("content-type"), Some("font/woff2"));

        let policy = page.header("content-security-policy").unwrap();
        assert!(policy.contains("font-src 'self'"), "{policy}");
    }

    #[tokio::test]
    async fn names_from_agents_are_escaped_on_every_new_page() {
        let server = start_with_metrics().await;
        let host = identity();
        let hostname = "<script>alert(1)</script>";
        let _client = server.connect_approved(&host, hostname).await;
        let facts = FlatFacts::from([("os.name".to_string(), json!(hostname))]);
        server
            .state
            .database
            .record_facts(&host.id(), &facts, crate::times::now())
            .await
            .unwrap();
        let mut browser = Browser::default();

        for path in [
            "/".to_string(),
            "/hosts".to_string(),
            "/hosts?view=table".to_string(),
            format!("/hosts/{}", host.id()),
            "/metrics".to_string(),
        ] {
            let page = browser.get(&server, &path).await;
            assert_eq!(page.status, 200, "{path}");
            assert!(page.has_only_our_scripts(), "{path}: {}", page.body);
        }
    }
}

// ---- the server page

mod server_page {
    use super::*;
    use crate::server_stats::{Recorded, record_once};

    #[tokio::test]
    async fn the_server_keeps_a_history_of_its_own_numbers() {
        let server = start_with_metrics().await;
        let local = server.state.database.load_hosts().await.unwrap();
        let local = local
            .into_iter()
            .find(|host| host.id == crate::remote_checks::LOCAL_HOST_ID)
            .unwrap();
        server.state.registry.insert_for_test(local).await;
        let (_host, client) = report_samples(&server, "/").await;
        // Reading answers heartbeats, as an agent would, however long this takes.
        let (_sender, receiver) = client.split();
        tokio::spawn(receiver.for_each(|_| async {}));
        let mut recorded = Recorded::default();
        record_once(&server.state, &mut recorded).await;
        sleep(Duration::from_millis(50)).await;
        record_once(&server.state, &mut recorded).await;

        let deadline = Instant::now() + Duration::from_secs(5);
        let page = loop {
            let page = Browser::default()
                .get(&server, "/hosts/server/metrics")
                .await;
            if page.body.contains("Server memory") || Instant::now() > deadline {
                break page;
            }
            sleep(Duration::from_millis(20)).await;
        };

        assert_eq!(page.status, 200);
        assert!(page.body.contains("Server memory"), "{}", page.body);
        assert!(page.body.contains("Hosts"), "{}", page.body);
        // Charts for what the server doesn't report would only be empty.
        assert!(!page.body.contains("CPU usage"), "{}", page.body);
        assert!(page.body.contains(r#"href="/server""#));

        let metric = crate::metrics::find("server.hosts").unwrap();
        let range = TimeRange::new(
            crate::times::now() - TimeDelta::minutes(1),
            crate::times::now() + TimeDelta::minutes(1),
        )
        .unwrap();
        let hosts = server
            .state
            .metrics
            .series("server", &metric, range, 8)
            .await;
        let online = hosts
            .unwrap()
            .series
            .into_iter()
            .find(|s| s.name == "Online")
            .unwrap();
        // The server also records its numbers by itself, from before the agent
        // connected, so only the newest reading is sure to count it.
        assert_eq!(
            online.points.last().unwrap().max,
            1.0,
            "the agent isn't counted: {:?}",
            online.points
        );
    }

    #[tokio::test]
    async fn the_server_page_links_to_its_history() {
        let server = start().await;
        let page = Browser::default().get(&server, "/server").await;
        assert!(
            page.body
                .contains(r#"href="/hosts/server/metrics?range=1h""#)
        );
    }

    #[tokio::test]
    async fn the_servers_own_samples_are_not_counted_as_ingested() {
        use crate::server_stats::{Recorded, record_once};

        let server = start_with_metrics().await;
        record_once(&server.state, &mut Recorded::default()).await;
        sleep(Duration::from_millis(100)).await;

        let writes = &server.state.status.writes;
        let written = writes.written.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(written, 0);
    }

    #[tokio::test]
    async fn what_the_server_cannot_read_of_itself_is_going_wrong_until_it_can() {
        use crate::server_stats::record_with_series;

        let server = start().await;
        let database = &server.state.database;
        let local = crate::remote_checks::LOCAL_HOST_ID;

        record_with_series(&server.state, Err("the store is closed".to_string())).await;
        let wrong = database.metric_errors(local).await.unwrap();
        let said: Vec<(&str, &str)> = wrong
            .iter()
            .map(|error| (error.metric.as_str(), error.message.as_str()))
            .collect();
        assert_eq!(said, [("server.series", "the store is closed")]);

        record_with_series(&server.state, Ok(12)).await;
        assert!(database.metric_errors(local).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_server_page_reports_on_everything() {
        let server = start_with_metrics().await;
        let (_host, _client) = report_samples(&server, "/").await;
        evaluator(&server, crate::times::now())
            .evaluate(crate::times::now())
            .await
            .unwrap();

        let page = Browser::default().get(&server, "/server").await;
        assert_eq!(page.status, 200, "{}", page.body);
        for text in [
            env!("CARGO_PKG_VERSION"),
            "DuckDB",
            crate::tests::main_database_engine(),
            "Memory limit",
            "Write-ahead log",
            "Samples written",
            "Rows",
            "cpu",
            "Hosts",
            "Alert rules last ran",
            &maxnines_protocol::build_info!().rust_version,
        ] {
            assert!(page.body.contains(text), "{text}: {}", page.body);
        }
    }

    #[tokio::test]
    async fn the_page_still_works_when_the_metrics_database_does_not() {
        let saved = Saved::default();
        let store = Box::new(crate::store::testing::MemoryStore(saved.clone()));
        let server = start_on("", store, Arc::new(BrokenReader), saved, None).await;

        let page = Browser::default().get(&server, "/server").await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(page.body.contains("couldn't be read"), "{}", page.body);
        assert!(
            page.body.contains(crate::tests::main_database_engine()),
            "the other database still shows"
        );
        assert!(
            !page.body.contains("deliberate test failure"),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn the_page_still_works_when_the_main_database_does_not() {
        let server = start().await;
        server.state.database.break_for_test().await;

        let page = Browser::default().get(&server, "/server").await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(page.body.contains("couldn't be read"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_page_warns_when_alert_rules_have_stopped_running() {
        let server = start().await;
        let late = crate::times::now() - MINUTE * 10;
        evaluator(&server, late).evaluate(late).await.unwrap();

        let page = Browser::default().get(&server, "/server").await;
        assert!(
            page.body.contains("Alert rules haven't run"),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn failed_writes_stand_out() {
        let server = start().await;
        let counts = &server.state.status.writes;
        counts.failed.store(3, std::sync::atomic::Ordering::Relaxed);

        let page = Browser::default().get(&server, "/server").await;
        assert!(
            page.body.contains("3 samples couldn't be saved"),
            "{}",
            page.body
        );
    }

    #[tokio::test]
    async fn the_page_never_shows_a_database_url() {
        let server = start().await;
        let page = Browser::default().get(&server, "/server").await;
        assert!(!page.body.contains("sqlite:"), "{}", page.body);
        assert!(!page.body.contains("://"), "{}", page.body);
    }

    #[tokio::test]
    async fn the_api_gives_the_same_numbers_and_needs_the_token() {
        let server = start().await;
        let response = server.http("GET", "/api/v1/server", None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");

        let (status, stats) = api(&server, "GET", "/api/v1/server", &Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(stats["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            stats["rust_version"],
            maxnines_protocol::build_info!().rust_version.as_str()
        );
        assert_eq!(
            stats["database"]["engine"],
            crate::tests::main_database_engine()
        );
        assert!(stats["process"]["memory_bytes"].as_u64().unwrap() > 0);
    }

    #[tokio::test]
    async fn the_dashboard_graphs_what_the_server_takes_in() {
        let server = start_with_metrics().await;
        let (_host, client) = report_samples(&server, "/").await;
        // Reading answers heartbeats, as an agent would, however long this takes.
        let (mut sender, receiver) = client.split();
        tokio::spawn(receiver.for_each(|_| async {}));
        let mut recorded = Recorded::default();
        record_once(&server.state, &mut recorded).await;
        // A rate needs something to have arrived between two records.
        let writes = server.state.status.writes.clone();
        let before = writes.written.load(std::sync::atomic::Ordering::Relaxed);
        let text = serde_json::to_string(&full_sample(crate::times::now(), "/")).unwrap();
        sender.send(Message::text(text)).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while writes.written.load(std::sync::atomic::Ordering::Relaxed) == before {
            assert!(Instant::now() < deadline, "the sample wasn't written");
            sleep(Duration::from_millis(5)).await;
        }
        sleep(Duration::from_millis(50)).await;
        record_once(&server.state, &mut recorded).await;

        let metric = crate::metrics::find("server.metrics").unwrap();
        let range = TimeRange::new(
            crate::times::now() - TimeDelta::minutes(1),
            crate::times::now() + TimeDelta::minutes(1),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let page = loop {
            let found = server.state.metrics.series("server", &metric, range, 8);
            if !found.await.unwrap().series.is_empty() {
                break Browser::default().get(&server, "/server").await;
            }
            assert!(Instant::now() < deadline, "no rate was recorded");
            sleep(Duration::from_millis(20)).await;
        };

        assert_eq!(page.status, 200);
        for heading in [
            "Metrics per second",
            "Samples per second",
            "Slowest write",
            "Series stored",
            "Database size",
            "Hosts",
            "CPU usage",
        ] {
            assert!(page.body.contains(heading), "{heading}: {}", page.body);
        }
        assert!(page.body.contains(r#"<svg class="chart""#));
        assert!(page.body.contains(r#"href="/server?range=7d""#));
    }

    #[tokio::test]
    async fn the_server_reports_on_its_own_host() {
        let server = start_with_metrics().await;
        let mut recorded = Recorded::with_host();
        record_once(&server.state, &mut recorded).await;
        sleep(Duration::from_millis(300)).await;
        record_once(&server.state, &mut recorded).await;

        let metric = crate::metrics::find("memory.usage").unwrap();
        let range = TimeRange::new(
            crate::times::now() - TimeDelta::minutes(1),
            crate::times::now() + TimeDelta::minutes(1),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let found = server.state.metrics.series("server", &metric, range, 8);
            if !found.await.unwrap().series.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "nothing about the machine");
            sleep(Duration::from_millis(20)).await;
        }
    }

    /// Reads the host's CPU, or fails to, as it's told.
    struct Cpu(Result<f64, &'static str>);

    impl maxnines_collectors::Collector for Cpu {
        fn name(&self) -> &'static str {
            "cpu"
        }

        fn metrics(&self) -> Vec<String> {
            vec!["cpu.usage".to_string(), "cpu.load".to_string()]
        }

        fn read(&mut self, time: Timestamp) -> maxnines_collectors::Reading<'_> {
            let said = self.0;
            Box::pin(async move {
                let usage = match said {
                    Ok(usage) => json!(usage).to_string(),
                    Err(why) => anyhow::bail!(why),
                };
                Ok(vec![
                    super::entries::entry("cpu.usage", &[], time, super::entries::number(&usage)),
                    super::entries::entry(
                        "cpu.load",
                        &["1 minute"],
                        time,
                        maxnines_protocol::entries::Reading::Nothing,
                    ),
                ])
            })
        }
    }

    #[tokio::test]
    async fn what_the_server_cannot_read_of_its_host_is_going_wrong_until_it_can() {
        use crate::server_stats::record_host_with;

        let server = start().await;
        let database = &server.state.database;
        let local = crate::remote_checks::LOCAL_HOST_ID;

        let failing = Cpu(Err("the kernel wouldn't say"));
        record_host_with(&server.state, vec![Box::new(failing)]).await;
        let wrong = database.metric_errors(local).await.unwrap();
        let said: Vec<(&str, &str)> = wrong
            .iter()
            .map(|error| (error.metric.as_str(), error.message.as_str()))
            .collect();
        // On every metric it would have read, whatever series each has.
        assert_eq!(
            said,
            [
                ("cpu.load", "the kernel wouldn't say"),
                ("cpu.usage", "the kernel wouldn't say"),
            ]
        );
        assert!(wrong.iter().all(|error| error.series.is_empty()));

        record_host_with(&server.state, vec![Box::new(Cpu(Ok(12.5)))]).await;
        assert!(database.metric_errors(local).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn settings_links_to_the_server_page() {
        let server = start().await;
        let page = Browser::default().get(&server, "/settings").await;
        assert!(page.body.contains(r#"href="/server""#), "{}", page.body);
    }
}

/// Charts sent with alerts, drawn from what an agent really reported.
mod charts {
    use super::*;
    use crate::alert_charts::ChartSources;
    use crate::alerting::{Alert, NewAlert};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

    fn sources(server: &TestServer) -> ChartSources {
        ChartSources {
            database: server.state.database.clone(),
            registry: server.state.registry.clone(),
            metrics: server.state.metrics.clone(),
        }
    }

    /// A disk alert for what `agent` reports, told to `channels`.
    async fn disk_alert(
        server: &TestServer,
        host: &Identity,
        series: &str,
        channels: &[i64],
    ) -> Alert {
        let database = &server.state.database;
        let rule = AlertRuleInput {
            name: format!("Disk {series}"),
            warning: Some("disk.usage > 80".to_string()),
            critical: Some("disk.usage > 90".to_string()),
            hold: TimeDelta::seconds(0),
            channels: channels.to_vec(),
            ..cpu_rule()
        };
        let rule_id = database.create_alert_rule(&rule).await.unwrap();
        let new = NewAlert {
            rule_id,
            severity: Severity::Critical,
            host_id: host.id(),
            series: Some(series.to_string()),
            value: Some(95.0),
            summary: format!("Disk usage ({series}) on web-1 is 95%, above 90%"),
            started_at: crate::times::now() - TimeDelta::seconds(30),
            breached_at: crate::times::now() - TimeDelta::seconds(30),
        };
        let id = database.fire_alert(&new, channels).await.unwrap().unwrap();
        database.get_alert(id).await.unwrap().unwrap()
    }

    /// Each post's content type and body.
    type Posts = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    /// Somewhere that keeps the content type and body of everything posted to it.
    #[derive(Clone, Default)]
    struct Capture {
        posts: Posts,
    }

    impl Capture {
        async fn start(&self) -> String {
            let capture = self.clone();
            let router = Router::new().route(
                "/hook",
                post(
                    move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                        let capture = capture.clone();
                        async move {
                            let kind = headers
                                .get("content-type")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_string();
                            capture.posts.lock().unwrap().push((kind, body.to_vec()));
                            StatusCode::OK
                        }
                    },
                ),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, router).await });
            format!("http://{address}/hook")
        }

        fn posts(&self) -> Vec<(String, String)> {
            self.posts
                .lock()
                .unwrap()
                .iter()
                .map(|(kind, body)| (kind.clone(), String::from_utf8_lossy(body).into_owned()))
                .collect()
        }
    }

    #[tokio::test]
    async fn a_chart_is_drawn_from_what_the_agent_reported() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let charts = sources(&server);
        let now = crate::times::now();

        let alert = disk_alert(&server, &host, "/data", &[]).await;
        let png = charts.draw(&alert, now).await.unwrap().unwrap();
        assert_eq!(&png[..8], PNG);

        let missing = disk_alert(&server, &host, "/elsewhere", &[]).await;
        assert!(charts.draw(&missing, now).await.unwrap().is_none());

        let rule = server
            .state
            .database
            .create_alert_rule(&offline_rule())
            .await
            .unwrap();
        let offline = Alert {
            rule_id: rule,
            series: None,
            ..alert
        };
        assert!(charts.draw(&offline, now).await.unwrap().is_none());
    }

    /// A sample with two disks, so a chart can be seen to keep to one of them.
    fn two_disks(time: Timestamp) -> AgentMessage {
        use crate::tests::entries::{entries, entry, number};

        let mut read = full_entries(time, "/data");
        read.retain(|entry| entry.metric != "disk.usage");
        read.push(entry("disk.usage", &["/data"], time, number("95")));
        read.push(entry("disk.usage", &["/boot"], time, number("10")));
        entries(time, read)
    }

    #[tokio::test]
    async fn an_alert_has_a_page_charting_just_its_own_series() {
        let server = start_with_metrics().await;
        let (host, _client) = report(&server, two_disks).await;
        let alert = disk_alert(&server, &host, "/data", &[]).await;

        let list = Browser::default().get(&server, "/alerts").await;
        let button = format!(r#"href="/alerts/{}">Chart</a>"#, alert.id);
        assert!(list.body.contains(&button), "{}", list.body);

        let path = format!("/alerts/{}", alert.id);
        let page = Browser::default().get(&server, &path).await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(
            page.body.contains("<h2>Disk usage (/data)</h2>"),
            "{}",
            page.body
        );
        assert!(page.body.contains(">80% warning</text>"), "{}", page.body);
        assert!(page.body.contains(">90% critical</text>"));
        assert!(page.body.contains("event-line k-alert"));
        assert!(!page.body.contains("event-line k-resolved"));
        assert!(page.body.contains(">95%</td>"), "{}", page.body);
        assert!(!page.body.contains("boot"), "{}", page.body);
        // Started just now, so the shortest range shows it.
        assert!(
            page.body
                .contains(r#"class="selected" aria-current="true">1 hour"#)
        );
        assert!(page.body.contains("series=%2Fdata"), "{}", page.body);

        server
            .state
            .database
            .resolve_alert(alert.id, crate::times::now(), "The problem cleared", None)
            .await
            .unwrap();
        let page = Browser::default().get(&server, &path).await;
        assert!(page.body.contains("event-line k-resolved"), "{}", page.body);
        assert!(
            page.body
                .contains(r#"<span class="badge good">Resolved</span>"#)
        );

        let missing = Browser::default().get(&server, "/alerts/999999").await;
        assert_eq!(missing.status, 404);
    }

    #[tokio::test]
    async fn an_offline_alert_has_no_chart() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let database = &server.state.database;
        let rule_id = database.create_alert_rule(&offline_rule()).await.unwrap();
        let new = NewAlert {
            rule_id,
            severity: Severity::Critical,
            host_id: host.id(),
            series: None,
            value: None,
            summary: "web-1 is offline".to_string(),
            started_at: crate::times::now() - TimeDelta::seconds(30),
            breached_at: crate::times::now() - TimeDelta::seconds(30),
        };
        let id = database.fire_alert(&new, &[]).await.unwrap().unwrap();

        let list = Browser::default().get(&server, "/alerts").await;
        assert!(list.body.contains("web-1 is offline"), "{}", list.body);
        assert!(!list.body.contains(">Chart</a>"), "{}", list.body);
        let page = Browser::default()
            .get(&server, &format!("/alerts/{id}"))
            .await;
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(
            page.body.contains("no chart for this alert"),
            "{}",
            page.body
        );
        let path = format!("/api/v1/alerts/{id}/series");
        assert_eq!(api(&server, "GET", &path, &Value::Null).await.0, 404);
    }

    #[tokio::test]
    async fn the_api_gives_an_alerts_own_series_with_its_thresholds() {
        let server = start_with_metrics().await;
        let (host, _client) = report(&server, two_disks).await;
        let alert = disk_alert(&server, &host, "/data", &[]).await;

        let path = format!("/api/v1/alerts/{}/series", alert.id);
        let (status, body) = api(&server, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["alert_id"], alert.id);
        assert_eq!(body["metric"], "disk.usage");
        assert_eq!(body["unit"], "percent");
        assert_eq!(
            body["thresholds"],
            json!([
                { "severity": "warning", "value": 80.0 },
                { "severity": "critical", "value": 90.0 },
            ])
        );
        let series = body["series"].as_array().unwrap();
        assert_eq!(series.len(), 1, "{body}");
        assert_eq!(series[0]["name"], "/data");
        // At least an hour, reaching back past the start.
        let moment = |name: &str| crate::times::parse_moment(body[name].as_str().unwrap());
        let (from, to) = (moment("from").unwrap(), moment("to").unwrap());
        assert!(to - from >= TimeDelta::hours(1));
        assert!(from < alert.started_at);

        let missing = "/api/v1/alerts/999999/series";
        assert_eq!(api(&server, "GET", missing, &Value::Null).await.0, 404);
    }

    #[tokio::test]
    async fn discord_gets_the_chart_attached_when_an_alert_starts_and_ends() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let capture = Capture::default();
        let channel = ChannelInput {
            name: "Discord".to_string(),
            kind: ChannelKind::Discord,
            target: capture.start().await,
            ..webhook_channel("unused")
        };
        let channel = server
            .state
            .database
            .create_channel(&channel)
            .await
            .unwrap();
        let alert = disk_alert(&server, &host, "/data", &[channel]).await;
        let notifier = Notifier::new(server.state.database.clone(), Senders::default())
            .with_charts(sources(&server));

        notifier.deliver_due(crate::times::now()).await.unwrap();
        let posts = capture.posts();
        assert_eq!(posts.len(), 1);
        let (kind, body) = &posts[0];
        assert!(kind.starts_with("multipart/form-data"), "{kind}");
        assert!(body.contains(r#"name="payload_json""#), "{body}");
        assert!(body.contains("**CRITICAL** Disk usage (/data) on web-1 is 95%"));
        assert!(body.contains(r#"name="files[0]"; filename="chart.png""#));
        assert!(body.contains("PNG"));

        server
            .state
            .database
            .resolve_alert(alert.id, crate::times::now(), "The problem cleared", None)
            .await
            .unwrap();
        notifier.deliver_due(crate::times::now()).await.unwrap();
        let posts = capture.posts();
        let (kind, body) = &posts[1];
        assert!(kind.starts_with("multipart/form-data"), "{kind}");
        assert!(
            body.contains("**RESOLVED** Disk usage (/data) on web-1"),
            "{body}"
        );
        assert!(body.contains(r#"name="files[0]"; filename="chart.png""#));
    }

    #[tokio::test]
    async fn telegram_gets_a_photo_with_the_alert_as_its_caption() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let telegram = FakeTelegram::default();
        let url = telegram.start().await;
        let channel = ChannelInput {
            name: "Telegram".to_string(),
            kind: ChannelKind::Telegram,
            target: "-100123".to_string(),
            credential: Some(TELEGRAM_TOKEN.to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        };
        let channel = server
            .state
            .database
            .create_channel(&channel)
            .await
            .unwrap();
        disk_alert(&server, &host, "/data", &[channel]).await;
        let senders = Senders {
            telegram_api_url: Some(url),
            ..Senders::default()
        };
        Notifier::new(server.state.database.clone(), senders)
            .with_charts(sources(&server))
            .deliver_due(crate::times::now())
            .await
            .unwrap();

        let calls = telegram.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].0.ends_with("/sendPhoto"));
        let form = calls[0].1.as_str().unwrap();
        assert!(form.contains(r#"name="caption""#), "{form}");
        assert!(form.contains("<b>CRITICAL</b> Disk usage (/data) on web-1"));
        assert!(form.contains(r#"name="photo"; filename="chart.png""#));
    }

    #[tokio::test]
    async fn a_message_too_long_for_a_caption_goes_first_with_the_photo_replying() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let telegram = FakeTelegram::default();
        let url = telegram.start().await;
        let channel = ChannelInput {
            name: "Telegram".to_string(),
            kind: ChannelKind::Telegram,
            target: "-100123".to_string(),
            credential: Some(TELEGRAM_TOKEN.to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        };
        let channel = server
            .state
            .database
            .create_channel(&channel)
            .await
            .unwrap();
        let long = "/".to_string() + &"d".repeat(200);
        let alert = disk_alert(&server, &host, &long, &[channel]).await;
        let notice = crate::notifier::Notice {
            chart: Some(Arc::new(PNG.to_vec())),
            ..crate::notifier::Notice::for_alert(
                Alert {
                    summary: "x".repeat(1500),
                    ..alert
                },
                Event::Firing,
            )
        };
        let senders = Senders {
            telegram_api_url: Some(url),
            ..Senders::default()
        };
        let channel = server
            .state
            .database
            .get_channel(channel)
            .await
            .unwrap()
            .unwrap();
        let sent = crate::notifier::send(channel.clone(), notice.clone(), None, senders.clone())
            .await
            .unwrap();

        let calls = telegram.calls();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(calls[0].0.ends_with("/sendMessage"));
        assert!(calls[1].0.ends_with("/sendPhoto"));
        let form = calls[1].1.as_str().unwrap();
        assert!(!form.contains(r#"name="caption""#));
        assert!(form.contains(r#""message_id":101"#), "{form}");
        assert_eq!(sent.as_deref(), Some("101"));

        // A chart that can't follow its words is let go, so the words aren't sent
        // again when the notice is tried again.
        *telegram.answers.lock().unwrap() = vec![
            (200, json!({ "ok": true, "result": { "message_id": 201 } })),
            (
                429,
                json!({ "ok": false, "error_code": 429, "description": "Too Many Requests" }),
            ),
        ];
        let sent = crate::notifier::send(channel, notice, None, senders)
            .await
            .unwrap();
        assert_eq!(sent.as_deref(), Some("201"));
    }

    #[tokio::test]
    async fn slack_shows_the_chart_and_swaps_it_for_one_to_the_end_when_the_alert_resolves() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let slack = FakeSlack::default();
        let url = slack.start().await;
        let channel = ChannelInput {
            name: "Slack".to_string(),
            kind: ChannelKind::Slack,
            target: "#alerts".to_string(),
            credential: Some("xoxb-secret-token".to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        };
        let channel = server
            .state
            .database
            .create_channel(&channel)
            .await
            .unwrap();
        let alert = disk_alert(&server, &host, "/data", &[channel]).await;
        let notifier = Notifier::new(
            server.state.database.clone(),
            Senders {
                slack_api_url: Some(url),
                ..Senders::default()
            },
        )
        .with_charts(sources(&server));

        notifier.deliver_due(crate::times::now()).await.unwrap();
        let methods: Vec<String> = slack.calls().into_iter().map(|call| call.0).collect();
        assert_eq!(methods, ["upload_url", "upload", "complete", "post"]);
        let calls = slack.calls();
        let blocks = &calls[3].2["attachments"][0]["blocks"];
        assert_eq!(blocks[1]["type"], "image", "{blocks}");
        assert_eq!(blocks[1]["slack_file"]["id"], "F123");

        server
            .state
            .database
            .resolve_alert(alert.id, crate::times::now(), "The problem cleared", None)
            .await
            .unwrap();
        notifier.deliver_due(crate::times::now()).await.unwrap();
        let methods: Vec<String> = slack.calls().into_iter().map(|call| call.0).collect();
        assert_eq!(
            methods[4..],
            ["upload_url", "upload", "complete", "update", "post"]
        );
        let calls = slack.calls();
        let (_, _, update) = &calls[7];
        assert_eq!(
            update["attachments"][0]["blocks"][1]["slack_file"]["id"],
            "F123"
        );
        // The reply in the thread says where things stand now.
        let reply = &calls[8].2;
        assert!(reply["thread_ts"].is_string(), "{reply}");
    }

    #[tokio::test]
    async fn slack_still_gets_the_alert_when_the_chart_cannot_be_uploaded() {
        let server = start_with_metrics().await;
        let (host, _client) = report_samples(&server, "/data").await;
        let slack = FakeSlack::default();
        let url = slack.start().await;
        slack.errors.lock().unwrap().push("missing_scope");
        let channel = ChannelInput {
            name: "Slack".to_string(),
            kind: ChannelKind::Slack,
            target: "#alerts".to_string(),
            credential: Some("xoxb-secret-token".to_string()),
            app_token: None,
            severities: crate::alerting::every_severity(),
            mail: None,
            request: None,
            region: None,
        };
        let channel = server
            .state
            .database
            .create_channel(&channel)
            .await
            .unwrap();
        disk_alert(&server, &host, "/data", &[channel]).await;
        Notifier::new(
            server.state.database.clone(),
            Senders {
                slack_api_url: Some(url),
                ..Senders::default()
            },
        )
        .with_charts(sources(&server))
        .deliver_due(crate::times::now())
        .await
        .unwrap();

        let calls = slack.calls();
        let methods: Vec<&str> = calls.iter().map(|call| call.0.as_str()).collect();
        assert_eq!(methods, ["upload_url", "post"]);
        assert_eq!(
            calls[1].2["attachments"][0]["blocks"][1]["type"],
            json!(null)
        );
        assert!(
            server
                .state
                .database
                .delivery_problems(10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

/// What a custom webhook's receiver was sent.
#[derive(Debug, Clone)]
struct Received {
    method: String,
    path: String,
    headers: axum::http::HeaderMap,
    body: String,
}

/// Stands in for a service a custom webhook talks to. It answers with each reply
/// in turn, then 200.
#[derive(Clone, Default)]
struct Receiver {
    received: Arc<Mutex<Vec<Received>>>,
    replies: Arc<Mutex<Vec<(StatusCode, &'static str)>>>,
}

impl Receiver {
    async fn start(&self) -> String {
        let receiver = self.clone();
        let router = Router::new().fallback(any(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: axum::http::HeaderMap,
                  body: String| {
                let receiver = receiver.clone();
                async move {
                    receiver.received.lock().unwrap().push(Received {
                        method: method.to_string(),
                        path: uri.path().to_string(),
                        headers,
                        body,
                    });
                    let mut replies = receiver.replies.lock().unwrap();
                    if replies.is_empty() {
                        (StatusCode::OK, "")
                    } else {
                        replies.remove(0)
                    }
                }
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}")
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

const STATUS_BOARD_BODY: &str = r#"{
  "title": "{{ alert.rule_name }} on {{ alert.hostname }}",
  "state": "{% if event == "resolved" %}ok{% else %}{{ alert.severity }}{% endif %}",
  "value": {{ alert.value | json }},
  "started": "{{ alert.started }}"
}"#;

/// The fields of the form for a custom webhook to `url`.
fn custom_webhook_fields<'a>(url: &'a str, body: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", "Status board"),
        ("kind", "custom_webhook"),
        ("target", url),
        ("request_method", "PUT"),
        ("request_content_type", "application/json"),
        (
            "headers",
            "Authorization: Bearer secret-header\r\nX-Team: ops",
        ),
        ("request_body", body),
        ("sends_warnings", "on"),
        ("sends_critical", "on"),
    ]
}

#[tokio::test]
async fn a_custom_webhook_made_on_the_form_sends_the_request_it_describes() {
    let mut test = Harness::start().await;
    let receiver = Receiver::default();
    let url = format!("{}/events/secret-path", receiver.start().await);
    let mut browser = Browser::default();
    let body = STATUS_BOARD_BODY.replace('\n', "\r\n");
    let page = browser
        .submit(
            &test.server,
            "/alerts/channels/new",
            "/alerts/channels",
            &custom_webhook_fields(&url, &body),
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    // Neither the URL nor the headers' values are shown again, but the names are.
    let channel = test.database().list_channels().await.unwrap()[0].clone();
    for path in [
        "/alerts/channels",
        &format!("/alerts/channels/{}/edit", channel.id),
    ] {
        let page = browser.get(&test.server, path).await;
        assert!(page.body.contains("Custom webhook"), "{}", page.body);
        assert!(!page.body.contains("secret-path"), "{}", page.body);
        assert!(!page.body.contains("secret-header"), "{}", page.body);
    }
    let page = browser
        .get(
            &test.server,
            &format!("/alerts/channels/{}/edit", channel.id),
        )
        .await;
    assert!(
        page.body.contains("Saved: authorization, x-team"),
        "{}",
        page.body
    );
    // The body comes back as it was typed, without the browser's line endings.
    assert_eq!(
        channel.channel.request.as_ref().unwrap().body,
        STATUS_BOARD_BODY
    );

    let rule = AlertRuleInput {
        hold: TimeDelta::seconds(0),
        channels: vec![channel.id],
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    test.cpu(TimeDelta::zero(), 95.0).await;
    let notifier = Notifier::new(test.database().clone(), Senders::default());
    notifier.deliver_due(test.now).await.unwrap();
    test.cpu(MINUTE, 10.0).await;
    notifier.deliver_due(test.now + MINUTE).await.unwrap();

    let received = receiver.received();
    assert_eq!(received.len(), 2);
    let first = &received[0];
    assert_eq!(first.method, "PUT");
    assert_eq!(first.path, "/events/secret-path");
    assert_eq!(first.headers["authorization"], "Bearer secret-header");
    assert_eq!(first.headers["x-team"], "ops");
    assert_eq!(first.headers["content-type"], "application/json");
    let firing: Value = serde_json::from_str(&first.body).unwrap();
    assert_eq!(firing["title"], "High CPU on web-1");
    assert_eq!(firing["state"], "critical");
    assert_eq!(firing["value"], 95.0);
    assert!(
        firing["started"].as_str().unwrap().ends_with('Z'),
        "{firing}"
    );
    let resolved: Value = serde_json::from_str(&received[1].body).unwrap();
    assert_eq!(resolved["state"], "ok");
}

#[tokio::test]
async fn the_test_button_sends_a_custom_webhook_an_example_alert_and_shows_a_refusal() {
    let server = start().await;
    let receiver = Receiver::default();
    let url = format!("{}/events", receiver.start().await);
    let mut browser = Browser::default();
    let page = browser
        .submit(
            &server,
            "/alerts/channels/new",
            "/alerts/channels",
            &custom_webhook_fields(&url, STATUS_BOARD_BODY),
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let id = server.state.database.list_channels().await.unwrap()[0].id;
    let path = format!("/alerts/channels/{id}/test");

    let page = browser
        .submit(&server, "/alerts/channels", &path, &[])
        .await;
    assert!(
        page.body
            .contains("A test notification was sent to Status board."),
        "{}",
        page.body
    );
    let received = receiver.received();
    let test: Value = serde_json::from_str(&received[0].body).unwrap();
    assert_eq!(test["title"], "Test notification on maxnines-test");
    assert_eq!(test["state"], "warning");
    assert_eq!(test["value"], Value::Null);
    assert_eq!(received[0].headers["authorization"], "Bearer secret-header");

    // What the service said is wrong shows, so the template can be fixed.
    receiver.replies.lock().unwrap().push((
        StatusCode::UNPROCESSABLE_ENTITY,
        "{\"error\": \"state must be one of ok, warn, crit\"}",
    ));
    let page = browser
        .submit(&server, "/alerts/channels", &path, &[])
        .await;
    assert!(
        page.body.contains("the webhook returned status 422: {&quot;error&quot;: &quot;state must be one of ok, warn, crit&quot;}"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("secret-header"));
}

#[tokio::test]
async fn previewing_a_custom_webhook_fills_in_its_body_without_saving_or_sending() {
    let server = start().await;
    let receiver = Receiver::default();
    let url = format!("{}/events", receiver.start().await);
    let mut browser = Browser::default();
    let mut fields = custom_webhook_fields(&url, STATUS_BOARD_BODY);
    fields.push(("form_action", "preview"));
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body
            .contains("&quot;title&quot;: &quot;High CPU on web-1&quot;"),
        "{}",
        page.body
    );
    assert!(page.body.contains("Nothing has been saved or sent."));
    // The form keeps what was typed, apart from the headers' values.
    assert!(
        page.body.contains(r#"<option value="PUT" selected>"#),
        "{}",
        page.body
    );
    assert!(
        server
            .state
            .database
            .list_channels()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(receiver.received().is_empty());

    // A template that doesn't work says why, in the same place.
    let broken = r#"{"title": {{ alert.rule_name }}}"#;
    let mut fields = custom_webhook_fields(&url, broken);
    fields.push(("form_action", "preview"));
    let page = browser
        .submit(&server, "/alerts/channels/new", "/alerts/channels", &fields)
        .await;
    assert!(
        page.body
            .contains("the body isn&#39;t valid JSON: expected value at line 1 column 11"),
        "{}",
        page.body
    );
    // What came out is shown too, as that's what the line and column count in.
    assert!(
        page.body.contains("{&quot;title&quot;: High CPU}"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("Nothing has been saved or sent."));
}

#[tokio::test]
async fn a_custom_webhook_whose_template_does_not_work_is_not_saved() {
    let server = start().await;
    let mut browser = Browser::default();
    for (body, problem) in [
        (
            r#"{"title": "{{ alert.rule_name }"}"#,
            "the body template didn",
        ),
        (r#"{"title": {{ alert.rule_name }}}"#, "the body isn"),
        (
            r#"{"rule": "{{ alert.nothing_here }}"}"#,
            "the body template didn",
        ),
    ] {
        let page = browser
            .submit(
                &server,
                "/alerts/channels/new",
                "/alerts/channels",
                &custom_webhook_fields("https://example.com/hook", body),
            )
            .await;
        assert_eq!(page.status, 422, "{body}: {}", page.body);
        assert!(page.body.contains(problem), "{body}: {}", page.body);
    }
    assert!(
        server
            .state
            .database
            .list_channels()
            .await
            .unwrap()
            .is_empty()
    );
}

const HOUR: TimeDelta = TimeDelta::hours(1);
const DISK_FORECAST: &str = "Disk will be full soon";

/// The root disk at `percent`, changing `per_hour`, with six hours of readings.
fn disk_trend(
    test: &Harness,
    offset: TimeDelta,
    percent: f64,
    per_hour: f64,
) -> crate::metrics::Trend {
    crate::metrics::Trend {
        host_id: test.id(),
        series: "/".to_string(),
        time: test.now + offset,
        value: percent,
        first_time: test.now + offset - HOUR * 6,
        samples: 360,
        slope_per_sec: per_hour / 3600.0,
    }
}

/// Checks rules at `minute` with the root disk heading this way, and gives the
/// forecast alerts open then.
async fn forecast_at(
    test: &mut Harness,
    minute: i32,
    percent: f64,
    per_hour: f64,
) -> Vec<crate::alerting::Alert> {
    let offset = MINUTE * minute;
    *test.script.trends.lock().unwrap() = vec![disk_trend(test, offset, percent, per_hour)];
    test.evaluate(offset).await;
    test.open().await
}

#[tokio::test]
async fn the_built_in_forecast_warns_a_day_ahead_and_goes_critical_four_hours_ahead() {
    let mut test = Harness::start().await;
    let forecast = built_in(DISK_FORECAST).await;
    assert_eq!(
        forecast.warning.as_deref(),
        Some("forecast(disk.usage, duration('24h')) >= 100")
    );
    assert_eq!(
        forecast.critical.as_deref(),
        Some("forecast(disk.usage, duration('4h')) >= 100")
    );
    test.database().create_alert_rule(&forecast).await.unwrap();

    // Ten hours from full is a warning, once it's lasted half an hour.
    assert!(forecast_at(&mut test, 0, 90.0, 1.0).await.is_empty());
    assert!(forecast_at(&mut test, 25, 90.0, 1.0).await.is_empty());
    let open = forecast_at(&mut test, 30, 90.0, 1.0).await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].rule_name, DISK_FORECAST);
    assert_eq!(open[0].severity, Severity::Warning);
    assert_eq!(open[0].series.as_deref(), Some("/"));
    assert_eq!(open[0].value, Some(90.0));
    assert_eq!(open[0].summary, "Disk will be full soon on web-1: / is 90%");

    // Readings are only fetched every 5 minutes, so faster filling shows then.
    let open = forecast_at(&mut test, 31, 91.0, 3.0).await;
    assert_eq!(open[0].severity, Severity::Warning);
    assert!(forecast_at(&mut test, 35, 91.0, 3.0).await[0].severity == Severity::Warning);
    let open = forecast_at(&mut test, 65, 92.0, 3.0).await;
    assert_eq!(open[0].severity, Severity::Critical);
    assert_eq!(open[0].summary, "Disk will be full soon on web-1: / is 92%");

    // Once it stops filling, the alert ends.
    assert!(forecast_at(&mut test, 70, 92.0, 0.0).await.is_empty());
    let resolved = test.resolved().await;
    assert_eq!(
        resolved[0].resolve_reason.as_deref(),
        Some("The problem cleared")
    );
    assert_eq!(
        resolved[0].resolved_summary.as_deref(),
        Some("Disk will be full soon on web-1: / is now 92%")
    );
}

/// A forecast for the root disk that fires as soon as it's on course to be full
/// within 4 hours.
async fn quick_forecast(test: &Harness) -> i64 {
    let rule = AlertRuleInput {
        name: "Filling now".to_string(),
        critical: Some("forecast(disk.usage, duration('4h')) >= 100".to_string()),
        summary: Some("{{ hostname }}: {{ series }} is {{ disk.usage }}".to_string()),
        hold: TimeDelta::seconds(0),
        window: Some(TimeDelta::seconds(6 * 3600)),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap()
}

#[tokio::test]
async fn an_alerts_chart_shows_its_first_metric_whatever_series_it_is_about() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        critical: Some("cpu.usage > 90 && disk.usage > 95".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    test.database().create_alert_rule(&rule).await.unwrap();
    let open = readings_at(
        &mut test,
        0,
        &[("cpu.usage", &[("", 97.0)]), ("disk.usage", &[("/", 99.0)])],
    )
    .await;
    assert_eq!(open[0].series.as_deref(), Some("/"));
    let point = crate::metrics::Point {
        time: test.now - MINUTE * 5,
        avg: 97.0,
        min: 97.0,
        max: 97.0,
    };
    let cpu = crate::metrics::Series {
        name: String::new(),
        points: vec![point],
    };
    test.script
        .stored
        .lock()
        .unwrap()
        .insert("cpu.usage".to_string(), vec![cpu]);

    let path = format!("/api/v1/alerts/{}/series", open[0].id);
    let (status, body) = api(&test.server, "GET", &path, &Value::Null).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["metric"], "cpu.usage");
    assert_eq!(body["series"][0]["name"], "CPU usage", "{body}");
}

#[tokio::test]
async fn a_forecast_that_goes_stale_stays_open() {
    let mut test = Harness::start().await;
    quick_forecast(&test).await;
    assert_eq!(forecast_at(&mut test, 0, 95.0, 5.0).await.len(), 1);
    // Its readings stop, so its line is no longer trusted: that's missing data.
    let stale = crate::metrics::Trend {
        time: test.now - MINUTE * 20 + MINUTE * 10,
        ..disk_trend(&test, MINUTE * 10, 95.0, 5.0)
    };
    *test.script.trends.lock().unwrap() = vec![stale];
    test.evaluate(MINUTE * 10).await;
    assert_eq!(test.open().await.len(), 1, "{:?}", test.resolved().await);
}

#[tokio::test]
async fn a_summary_can_show_a_forecast_picked_out_with_brackets() {
    let mut test = Harness::start().await;
    let rule = AlertRuleInput {
        name: "Root filling".to_string(),
        critical: Some("forecast(disk.usage['/'], duration('4h')) >= 100".to_string()),
        summary: Some("{{ hostname }}: / is {{ disk.usage['/'] }}".to_string()),
        hold: TimeDelta::zero(),
        ..cpu_rule()
    };
    check_rule(&rule).unwrap();
    test.database().create_alert_rule(&rule).await.unwrap();
    let open = forecast_at(&mut test, 0, 95.0, 5.0).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].summary, "web-1: / is 95%");
    assert_eq!(open[0].value, Some(95.0));
}

#[tokio::test]
async fn a_forecast_needs_enough_recent_readings_to_trust() {
    let mut test = Harness::start().await;
    quick_forecast(&test).await;
    let filling = |test: &Harness, minute: i32| disk_trend(test, MINUTE * minute, 95.0, 5.0);

    let few = crate::metrics::Trend {
        samples: 9,
        ..filling(&test, 0)
    };
    let short = crate::metrics::Trend {
        first_time: test.now + MINUTE * 5 - HOUR * 2,
        ..filling(&test, 5)
    };
    let stale = crate::metrics::Trend {
        time: test.now - MINUTE * 11 + MINUTE * 10,
        ..filling(&test, 10)
    };
    for (minute, trend) in [(0, few), (5, short), (10, stale)] {
        *test.script.trends.lock().unwrap() = vec![trend];
        test.evaluate(MINUTE * minute).await;
        assert!(test.open().await.is_empty(), "minute {minute}");
    }

    let open = forecast_at(&mut test, 15, 95.0, 5.0).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].rule_name, "Filling now");
    assert_eq!(open[0].summary, "web-1: / is 95%");
}

#[tokio::test]
async fn a_full_disk_is_already_there_and_a_falling_one_is_not_heading_there() {
    let mut test = Harness::start().await;
    quick_forecast(&test).await;
    assert!(forecast_at(&mut test, 0, 60.0, -5.0).await.is_empty());
    let open = forecast_at(&mut test, 5, 100.0, 0.0).await;
    assert_eq!(open.len(), 1);
}

#[tokio::test]
async fn a_forecast_rule_can_be_made_on_the_form_and_through_the_api() {
    let server = start().await;
    let fields = [
        ("name", "Logs filling"),
        (
            "warning",
            "series.startsWith('/var') && forecast(disk.usage, duration('48h')) >= 95",
        ),
        (
            "critical",
            "series.startsWith('/var') && forecast(disk.usage, duration('150m')) >= 95",
        ),
        ("calculation", ""),
        ("metric", "cpu.usage"),
        ("window_secs", "43200"),
        ("for_secs", "600"),
        ("enabled", "on"),
    ];
    let mut browser = Browser::default();
    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &fields)
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let rules = server.state.database.list_alert_rules().await.unwrap();
    let rule = rules
        .iter()
        .find(|rule| rule.rule.name == "Logs filling")
        .unwrap();
    assert_eq!(rule.rule.window, Some(TimeDelta::hours(12)));
    assert_eq!(rule.rule.metric, None);

    let page = browser
        .get(&server, &format!("/alerts/rules/{}/edit", rule.id))
        .await;
    assert!(
        page.body.contains(r#"name="window_secs" value="43200""#),
        "{}",
        page.body
    );

    // A forecast looks back at least an hour.
    let mut wrong = fields.to_vec();
    wrong[5] = ("window_secs", "600");
    let page = browser
        .submit(&server, "/alerts/rules/new", "/alerts/rules", &wrong)
        .await;
    assert_eq!(page.status, 422);
    assert!(
        page.body.contains("between an hour and a day"),
        "{}",
        page.body
    );

    let body = json!({
        "name": "Memory leak",
        "warning": "forecast(memory.usage['Memory'], duration('24h')) >= 100",
        "for_secs": 0,
    });
    let (status, created) = api(&server, "POST", "/api/v1/alert-rules", &body).await;
    assert_eq!(status, 201, "{created}");
    let path = format!("/api/v1/alert-rules/{}", created["id"]);
    let (_, rule) = api(&server, "GET", &path, &Value::Null).await;
    assert_eq!(rule["warning"], body["warning"], "{rule}");
    assert_eq!(rule["critical"], Value::Null, "{rule}");
    assert_eq!(rule["window_secs"], Value::Null, "{rule}");

    let body = json!({
        "name": "Nowhere", "warning": "forecast(memory.usage['Memory']) >= 100", "for_secs": 0,
    });
    let (status, refused) = api(&server, "POST", "/api/v1/alert-rules", &body).await;
    assert_eq!(status, 422, "{refused}");
    assert!(refused.to_string().contains("how far ahead"), "{refused}");
}

/// An alert about this host, to see whether it'd be held back.
fn alert_about(host_id: &str, rule_id: i64) -> crate::alerting::Alert {
    crate::alerting::Alert {
        host_id: host_id.to_string(),
        rule_id,
        ..crate::channels::testing::alert()
    }
}

async fn held(server: &TestServer, alert: &crate::alerting::Alert) -> bool {
    let active = crate::silences::ActiveSilences::load(&server.state.database, crate::times::now())
        .await
        .unwrap();
    active.covering(alert).is_some()
}

#[tokio::test]
async fn a_host_can_be_quieted_from_its_page_and_brought_back() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let other = identity();
    let _other_client = server.connect_approved(&other, "web-2").await;
    let id = host.id();
    let page_path = format!("/hosts/{id}");
    let mut browser = Browser::default();

    let page = browser.get(&server, &page_path).await;
    assert!(page.body.contains("Start maintenance"), "{}", page.body);
    assert!(
        page.body
            .contains(r#"<option value="3600" selected>1 hour</option>"#)
    );

    let fields = [("duration_secs", "7200"), ("reason", "")];
    let page = browser
        .submit(
            &server,
            &page_path,
            &format!("/hosts/{id}/maintenance"),
            &fields,
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);

    let silences = server
        .state
        .database
        .active_silences(crate::times::now())
        .await
        .unwrap();
    let [silence] = &silences[..] else {
        panic!("{silences:?}");
    };
    assert_eq!(silence.rule_id, None);
    assert_eq!(silence.filter, Some(crate::host_filter::only(&id)));
    assert_eq!(silence.reason, "Maintenance on web-1");
    assert_eq!(silence.ends_at - silence.starts_at, TimeDelta::hours(2));
    assert!(held(&server, &alert_about(&id, 1)).await);
    assert!(!held(&server, &alert_about(&other.id(), 1)).await);

    // The page says so, and offers to end it, with no second one to start.
    let page = browser.get(&server, &page_path).await;
    assert!(
        page.body
            .contains("Notifications about this host are held until"),
        "{}",
        page.body
    );
    assert!(page.body.contains("Maintenance on web-1, started by"));
    assert!(page.body.contains("End now"));
    assert!(!page.body.contains("Start maintenance"));
    // It's an ordinary silence, so it's on the Silences page too.
    let page = browser.get(&server, "/alerts/silences").await;
    assert!(page.body.contains("Maintenance on web-1"), "{}", page.body);

    let page = browser
        .submit(
            &server,
            &page_path,
            &format!("/hosts/{id}/maintenance/end"),
            &[],
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(
        server
            .state
            .database
            .active_silences(crate::times::now())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!held(&server, &alert_about(&id, 1)).await);
    let page = browser.get(&server, &page_path).await;
    assert!(page.body.contains("Start maintenance"), "{}", page.body);
}

#[tokio::test]
async fn a_host_page_names_a_wider_silence_but_leaves_ending_it_to_its_page() {
    let server = start().await;
    let host = identity();
    let _client = server.connect_approved(&host, "web-1").await;
    let id = host.id();
    let everything = crate::silences::SilenceInput {
        rule_id: None,
        filter: None,
        all_alerts: true,
        series: None,
        reason: "Moving data centres".to_string(),
        duration: TimeDelta::seconds(3600),
    };
    server
        .state
        .database
        .create_silence(&everything, "ops@example.com", crate::times::now())
        .await
        .unwrap();
    // One rule alone doesn't make the host quiet, so it isn't mentioned.
    let rule = server
        .state
        .database
        .create_alert_rule(&cpu_rule())
        .await
        .unwrap();
    let one_rule = crate::silences::SilenceInput {
        rule_id: Some(rule),
        filter: Some(crate::host_filter::only(&id)),
        all_alerts: false,
        series: None,
        reason: "Noisy CPU rule".to_string(),
        duration: TimeDelta::seconds(7200),
    };
    server
        .state
        .database
        .create_silence(&one_rule, "ops@example.com", crate::times::now())
        .await
        .unwrap();

    let mut browser = Browser::default();
    let page_path = format!("/hosts/{id}");
    let page = browser.get(&server, &page_path).await;
    assert!(
        page.body
            .contains("Moving data centres, started by ops@example.com"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("Noisy CPU rule"));
    assert!(!page.body.contains("End now"));
    assert!(page.body.contains(r#"href="/alerts/silences""#));

    // Ending from the host's page leaves silences it didn't start alone.
    let page = browser
        .submit(
            &server,
            &page_path,
            &format!("/hosts/{id}/maintenance/end"),
            &[],
        )
        .await;
    assert_eq!(page.status, 303);
    assert_eq!(
        server
            .state
            .database
            .active_silences(crate::times::now())
            .await
            .unwrap()
            .len(),
        2
    );

    // Only the lengths offered can be chosen.
    let fields = [("duration_secs", "999999"), ("reason", "x")];
    let page = browser
        .submit(
            &server,
            &page_path,
            &format!("/hosts/{id}/maintenance"),
            &fields,
        )
        .await;
    assert_eq!(page.status, 400, "{}", page.body);
}

mod actions {
    use maxnines_protocol::actions::{ActionOutcome, ActionResult};

    use super::*;
    use crate::actions::{NewRun, RUN_BY_HAND, RuleAction, RunOn};

    /// What an agent with the built-in actions and one of its own reports.
    fn facts_with_actions() -> AgentMessage {
        AgentMessage::Facts {
            facts: json!({
                "agent": {
                    "actions": ["disk_space", "restart_nginx", "top_cpu"],
                    "action_variables": { "disk_space": ["disk"] },
                },
            }),
        }
    }

    fn run(action: &str, run_on: RunOn) -> RuleAction {
        RuleAction {
            action: action.to_string(),
            run_on,
            timeout: None,
        }
    }

    fn rule_running(actions: Vec<RuleAction>) -> AlertRuleInput {
        AlertRuleInput {
            actions,
            ..cpu_rule()
        }
    }

    impl Harness {
        /// A harness whose agent has said which actions it has.
        async fn with_actions() -> Self {
            let mut test = Self::start().await;
            send(test.client.as_mut().unwrap(), &facts_with_actions()).await;
            let deadline = Instant::now() + Duration::from_secs(30);
            while test
                .database()
                .host_actions(&test.id())
                .await
                .unwrap()
                .is_empty()
            {
                assert!(Instant::now() < deadline, "the actions never arrived");
                sleep(Duration::from_millis(10)).await;
            }
            test
        }

        /// Reads what the agent is sent until it's asked to run something.
        async fn next_request(&mut self) -> (String, String, BTreeMap<String, String>, u64) {
            let client = self.client.as_mut().unwrap();
            let reading = async {
                loop {
                    if let ServerMessage::RunAction {
                        id,
                        action,
                        variables,
                        timeout,
                    } = read_server_message(client).await
                    {
                        return (id, action, variables, timeout.as_secs());
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(5), reading)
                .await
                .expect("the agent wasn't asked to run anything")
        }

        async fn answer(&mut self, id: &str, outcome: ActionOutcome, output: &str) {
            let result = ActionResult {
                id: id.to_string(),
                outcome,
                exit_code: Some(0),
                error: None,
                output: output.to_string(),
                truncated: false,
                duration: Duration::from_millis(1200),
            };
            let client = self.client.as_mut().unwrap();
            send(client, &AgentMessage::ActionResult(result)).await;
        }

        /// Waits for a run to have an answer.
        async fn finished(&self, id: i64) -> crate::actions::ActionRun {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let run = self.database().get_action_run(id).await.unwrap().unwrap();
                if run.outcome.is_some() {
                    return run;
                }
                assert!(Instant::now() < deadline, "the run never finished");
                sleep(Duration::from_millis(10)).await;
            }
        }

        async fn fire(&mut self) -> i64 {
            self.cpu(TimeDelta::zero(), 95.0).await;
            self.cpu(MINUTE * 2, 96.0).await;
            let open = self.open().await;
            assert_eq!(open.len(), 1);
            open[0].id
        }
    }

    #[tokio::test]
    async fn what_an_action_printed_follows_the_alert_to_its_channel() {
        let mut test = Harness::with_actions().await;
        let hook = Hook::default();
        let url = format!("{}/secret-token", hook.start().await);
        let channel = webhook_channel(&url);
        let channel = test.database().create_channel(&channel).await.unwrap();
        let rule = AlertRuleInput {
            channels: vec![channel],
            ..rule_running(vec![run("top_cpu", RunOn::First)])
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        let notifier = Notifier::new(test.database().clone(), Senders::default());

        let alert = test.fire().await;
        let (id, ..) = test.next_request().await;
        // Nothing is said about it until it's known how it went.
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        assert_eq!(hook.events(), ["firing"]);

        let printed = "PID  NAME\n  7  init\n";
        test.answer(&id, ActionOutcome::Succeeded, printed).await;
        test.finished(id.parse().unwrap()).await;
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        assert_eq!(hook.events(), ["firing", "action"]);
        {
            let received = hook.received.lock().unwrap();
            assert_eq!(received[1]["text"], "top_cpu ran on web-1");
            assert_eq!(received[1]["alert"]["id"], alert);
            assert_eq!(received[1]["action"]["name"], "top_cpu");
            assert_eq!(received[1]["action"]["outcome"], "succeeded");
            assert_eq!(received[1]["action"]["output"], printed);
            assert_eq!(received[0]["action"], Value::Null);
        }

        // One a person ran is theirs to read on the page, and goes nowhere.
        let by_hand = NewRun {
            host_id: test.id(),
            alert_id: None,
            action: "top_cpu".to_string(),
            run_on: RUN_BY_HAND.to_string(),
            variables: BTreeMap::new(),
            requested_by: Some("you@example.com".to_string()),
            requested_at: test.now,
            timeout: Duration::from_secs(30),
        };
        test.server.state.actions.run(by_hand).await.unwrap();
        let (id, ..) = test.next_request().await;
        test.answer(&id, ActionOutcome::Succeeded, "more").await;
        test.finished(id.parse().unwrap()).await;
        notifier.deliver_due(test.now + MINUTE * 4).await.unwrap();
        assert_eq!(hook.events(), ["firing", "action"]);
    }

    #[tokio::test]
    async fn slack_shows_what_an_action_printed_under_the_alerts_message() {
        let mut test = Harness::with_actions().await;
        let slack = FakeSlack::default();
        let url = slack.start().await;
        let channel = ChannelInput {
            name: "Slack".to_string(),
            kind: ChannelKind::Slack,
            target: "#alerts".to_string(),
            credential: Some("xoxb-secret-token".to_string()),
            ..webhook_channel("")
        };
        let channel = test.database().create_channel(&channel).await.unwrap();
        let rule = AlertRuleInput {
            channels: vec![channel],
            ..rule_running(vec![
                run("top_cpu", RunOn::First),
                run("restart_nginx", RunOn::First),
            ])
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        let senders = Senders {
            web_url: Some("https://monitor.example.com".to_string()),
            slack_api_url: Some(url),
            ..Senders::default()
        };
        let notifier = Notifier::new(test.database().clone(), senders);

        let alert = test.fire().await;
        let (first, ..) = test.next_request().await;
        let (second, ..) = test.next_request().await;
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        test.answer(&first, ActionOutcome::Succeeded, "PID  NAME\n  7  init\n")
            .await;
        test.finished(first.parse().unwrap()).await;
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();

        assert_eq!(slack.methods(), ["post", "post"]);
        let reply = slack.calls()[1].2.clone();
        assert_eq!(reply["channel"], "C123");
        assert_eq!(reply["thread_ts"], "1700000000.000100");
        let link = format!("https://monitor.example.com/alerts/{alert}/actions");
        assert_eq!(
            reply["text"],
            format!(
                "*ACTION* top_cpu ran on web-1\n```\nPID  NAME\n  7  init\n```\n\
                 <{link}|All of what it printed>"
            )
        );

        // If someone deleted the alert's message, it stands on its own.
        test.answer(&second, ActionOutcome::Failed, "").await;
        test.finished(second.parse().unwrap()).await;
        slack.errors.lock().unwrap().push("thread_not_found");
        notifier.deliver_due(test.now + MINUTE * 3).await.unwrap();
        assert_eq!(slack.methods(), ["post", "post", "post", "post"]);
        let alone = slack.calls()[3].2.clone();
        assert_eq!(alone["channel"], "#alerts");
        assert!(alone.get("thread_ts").is_none());
        let text = alone["text"].as_str().unwrap();
        assert!(
            text.starts_with("*ACTION* restart_nginx failed on web-1"),
            "{text}"
        );
        let problems = test.database().delivery_problems(10).await.unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    /// A channel whose firing notification was given up on never heard of the
    /// alert, so it doesn't hear what its action printed either. One a silence is
    /// holding the alert back from is queued it, for the notifier to hold with the
    /// rest until the silence ends.
    #[tokio::test]
    async fn what_an_action_printed_only_goes_to_channels_that_heard_of_the_alert() {
        use sea_orm::ConnectionTrait;

        let mut test = Harness::with_actions().await;
        let database = test.database().clone();
        let ops = webhook_channel("http://127.0.0.1:9/hook");
        let ops = database.create_channel(&ops).await.unwrap();
        let gave_up = ChannelInput {
            name: "Gave up".to_string(),
            ..webhook_channel("http://127.0.0.1:9/other")
        };
        let gave_up = database.create_channel(&gave_up).await.unwrap();
        let held = ChannelInput {
            name: "Held".to_string(),
            ..webhook_channel("http://127.0.0.1:9/held")
        };
        let held = database.create_channel(&held).await.unwrap();
        let rule = AlertRuleInput {
            channels: vec![ops, gave_up, held],
            ..rule_running(vec![run("top_cpu", RunOn::First)])
        };
        database.create_alert_rule(&rule).await.unwrap();

        test.fire().await;
        let (id, ..) = test.next_request().await;
        let connection = database.connection();
        for (state, channel) in [("failed", gave_up), ("held", held)] {
            let sql =
                format!("UPDATE notifications SET state = '{state}' WHERE channel_id = {channel}");
            connection.execute_unprepared(&sql).await.unwrap();
        }
        assert_eq!(deliver_by_channel(&test).await, [(ops, Event::Firing)]);
        test.answer(&id, ActionOutcome::Succeeded, "ok").await;
        test.finished(id.parse().unwrap()).await;

        let due = database
            .due_deliveries(everything_due(), 100)
            .await
            .unwrap();
        let told: Vec<i64> = due
            .iter()
            .filter(|delivery| delivery.event == Event::Action)
            .map(|delivery| delivery.channel.id)
            .collect();
        assert_eq!(told, [ops, held], "{due:?}");
    }

    #[tokio::test]
    async fn an_on_call_service_is_not_sent_what_an_action_printed() {
        let mut test = Harness::with_actions().await;
        let database = test.database().clone();
        let ops = webhook_channel("http://127.0.0.1:9/hook");
        let ops = database.create_channel(&ops).await.unwrap();
        let pager = ChannelInput {
            name: "Pager".to_string(),
            kind: ChannelKind::PagerDuty,
            target: "abcdefghijklmnopqrstuvwxyz012345".to_string(),
            ..webhook_channel("")
        };
        let pager = database.create_channel(&pager).await.unwrap();
        let rule = AlertRuleInput {
            channels: vec![ops, pager],
            ..rule_running(vec![run("top_cpu", RunOn::First)])
        };
        database.create_alert_rule(&rule).await.unwrap();

        test.fire().await;
        let (id, ..) = test.next_request().await;
        // A run that failed is still worth hearing about.
        test.answer(&id, ActionOutcome::Failed, "no").await;
        test.finished(id.parse().unwrap()).await;

        // Each channel hears about the alert first.
        let mut told = deliver_by_channel(&test).await;
        told.sort_by_key(|(channel, _)| *channel);
        assert_eq!(told, [(ops, Event::Firing), (pager, Event::Firing)]);
        let due = database
            .due_deliveries(everything_due(), 100)
            .await
            .unwrap();
        assert_eq!(due.len(), 1, "{due:?}");
        assert_eq!((due[0].channel.id, due[0].event), (ops, Event::Action));
        let run = due[0].action.as_ref().unwrap();
        assert_eq!(
            (run.action.as_str(), run.output.as_str()),
            ("top_cpu", "no")
        );
        let notice = crate::notifier::Notice::for_delivery(&due[0]);
        assert_eq!(notice.text, "top_cpu failed on web-1");
    }

    #[tokio::test]
    async fn a_firing_alert_runs_its_rules_action_and_keeps_what_it_printed() {
        let mut test = Harness::with_actions().await;
        let rule = rule_running(vec![run("top_cpu", RunOn::First)]);
        test.database().create_alert_rule(&rule).await.unwrap();

        let alert = test.fire().await;
        let (id, action, variables, timeout_secs) = test.next_request().await;
        assert_eq!(action, "top_cpu");
        assert_eq!(timeout_secs, 30);
        // It needs nothing, so it's told nothing.
        assert!(variables.is_empty(), "{variables:?}");

        let printed = "PID  NAME\n  7  <script>alert(1)</script>\n";
        test.answer(&id, ActionOutcome::Succeeded, printed).await;
        let run = test.finished(id.parse().unwrap()).await;
        assert_eq!(run.alert_id, Some(alert));
        assert_eq!(run.host_id, test.id());
        assert_eq!(run.run_on, "first");
        assert_eq!(run.outcome, Some(ActionOutcome::Succeeded));
        assert_eq!(run.output, printed);
        assert_eq!(run.duration, Some(Duration::from_millis(1200)));

        // Checking again doesn't run it again.
        test.cpu(MINUTE * 3, 97.0).await;
        let runs = test.database().action_runs_for_alert(alert).await.unwrap();
        assert_eq!(runs.len(), 1);

        // What a host printed is only ever text on a page.
        let mut browser = Browser::default();
        let page = browser
            .get(&test.server, &format!("/alerts/{alert}/actions"))
            .await;
        assert_eq!(page.status, 200);
        assert!(
            page.body.contains("&lt;script&gt;alert(1)"),
            "{}",
            page.body
        );
        assert!(!page.body.contains("<script>alert(1)"));
        assert!(page.body.contains("Ran when the alert started"));
        let alerts = browser.get(&test.server, "/alerts").await;
        assert!(alerts.body.contains(&format!("/alerts/{alert}/actions")));

        let listed = test
            .server
            .request("GET", &format!("/api/v1/alerts/{alert}/actions"), "")
            .await;
        assert!(listed.contains("\"outcome\":\"succeeded\""), "{listed}");
    }

    #[tokio::test]
    async fn an_action_is_given_what_it_needs_from_the_alert() {
        let mut test = Harness::with_actions().await;
        let rule = AlertRuleInput {
            name: "Disk".to_string(),
            critical: Some("disk.usage > 90".to_string()),
            actions: vec![run("disk_space", RunOn::First)],
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();

        let first = test.reading("/var", test.now, 95.0);
        test.script.set(vec![first]);
        test.evaluate(TimeDelta::zero()).await;
        let second = test.reading("/var", test.now + MINUTE * 2, 96.0);
        test.script.set(vec![second]);
        test.evaluate(MINUTE * 2).await;
        assert_eq!(test.open().await.len(), 1);

        let (_, action, variables, _) = test.next_request().await;
        assert_eq!(action, "disk_space");
        // Only what it asked for leaves the server.
        assert_eq!(
            variables,
            BTreeMap::from([("disk".to_string(), "/var".to_string())])
        );
    }

    #[tokio::test]
    async fn an_action_for_critical_waits_until_the_alert_is_critical() {
        let mut test = Harness::with_actions().await;
        let rule = AlertRuleInput {
            warning: Some("cpu.usage > 80".to_string()),
            actions: vec![
                run("top_cpu", RunOn::Warning),
                run("restart_nginx", RunOn::Critical),
            ],
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();

        test.cpu(TimeDelta::zero(), 85.0).await;
        test.cpu(MINUTE * 2, 85.0).await;
        let alert = test.open().await[0].id;
        assert_eq!(test.next_request().await.1, "top_cpu");
        let runs = test.database().action_runs_for_alert(alert).await.unwrap();
        assert_eq!(runs.len(), 1);

        test.cpu(MINUTE * 3, 95.0).await;
        test.cpu(MINUTE * 5, 95.0).await;
        assert_eq!(test.open().await[0].severity, Severity::Critical);
        assert_eq!(test.next_request().await.1, "restart_nginx");
        let runs = test.database().action_runs_for_alert(alert).await.unwrap();
        let ran: Vec<(&str, &str)> = runs
            .iter()
            .map(|run| (run.action.as_str(), run.run_on.as_str()))
            .collect();
        assert_eq!(ran, [("top_cpu", "warning"), ("restart_nginx", "critical")]);
    }

    #[tokio::test]
    async fn a_run_that_cannot_be_asked_for_says_why() {
        let mut test = Harness::with_actions().await;
        let (host_id, now) = (test.id(), test.now);
        let new = |action: &str, variables: &[(&str, &str)]| NewRun {
            host_id: host_id.clone(),
            alert_id: None,
            action: action.to_string(),
            run_on: RUN_BY_HAND.to_string(),
            variables: variables
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
            requested_by: Some("you@example.com".to_string()),
            requested_at: now,
            timeout: Duration::from_secs(30),
        };
        let actions = test.server.state.actions.clone();
        let database = test.database().clone();
        let outcome = |id| {
            let database = database.clone();
            async move {
                let run = database.get_action_run(id).await.unwrap().unwrap();
                (run.outcome.unwrap(), run.error.unwrap_or_default())
            }
        };

        let id = actions.run(new("reboot", &[])).await.unwrap();
        assert_eq!(outcome(id).await.0, ActionOutcome::NotDefined);

        let id = actions.run(new("disk_space", &[])).await.unwrap();
        let (refused, why) = outcome(id).await;
        assert_eq!(refused, ActionOutcome::Refused);
        assert!(why.contains("{disk}"), "{why}");

        let id = actions
            .run(new("disk_space", &[("disk", "a\nb")]))
            .await
            .unwrap();
        assert_eq!(outcome(id).await.0, ActionOutcome::Refused);

        test.go_offline().await;
        let id = actions.run(new("top_cpu", &[])).await.unwrap();
        let (refused, why) = outcome(id).await;
        assert_eq!(refused, ActionOutcome::Refused);
        assert!(why.contains("isn't connected"), "{why}");
    }

    #[tokio::test]
    async fn an_agent_can_only_answer_for_its_own_runs_and_only_once() {
        let mut test = Harness::with_actions().await;
        let other = identity();
        let mut intruder = test.server.connect_approved(&other, "web-2").await;

        let path = format!("/hosts/{}/actions", test.id());
        let mut browser = Browser::default();
        let fields = [("action", "top_cpu"), ("timeout_secs", "45")];
        let page = browser.submit(&test.server, &path, &path, &fields).await;
        assert_eq!(page.status, 303, "{}", page.body);
        let (id, action, _, timeout_secs) = test.next_request().await;
        assert_eq!((action.as_str(), timeout_secs), ("top_cpu", 45));

        // Another host answering for it is ignored.
        let forged = ActionResult {
            id: id.clone(),
            outcome: ActionOutcome::Succeeded,
            exit_code: None,
            error: None,
            output: "forged".to_string(),
            truncated: false,
            duration: Duration::from_millis(1),
        };
        send(&mut intruder, &AgentMessage::ActionResult(forged)).await;
        // Its facts are handled after the answer, so the answer has been by then.
        send(&mut intruder, &facts_with_actions()).await;
        test.server.wait_for_facts(&other.id(), 1).await;
        let run_id: i64 = id.parse().unwrap();
        let run = test
            .database()
            .get_action_run(run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.outcome, None);
        assert_eq!(run.requested_by.as_deref(), Some("test@example.com"));
        assert_eq!(run.run_on, "manual");

        // Someone asking for one is in the audit log, with what was asked for.
        let entry = test.database().audit_log(None, 1).await.unwrap().remove(0);
        assert_eq!(entry.action, "ran_action");
        assert_eq!(entry.actor.name, "test@example.com");
        assert_eq!(entry.subject.kind, "host");
        assert_eq!(entry.subject.id, Some(test.id()));
        assert_eq!(entry.changes[0].field, "action");
        assert_eq!(entry.changes[0].after, Some("top_cpu".into()));

        test.answer(&id, ActionOutcome::Failed, "real").await;
        assert_eq!(test.finished(run_id).await.output, "real");
        test.answer(&id, ActionOutcome::Succeeded, "second").await;
        send(test.client.as_mut().unwrap(), &facts_with_actions()).await;
        sleep(Duration::from_millis(200)).await;
        assert_eq!(test.finished(run_id).await.output, "real");

        let page = Browser::default()
            .get(&test.server, &format!("/hosts/{}/actions", test.id()))
            .await;
        assert!(
            page.body.contains("Run by test@example.com"),
            "{}",
            page.body
        );
        assert!(page.body.contains("variable_disk"), "{}", page.body);
    }

    #[tokio::test]
    async fn a_run_nobody_answers_is_given_up_on() {
        let mut test = Harness::with_actions().await;
        let rule = rule_running(vec![run("top_cpu", RunOn::First)]);
        test.database().create_alert_rule(&rule).await.unwrap();
        test.fire().await;
        let (id, ..) = test.next_request().await;
        let id: i64 = id.parse().unwrap();

        let asked = test.now + MINUTE * 2;
        let actions = test.server.state.actions.clone();
        actions
            .give_up_on_unanswered(asked + TimeDelta::seconds(80))
            .await
            .unwrap();
        let run = test.database().get_action_run(id).await.unwrap().unwrap();
        assert_eq!(
            run.outcome, None,
            "30 seconds and a minute's grace aren't up"
        );

        actions
            .give_up_on_unanswered(asked + TimeDelta::seconds(91))
            .await
            .unwrap();
        let run = test.database().get_action_run(id).await.unwrap().unwrap();
        assert_eq!(run.outcome, Some(ActionOutcome::Failed));
        assert_eq!(run.error.as_deref(), Some("the agent never answered"));
    }

    #[tokio::test]
    async fn a_rule_is_only_saved_with_actions_its_alerts_can_run() {
        let test = Harness::with_actions().await;
        let save = |rule: Value| {
            let server = &test.server;
            async move {
                server
                    .request("POST", "/api/v1/alert-rules", &rule.to_string())
                    .await
            }
        };
        let cpu = |actions: Value| {
            json!({
                "name": "CPU", "critical": "cpu.usage > 90", "for_secs": 60, "actions": actions,
            })
        };

        let unknown = save(cpu(json!([{ "action": "reboot" }]))).await;
        assert!(unknown.starts_with("HTTP/1.1 422"), "{unknown}");
        assert!(unknown.contains("no host has an action"), "{unknown}");

        let needs_a_disk = save(cpu(json!([{ "action": "disk_space" }]))).await;
        assert!(needs_a_disk.starts_with("HTTP/1.1 422"), "{needs_a_disk}");
        assert!(needs_a_disk.contains("{disk}"), "{needs_a_disk}");

        let too_long = save(cpu(json!([{ "action": "top_cpu", "timeout_secs": 601 }]))).await;
        assert!(too_long.starts_with("HTTP/1.1 422"), "{too_long}");

        let fleet = save(json!({
            "name": "Fleet", "calculation": "avg", "metric": "cpu.usage",
            "critical": "value > 90", "for_secs": 60, "actions": [{ "action": "top_cpu" }],
        }))
        .await;
        assert!(fleet.starts_with("HTTP/1.1 422"), "{fleet}");
        assert!(fleet.contains("calculation can"), "{fleet}");

        let wanted = json!([{ "action": "top_cpu", "run_on": "critical", "timeout_secs": 60 }]);
        let saved = save(cpu(wanted.clone())).await;
        assert!(saved.starts_with("HTTP/1.1 201"), "{saved}");
        let rules = test.database().list_alert_rules().await.unwrap();
        let rule = rules.iter().find(|rule| rule.rule.name == "CPU").unwrap();
        assert_eq!(serde_json::to_value(&rule.rule.actions).unwrap(), wanted);
    }

    #[tokio::test]
    async fn a_rules_actions_survive_the_trip_through_its_form() {
        let test = Harness::with_actions().await;
        let mut browser = Browser::default();
        let fields = [
            ("name", "CPU"),
            ("critical", "cpu.usage > 90"),
            ("for_secs", "60"),
            ("enabled", "on"),
            (
                "actions",
                "top_cpu\nrestart_nginx on=critical timeout=120\n",
            ),
        ];
        let new = "/alerts/rules/new";
        let page = browser
            .submit(&test.server, new, "/alerts/rules", &fields)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);

        let rules = test.database().list_alert_rules().await.unwrap();
        let rule = rules.iter().find(|rule| rule.rule.name == "CPU").unwrap();
        assert_eq!(
            rule.rule.actions,
            [
                RuleAction {
                    timeout: Some(Duration::from_secs(30)),
                    ..run("top_cpu", RunOn::First)
                },
                RuleAction {
                    timeout: Some(Duration::from_secs(120)),
                    ..run("restart_nginx", RunOn::Critical)
                },
            ]
        );
        let form = browser
            .get(&test.server, &format!("/alerts/rules/{}/edit", rule.id))
            .await;
        assert!(
            form.body
                .contains("top_cpu\nrestart_nginx on=critical timeout=120"),
            "{}",
            form.body
        );
        assert!(
            form.body.contains("disk_space (needs {disk})"),
            "{}",
            form.body
        );

        let bad = [("actions", "top_cpu when=later")];
        let fields: Vec<(&str, &str)> = fields[..4].iter().copied().chain(bad).collect();
        let page = browser
            .submit(&test.server, new, "/alerts/rules", &fields)
            .await;
        assert_eq!(page.status, 422, "{}", page.body);
        assert!(page.body.contains("t an option, in"), "{}", page.body);
    }
}

// ---- deleted channels, and ending many alerts at once

mod deleted_channels {
    use sea_orm::{ConnectionTrait, Statement};

    use super::*;
    use crate::alerting::{RULE_GONE_REASON, SeverityChange};
    use crate::silences::SilenceInput;

    async fn run(test: &Harness, sql: &str) {
        let connection = test.database().connection();
        connection.execute_unprepared(sql).await.unwrap();
    }

    async fn texts(test: &Harness, sql: &str) -> Vec<String> {
        let connection = test.database().connection();
        let query = Statement::from_string(connection.get_database_backend(), sql);
        let rows = connection.query_all_raw(query).await.unwrap();
        rows.iter()
            .map(|row| row.try_get_by_index(0).unwrap())
            .collect()
    }

    /// Marks a channel deleted without anything else deleting it does, as if it was
    /// deleted while something was being queued for it.
    async fn mark_deleted(test: &Harness, channel: i64) {
        run(
            test,
            &format!(
                "UPDATE notification_channels SET deleted_at = (SELECT MAX(started_at) FROM alerts)
                 WHERE id = {channel}"
            ),
        )
        .await;
    }

    fn named(name: &str) -> ChannelInput {
        ChannelInput {
            name: name.to_string(),
            ..webhook_channel(&format!("http://{CLOSED_ADDRESS}/x"))
        }
    }

    /// An alert told to the one channel, with that sent, and the channel deleted.
    async fn told_then_deleted(test: &mut Harness, rule: AlertRuleInput) -> (i64, i64) {
        let channel = test.database().create_channel(&named("Ops")).await.unwrap();
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(0),
            channels: vec![channel],
            ..rule
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        test.cpu(TimeDelta::zero(), 95.0).await;
        assert_eq!(deliver_all(test).await, [Event::Firing]);
        assert!(
            test.database()
                .delete_channel(channel, test.now)
                .await
                .unwrap()
        );
        (test.open().await[0].id, channel)
    }

    #[tokio::test]
    async fn a_deleted_channel_is_not_told_an_alert_ended() {
        let mut test = Harness::start().await;
        let (_, channel) = told_then_deleted(&mut test, cpu_rule()).await;

        test.cpu(MINUTE, 10.0).await;

        assert!(test.open().await.is_empty());
        assert!(due(&test, everything_due()).await.is_empty());
        assert_eq!(test.database().notifications_of(channel).await, 1);
    }

    #[tokio::test]
    async fn a_deleted_channel_is_not_told_an_alert_got_worse() {
        let mut test = Harness::start().await;
        let rule = AlertRuleInput {
            warning: Some("cpu.usage > 80".to_string()),
            ..cpu_rule()
        };
        let (alert, channel) = told_then_deleted(&mut test, rule).await;

        let change = SeverityChange {
            alert_id: alert,
            severity: Severity::Warning,
            value: Some(85.0),
            summary: "easing".to_string(),
            changed_at: test.now + MINUTE,
        };
        let changed = test.database().change_severity(&change, &[channel]).await;
        assert!(changed.unwrap());

        assert!(due(&test, everything_due()).await.is_empty());
        assert_eq!(test.database().notifications_of(channel).await, 1);
    }

    #[tokio::test]
    async fn a_deleted_channel_is_not_reminded() {
        let mut test = Harness::start().await;
        let rule = AlertRuleInput {
            remind_every: Some(MINUTE),
            ..cpu_rule()
        };
        let (alert, channel) = told_then_deleted(&mut test, rule).await;

        let later = test.now + MINUTE * 10;
        let reminding = [(alert, MINUTE)];
        let reminders = test.database().queue_reminders(&reminding, later);
        reminders.await.unwrap();

        assert!(due(&test, everything_due()).await.is_empty());
        assert_eq!(test.database().notifications_of(channel).await, 1);
    }

    #[tokio::test]
    async fn deleting_a_channel_drops_what_a_silence_held_for_it() {
        let mut test = Harness::start().await;
        let silence = SilenceInput {
            rule_id: None,
            filter: None,
            all_alerts: true,
            series: None,
            reason: "Upgrading".to_string(),
            duration: TimeDelta::hours(1),
        };
        test.database()
            .create_silence(&silence, "sam", test.now)
            .await
            .unwrap();
        let notifier = firing_with_channel(&mut test, &format!("http://{CLOSED_ADDRESS}/x")).await;
        notifier.deliver_due(test.now).await.unwrap();
        let held = test.database().held_deliveries().await.unwrap();
        assert_eq!(held.len(), 1, "the silence holds it");

        let channel = test.database().list_channels().await.unwrap()[0].id;
        assert!(
            test.database()
                .delete_channel(channel, test.now)
                .await
                .unwrap()
        );

        assert!(test.database().held_deliveries().await.unwrap().is_empty());
        assert_eq!(test.database().notifications_of(channel).await, 0);
        // The silence ending finds nothing to let go.
        notifier
            .deliver_due(test.now + TimeDelta::hours(2))
            .await
            .unwrap();
        assert!(due(&test, everything_due()).await.is_empty());
    }

    #[tokio::test]
    async fn what_a_silence_held_is_not_let_go_to_a_channel_deleted_meanwhile() {
        let mut test = Harness::start().await;
        let silence = SilenceInput {
            rule_id: None,
            filter: None,
            all_alerts: true,
            series: None,
            reason: "Upgrading".to_string(),
            duration: TimeDelta::hours(1),
        };
        test.database()
            .create_silence(&silence, "sam", test.now)
            .await
            .unwrap();
        let notifier = firing_with_channel(&mut test, &format!("http://{CLOSED_ADDRESS}/x")).await;
        notifier.deliver_due(test.now).await.unwrap();
        let (_, held) = test.database().held_deliveries().await.unwrap().remove(0);
        let channel = test.database().list_channels().await.unwrap()[0].id;
        mark_deleted(&test, channel).await;

        test.database()
            .release_deliveries(&held, test.now + TimeDelta::hours(2))
            .await
            .unwrap();

        assert!(due(&test, everything_due()).await.is_empty());
    }

    #[tokio::test]
    async fn one_notification_that_cannot_be_sent_does_not_hold_up_the_rest() {
        let mut test = Harness::start().await;
        let hook = Hook::default();
        let url = format!("{}/secret-token", hook.start().await);
        let gone = test
            .database()
            .create_channel(&named("Gone"))
            .await
            .unwrap();
        let live = ChannelInput {
            name: "Live".to_string(),
            ..webhook_channel(&url)
        };
        let live = test.database().create_channel(&live).await.unwrap();
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(0),
            channels: vec![gone, live],
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        test.cpu(TimeDelta::zero(), 95.0).await;
        mark_deleted(&test, gone).await;

        let notifier = Notifier::new(test.database().clone(), Senders::default());
        notifier.deliver_due(test.now).await.unwrap();

        assert_eq!(hook.events(), ["firing"]);
        let given_up = texts(
            &test,
            &format!("SELECT last_error FROM notifications WHERE channel_id = {gone} AND state = 'failed'"),
        )
        .await;
        assert_eq!(given_up, ["its channel has been deleted"]);
        notifier.deliver_due(test.now + MINUTE).await.unwrap();
        assert_eq!(hook.events(), ["firing"], "it isn't tried again");
    }

    #[tokio::test]
    async fn an_alert_that_cannot_be_read_does_not_hold_up_the_others() {
        use sea_orm::ConnectionTrait;
        let test = Harness::start().await;
        let hook = Hook::default();
        let url = format!("{}/secret-token", hook.start().await);
        let channel = test
            .database()
            .create_channel(&webhook_channel(&url))
            .await
            .unwrap();
        let rule = test
            .database()
            .create_alert_rule(&cpu_rule())
            .await
            .unwrap();
        let mut ids = Vec::new();
        for series in ["/broken", "/fine"] {
            let new = crate::alerting::NewAlert {
                rule_id: rule,
                severity: Severity::Critical,
                host_id: test.host.id(),
                series: Some(series.to_string()),
                value: None,
                summary: format!("{series} is full"),
                started_at: test.now,
                breached_at: test.now,
            };
            let id = test.database().fire_alert(&new, &[channel]).await.unwrap();
            ids.push(id.unwrap());
        }
        test.database()
            .connection()
            .execute_unprepared(&format!(
                "UPDATE alerts SET severity = 'dire' WHERE id = {}",
                ids[0]
            ))
            .await
            .unwrap();

        let notifier = Notifier::new(test.database().clone(), Senders::default());
        notifier.deliver_due(test.now).await.unwrap();

        assert_eq!(hook.events(), ["firing"]);
        let given_up = texts(
            &test,
            &format!(
                "SELECT last_error FROM notifications WHERE alert_id = {} AND state = 'failed'",
                ids[0]
            ),
        )
        .await;
        assert_eq!(given_up.len(), 1, "{given_up:?}");
        assert!(
            given_up[0].starts_with("its alert can't be read"),
            "{given_up:?}"
        );
    }

    /// Deleting a rule ends every alert it has open in one step, telling each channel
    /// that heard one start, unless that was given up on or the channel is gone.
    #[tokio::test]
    async fn deleting_a_rule_ends_all_its_alerts_at_once() {
        let mut test = Harness::start().await;
        let mut channels = Vec::new();
        for name in ["Told", "Given up", "Deleted"] {
            channels.push(test.database().create_channel(&named(name)).await.unwrap());
        }
        let [told, given_up, deleted] = channels[..] else {
            unreachable!()
        };
        let rule = AlertRuleInput {
            critical: Some("disk.usage > 90".to_string()),
            hold: TimeDelta::seconds(0),
            channels: channels.clone(),
            ..cpu_rule()
        };
        let rule = test.database().create_alert_rule(&rule).await.unwrap();
        let readings = vec![
            test.reading("/", test.now, 95.0),
            test.reading("/data", test.now, 96.0),
        ];
        test.script.set(readings);
        test.evaluate(TimeDelta::zero()).await;
        assert_eq!(test.open().await.len(), 2);
        for delivery in due(&test, everything_due()).await {
            let id = delivery.id;
            if delivery.channel.id == given_up {
                test.database()
                    .delivery_failed(id, 9, "down", None)
                    .await
                    .unwrap();
            } else {
                test.database()
                    .delivery_sent(id, 1, test.now, None)
                    .await
                    .unwrap();
            }
        }
        assert!(
            test.database()
                .delete_channel(deleted, test.now)
                .await
                .unwrap()
        );

        let later = test.now + MINUTE;
        assert!(
            test.database()
                .delete_alert_rule(rule, later)
                .await
                .unwrap()
        );

        assert!(test.open().await.is_empty());
        let resolved = test.resolved().await;
        assert_eq!(resolved.len(), 2);
        for alert in &resolved {
            assert_eq!(alert.resolved_at, Some(later));
            assert_eq!(alert.resolve_reason.as_deref(), Some(RULE_GONE_REASON));
        }
        let mut queued: Vec<(i64, i64, Event)> = due(&test, everything_due())
            .await
            .iter()
            .map(|delivery| (delivery.alert.id, delivery.channel.id, delivery.event))
            .collect();
        queued.sort_by_key(|(alert, _, _)| *alert);
        let mut ended: Vec<i64> = resolved.iter().map(|alert| alert.id).collect();
        ended.sort();
        assert_eq!(
            queued,
            [
                (ended[0], told, Event::Resolved),
                (ended[1], told, Event::Resolved)
            ]
        );
        let deletions = texts(
            &test,
            &format!(
                "SELECT action FROM audit_log
                 WHERE subject_kind = 'alert_rule' AND subject_id = '{rule}'
                 ORDER BY id"
            ),
        )
        .await;
        assert_eq!(deletions, ["created", "deleted"]);
    }

    #[tokio::test]
    async fn problems_of_deleted_channels_do_not_crowd_out_the_others() {
        let mut test = Harness::start().await;
        let live = test
            .database()
            .create_channel(&named("Live"))
            .await
            .unwrap();
        let gone = test
            .database()
            .create_channel(&named("Gone"))
            .await
            .unwrap();
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(0),
            channels: vec![live, gone],
            ..cpu_rule()
        };
        test.database().create_alert_rule(&rule).await.unwrap();
        test.cpu(TimeDelta::zero(), 95.0).await;
        // The deleted channel's problem is the newest.
        let mut due = due(&test, everything_due()).await;
        due.sort_by_key(|delivery| delivery.channel.id == gone);
        for delivery in &due {
            test.database()
                .delivery_failed(delivery.id, 9, "down", None)
                .await
                .unwrap();
        }
        assert!(
            test.database()
                .delete_channel(gone, test.now)
                .await
                .unwrap()
        );

        let problems = test.database().delivery_problems(1).await.unwrap();
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].channel, "Live");
        assert_eq!(problems[0].summary, test.open().await[0].summary);
    }

    #[tokio::test]
    async fn the_server_page_counts_only_rules_and_channels_not_deleted() {
        let mut test = Harness::start().await;
        let count = |stats: &crate::models::DatabaseStats, name: &str| {
            stats
                .tables
                .iter()
                .find(|table| table.name == name)
                .unwrap()
                .rows
        };
        let before = test.database().stats().await.unwrap();
        let (_, channel) = told_then_deleted(&mut test, cpu_rule()).await;
        let rule = test.open().await[0].rule_id;
        let after = test.database().stats().await.unwrap();
        assert_eq!(
            count(&after, "Alert rules"),
            count(&before, "Alert rules") + 1
        );
        assert_eq!(count(&after, "Notification channels"), 0);
        assert_eq!(count(&after, "Notifications"), 1);
        assert_eq!(count(&after, "Alerts"), 1);
        assert!(
            test.database()
                .get_channel(channel)
                .await
                .unwrap()
                .is_none()
        );

        test.database()
            .delete_alert_rule(rule, test.now)
            .await
            .unwrap();
        let after = test.database().stats().await.unwrap();
        assert_eq!(count(&after, "Alert rules"), count(&before, "Alert rules"));
        assert_eq!(after.notifications_waiting, 0);
        assert_eq!(after.notifications_failed, 0);
    }
}

/// Someone making their own copy of a template's rule, or deleting it, changes
/// which rule is used while the problem it was watching carries on.
#[tokio::test]
async fn an_open_alert_carries_on_as_a_templates_rule_is_copied_and_put_back() {
    let mut test = Harness::start().await;
    let disks = crate::templates::built_in::from_source(
        r#"template "disks" {
             name = "Disks"
             alert "filling" {
               name     = "Disks filling"
               warning  = "disk.usage > 80"
               critical = "disk.usage > 95"
               for      = "5m"
             }
           }"#
        .to_string(),
    )
    .unwrap();
    test.database()
        .sync_templates(&[disks], test.now)
        .await
        .unwrap();
    let channel = webhook_channel("http://127.0.0.1:9/hook");
    test.database().create_channel(&channel).await.unwrap();
    let original = test.database().list_alert_rules().await.unwrap().remove(0);

    disk_at(&mut test, 0, 85.0).await;
    let open = disk_at(&mut test, 5, 85.0).await;
    assert_eq!(open.len(), 1);
    let alert = open[0].clone();
    assert_eq!(alert.rule_id, original.id);
    assert_eq!(deliver_all(&test).await, [Event::Firing]);
    let silence = crate::silences::SilenceInput {
        rule_id: Some(original.id),
        filter: None,
        series: None,
        all_alerts: false,
        reason: "Known".to_string(),
        duration: HOUR,
    };
    test.database()
        .create_silence(&silence, "sam", test.now + MINUTE * 5)
        .await
        .unwrap();

    // A copy of their own, waiting longer: the same alert, now the copy's.
    let wanted = AlertRuleInput {
        hold: MINUTE * 10,
        ..original.rule.clone()
    };
    assert!(
        test.database()
            .update_alert_rule(original.id, &wanted)
            .await
            .unwrap()
    );
    let copy = test.database().list_alert_rules().await.unwrap().remove(0);
    assert_ne!(copy.id, original.id);
    let open = disk_at(&mut test, 6, 85.0).await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].id, alert.id);
    assert_eq!(open[0].rule_id, copy.id);
    assert_eq!(open[0].started_at, alert.started_at);
    assert!(open[0].resolved_at.is_none());
    assert_eq!(deliver_all(&test).await, [], "nobody is told");
    let silences = test
        .database()
        .active_silences(test.now + MINUTE * 6)
        .await
        .unwrap();
    assert_eq!(silences.len(), 1);
    assert_eq!(
        silences[0].rule_id,
        Some(copy.id),
        "the silence still applies"
    );

    // Putting the template's back: the same alert again, its own once more.
    assert!(
        test.database()
            .reset_template_rule(copy.id, test.now + MINUTE * 6)
            .await
            .unwrap()
    );
    let open = disk_at(&mut test, 7, 85.0).await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].id, alert.id);
    assert_eq!(open[0].rule_id, original.id);
    assert_eq!(deliver_all(&test).await, []);
    let silences = test
        .database()
        .active_silences(test.now + MINUTE * 7)
        .await
        .unwrap();
    assert_eq!(silences[0].rule_id, Some(original.id));

    // And it ends when the problem does, as any alert.
    assert!(disk_at(&mut test, 8, 10.0).await.is_empty());
}

/// Whether a notification's link is to one alert's own page.
fn is_alert_link(link: &Value) -> bool {
    link.as_str()
        .and_then(|link| link.strip_prefix("https://monitor.example.com/alerts/"))
        .is_some_and(|id| id.parse::<i64>().is_ok())
}

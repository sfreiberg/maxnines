//! What a host's pages and the API say of it beyond its numbers, read by its
//! metrics' names from what it said as entries.

use maxnines_protocol::descriptions::names_of;
use maxnines_protocol::entries::Reading;

use super::entries::{
    entry, error, flag, lately, number, of_host, of_item, say, start_storing, text,
};
use super::*;

impl TestServer {
    /// What the API answers for a host.
    pub(super) async fn host_api(&self, host: &Identity, what: &str) -> Value {
        let path = format!("/api/v1/hosts/{}/{what}", host.id());
        json_body(&self.http("GET", &path, Some(self.api_key.as_str())).await)
    }

    /// Has every host's agent run these collectors, with these settings, as well
    /// as the ones every agent runs.
    pub(super) async fn tell_to_read(&self, collectors: Value) {
        let rule = RuleInput {
            name: "collectors".to_string(),
            priority: 100,
            applies_to: Some("true".to_string()),
            operating_systems: Vec::new(),
            enabled: true,
            settings: json!({ "collectors": collectors }),
        };
        self.state.database.create_rule(&rule).await.unwrap();
        self.state.config_changed();
    }

    /// Waits until this many things are kept as going wrong on a host, which is
    /// written after what it said is answered, however long the database takes.
    pub(super) async fn wait_for_error_count(&self, host: &Identity, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let database = &self.state.database;
            let kept = database.metric_errors(&host.id()).await.unwrap();
            if kept.len() == count {
                return;
            }
            assert!(Instant::now() < deadline, "expected {count}, kept {kept:?}");
            sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn a_hosts_drives_are_read_by_their_metrics_names() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    // A host that has said nothing of its drives has none.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": null })
    );

    let (read, asleep, unreadable) = (["Samsung SSD 990 S1"], ["WDC WD40 W2"], ["/dev/sda"]);
    let time = lately(5);
    let denied = "Permission denied";
    say(
        &mut client,
        vec![
            entry("smart.device", &read, time, text("/dev/nvme0")),
            entry("smart.model", &read, time, text("Samsung SSD 990")),
            entry("smart.serial", &read, time, text("S1")),
            entry("smart.healthy", &read, time, flag(true)),
            entry("smart.temperature", &read, time, number("41")),
            entry("smart.asleep", &read, time, flag(false)),
            // One that's asleep says what it's known as, and has nothing for the
            // rest.
            entry("smart.device", &asleep, time, text("/dev/sdb")),
            entry("smart.model", &asleep, time, text("WDC WD40")),
            entry("smart.serial", &asleep, time, text("W2")),
            entry("smart.healthy", &asleep, time, Reading::Nothing),
            entry("smart.temperature", &asleep, time, Reading::Nothing),
            entry("smart.asleep", &asleep, time, flag(true)),
            // One that couldn't be read says where it is, and why.
            entry("smart.device", &unreadable, time, text("/dev/sda")),
            entry("smart.model", &unreadable, time, error(denied)),
            entry("smart.serial", &unreadable, time, error(denied)),
            entry("smart.healthy", &unreadable, time, error(denied)),
            entry("smart.temperature", &unreadable, time, error(denied)),
            entry("smart.asleep", &unreadable, time, flag(false)),
        ],
    )
    .await;
    server.wait_for_error_count(&host, 4).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({
            "drives": [
                { "name": "Samsung SSD 990 S1", "device": "/dev/nvme0", "healthy": true,
                  "temperature_celsius": 41.0, "asleep": false, "note": null },
                { "name": null, "device": "/dev/sda", "healthy": null,
                  "temperature_celsius": null, "asleep": false, "note": denied },
                { "name": "WDC WD40 W2", "device": "/dev/sdb", "healthy": null,
                  "temperature_celsius": null, "asleep": true, "note": null },
            ],
            "problem": null,
        })
    );
    let page = Browser::default()
        .get(&server, &format!("/hosts/{}", host.id()))
        .await;
    assert!(page.body.contains("Samsung SSD 990 S1"));
    assert!(page.body.contains(denied));

    // A drive that fails its own assessment says no, which isn't nothing.
    say(
        &mut client,
        vec![entry("smart.healthy", &read, lately(4), flag(false))],
    )
    .await;
    let drives = server.host_api(&host, "drives").await;
    assert_eq!(drives["drives"][0]["healthy"], false);

    // When no drive can be asked, why is the error of every metric, and what was
    // read before isn't how things are.
    let missing = "smartctl isn't installed";
    let metrics = [
        "smart.device",
        "smart.model",
        "smart.serial",
        "smart.healthy",
        "smart.temperature",
        "smart.asleep",
    ];
    let failed = metrics.map(|metric| entry(metric, &[], lately(3), error(missing)));
    say(&mut client, failed.to_vec()).await;
    server.wait_for_error_count(&host, 6).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": missing })
    );

    // A host with no drives has nothing for each metric, and nothing wrong.
    let none = metrics.map(|metric| entry(metric, &[], lately(2), Reading::Nothing));
    say(&mut client, none.to_vec()).await;
    server.wait_for_error_count(&host, 0).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": null })
    );
}

#[tokio::test]
async fn a_hosts_arrays_and_pools_are_read_by_their_metrics_names() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    let time = lately(5);
    let timed_out = "zpool status ran out of time";
    let no_mdadm = "mdadm isn't installed";
    let mut said = of_item(
        "/dev/md0",
        time,
        vec![
            ("raid.kind", text("md")),
            ("raid.level", text("raid1")),
            ("raid.state", text("recovering")),
            ("raid.degraded", flag(true)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(true)),
            ("raid.rebuild_progress", number("3.5")),
            ("raid.scrub_progress", Reading::Nothing),
            ("raid.speed", number("2359296")),
            ("raid.devices", number("2")),
            ("raid.working_devices", number("1")),
            ("raid.not_working", text("1 rebuilding")),
            ("raid.note", Reading::Nothing),
        ],
    );
    // A pool `zpool list` named that `zpool status` said no more of: what's known
    // of it is there, and the rest says why it isn't.
    said.extend(of_item(
        "tank",
        time,
        vec![
            ("raid.kind", text("zfs")),
            ("raid.state", text("ONLINE")),
            ("raid.degraded", flag(false)),
            ("raid.failed", flag(false)),
            ("raid.rebuilding", flag(false)),
            ("raid.devices", error(timed_out)),
            ("raid.working_devices", error(timed_out)),
            ("zfs.size", number("1006632960")),
            ("zfs.used", number("86")),
            ("zfs.checksum_errors", error(timed_out)),
            ("zfs.scrub_age", error(timed_out)),
        ],
    ));
    // What couldn't be asked at all is said of a series named for what was asked,
    // which is no array.
    said.push(entry("raid.state", &["/sbin/mdadm"], time, error(no_mdadm)));
    say(&mut client, said).await;
    server.wait_for_error_count(&host, 5).await;

    let raid = server.host_api(&host, "raid").await;
    assert_eq!(
        raid["arrays"][0],
        json!({
            "name": "/dev/md0", "kind": "md", "level": "raid1", "state": "recovering",
            "degraded": true, "failed": false, "rebuilding": true, "rebuild_percent": 3.5,
            "scrub_percent": null, "speed_bytes_per_sec": 2359296.0, "devices": 2,
            "working_devices": 1, "not_working": "1 rebuilding", "note": null,
            "size_bytes": null, "used_percent": null, "fragmentation_percent": null,
            "read_errors": null, "write_errors": null, "checksum_errors": null,
            "data_errors": null, "scrub_age_secs": null, "scrub_repaired_bytes": null,
            "scrub_errors": null,
        })
    );
    let tank = &raid["arrays"][1];
    assert_eq!(tank["name"], "tank");
    assert_eq!(tank["kind"], "zfs");
    assert_eq!(tank["degraded"], false);
    assert_eq!(tank["size_bytes"], 1006632960_u64);
    assert_eq!(tank["used_percent"], 86.0);
    assert_eq!(tank["devices"], Value::Null);
    assert_eq!(tank["checksum_errors"], Value::Null);
    assert_eq!(raid["arrays"].as_array().unwrap().len(), 2);
    // Each thing that's going wrong is said once, whatever it's the error of.
    assert_eq!(raid["problems"], json!([timed_out, no_mdadm]));

    // A host with no arrays has nothing for each metric, and both lists empty.
    let metrics = names_of(&maxnines_collectors::descriptions::RAID);
    let none = metrics.map(|metric| entry(metric, &[], lately(2), Reading::Nothing));
    say(&mut client, none.to_vec()).await;
    server.wait_for_error_count(&host, 0).await;
    assert_eq!(
        server.host_api(&host, "raid").await,
        json!({ "arrays": [], "problems": [] })
    );
}

#[tokio::test]
async fn whether_a_host_is_up_to_date_is_read_by_its_metrics_names() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    // A host that hasn't read its updates has nothing to say of them.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(server.host_api(&host, "updates").await, Value::Null);

    // What's read once an hour is how things are until it's read again.
    say(
        &mut client,
        of_host(
            lately(50 * 60),
            vec![
                ("updates.manager", text("apt")),
                ("updates.pending", number("12")),
                ("updates.security", number("3")),
                // apt doesn't say.
                ("updates.vulnerable", Reading::Nothing),
                ("updates.reboot_required", flag(true)),
                ("updates.lists_age", number("7200")),
                ("updates.note", Reading::Nothing),
            ],
        ),
    )
    .await;
    assert_eq!(
        server.host_api(&host, "updates").await,
        json!({
            "manager": "apt", "pending": 12, "security": 3, "vulnerable": null,
            "reboot_required": true, "lists_age_secs": 7200, "problem": null, "note": null,
        })
    );

    // A number that couldn't be counted alone has none, and the rest stand.
    let partly = "apt list failed: exit status 100";
    say(
        &mut client,
        of_host(
            lately(40),
            vec![
                ("updates.manager", text("apt")),
                ("updates.pending", number("9")),
                ("updates.security", error(partly)),
                ("updates.vulnerable", Reading::Nothing),
                ("updates.reboot_required", flag(false)),
                ("updates.lists_age", number("60")),
                ("updates.note", text(partly)),
            ],
        ),
    )
    .await;
    server.wait_for_error_count(&host, 1).await;
    assert_eq!(
        server.host_api(&host, "updates").await,
        json!({
            "manager": "apt", "pending": 9, "security": null, "vulnerable": null,
            "reboot_required": false, "lists_age_secs": 60, "problem": null, "note": partly,
        })
    );

    // When nothing could be asked, the numbers are empty and why is the problem.
    let locked = "apt is locked by another process";
    say(
        &mut client,
        of_host(
            lately(20),
            vec![
                ("updates.manager", text("apt")),
                ("updates.pending", error(locked)),
                ("updates.security", error(locked)),
                ("updates.vulnerable", Reading::Nothing),
                ("updates.reboot_required", error(locked)),
                ("updates.lists_age", error(locked)),
                ("updates.note", Reading::Nothing),
            ],
        ),
    )
    .await;
    server.wait_for_error_count(&host, 4).await;
    assert_eq!(
        server.host_api(&host, "updates").await,
        json!({
            "manager": "apt", "pending": null, "security": null, "vulnerable": null,
            "reboot_required": null, "lists_age_secs": null, "problem": locked, "note": null,
        })
    );
    let page = Browser::default()
        .get(&server, &format!("/hosts/{}", host.id()))
        .await;
    assert!(page.body.contains(locked));
}

#[tokio::test]
async fn whether_a_hosts_clock_is_synced_is_read_by_its_metrics_names() {
    let (server, _reader) = start_storing().await;
    let (linux, windows) = (identity(), identity());
    let mut linux_client = server.connect_approved(&linux, "web-1").await;
    let mut windows_client = server.connect_approved(&windows, "win-1").await;

    // A host that hasn't read its clock's sync has nothing to say of it.
    say(
        &mut linux_client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(server.host_api(&linux, "time-sync").await, Value::Null);

    // A kernel says whether it's synced and the most it could be out.
    say(
        &mut linux_client,
        of_host(
            lately(5),
            vec![
                ("time_sync.synced", flag(true)),
                ("time_sync.max_error", number("0.25")),
            ],
        ),
    )
    .await;
    assert_eq!(
        server.host_api(&linux, "time-sync").await,
        json!({
            "synced": true, "max_error_secs": 0.25, "offset_secs": null, "sources": null,
            "problem": null,
        })
    );

    // Windows with no time source isn't synced, and has nothing to be offset from.
    say(
        &mut windows_client,
        of_host(
            lately(5),
            vec![
                ("time_sync.synced", flag(false)),
                ("time_sync.offset", Reading::Nothing),
                ("time_sync.sources", number("0")),
            ],
        ),
    )
    .await;
    assert_eq!(
        server.host_api(&windows, "time-sync").await,
        json!({
            "synced": false, "max_error_secs": null, "offset_secs": null, "sources": 0,
            "problem": null,
        })
    );

    // Why it couldn't be read is the problem, and what was read before isn't how
    // things are.
    let unreadable = "The Windows Time service is running, but its counters couldn't be read";
    let failed = vec![
        ("time_sync.synced", error(unreadable)),
        ("time_sync.offset", error(unreadable)),
        ("time_sync.sources", error(unreadable)),
    ];
    say(&mut windows_client, of_host(lately(2), failed)).await;
    server.wait_for_error_count(&windows, 3).await;
    assert_eq!(
        server.host_api(&windows, "time-sync").await,
        json!({
            "synced": null, "max_error_secs": null, "offset_secs": null, "sources": null,
            "problem": unreadable,
        })
    );
    // Which says nothing of any other host.
    assert_eq!(
        server.host_api(&linux, "time-sync").await["synced"],
        json!(true)
    );
}

#[tokio::test]
async fn a_hosts_services_are_read_by_their_metrics_names() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    // A host that has said nothing of its services has none.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(
        server.host_api(&host, "services").await,
        json!({ "watched": [], "failed": null })
    );

    // What's going wrong is only said of what a host is still told to read.
    let names = ["nginx.service", "sshd.service", "ghost.service"];
    server
        .tell_to_read(json!({ "services": { "names": names } }))
        .await;
    let time = lately(5);
    let missing = "Unit ghost.service could not be found";
    let mut said = of_item(
        "nginx.service",
        time,
        vec![
            ("service.running", flag(false)),
            ("service.state", text("failed")),
        ],
    );
    said.extend(of_item(
        "sshd.service",
        time,
        vec![
            ("service.running", flag(true)),
            ("service.state", text("active")),
        ],
    ));
    // One that couldn't be asked about says why.
    said.extend(of_item(
        "ghost.service",
        time,
        vec![
            ("service.running", error(missing)),
            ("service.state", error(missing)),
        ],
    ));
    said.extend(of_host(
        time,
        vec![
            ("system.failed_services", number("5")),
            (
                "system.failed_service_names",
                text("backup.timer, nginx.service and 3 more"),
            ),
        ],
    ));
    say(&mut client, said).await;
    server.wait_for_error_count(&host, 2).await;
    assert_eq!(
        server.host_api(&host, "services").await,
        json!({
            "watched": [
                { "name": "ghost.service", "running": false, "state": missing },
                { "name": "nginx.service", "running": false, "state": "failed" },
                // One that's running has no need of its state.
                { "name": "sshd.service", "running": true, "state": null },
            ],
            "failed": { "count": 5, "names": ["backup.timer", "nginx.service"], "unnamed": 3 },
        })
    );
    let page = Browser::default()
        .get(&server, &format!("/hosts/{}/metrics", host.id()))
        .await;
    assert!(page.body.contains("nginx.service"));
    assert!(page.body.contains(missing));

    // A system with no such state counts none, and names none.
    say(
        &mut client,
        of_host(
            lately(2),
            vec![
                ("system.failed_services", Reading::Nothing),
                ("system.failed_service_names", Reading::Nothing),
            ],
        ),
    )
    .await;
    assert_eq!(
        server.host_api(&host, "services").await["failed"],
        Value::Null
    );
}

#[tokio::test]
async fn how_long_a_host_and_its_agent_have_been_up_is_read_by_metric_name() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let page = async || {
        let path = format!("/hosts/{}", host.id());
        Browser::default().get(&server, &path).await.body
    };

    // A host that hasn't said has none of them.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    let body = page().await;
    assert!(!body.contains("<dt>Uptime</dt>"));
    assert!(!body.contains("<dt>Agent uptime</dt>"));
    assert!(!body.contains("<dt>Agent memory</dt>"));

    say(
        &mut client,
        of_host(
            lately(5),
            vec![
                ("host.uptime", number("3600")),
                ("agent.uptime", number("90061")),
                ("agent.memory", number("52428800")),
                ("agent.cpu", number("0.5")),
            ],
        ),
    )
    .await;
    let body = page().await;
    assert!(body.contains("<dt>Uptime</dt><dd>1 hour, 0 minutes</dd>"));
    assert!(body.contains("<dt>Agent uptime</dt><dd>1 day, 1 hour</dd>"));
    let memory = crate::metric_charts::format_value(crate::metrics::Unit::Bytes, 52428800.0);
    assert!(body.contains(&format!("<dt>Agent memory</dt><dd>{memory}</dd>")));

    // An agent that couldn't read its own use has none to show, and how long its
    // host has been up still stands.
    let failed = vec![
        ("agent.uptime", error("no such process")),
        ("agent.memory", error("no such process")),
    ];
    say(&mut client, of_host(lately(2), failed)).await;
    server.wait_for_error_count(&host, 2).await;
    let body = page().await;
    assert!(body.contains("<dt>Uptime</dt><dd>1 hour, 0 minutes</dd>"));
    assert!(!body.contains("<dt>Agent uptime</dt>"));
    assert!(!body.contains("<dt>Agent memory</dt>"));
}

/// An alert about a service or a container that's down says the state it's in,
/// in its own system's word, which a host says as text beside whether it's
/// working.
#[tokio::test]
async fn an_alert_says_the_state_a_host_said_of_what_is_down() {
    use crate::alerting::AlertRuleInput;

    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let database = &server.state.database;
    for (name, condition) in [
        ("Service stopped", "!service.running"),
        ("Container down", "!container.up"),
    ] {
        let rule = AlertRuleInput {
            hold: TimeDelta::seconds(60),
            ..AlertRuleInput::with_conditions(name, None, Some(condition))
        };
        database.create_alert_rule(&rule).await.unwrap();
    }
    let now = crate::times::now();
    let started = now - TimeDelta::hours(1);
    let mut evaluator = crate::alert_evaluator::Evaluator::new(&server.state, started);

    let read = |secs_ago: i64, state: &str| {
        let time = lately(secs_ago);
        let service = |name, running, state| {
            let read = vec![("service.running", flag(running)), ("service.state", state)];
            of_item(name, time, read)
        };
        let mut said = service("nginx.service", false, text(state));
        said.extend(service("sshd.service", true, text("active")));
        // One whose service manager has no word for how it is.
        said.extend(service("quiet.service", false, Reading::Nothing));
        let container = vec![
            ("container.up", flag(false)),
            ("container.state", text("exited")),
        ];
        said.extend(of_item("web", time, container));
        said
    };
    let summaries = async || {
        let open = database.open_alerts().await.unwrap();
        let mut summaries: Vec<(String, String)> = open
            .into_iter()
            .map(|alert| (alert.series.unwrap_or_default(), alert.summary))
            .collect();
        summaries.sort();
        summaries
    };
    let of = |series: &str, summary: &str| (series.to_string(), summary.to_string());

    // Down for a moment isn't down for long enough.
    say(&mut client, read(70, "activating")).await;
    evaluator
        .evaluate(now - TimeDelta::seconds(65))
        .await
        .unwrap();
    assert_eq!(summaries().await, []);

    say(&mut client, read(5, "activating")).await;
    evaluator.evaluate(now).await.unwrap();
    let open = summaries().await;
    assert_eq!(open.len(), 3, "{open:?}");
    assert_eq!(
        open[0],
        of(
            "nginx.service",
            "Service nginx.service on web-1 is activating"
        )
    );
    // With no word for its state, it says what any alert does.
    assert_eq!(open[1].0, "quiet.service");
    assert!(
        open[1].1.starts_with("Service stopped on web-1"),
        "{open:?}"
    );
    assert_eq!(open[2], of("web", "Container web on web-1 is exited"));

    // Its state changing while it's still down rewords the alert.
    say(&mut client, read(3, "failed")).await;
    evaluator
        .evaluate(now + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert_eq!(
        summaries().await[0],
        of("nginx.service", "Service nginx.service on web-1 is failed")
    );
}

/// Each row of a page's tables, as the text of its cells.
fn table_rows(body: &str) -> Vec<String> {
    let text_of = |row: &str| {
        let mut text = String::new();
        let mut in_tag = false;
        for c in row.chars() {
            match c {
                '<' => in_tag = true,
                '>' => {
                    in_tag = false;
                    text.push(' ');
                }
                c if !in_tag => text.push(c),
                _ => {}
            }
        }
        let text = text.replace("&#x2F;", "/");
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let rows = body.split("<tr>").skip(1);
    rows.filter_map(|row| row.split("</tr>").next())
        .map(text_of)
        .collect()
}

#[tokio::test]
async fn a_hosts_latest_results_are_read_by_metric_name() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    let (memory, disks) = (
        r"\Memory\Available MBytes",
        r"\PhysicalDisk(*)\Disk Reads/sec",
    );
    server
        .tell_to_read(json!({
            "checks": { "checks": [
                { "name": "site", "kind": "http", "target": "https://example.com" },
                { "name": "db", "kind": "tcp", "target": "localhost:5432" },
            ] },
            "commands": { "names": ["backup", "raid"] },
            "custom": { "names": ["queue", "app", "broken"] },
            "counters": { "names": [memory, disks] },
        }))
        .await;
    // The latest results come before the charts, each of which has a table too.
    let rows = async || {
        let path = format!("/hosts/{}/metrics", host.id());
        let rows = table_rows(&Browser::default().get(&server, &path).await.body);
        let results = rows.into_iter();
        results
            .take_while(|row| !row.starts_with("Series "))
            .collect::<Vec<_>>()
    };

    // A host that has said none of them has no rows for them.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(rows().await, Vec::<String>::new());

    let time = lately(5);
    let refused = "connection refused";
    let no_such = "No such file or directory";
    let mut said = of_item(
        "site",
        time,
        vec![
            ("check.kind", text("http")),
            ("check.up", flag(true)),
            ("check.error", Reading::Nothing),
            ("check.response", number("0.25")),
            ("check.first_byte", number("0.2")),
            ("check.status", number("200")),
            ("check.protocol", text("HTTP/2")),
            ("check.tls_version", text("TLSv1.3")),
            ("check.cert_days", number("32")),
        ],
    );
    said.extend(of_item(
        "db",
        time,
        vec![
            ("check.kind", text("tcp")),
            ("check.up", flag(false)),
            ("check.error", text(refused)),
            ("check.response", Reading::Nothing),
        ],
    ));
    // A check the host isn't told to run any more isn't how things are.
    said.extend(of_item(
        "old",
        time,
        vec![("check.kind", text("tcp")), ("check.up", flag(true))],
    ));
    said.extend(of_item(
        "backup",
        time,
        vec![
            ("command.status", number("1")),
            ("command.ok", flag(false)),
            ("command.message", text("WARNING - backup is 30 hours old")),
        ],
    ));
    said.extend(of_item(
        "raid",
        time,
        vec![
            ("command.status", number("0")),
            ("command.ok", flag(true)),
            ("command.message", Reading::Nothing),
        ],
    ));
    // A custom metric with one value, one with several, and one that failed, and
    // then a counter with one value and one with a value for each instance.
    said.extend(vec![
        entry("custom.ok", &["queue"], time, flag(true)),
        entry("custom.value", &["queue"], time, number("42")),
        entry("custom.ok", &["app"], time, flag(true)),
        entry("custom.value", &["app", "jobs"], time, number("7")),
        entry("custom.value", &["app", "users"], time, number("3")),
        entry("custom.ok", &["broken"], time, flag(false)),
        entry("custom.value", &["broken"], time, error(no_such)),
        entry("counter.ok", &[memory], time, flag(true)),
        entry("counter.value", &[memory], time, number("2048")),
        entry("counter.ok", &[disks], time, flag(true)),
        entry("counter.value", &[disks, "0 C:"], time, number("3")),
    ]);
    say(&mut client, said).await;
    server.wait_for_error_count(&host, 1).await;

    assert_eq!(
        rows().await,
        [
            "Check Kind Status Total First byte Response TLS Certificate days",
            &format!("db tcp Down {refused}"),
            "site http Up 250 ms 200 ms 200 HTTP/2 TLSv1.3 32",
            "Command Status What it said",
            "backup Warning WARNING - backup is 30 hours old",
            "raid OK",
            "Metric Status Value",
            "app Working",
            "app.jobs Working 7",
            "app.users Working 3",
            &format!("broken Failing {no_such}"),
            "queue Working 42",
            "Counter Status Value",
            r"\Memory\Available MBytes Working 2048",
            r"\PhysicalDisk(*)\Disk Reads/sec Working",
            r"\PhysicalDisk(0 C:)\Disk Reads/sec Working 3",
        ]
    );
}

/// What a command's suffix said its values are in goes with them: a chart for each
/// unit, the host page's values in it, and each series' unit in the API.
#[tokio::test]
async fn custom_metrics_are_shown_in_what_their_suffixes_say() {
    use maxnines_protocol::descriptions::Unit as Said;

    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;
    server
        .tell_to_read(json!({ "custom": { "names": ["queue", "lag", "jobs"] } }))
        .await;
    let time = lately(5);
    let in_unit = |name: &str, value: &str, unit| maxnines_protocol::entries::Entry {
        unit,
        ..entry("custom.value", &[name], time, number(value))
    };
    say(
        &mut client,
        vec![
            entry("custom.ok", &["queue"], time, flag(true)),
            in_unit("queue", "2048", Some(Said::Bytes)),
            entry("custom.ok", &["lag"], time, flag(true)),
            in_unit("lag", "0.25", Some(Said::Seconds)),
            entry("custom.ok", &["jobs"], time, flag(true)),
            in_unit("jobs", "7", None),
        ],
    )
    .await;

    let api = server.host_api(&host, "metrics/custom.value").await;
    assert_eq!(api["unit"], "number", "{api}");
    assert_eq!(
        api["units"],
        json!({ "queue": "bytes", "lag": "seconds" }),
        "{api}"
    );

    let path = format!("/hosts/{}/metrics", host.id());
    let page = Browser::default().get(&server, &path).await.body;
    assert!(page.contains("Custom metrics in bytes"), "{page}");
    assert!(page.contains("Custom metrics in seconds"), "{page}");
    let rows = table_rows(&page);
    assert!(
        rows.iter().any(|row| row == "queue Working 2 KiB"),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|row| row == "lag Working 250 ms"),
        "{rows:?}"
    );
    assert!(rows.iter().any(|row| row == "jobs Working 7"), "{rows:?}");
}

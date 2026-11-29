//! Where templates run, what they read there, and what's going wrong reading them,
//! as agents say it, on the templates' pages, hosts' pages and the API.

use super::*;

const STOCK: &str = r#"template "stock" {
  name     = "Stock"
  database = "postgres"
  discover "server" {
    sql = "SELECT current_setting('server_version') AS version"
  }
  query "orders" {
    sql = "SELECT count(*) AS waiting FROM orders"
  }
}"#;

/// A sample of what a run of the `orders` query said for each database, read and
/// sent at `time`.
fn orders(time: Timestamp, said: &[(&str, maxnines_protocol::entries::Reading)]) -> AgentMessage {
    let said = said
        .iter()
        .map(|(database, reading)| {
            super::entries::entry("stock.waiting", &[database], time, reading.clone())
        })
        .collect();
    super::entries::entries(time, said)
}

/// What goes wrong reading a template's metrics is shown where it runs, under the
/// part that reads them, for as long as that part runs there.
#[tokio::test]
async fn what_goes_wrong_is_kept_and_shown_where_each_template_runs() {
    use super::entries::{error, number};

    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "db-1").await;
    TestServer::next_config(&mut client).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres", "b": "postgres" } } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&host.id(), 1).await;
    let database = &server.state.database;
    let template = crate::templates::load(STOCK, &json!({}), &database.catalog()).unwrap();
    let id = database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();
    TestServer::next_config(&mut client).await;

    let time = crate::times::now() - TimeDelta::seconds(10);
    let missing = "relation \"orders\" does not exist";
    send(&mut client, &orders(time, &[("a", error(missing))])).await;
    wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 1).await;

    // Where it runs, on the template's page and the host's, and through the API.
    let mut browser = Browser::default();
    let page = browser.get(&server, &format!("/templates/{id}")).await;
    assert_eq!(page.status, 200, "{}", page.body);
    for expected in [
        "Where it runs",
        "db-1",
        "<code>a</code>",
        "<code>b</code>",
        "query orders",
        "relation &quot;orders&quot; does not exist",
    ] {
        assert!(page.body.contains(expected), "{expected}\n{}", page.body);
    }
    // The database going wrong comes first.
    let a = page.body.find("<code>a</code>").unwrap();
    let b = page.body.find("<code>b</code>").unwrap();
    assert!(a < b);
    let page = browser.get(&server, &format!("/hosts/{}", host.id())).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("<h2>Templates</h2>"), "{}", page.body);
    assert!(page.body.contains(&format!(r#"href="/templates/{id}""#)));
    assert!(page.body.contains("does not exist"));
    assert!(page.has_only_our_scripts());

    let runs = async || {
        let path = format!("/api/v1/templates/{id}/runs");
        let runs = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        let path = format!("/api/v1/hosts/{}/templates", host.id());
        let on_host = json_body(&server.http("GET", &path, Some(&server.api_key)).await);
        assert_eq!(on_host, runs);
        runs
    };
    let shown = runs().await;
    assert_eq!(shown.as_array().unwrap().len(), 2, "{shown}");
    assert_eq!(shown[0]["database"], "a");
    assert_eq!(shown[0]["queries"], json!(["orders"]));
    assert_eq!(shown[0]["errors"][0]["part"], "query orders");
    assert_eq!(shown[0]["errors"][0]["since"], json!(time));

    // The same said again keeps when it began. One sent late, read before what's
    // kept, changes nothing, and once something sent after it is kept, it was
    // skipped.
    let again = time + TimeDelta::seconds(2);
    send(&mut client, &orders(again, &[("a", error(missing))])).await;
    let late = time + TimeDelta::seconds(1);
    send(&mut client, &orders(late, &[("a", number("3"))])).await;
    let refused = "connection refused";
    let then = time + TimeDelta::seconds(3);
    send(&mut client, &orders(then, &[("b", error(refused))])).await;
    let kept = wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 2).await;
    assert_eq!(
        kept,
        [
            wrong("stock.waiting", "a", missing),
            wrong("stock.waiting", "b", refused),
        ]
    );
    let errors = database.metric_errors(&host.id()).await.unwrap();
    assert_eq!(errors[0].since, time);

    // A newer one saying all's well clears it.
    let well = time + TimeDelta::seconds(4);
    send(&mut client, &orders(well, &[("a", number("3"))])).await;
    let kept = wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 1).await;
    assert_eq!(kept, [wrong("stock.waiting", "b", refused)]);

    // What's said of a database the agent isn't sent is never shown, and nor is
    // what's said of one it no longer reads, as nothing that runs says what's
    // become of it.
    let other = time + TimeDelta::seconds(5);
    send(&mut client, &orders(other, &[("c", error("no"))])).await;
    wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 2).await;
    let shown = runs().await;
    assert_eq!(shown.as_array().unwrap().len(), 2, "{shown}");
    assert_eq!(shown[0]["database"], "b", "{shown}");
    assert_eq!(shown[0]["errors"][0]["message"], refused, "{shown}");
    assert_eq!(shown[1]["errors"], json!([]), "{shown}");
    let fewer = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres" } } }),
    };
    send(&mut client, &fewer).await;
    TestServer::next_config(&mut client).await;
    let shown = runs().await;
    assert_eq!(shown.as_array().unwrap().len(), 1, "{shown}");
    assert_eq!(shown[0]["database"], "a", "{shown}");
    assert_eq!(shown[0]["errors"], json!([]), "{shown}");
    let page = browser.get(&server, &format!("/hosts/{}", host.id())).await;
    assert!(!page.body.contains(refused), "{}", page.body);
}

/// A save that fails partway leaves what was kept before as it was, rather than
/// some of what was said in place of the rest.
#[tokio::test]
async fn what_goes_wrong_is_kept_whole_or_not_at_all() {
    use maxnines_protocol::templates::work::TemplateErrors;
    use sea_orm::ConnectionTrait;

    let server = start_with_metrics().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "db-1").await;
    TestServer::next_config(&mut client).await;
    // It reads both databases, so nothing kept of them is forgotten meanwhile.
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres", "b": "postgres" } } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&host.id(), 1).await;
    let database = &server.state.database;
    let template = crate::templates::load(STOCK, &json!({}), &database.catalog()).unwrap();
    database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();
    TestServer::next_config(&mut client).await;
    let said = |database: &str, part: &str, message: &str| TemplateErrors {
        template: "stock".to_string(),
        database: Some(database.to_string()),
        errors: BTreeMap::from([(part.to_string(), message.to_string())]),
    };
    let first = crate::times::now() - TimeDelta::seconds(10);
    database
        .save_template_errors(&host.id(), &[said("a", "query orders", "first")], first)
        .await
        .unwrap();

    // The database refuses one part, after the one before it has changed.
    let connection = database.connection();
    let refuse = match connection.get_database_backend() {
        sea_orm::DatabaseBackend::Sqlite => vec![
            "CREATE TRIGGER refuse BEFORE INSERT ON template_errors \
             WHEN NEW.part = 'refused' BEGIN SELECT RAISE(ABORT, 'refused'); END",
        ],
        sea_orm::DatabaseBackend::Postgres => vec![
            "CREATE FUNCTION refuse() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'refused'; END $$ LANGUAGE plpgsql",
            "CREATE TRIGGER refuse BEFORE INSERT ON template_errors FOR EACH ROW \
             WHEN (NEW.part = 'refused') EXECUTE FUNCTION refuse()",
        ],
        _ => vec![
            "CREATE TRIGGER refuse BEFORE INSERT ON template_errors FOR EACH ROW \
             BEGIN IF NEW.part = 'refused' THEN \
             SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'refused'; END IF; END",
        ],
    };
    for sql in refuse {
        connection.execute_unprepared(sql).await.unwrap();
    }
    let said_since = [
        said("a", "query orders", "second"),
        said("b", "refused", "never kept"),
    ];
    let saved = database
        .save_template_errors(&host.id(), &said_since, crate::times::now())
        .await;
    assert!(saved.is_err());

    let kept = database
        .template_errors(Some(&host.id()), None)
        .await
        .unwrap();
    let kept: Vec<_> = kept
        .iter()
        .map(|error| (error.part.as_str(), error.message.as_str(), error.since))
        .collect();
    assert_eq!(kept, [("query orders", "first", first)]);
}

/// A template whose `standbys` query waits for discovery to say the database's
/// role, so while discovery has found nothing, `lag` and `slots` wait for it.
const WAITING: &str = r#"template "stock" {
  name     = "Stock"
  database = "postgres"
  discover "server" {
    sql = "SELECT 'primary' AS role"
  }
  query "orders" {
    sql = "SELECT count(*) AS waiting FROM orders"
  }
  query "standbys" {
    when = "role == 'primary'"
    sql  = "SELECT 1 AS lag, 2 AS slots"
  }
}"#;

/// What's going wrong reading a host's metrics, as each metric, the first part of
/// its series, and why.
type Wrong = Vec<(String, String, String)>;

/// Waits until what's kept as going wrong reading `host`'s metrics is as `wanted`
/// says.
async fn wait_for_metric_errors(
    database: &crate::models::Database,
    host: &str,
    wanted: impl Fn(&Wrong) -> bool,
) -> Wrong {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let kept: Wrong = database
            .metric_errors(host)
            .await
            .unwrap()
            .into_iter()
            .map(|error| {
                let of = error.series.first().cloned().unwrap_or_default();
                (error.metric, of, error.message)
            })
            .collect();
        if wanted(&kept) {
            return kept;
        }
        assert!(std::time::Instant::now() < deadline, "{kept:?}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A sample that says discovery couldn't run on these databases, at `time`, as
/// an agent says it: why, on each metric that waits for it.
fn never_discovered(time: Timestamp, databases: &[&str], metrics: &[&str]) -> AgentMessage {
    use maxnines_protocol::entries::Reading;

    let why = || Reading::Error("permission denied".to_string());
    let said = databases
        .iter()
        .flat_map(|database| {
            metrics
                .iter()
                .map(move |metric| super::entries::entry(metric, &[database], time, why()))
        })
        .collect();
    super::entries::entries(time, said)
}

/// A sample that says something else is going wrong, now, which is kept once
/// everything sent before it has been taken.
fn something_else(time: Timestamp) -> AgentMessage {
    use maxnines_protocol::entries::Reading;

    let why = Reading::Error("apt is locked".to_string());
    let said = vec![super::entries::entry("updates.pending", &[], time, why)];
    super::entries::entries(time, said)
}

/// A host with an agent that reads [`WAITING`] for its databases `a` and `b`,
/// where discovery has never worked, which is said of both.
async fn waiting_for_discovery(server: &TestServer) -> (Identity, Client, i64, Timestamp) {
    let host = identity();
    let mut client = server.connect_approved(&host, "db-1").await;
    TestServer::next_config(&mut client).await;
    let facts = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres", "b": "postgres" } } }),
    };
    send(&mut client, &facts).await;
    server.wait_for_facts(&host.id(), 1).await;
    let database = &server.state.database;
    let template = crate::templates::load(WAITING, &json!({}), &database.catalog()).unwrap();
    let id = database
        .create_template(&template, crate::times::now())
        .await
        .unwrap();
    let (_, config) = TestServer::next_config(&mut client).await;
    for work in &config.templates {
        assert_eq!(work.awaiting, ["lag", "slots"], "{work:?}");
    }

    let time = crate::times::now() - TimeDelta::seconds(10);
    let failed = never_discovered(time, &["a", "b"], &["stock.lag", "stock.slots"]);
    send(&mut client, &failed).await;
    wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 4).await;
    (host, client, id, time)
}

fn wrong(metric: &str, database: &str, why: &str) -> (String, String, String) {
    (metric.to_string(), database.to_string(), why.to_string())
}

#[tokio::test]
async fn why_metrics_waited_for_discovery_is_over_once_nothing_reads_them_there() {
    let server = start_with_metrics().await;
    let (host, mut client, id, time) = waiting_for_discovery(&server).await;
    let database = &server.state.database;

    // A database the host no longer has is no longer read, and nothing that runs
    // says so.
    let fewer = AgentMessage::Facts {
        facts: json!({ "agent": { "databases": { "a": "postgres" } } }),
    };
    send(&mut client, &fewer).await;
    TestServer::next_config(&mut client).await;
    let kept = wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 2).await;
    assert_eq!(
        kept,
        [
            wrong("stock.lag", "a", "permission denied"),
            wrong("stock.slots", "a", "permission denied"),
        ]
    );

    // Discovery never worked, and the template is taken away.
    assert!(
        database
            .delete_template(id, crate::times::now())
            .await
            .unwrap()
    );
    TestServer::next_config(&mut client).await;
    wait_for_metric_errors(database, &host.id(), |kept| kept.is_empty()).await;

    // What the agent kept from before then, sent now, brings none of it back.
    let late = time + TimeDelta::seconds(1);
    let kept_back = never_discovered(late, &["a", "b"], &["stock.lag", "stock.slots"]);
    send(&mut client, &kept_back).await;
    send(&mut client, &something_else(crate::times::now())).await;
    let kept = wait_for_metric_errors(database, &host.id(), |kept| !kept.is_empty()).await;
    assert_eq!(kept, [wrong("updates.pending", "", "apt is locked")]);
}

#[tokio::test]
async fn why_a_metric_waited_for_discovery_is_over_once_its_template_stops_reading_it() {
    let server = start_with_metrics().await;
    let (host, mut client, id, time) = waiting_for_discovery(&server).await;
    let database = &server.state.database;

    // The template no longer reads `slots`, and still waits to read `lag`.
    let changed = WAITING.replace("SELECT 1 AS lag, 2 AS slots", "SELECT 1 AS lag");
    let template = crate::templates::load(&changed, &json!({}), &database.catalog()).unwrap();
    assert!(
        database
            .update_template(id, &template, crate::times::now())
            .await
            .unwrap()
    );
    let (_, config) = TestServer::next_config(&mut client).await;
    for work in &config.templates {
        assert_eq!(work.awaiting, ["lag"], "{work:?}");
    }
    let still = [
        wrong("stock.lag", "a", "permission denied"),
        wrong("stock.lag", "b", "permission denied"),
    ];
    let kept = wait_for_metric_errors(database, &host.id(), |kept| kept.len() == 2).await;
    assert_eq!(kept, still);

    // What the agent kept from before then, sent now, doesn't bring back what's
    // no longer read, and what still waits is as it was.
    let late = time + TimeDelta::seconds(1);
    let kept_back = never_discovered(late, &["a", "b"], &["stock.lag", "stock.slots"]);
    send(&mut client, &kept_back).await;
    send(&mut client, &something_else(crate::times::now())).await;
    let kept = wait_for_metric_errors(database, &host.id(), |kept| kept.len() != 2).await;
    let mut expected = still.to_vec();
    expected.push(wrong("updates.pending", "", "apt is locked"));
    assert_eq!(kept, expected);
}

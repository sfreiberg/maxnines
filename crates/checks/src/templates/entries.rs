//! What reading a database for a template says, as entries. A template's metric is
//! `<its key>.<column>`, and a series is the database it's read for, then the row's
//! labels in the order the query names them, so nothing here is ever said of every
//! database at once. A row with nothing for a label is still a series of its own,
//! with an empty value there, and not the database's.
//!
//! Each run of a query says something of every column it's known to read: what a
//! row had, nothing for a NULL or for a run that gave no rows, or why it failed, on
//! the database alone, as a run that failed never saw its rows. A value is as it
//! was read: a yes or no stays one, and a running total is the total, not its
//! change.
//!
//! A query's work names the columns the server could tell it reads, so even its
//! first run says something of each. A SELECT's rows may have others the server
//! couldn't tell of, which are known once it has given a row.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use maxnines_collectors::entries::{Entries, template_metric as metric};
use maxnines_protocol::descriptions::{Description, Unit, all_per_item, names_of};
use maxnines_protocol::entries::Entry;
use maxnines_protocol::templates::work::{QueryWork, TemplateWork};
use serde_json::{Value, json};

use super::{Cell, Privileges, Row, is_read, label_value};

/// Whether a database answered, under its template's key.
pub const UP: &str = "up";

/// What the account a database is read with may do beyond reading, each a yes or a
/// no for the database.
pub const ACCOUNT_DESCRIPTIONS: [Description; 5] = all_per_item([
    Description::new(
        "database_account.overprivileged",
        "Database account can do more than read",
        Unit::YesOrNo,
    )
    .labels(&["database"])
    .described("Whether it may do any of what the others say"),
    Description::new(
        "database_account.superuser",
        "Database account is a superuser",
        Unit::YesOrNo,
    )
    .labels(&["database"])
    .described("Whether it may do anything"),
    Description::new(
        "database_account.writes",
        "Database account can change data",
        Unit::YesOrNo,
    )
    .labels(&["database"])
    .described("Whether it may change data or tables anywhere"),
    Description::new(
        "database_account.manages",
        "Database account can manage accounts",
        Unit::YesOrNo,
    )
    .labels(&["database"])
    .described("Whether it may manage accounts or the server"),
    Description::new(
        "database_account.server_files",
        "Database account can reach server files",
        Unit::YesOrNo,
    )
    .labels(&["database"])
    .described(
        "Whether it may read or write the database server's own files, or run programs \
         there",
    ),
]);

pub const ACCOUNT_METRICS: [&str; 5] = names_of(&ACCOUNT_DESCRIPTIONS);

/// The columns of a row that a query reads as metrics, for knowing them the next
/// time it gives no rows or fails. Nothing for a run with no rows, which doesn't
/// say what its columns are.
pub fn seen(query: &QueryWork, rows: &[Row]) -> Option<Vec<String>> {
    let row = rows.first()?;
    let mut columns: Vec<String> = Vec::new();
    for (name, _) in row {
        if is_read(query, name) && !columns.contains(name) {
            columns.push(name.clone());
        }
    }
    Some(columns)
}

/// The columns a run of a query says something of: the ones it names, for a
/// statement whose columns are named, and otherwise what its rows last had, `seen`,
/// its running totals, and the metrics its work says it reads.
pub fn columns(query: &QueryWork, seen: &[String]) -> Vec<String> {
    let mut columns: Vec<String> = Vec::new();
    let mut add = |name: &String| {
        if is_read(query, name) && !columns.contains(name) {
            columns.push(name.clone());
        }
    };
    match query.columns.is_empty() {
        true => seen
            .iter()
            .chain(&query.totals)
            .chain(&query.metrics)
            .for_each(&mut add),
        false => query.columns.keys().for_each(&mut add),
    }
    columns
}

/// What a column of a row held, as an entry reads it. A length of time is its
/// seconds, and anything a template can't use is nothing.
fn value(cell: &Cell) -> Value {
    match cell {
        Cell::Bool(yes) => json!(yes),
        Cell::Number(number) | Cell::Seconds(number) => json!(number),
        Cell::Text(text) => json!(text),
        Cell::Null | Cell::Other | Cell::Reply(_) => Value::Null,
    }
}

/// A column that says yes or no as true or false: 1 or 0 as a database with no
/// true or false says it, and anything but a number as it was.
fn yes_or_no(value: Value) -> Value {
    match value.as_f64() {
        Some(number) => json!(number != 0.0),
        None => value,
    }
}

/// One run of a query that worked, read at `time`: each row's columns under the
/// database and the row's labels, and nothing, under the database alone, for each
/// of `columns` no row said anything of, as when there were no rows.
pub fn read(
    template: &str,
    database: &str,
    query: &QueryWork,
    rows: &[Row],
    columns: &[String],
    time: DateTime<Utc>,
) -> Vec<Entry> {
    // A template describes what it reads, so no table here does.
    let mut entries = Entries::undescribed(time);
    for row in rows {
        let mut series = vec![database.to_string()];
        series.extend(query.labels.iter().map(|label| label_value(row, label)));
        let series: Vec<&str> = series.iter().map(String::as_str).collect();
        for (name, cell) in row {
            if !is_read(query, name) {
                continue;
            }
            if let Some(metric) = metric(template, name) {
                let read = match query.flags.contains(name) {
                    true => yes_or_no(value(cell)),
                    false => value(cell),
                };
                entries.read_row(&metric, &series, &read);
            }
        }
    }
    let columns: Vec<String> = columns
        .iter()
        .filter_map(|column| metric(template, column))
        .collect();
    entries.fill_under(&[database], &columns);
    entries.done()
}

/// One run of a query that failed, or that couldn't be made as the database
/// couldn't be reached: why, on each of its `columns`, under the database alone.
pub fn failed(
    template: &str,
    database: &str,
    columns: &[String],
    error: &str,
    time: DateTime<Utc>,
) -> Vec<Entry> {
    // A template describes what it reads, so no table here does.
    let mut entries = Entries::undescribed(time);
    for metric in columns.iter().filter_map(|column| metric(template, column)) {
        entries.error(&metric, &[database], error);
    }
    entries.done()
}

/// A database that couldn't be reached: why, on every metric of every query the
/// template has run there. `seen` is what each query's rows last had, by its key.
pub fn unreachable(
    work: &TemplateWork,
    database: &str,
    seen: &BTreeMap<String, Vec<String>>,
    error: &str,
    time: DateTime<Utc>,
) -> Vec<(String, Vec<Entry>)> {
    work.queries
        .iter()
        .map(|query| {
            let columns = columns(query, seen_by(seen, &query.key));
            let entries = failed(&work.template, database, &columns, error, time);
            (query.key.clone(), entries)
        })
        .collect()
}

/// What's held back until discovery finds something, while it has found nothing:
/// why, on each metric that waits, under the database alone, as no query that
/// reads them runs to say it.
pub fn awaiting(
    work: &TemplateWork,
    database: &str,
    error: &str,
    time: DateTime<Utc>,
) -> Vec<Entry> {
    failed(&work.template, database, &work.awaiting, error, time)
}

/// What was held back until discovery found something, once it has: nothing, on
/// each metric that waited, under the database alone, as of `time`, which is when
/// discovery worked. No query has read them yet, and what was found may leave a
/// query unsent for good, so this is the run that says why they waited is over.
pub fn awaited(work: &TemplateWork, database: &str, time: DateTime<Utc>) -> Vec<Entry> {
    // A template describes what it reads, so no table here does.
    let mut entries = Entries::undescribed(time);
    let metrics: Vec<String> = work
        .awaiting
        .iter()
        .filter_map(|column| metric(&work.template, column))
        .collect();
    entries.fill_under(&[database], &metrics);
    entries.done()
}

/// Whether an entry is for one of the metrics `work` has waiting for discovery.
pub fn is_awaiting(work: &TemplateWork, entry: &Entry) -> bool {
    work.awaiting
        .iter()
        .any(|column| metric(&work.template, column).as_deref() == Some(entry.metric.as_str()))
}

fn seen_by<'a>(seen: &'a BTreeMap<String, Vec<String>>, query: &str) -> &'a [String] {
    seen.get(query).map(Vec::as_slice).unwrap_or_default()
}

/// Whether a database answered when it was last asked anything, at `time`.
pub fn up(template: &str, database: &str, up: bool, time: DateTime<Utc>) -> Vec<Entry> {
    // A template describes what it reads, so no table here does.
    let mut entries = Entries::undescribed(time);
    if let Some(metric) = metric(template, UP) {
        entries.read(&metric, &[database], &json!(up));
    }
    entries.done()
}

/// What a database's account may do beyond reading, as read at `time`, or why that
/// couldn't be read.
pub fn account(database: &str, read: Result<&Privileges, &str>, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &ACCOUNT_DESCRIPTIONS);
    match read {
        Ok(account) => {
            let flags = [
                account.overprivileged(),
                account.superuser,
                account.writes,
                account.manages,
                account.server_files,
            ];
            for (metric, flag) in ACCOUNT_METRICS.iter().zip(flags) {
                entries.read(metric, &[database], &json!(flag));
            }
        }
        Err(error) => {
            for metric in ACCOUNT_METRICS {
                entries.error(metric, &[database], error);
            }
        }
    }
    entries.done()
}

/// Every metric reading a template for a database can say something of, as far as
/// is known: whether it's up, each query's columns, and what waits for discovery.
pub fn metrics(work: &TemplateWork, seen: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let queries = work
        .queries
        .iter()
        .flat_map(|query| columns(query, seen_by(seen, &query.key)));
    let mut metrics: Vec<String> = [UP.to_string()]
        .into_iter()
        .chain(queries)
        .chain(work.awaiting.iter().cloned())
        .filter_map(|column| metric(&work.template, &column))
        .collect();
    metrics.sort_unstable();
    metrics.dedup();
    metrics
}

/// An entry that says nothing was read, for a test to compare with.
#[cfg(test)]
pub(crate) fn nothing(metric: &str, series: &[&str], time: DateTime<Utc>) -> Entry {
    Entry {
        metric: metric.to_string(),
        series: series.iter().map(|value| (*value).to_string()).collect(),
        time,
        reading: maxnines_protocol::entries::Reading::Nothing,
        unit: None,
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time};
    use maxnines_protocol::entries::{Reading, is_metric_name};

    use super::*;

    fn query(labels: &[&str], totals: &[&str]) -> QueryWork {
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_string()).collect();
        QueryWork {
            key: "q".to_string(),
            sql: "SELECT".to_string(),
            rows: None,
            interval: None,
            labels: names(labels),
            columns: Default::default(),
            totals: names(totals),
            flags: Vec::new(),
            metrics: Vec::new(),
            omit: vec!["later".to_string()],
        }
    }

    fn row(cells: &[(&str, Cell)]) -> Row {
        cells
            .iter()
            .map(|(name, cell)| ((*name).to_string(), cell.clone()))
            .collect()
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    fn all(pairs: &[(&str, Value)]) -> Vec<(String, Value)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), value.clone()))
            .collect()
    }

    #[test]
    fn a_row_is_a_series_under_the_database_and_its_labels_in_the_querys_order() {
        // The labels as the query names them, not as the row has them.
        let query = query(&["slot", "address"], &["sent"]);
        let rows = [
            row(&[
                ("address", Cell::Text("10.0.0.5".into())),
                ("slot", Cell::Text("a".into())),
                ("active", Cell::Bool(true)),
                ("lag", Cell::Seconds(2.5)),
                ("sent", Cell::Number(100.0)),
                ("state", Cell::Text("streaming".into())),
                ("gone", Cell::Null),
                ("when", Cell::Other),
                ("endless", Cell::Number(f64::INFINITY)),
                ("later", Cell::Number(5.0)),
            ]),
            row(&[
                ("address", Cell::Number(7.0)),
                ("slot", Cell::Text("b".into())),
                ("active", Cell::Bool(false)),
                ("lag", Cell::Null),
                ("sent", Cell::Number(0.0)),
            ]),
        ];
        let columns = columns(&query, &seen(&query, &rows).unwrap());
        let entries = read("postgres", "main", &query, &rows, &columns, time());
        assert_eq!(
            said(&entries),
            all(&[
                // A yes or no stays one, and a running total is the total read.
                ("postgres.active[main, a, 10.0.0.5]", json!(true)),
                ("postgres.lag[main, a, 10.0.0.5]", json!(2.5)),
                ("postgres.sent[main, a, 10.0.0.5]", json!(100.0)),
                ("postgres.state[main, a, 10.0.0.5]", json!("streaming")),
                // A NULL, and what a template can't use, are nothing for the row.
                ("postgres.gone[main, a, 10.0.0.5]", Value::Null),
                ("postgres.when[main, a, 10.0.0.5]", Value::Null),
                ("postgres.endless[main, a, 10.0.0.5]", Value::Null),
                ("postgres.active[main, b, 7]", json!(false)),
                ("postgres.lag[main, b, 7]", Value::Null),
                ("postgres.sent[main, b, 7]", json!(0.0)),
            ])
        );
        // What the query leaves out has no entry at all.
        assert!(entries.iter().all(|entry| entry.metric != "postgres.later"));
    }

    #[test]
    fn a_running_total_is_the_total_read_every_time() {
        let query = query(&[], &["commits"]);
        for total in [100.0, 130.0, 10.0] {
            let rows = [row(&[("commits", Cell::Number(total))])];
            let entries = read("pg", "main", &query, &rows, &names(&["commits"]), time());
            assert_eq!(said(&entries), all(&[("pg.commits[main]", json!(total))]));
        }
    }

    /// MySQL has no true or false, so a column a template says is yes or no is
    /// sent as true or false whatever it's read as.
    #[test]
    fn a_yes_or_no_column_is_said_as_true_or_false() {
        let mut query = query(&[], &[]);
        query.flags = names(&["read_only", "replica", "role"]);
        let rows = [row(&[
            ("read_only", Cell::Number(1.0)),
            ("replica", Cell::Bool(false)),
            ("role", Cell::Text("primary".into())),
            ("connections", Cell::Number(1.0)),
        ])];
        let columns = names(&["read_only", "replica", "role", "connections"]);
        let entries = read("mysql", "main", &query, &rows, &columns, time());
        let mut said = said(&entries);
        said.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            said,
            all(&[
                ("mysql.connections[main]", json!(1.0)),
                ("mysql.read_only[main]", json!(true)),
                ("mysql.replica[main]", json!(false)),
                ("mysql.role[main]", json!("primary")),
            ])
        );
    }

    #[test]
    fn a_run_with_no_rows_says_nothing_of_each_column_for_the_database() {
        let query = query(&["slot"], &["sent"]);
        // Its rows had these before, and its work names its running total.
        let columns = columns(&query, &names(&["active", "lag"]));
        assert_eq!(columns, ["active", "lag", "sent"]);
        let entries = read("postgres", "main", &query, &[], &columns, time());
        assert_eq!(
            entries,
            [
                nothing("postgres.active", &["main"], time()),
                nothing("postgres.lag", &["main"], time()),
                nothing("postgres.sent", &["main"], time()),
            ]
        );
    }

    /// As PostgreSQL's row for what belongs to no database, whose `datname` is
    /// NULL: a series of its own, which isn't the database's.
    #[test]
    fn a_row_whose_label_is_empty_is_a_series_of_its_own() {
        let query = query(&["name"], &[]);
        let rows = [
            row(&[("name", Cell::Null), ("size", Cell::Number(1.0))]),
            row(&[("name", Cell::Text("app".into())), ("size", Cell::Null)]),
        ];
        let columns = names(&["size", "age"]);
        let entries = read("pg", "main", &query, &rows, &columns, time());
        assert_eq!(entries[0].series, ["main", ""]);
        assert_ne!(entries[0].series, ["main"]);
        assert_eq!(
            said(&entries),
            all(&[
                ("pg.size[main, ]", json!(1.0)),
                ("pg.size[main, app]", Value::Null),
                // A column no row had is still nothing for the database.
                ("pg.age[main]", Value::Null),
            ])
        );
    }

    #[test]
    fn a_run_that_failed_is_its_error_on_each_column_for_the_database() {
        let columns = names(&["active", "lag"]);
        let entries = failed("postgres", "main", &columns, "permission denied", time());
        assert_eq!(
            said(&entries),
            all(&[
                (
                    "postgres.active[main]",
                    json!({ "error": "permission denied" })
                ),
                (
                    "postgres.lag[main]",
                    json!({ "error": "permission denied" })
                ),
            ])
        );
    }

    #[test]
    fn a_statement_whose_columns_are_named_reads_only_those() {
        let mut query = query(&["channel"], &["sent"]);
        query.columns = [
            ("channel", "Channel_Name"),
            ("lag", "Seconds_Behind_Source"),
            ("later", "Later"),
            ("_helper", "Helper"),
        ]
        .into_iter()
        .map(|(name, column)| (name.to_string(), column.to_string()))
        .collect();
        // Not what its rows had, nor a total it doesn't name, nor a label or what
        // it leaves out.
        assert_eq!(columns(&query, &names(&["other"])), ["lag", "_helper"]);
    }

    #[test]
    fn a_select_reads_what_its_rows_last_had_and_its_running_totals() {
        let query = query(&["slot"], &["sent", "later"]);
        assert_eq!(columns(&query, &[]), ["sent"]);
        let rows = [row(&[
            ("slot", Cell::Text("a".into())),
            ("lag", Cell::Null),
            ("sent", Cell::Number(1.0)),
            ("later", Cell::Number(1.0)),
            ("instance", Cell::Text("x".into())),
        ])];
        let seen = seen(&query, &rows).unwrap();
        assert_eq!(seen, ["lag", "sent"]);
        assert_eq!(columns(&query, &seen), ["lag", "sent"]);
        // No rows say nothing of what its columns are.
        assert_eq!(super::seen(&query, &[]), None);
    }

    /// Its work names what it reads, so nothing has to have been seen: a SELECT
    /// that fails on its very first run is its error on every one of its metrics,
    /// under the database alone, and one that gives no rows says nothing of each.
    #[test]
    fn a_selects_first_run_says_something_of_every_metric_its_work_names() {
        let mut query = query(&["slot"], &["sent"]);
        // As the server names them: no label, and nothing the query leaves out.
        query.metrics = names(&["active", "lag", "sent", "_helper"]);
        let named = columns(&query, &[]);
        assert_eq!(named, ["sent", "active", "lag", "_helper"]);
        let why = json!({ "error": "permission denied" });
        assert_eq!(
            said(&failed("pg", "main", &named, "permission denied", time())),
            all(&[
                ("pg.sent[main]", why.clone()),
                ("pg.active[main]", why.clone()),
                ("pg.lag[main]", why.clone()),
                ("pg._helper[main]", why),
            ])
        );
        assert_eq!(
            read("pg", "main", &query, &[], &named, time()),
            [
                nothing("pg.sent", &["main"], time()),
                nothing("pg.active", &["main"], time()),
                nothing("pg.lag", &["main"], time()),
                nothing("pg._helper", &["main"], time()),
            ]
        );
        // A label or what it leaves out is never a metric, whoever names it, and
        // what its rows had that its work didn't name still is.
        query.metrics = names(&["slot", "later", "lag"]);
        assert_eq!(columns(&query, &names(&["size"])), ["size", "sent", "lag"]);
    }

    /// A column whose name can't be a metric's has no entry, whatever it's read
    /// from, rather than one the server would refuse.
    #[test]
    fn a_column_has_an_entry_only_if_its_name_can_be_a_metrics() {
        let query = query(&[], &[]);
        let rows = [row(&[
            ("connections", Cell::Number(3.0)),
            ("_leader", Cell::Number(100.0)),
            ("Mixed Case", Cell::Number(1.0)),
        ])];
        let columns = columns(&query, &seen(&query, &rows).unwrap());
        let entries = read("mongodb", "main", &query, &rows, &columns, time());
        let read: Vec<&str> = entries.iter().map(|entry| entry.metric.as_str()).collect();
        let named = [
            "mongodb.connections",
            "mongodb._leader",
            "mongodb.Mixed Case",
        ];
        let wanted: Vec<&str> = named
            .into_iter()
            .filter(|name| is_metric_name(name))
            .collect();
        assert_eq!(read, wanted);
        assert!(read.contains(&"mongodb.connections"));
        assert_eq!(
            failed("mongodb", "main", &columns, "no", time()).len(),
            wanted.len()
        );
    }

    #[test]
    fn whether_a_database_is_up_is_a_yes_or_a_no() {
        assert_eq!(
            said(&up("pg", "main", true, time())),
            all(&[("pg.up[main]", json!(true))])
        );
        assert_eq!(
            said(&up("pg", "main", false, time())),
            all(&[("pg.up[main]", json!(false))])
        );
    }

    #[test]
    fn what_an_account_may_do_is_a_yes_or_a_no_each_or_why_it_could_not_be_read() {
        let account = Privileges {
            writes: true,
            ..Privileges::default()
        };
        assert_eq!(
            said(&super::account("main", Ok(&account), time())),
            all(&[
                ("database_account.overprivileged[main]", json!(true)),
                ("database_account.superuser[main]", json!(false)),
                ("database_account.writes[main]", json!(true)),
                ("database_account.manages[main]", json!(false)),
                ("database_account.server_files[main]", json!(false)),
            ])
        );
        let unread = super::account("main", Err("permission denied"), time());
        assert_eq!(unread.len(), ACCOUNT_METRICS.len());
        for (entry, metric) in unread.iter().zip(ACCOUNT_METRICS) {
            assert_eq!(entry.metric, metric);
            assert_eq!(entry.series, ["main"]);
            assert_eq!(
                entry.reading,
                Reading::Error("permission denied".to_string())
            );
        }
        // Which is what each is described as.
        for description in ACCOUNT_DESCRIPTIONS {
            assert_eq!(description.unit, Unit::YesOrNo, "{}", description.name);
            assert_eq!(description.labels, ["database"], "{}", description.name);
        }
    }

    fn work() -> TemplateWork {
        let mut lag = query(&["slot"], &["sent"]);
        lag.key = "lag".to_string();
        let mut sessions = query(&[], &[]);
        sessions.key = "sessions".to_string();
        sessions.metrics = names(&["waiting"]);
        TemplateWork {
            template: "pg".to_string(),
            database: Some("main".to_string()),
            awaiting: Vec::new(),
            discover: Vec::new(),
            queries: vec![lag, sessions],
            counters: Vec::new(),
        }
    }

    #[test]
    fn a_database_that_could_not_be_reached_is_why_on_every_querys_metrics() {
        let seen = BTreeMap::from([("sessions".to_string(), names(&["connections"]))]);
        let runs = unreachable(&work(), "main", &seen, "connection refused", time());
        let said: Vec<(&str, Vec<(String, Value)>)> = runs
            .iter()
            .map(|(query, entries)| (query.as_str(), said(entries)))
            .collect();
        let error = json!({ "error": "connection refused" });
        assert_eq!(
            said,
            [
                ("lag", all(&[("pg.sent[main]", error.clone())])),
                (
                    "sessions",
                    all(&[
                        ("pg.connections[main]", error.clone()),
                        ("pg.waiting[main]", error),
                    ])
                ),
            ]
        );
    }

    #[test]
    fn a_templates_metrics_are_whether_it_is_up_and_its_queries_columns() {
        assert_eq!(
            metrics(&work(), &BTreeMap::new()),
            ["pg.sent", "pg.up", "pg.waiting"]
        );
        let seen = BTreeMap::from([
            ("lag".to_string(), names(&["lag", "sent"])),
            ("sessions".to_string(), names(&["connections", "_hidden"])),
        ]);
        let wanted: Vec<&str> = [
            "pg._hidden",
            "pg.connections",
            "pg.lag",
            "pg.sent",
            "pg.up",
            "pg.waiting",
        ]
        .into_iter()
        .filter(|name| is_metric_name(name))
        .collect();
        assert_eq!(metrics(&work(), &seen), wanted);
    }

    #[test]
    fn what_waits_for_discovery_is_why_on_each_for_the_database_and_among_its_metrics() {
        let mut work = work();
        work.awaiting = names(&["lag", "_helper"]);
        let why = json!({ "error": "permission denied" });
        assert_eq!(
            said(&awaiting(&work, "main", "permission denied", time())),
            all(&[("pg.lag[main]", why.clone()), ("pg._helper[main]", why)])
        );
        let metrics = metrics(&work, &BTreeMap::new());
        assert!(metrics.contains(&"pg.lag".to_string()), "{metrics:?}");
        assert!(metrics.contains(&"pg._helper".to_string()), "{metrics:?}");
        // Nothing waits, so nothing's said.
        work.awaiting.clear();
        assert_eq!(awaiting(&work, "main", "permission denied", time()), []);
    }

    /// Once discovery has worked, what waited has nothing to say yet, which is
    /// what ends the error it had while it waited.
    #[test]
    fn what_waited_for_discovery_says_nothing_for_the_database_once_it_has_worked() {
        let mut work = work();
        work.awaiting = names(&["lag", "_helper", "Not One"]);
        let said = awaited(&work, "main", time());
        assert_eq!(
            said,
            [
                nothing("pg.lag", &["main"], time()),
                nothing("pg._helper", &["main"], time()),
            ]
        );
        assert!(said.iter().all(|entry| is_awaiting(&work, entry)));
        assert!(!is_awaiting(&work, &nothing("pg.up", &["main"], time())));
        // Nothing waited, so nothing's said.
        work.awaiting.clear();
        assert_eq!(awaited(&work, "main", time()), []);
    }

    /// An entry speaks for every series its own starts, so one with no series
    /// would speak for other databases too.
    #[test]
    fn nothing_is_ever_said_without_the_database() {
        let query = query(&["slot"], &["sent"]);
        let rows = [row(&[
            ("slot", Cell::Text("a".into())),
            ("sent", Cell::Number(1.0)),
        ])];
        let columns = names(&["sent", "lag"]);
        let account = Privileges::default();
        let every = [
            read("pg", "main", &query, &rows, &columns, time()),
            read("pg", "main", &query, &[], &columns, time()),
            failed("pg", "main", &columns, "no", time()),
            up("pg", "main", false, time()),
            super::account("main", Ok(&account), time()),
            super::account("main", Err("no"), time()),
        ];
        for entry in every.iter().flatten() {
            assert_eq!(entry.series.first().map(String::as_str), Some("main"));
        }
    }
}

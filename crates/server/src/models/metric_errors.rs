//! What's going wrong reading metrics: for each host, each series of a metric whose
//! newest reading was an error, with what it said and since when. A series is kept
//! a row to a part, as a metric's series has a part for each of its labels, and an
//! error can be for fewer: one on `["main"]` is every series' that starts so.
//!
//! Only what changed is written: a row is added when something starts going wrong,
//! rewritten when it says something else, and deleted when it's over.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, JoinType, QueryFilter, QueryOrder,
    QuerySelect, RelationDef, Set, TransactionTrait,
};

use super::{Database, metric_error, metric_error_series};
use crate::times::Timestamp;

/// How many parts of series are added at once, which keeps one statement well
/// under what any database takes.
const PARTS_AT_ONCE: usize = 500;

/// Something going wrong reading one series of a metric on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricError {
    /// The metric's full name, `postgres.lag`.
    pub metric: String,
    /// The series it's for, which is every series that starts with these parts.
    pub series: Vec<String>,
    pub message: String,
    /// When it first said this.
    pub since: Timestamp,
}

/// What changed in what's going wrong on one host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricErrorChanges {
    /// What wasn't going wrong before.
    pub started: Vec<MetricError>,
    /// What was, and now says something else, since when it first said that.
    pub changed: Vec<MetricError>,
    /// What's no longer going wrong, by metric and series.
    pub ended: Vec<(String, Vec<String>)>,
}

impl MetricErrorChanges {
    pub fn is_empty(&self) -> bool {
        self.started.is_empty() && self.changed.is_empty() && self.ended.is_empty()
    }
}

/// The rows these pick, each with its host, its ID and the series its parts make,
/// read in one statement so that a row is never seen without its parts.
async fn rows(
    connection: &impl ConnectionTrait,
    picked: sea_orm::Select<metric_error::Entity>,
) -> Result<Vec<(i64, String, MetricError)>> {
    let of_error: RelationDef = metric_error_series::Entity::belongs_to(metric_error::Entity)
        .from(metric_error_series::Column::ErrorId)
        .to(metric_error::Column::Id)
        .into();
    let read = picked
        .join(JoinType::LeftJoin, of_error.rev())
        .order_by_asc(metric_error::Column::Id)
        .order_by_asc(metric_error_series::Column::Position)
        .select_also(metric_error_series::Entity)
        .all(connection)
        .await
        .context("loading what's going wrong reading metrics")?;
    let mut rows: Vec<(i64, String, MetricError)> = Vec::new();
    for (row, part) in read {
        if rows.last().is_none_or(|(id, _, _)| *id != row.id) {
            let error = MetricError {
                metric: row.metric,
                series: Vec::new(),
                message: row.message,
                since: row.since,
            };
            rows.push((row.id, row.host_id, error));
        }
        if let (Some((_, _, error)), Some(part)) = (rows.last_mut(), part) {
            error.series.push(part.value);
        }
    }
    Ok(rows)
}

fn in_order(errors: &mut [MetricError]) {
    errors.sort_by(|a, b| (&a.metric, &a.series).cmp(&(&b.metric, &b.series)));
}

impl Database {
    /// What's going wrong reading metrics on one host, in order of metric and then
    /// series.
    pub async fn metric_errors(&self, host_id: &str) -> Result<Vec<MetricError>> {
        let of_host = metric_error::Entity::find().filter(metric_error::Column::HostId.eq(host_id));
        let rows = rows(&self.connection, of_host).await?;
        let mut errors: Vec<MetricError> = rows.into_iter().map(|(_, _, error)| error).collect();
        in_order(&mut errors);
        Ok(errors)
    }

    /// What's going wrong reading metrics on every host that has anything going
    /// wrong, by host, each in order of metric and then series.
    pub async fn all_metric_errors(&self) -> Result<BTreeMap<String, Vec<MetricError>>> {
        let rows = rows(&self.connection, metric_error::Entity::find()).await?;
        let mut by_host: BTreeMap<String, Vec<MetricError>> = BTreeMap::new();
        for (_, host_id, error) in rows {
            by_host.entry(host_id).or_default().push(error);
        }
        by_host.values_mut().for_each(|errors| in_order(errors));
        Ok(by_host)
    }

    /// Writes what changed in what's going wrong on a host: all of it, or none of
    /// it if anything fails.
    ///
    /// No index can say a host has one row to a metric and series, as a series is
    /// rows of its own. So one host's changes are written one lot at a time, and
    /// each row written takes the place of any there for its metric and series,
    /// in the same transaction: whatever was there, there's one afterwards.
    pub async fn apply_metric_errors(
        &self,
        host_id: &str,
        changes: &MetricErrorChanges,
    ) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let _only_writer = self.metric_error_locks.lock(host_id).await;
        let written = || changes.started.iter().chain(&changes.changed);
        let transaction = self
            .connection
            .begin()
            .await
            .context("saving what's going wrong reading metrics")?;

        // Every row there for a metric and series this ends or writes.
        let metrics = written()
            .map(|error| error.metric.as_str())
            .chain(changes.ended.iter().map(|(metric, _)| metric.as_str()));
        let there = metric_error::Entity::find()
            .filter(metric_error::Column::HostId.eq(host_id))
            .filter(metric_error::Column::Metric.is_in(metrics));
        let mut ids: HashMap<(String, Vec<String>), Vec<i64>> = HashMap::new();
        for (id, _, error) in rows(&transaction, there).await? {
            ids.entry((error.metric, error.series))
                .or_default()
                .push(id);
        }
        let replaced: Vec<i64> = written()
            .map(|error| (error.metric.clone(), error.series.clone()))
            .chain(changes.ended.iter().cloned())
            .filter_map(|key| ids.remove(&key))
            .flatten()
            .collect();
        // Their parts go with them.
        if !replaced.is_empty() {
            metric_error::Entity::delete_many()
                .filter(metric_error::Column::Id.is_in(replaced))
                .exec(&transaction)
                .await
                .context("forgetting what's no longer going wrong reading metrics")?;
        }

        let mut parts = Vec::new();
        for error in written() {
            let row = metric_error::ActiveModel {
                host_id: Set(host_id.to_string()),
                metric: Set(error.metric.clone()),
                message: Set(error.message.clone()),
                since: Set(error.since),
                ..Default::default()
            }
            .insert(&transaction)
            .await
            .context("saving what's going wrong reading metrics")?;
            for (position, value) in error.series.iter().enumerate() {
                parts.push(metric_error_series::ActiveModel {
                    error_id: Set(row.id),
                    position: Set(i32::try_from(position).context("a series with too many parts")?),
                    value: Set(value.clone()),
                    ..Default::default()
                });
            }
        }
        while !parts.is_empty() {
            let some: Vec<_> = parts.drain(..parts.len().min(PARTS_AT_ONCE)).collect();
            metric_error_series::Entity::insert_many(some)
                .exec(&transaction)
                .await
                .context("saving the series something's going wrong for")?;
        }
        transaction
            .commit()
            .await
            .context("saving what's going wrong reading metrics")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectionTrait, PaginatorTrait};

    use super::*;
    use crate::registration::{HostKind, HostRecord, HostState, Refusal};

    fn at(ms: i64) -> Timestamp {
        crate::times::from_ms(ms)
    }

    async fn with_hosts(hosts: &[&str]) -> Database {
        let database = Database::for_test().await;
        for id in hosts {
            let record = HostRecord {
                kind: HostKind::Agent,
                id: id.to_string(),
                public_key: Some(format!("{id:0>64}")),
                hostname: "web-1".to_string(),
                state: HostState::Approved,
                decided_by: None,
                first_seen_at: at(1),
                decided_at: None,
                refusal: Refusal::default(),
            };
            database.save_host(&record).await.unwrap();
        }
        database
    }

    fn error(metric: &str, series: &[&str], message: &str, since: i64) -> MetricError {
        MetricError {
            metric: metric.to_string(),
            series: series.iter().map(|part| part.to_string()).collect(),
            message: message.to_string(),
            since: at(since),
        }
    }

    fn started(errors: &[MetricError]) -> MetricErrorChanges {
        MetricErrorChanges {
            started: errors.to_vec(),
            ..Default::default()
        }
    }

    fn ended(metric: &str, series: &[&str]) -> MetricErrorChanges {
        let series = series.iter().map(|part| part.to_string()).collect();
        MetricErrorChanges {
            ended: vec![(metric.to_string(), series)],
            ..Default::default()
        }
    }

    async fn parts(database: &Database) -> u64 {
        let parts = metric_error_series::Entity::find().count(&database.connection);
        parts.await.unwrap()
    }

    async fn rows(database: &Database) -> u64 {
        let rows = metric_error::Entity::find().count(&database.connection);
        rows.await.unwrap()
    }

    #[tokio::test]
    async fn what_starts_going_wrong_is_kept_with_its_series_in_order() {
        let database = with_hosts(&["a", "b"]).await;
        let of_a = [
            error("raid.degraded", &[], "no arrays", 1000),
            error("postgres.lag", &["main"], "permission denied", 2000),
            error("postgres.lag", &["main", "replica1"], "timed out", 3000),
            // Parts are kept as they are, in their order, however alike they look.
            error("postgres.lag", &["replica1", "main"], "refused", 4000),
            error("postgres.lag", &["main replica1"], "gone", 5000),
            error("postgres.lag", &["Main"], "case counts", 6000),
            error("postgres.lag", &["main", ""], "an empty part", 7000),
            error("postgres.lag", &["main", "", "x"], "and one after it", 8000),
        ];
        database
            .apply_metric_errors("a", &started(&of_a))
            .await
            .unwrap();
        let of_b = [error("check.up", &["site"], "refused", 9000)];
        database
            .apply_metric_errors("b", &started(&of_b))
            .await
            .unwrap();

        let mut expected = of_a.to_vec();
        in_order(&mut expected);
        assert_eq!(database.metric_errors("a").await.unwrap(), expected);
        assert_eq!(database.metric_errors("b").await.unwrap(), of_b);
        assert!(database.metric_errors("nobody").await.unwrap().is_empty());
        assert_eq!(
            database.all_metric_errors().await.unwrap(),
            BTreeMap::from([
                ("a".to_string(), expected),
                ("b".to_string(), of_b.to_vec())
            ])
        );
    }

    #[tokio::test]
    async fn what_says_something_else_is_rewritten_and_what_is_over_is_deleted() {
        let database = with_hosts(&["a"]).await;
        let first = [
            error("postgres.lag", &["main"], "permission denied", 1000),
            error("postgres.lag", &["main", "replica1"], "timed out", 1000),
            error("postgres.size", &["main"], "permission denied", 1000),
        ];
        database
            .apply_metric_errors("a", &started(&first))
            .await
            .unwrap();

        let changes = MetricErrorChanges {
            started: vec![error("check.up", &["site"], "refused", 2000)],
            changed: vec![error("postgres.lag", &["main"], "timed out", 2000)],
            ended: vec![("postgres.size".to_string(), vec!["main".to_string()])],
        };
        database.apply_metric_errors("a", &changes).await.unwrap();

        assert_eq!(
            database.metric_errors("a").await.unwrap(),
            [
                error("check.up", &["site"], "refused", 2000),
                error("postgres.lag", &["main"], "timed out", 2000),
                // The one under it wasn't said to end, so it hasn't.
                error("postgres.lag", &["main", "replica1"], "timed out", 1000),
            ]
        );
        // What's gone left none of its series behind.
        assert_eq!(rows(&database).await, 3);
        assert_eq!(parts(&database).await, 4);

        // Something that isn't there ending changes nothing.
        database
            .apply_metric_errors("a", &ended("postgres.size", &["main"]))
            .await
            .unwrap();
        database
            .apply_metric_errors("a", &ended("postgres.lag", &[]))
            .await
            .unwrap();
        assert_eq!(rows(&database).await, 3);
    }

    #[tokio::test]
    async fn a_host_has_one_row_to_a_metric_and_series_whatever_is_written() {
        let database = with_hosts(&["a", "b"]).await;
        let said = |message: &str, since| {
            started(&[
                error("postgres.lag", &["main"], message, since),
                error("raid.degraded", &[], message, since),
            ])
        };
        database
            .apply_metric_errors("a", &said("first", 1000))
            .await
            .unwrap();
        // Said to start again, as after a write that was never heard to work.
        database
            .apply_metric_errors("a", &said("second", 2000))
            .await
            .unwrap();
        // Another host's are its own.
        database
            .apply_metric_errors("b", &said("first", 1000))
            .await
            .unwrap();

        assert_eq!(
            database.metric_errors("a").await.unwrap(),
            [
                error("postgres.lag", &["main"], "second", 2000),
                error("raid.degraded", &[], "second", 2000),
            ]
        );
        assert_eq!(rows(&database).await, 4);
        assert_eq!(parts(&database).await, 2);
    }

    #[tokio::test]
    async fn writes_at_once_still_leave_one_row_to_a_metric_and_series() {
        let database = with_hosts(&["a"]).await;
        let writes = (0..20).map(|n| {
            let database = database.clone();
            tokio::spawn(async move {
                let said = started(&[error("postgres.lag", &["main", "replica1"], "no", n)]);
                database.apply_metric_errors("a", &said).await.unwrap();
            })
        });
        for write in writes.collect::<Vec<_>>() {
            write.await.unwrap();
        }

        assert_eq!(database.metric_errors("a").await.unwrap().len(), 1);
        assert_eq!(rows(&database).await, 1);
        assert_eq!(parts(&database).await, 2);
        assert!(database.metric_error_locks.locks().is_empty());
    }

    #[tokio::test]
    async fn changes_are_written_together_or_not_at_all() {
        let database = with_hosts(&["a"]).await;
        let first = [
            error("postgres.lag", &["main"], "permission denied", 1000),
            error("postgres.size", &["main"], "permission denied", 1000),
        ];
        database
            .apply_metric_errors("a", &started(&first))
            .await
            .unwrap();

        // What's over is deleted first, then adding a series fails.
        let trigger = match database.connection.get_database_backend() {
            sea_orm::DatabaseBackend::Postgres => {
                "CREATE FUNCTION block_series() RETURNS trigger AS
                 $$ BEGIN RAISE EXCEPTION 'blocked'; END $$ LANGUAGE plpgsql;
                 CREATE TRIGGER block_series BEFORE INSERT ON metric_error_series
                 FOR EACH ROW EXECUTE FUNCTION block_series()"
            }
            sea_orm::DatabaseBackend::MySql => {
                "CREATE TRIGGER block_series BEFORE INSERT ON metric_error_series
                 FOR EACH ROW SIGNAL SQLSTATE '45000'"
            }
            _ => {
                "CREATE TRIGGER block_series BEFORE INSERT ON metric_error_series
                 BEGIN SELECT RAISE(ABORT, 'blocked'); END"
            }
        };
        database
            .connection
            .execute_unprepared(trigger)
            .await
            .unwrap();
        let changes = MetricErrorChanges {
            started: vec![error("check.up", &["site"], "refused", 2000)],
            changed: vec![error("postgres.lag", &["main"], "timed out", 2000)],
            ended: vec![("postgres.size".to_string(), vec!["main".to_string()])],
        };
        assert!(database.apply_metric_errors("a", &changes).await.is_err());

        assert_eq!(database.metric_errors("a").await.unwrap(), first);
    }

    #[tokio::test]
    async fn errors_need_a_host_and_go_with_it() {
        let database = with_hosts(&["a", "b"]).await;
        let said = started(&[error("postgres.lag", &["main", "replica1"], "no", 1000)]);
        assert!(database.apply_metric_errors("nobody", &said).await.is_err());
        assert_eq!(rows(&database).await, 0);

        database.apply_metric_errors("a", &said).await.unwrap();
        database.apply_metric_errors("b", &said).await.unwrap();
        assert!(database.delete_host("a").await.unwrap());

        assert!(database.metric_errors("a").await.unwrap().is_empty());
        assert_eq!(database.metric_errors("b").await.unwrap().len(), 1);
        assert_eq!(rows(&database).await, 1);
        assert_eq!(parts(&database).await, 2);
    }
}

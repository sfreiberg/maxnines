//! What's going wrong on each host, shared by everything that takes entries: an
//! agent's connection for what the agent says, and the server for what it reads
//! itself. One host can have both, so they keep the one list.
//!
//! Taking what was said never waits: it's worked out in memory. Writing what
//! changed is apart, for whoever can wait on the main database, and writes what
//! differs between what the database holds and what's going wrong now. So the
//! same error said a hundred times is written once, and a write that fails or is
//! never got to loses nothing: the next one writes the same difference.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Result;
use maxnines_protocol::entries::Entry;
use tracing::warn;

use super::{Errors, MAX_ERRORS_PER_HOST, changes_between, per_item, runs};
use crate::models::{Database, MetricError};

/// What's going wrong on every host that's been loaded.
pub struct MetricErrors {
    database: Database,
    hosts: Mutex<HashMap<String, Arc<OfHost>>>,
}

struct OfHost {
    now: Mutex<Now>,
    /// Held while what changed is written, so that two writes can't each work out
    /// the same difference, or write theirs in the wrong order.
    writing: tokio::sync::Mutex<()>,
}

struct Now {
    errors: Errors,
    /// What the database holds, in order of metric and then series.
    kept: Vec<MetricError>,
}

impl OfHost {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MetricErrors {
    pub fn new(database: Database) -> Self {
        Self {
            database,
            hosts: Mutex::default(),
        }
    }

    fn host(&self, host_id: &str) -> Option<Arc<OfHost>> {
        let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.get(host_id).cloned()
    }

    /// Reads what's kept as going wrong on a host, to carry on from, unless it's
    /// already known. Until this has worked, nothing said of the host is taken.
    pub async fn load(&self, host_id: &str) -> Result<()> {
        if self.host(host_id).is_some() {
            return Ok(());
        }
        let kept = self.database.metric_errors(host_id).await?;
        let templates = self.database.running_templates();
        let errors = Errors::kept(kept.clone(), |metric| per_item(metric, &templates));
        let loaded = Arc::new(OfHost {
            now: Mutex::new(Now { errors, kept }),
            writing: tokio::sync::Mutex::default(),
        });
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        // Whoever loaded it first has it, as they may have taken entries since.
        hosts.entry(host_id.to_string()).or_insert(loaded);
        Ok(())
    }

    /// Takes what was said of a host, and gives whether anything started, changed
    /// or ended, so that there's something to [`write`](Self::write). It never
    /// waits on a database.
    pub fn said(&self, host_id: &str, entries: &[Entry]) -> bool {
        let Some(host) = self.host(host_id) else {
            return false;
        };
        let templates = self.database.running_templates();
        let mut now = host.now();
        let left_out = now.errors.left_out();
        let mut changed = false;
        for run in runs(entries, |metric| per_item(metric, &templates)) {
            changed |= !now.errors.apply(&run).is_empty();
        }
        if now.errors.left_out() > left_out {
            warn!(
                host_id,
                most = MAX_ERRORS_PER_HOST,
                "more is going wrong reading a host's metrics than is kept, leaving some out"
            );
        }
        changed
    }

    /// Writes what's changed in what's going wrong on a host since it was last
    /// written, if anything has. A host's changes are written one lot at a time.
    pub async fn write(&self, host_id: &str) -> Result<()> {
        let Some(host) = self.host(host_id) else {
            return Ok(());
        };
        let _writing = host.writing.lock().await;
        let (changes, current) = {
            let now = host.now();
            let current = now.errors.current();
            (changes_between(&now.kept, &current), current)
        };
        if changes.is_empty() {
            return Ok(());
        }
        self.database.apply_metric_errors(host_id, &changes).await?;
        host.now().kept = current;
        Ok(())
    }

    /// Takes what the server itself read of a host, and writes what changed.
    pub async fn keep(&self, host_id: &str, entries: &[Entry]) -> Result<()> {
        self.load(host_id).await?;
        if self.said(host_id, entries) {
            self.write(host_id).await?;
        }
        Ok(())
    }

    /// Forgets a host that's been deleted, whose rows went with it.
    pub fn forget(&self, host_id: &str) {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.remove(host_id);
    }
}

#[cfg(test)]
mod tests {
    use maxnines_protocol::entries::{EntryValue, Reading};
    use sea_orm::ConnectionTrait;

    use super::*;
    use crate::registration::{HostKind, HostRecord, HostState, Refusal};
    use crate::times::Timestamp;

    fn at(ms: i64) -> Timestamp {
        crate::times::from_ms(ms)
    }

    async fn with_host(id: &str) -> Database {
        let database = Database::for_test().await;
        let record = HostRecord {
            kind: HostKind::Agent,
            id: id.to_string(),
            public_key: Some("ab".repeat(32)),
            hostname: "web-1".to_string(),
            state: HostState::Approved,
            decided_by: None,
            first_seen_at: at(1),
            decided_at: None,
            refusal: Refusal::default(),
        };
        database.save_host(&record).await.unwrap();
        database
    }

    fn updates(time: i64, reading: Reading) -> Vec<Entry> {
        vec![Entry {
            metric: "updates.pending".to_string(),
            series: Vec::new(),
            time: at(time),
            reading,
            unit: None,
        }]
    }

    fn error(message: &str) -> Reading {
        Reading::Error(message.to_string())
    }

    fn value() -> Reading {
        Reading::Value(EntryValue::Number(3.into()))
    }

    fn failing(message: &str, since: i64) -> MetricError {
        MetricError {
            metric: "updates.pending".to_string(),
            series: Vec::new(),
            message: message.to_string(),
            since: at(since),
        }
    }

    #[tokio::test]
    async fn only_what_changes_what_is_going_wrong_is_worth_writing() {
        let database = with_host("a").await;
        let errors = MetricErrors::new(database.clone());
        // Nothing said of a host is taken before what's kept of it is read.
        assert!(!errors.said("a", &updates(500, error("apt is locked"))));
        errors.load("a").await.unwrap();

        assert!(errors.said("a", &updates(1000, error("apt is locked"))));
        errors.write("a").await.unwrap();
        let kept = [failing("apt is locked", 1000)];
        assert_eq!(database.metric_errors("a").await.unwrap(), kept);

        for again in 1..=100 {
            let said = updates(1000 + again * 5000, error("apt is locked"));
            assert!(!errors.said("a", &said));
        }
        errors.write("a").await.unwrap();
        assert_eq!(database.metric_errors("a").await.unwrap(), kept);

        assert!(errors.said("a", &updates(600_000, error("no network"))));
        assert!(errors.said("a", &updates(700_000, value())));
        assert!(!errors.said("a", &updates(800_000, value())));
        errors.write("a").await.unwrap();
        assert!(database.metric_errors("a").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_server_that_has_just_started_carries_on_from_what_was_kept() {
        let database = with_host("a").await;
        let before = MetricErrors::new(database.clone());
        before
            .keep("a", &updates(1000, error("apt is locked")))
            .await
            .unwrap();

        let errors = MetricErrors::new(database.clone());
        // What was read before it began says nothing of it, and it's the same
        // error for being said again.
        errors.keep("a", &updates(500, value())).await.unwrap();
        errors
            .keep("a", &updates(60_000, error("apt is locked")))
            .await
            .unwrap();
        assert_eq!(
            database.metric_errors("a").await.unwrap(),
            [failing("apt is locked", 1000)]
        );

        errors.keep("a", &updates(120_000, value())).await.unwrap();
        assert!(database.metric_errors("a").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_write_that_fails_is_made_up_for_by_the_next() {
        let database = with_host("a").await;
        let errors = MetricErrors::new(database.clone());
        errors
            .keep("a", &updates(1000, error("apt is locked")))
            .await
            .unwrap();

        let (block, unblock) = match database.connection().get_database_backend() {
            sea_orm::DatabaseBackend::Postgres => (
                "CREATE FUNCTION block_errors() RETURNS trigger AS
                 $$ BEGIN RAISE EXCEPTION 'blocked'; END $$ LANGUAGE plpgsql;
                 CREATE TRIGGER block_errors BEFORE INSERT ON metric_errors
                 FOR EACH ROW EXECUTE FUNCTION block_errors()",
                "DROP TRIGGER block_errors ON metric_errors",
            ),
            sea_orm::DatabaseBackend::MySql => (
                "CREATE TRIGGER block_errors BEFORE INSERT ON metric_errors
                 FOR EACH ROW SIGNAL SQLSTATE '45000'",
                "DROP TRIGGER block_errors",
            ),
            _ => (
                "CREATE TRIGGER block_errors BEFORE INSERT ON metric_errors
                 BEGIN SELECT RAISE(ABORT, 'blocked'); END",
                "DROP TRIGGER block_errors",
            ),
        };
        let connection = database.connection();
        connection.execute_unprepared(block).await.unwrap();
        assert!(errors.said("a", &updates(2000, error("no network"))));
        assert!(errors.write("a").await.is_err());
        // More changes meanwhile, and still can't be written.
        let more = updates(3000, error("disk full"));
        assert!(errors.keep("a", &more).await.is_err());
        assert_eq!(
            database.metric_errors("a").await.unwrap(),
            [failing("apt is locked", 1000)]
        );

        connection.execute_unprepared(unblock).await.unwrap();
        errors.write("a").await.unwrap();
        assert_eq!(
            database.metric_errors("a").await.unwrap(),
            [failing("disk full", 3000)]
        );
    }

    #[tokio::test]
    async fn a_forgotten_host_starts_from_what_is_kept_of_it() {
        let database = with_host("a").await;
        let errors = MetricErrors::new(database.clone());
        errors
            .keep("a", &updates(1000, error("apt is locked")))
            .await
            .unwrap();
        database.delete_host("a").await.unwrap();
        errors.forget("a");

        // Nothing's taken of it, and there's nothing to write.
        assert!(!errors.said("a", &updates(2000, value())));
        errors.write("a").await.unwrap();
        // Read again, nothing was going wrong on it, as nothing kept says so.
        errors.load("a").await.unwrap();
        assert!(!errors.said("a", &updates(3000, value())));
    }
}

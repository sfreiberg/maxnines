//! Watches files and folders from the outside: whether they exist, how big they
//! are and how long since they changed. Contents are never read, so the server
//! can't use this to see inside a host's files.

use std::fs::{self, Metadata};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};
use maxnines_collectors::descriptions::FILE;
use maxnines_collectors::entries::{Entries, values};
use maxnines_protocol::descriptions::Description;
use maxnines_protocol::entries::Entry;

use crate::background::{Background, Busy, FAILED_UNEXPECTEDLY};
use crate::collector::Collector;

/// Network drives can hang, which shows as this much delay and then a failure.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How many entries of a folder are looked at, so that a huge one can't tie up
/// a thread. Past this, the count and size are lower limits.
const MAX_ENTRIES: usize = 100_000;

pub struct FileCollector {
    background: Background<Look>,
}

struct WatchedPath {
    path: String,
    busy: Arc<AtomicBool>,
}

/// What one look at a path found. What a look couldn't tell is none.
#[derive(Debug, Default, Clone, PartialEq)]
struct Look {
    path: String,
    exists: Option<bool>,
    is_folder: Option<bool>,
    /// How long since it changed.
    age_secs: Option<f64>,
    size_bytes: Option<u64>,
    /// What's directly inside a folder.
    entries: Option<u64>,
    /// Why it couldn't be looked at, which says nothing of whether it exists.
    error: Option<String>,
}

impl Look {
    /// A path that couldn't be looked at, and why.
    fn failed(path: &str, error: impl Into<String>) -> Self {
        Self {
            path: path.to_string(),
            error: Some(error.into()),
            ..Self::default()
        }
    }
}

/// There's no async way to ask about a file, so each path gets a thread of its own
/// for the call. A time limit can stop waiting but can't stop the call, so a path
/// that's still stuck from before isn't asked again, and a dead mount holds one
/// thread per path on it rather than starving the paths that work.
async fn check_path(watched: Arc<WatchedPath>) -> Look {
    let Some(busy) = Busy::try_start(&watched.busy) else {
        return timed_out(&watched);
    };
    let path = watched.path.clone();
    let (answer, inspected) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _busy = busy;
        answer
            .send(inspect(&path, maxnines_protocol::time::now()))
            .ok();
    });
    inspected.await.unwrap_or_else(|_| timed_out(&watched))
}

impl FileCollector {
    pub fn new(paths: Vec<String>, interval: Duration) -> Result<Self> {
        let mut background = Background::new();
        for path in paths {
            let watched = Arc::new(WatchedPath {
                path,
                busy: Arc::default(),
            });
            let late = timed_out(&watched);
            let broke = panicked(&watched.path);
            let said = broke.clone();
            background.repeat_one(
                interval,
                Some(TIMEOUT),
                move || check_path(watched.clone()),
                move |found| found.unwrap_or_else(|missed| missed.pick(&late, &broke)),
                said,
            )?;
        }
        Ok(Self { background })
    }
}

impl Collector for FileCollector {
    fn name(&self) -> &'static str {
        "files"
    }

    fn descriptions(&self) -> &'static [Description] {
        &FILE
    }

    fn reads_on_its_own(&self) -> bool {
        true
    }

    fn read(&mut self, _time: DateTime<Utc>) -> Result<Vec<Entry>> {
        Ok(self.background.read(look_entries))
    }
}

/// What one look at a path found, under its own path only, as each is looked at
/// apart from the others. Only a folder has entries, and a path that's missing
/// only says so.
fn look_entries(look: &Look, time: DateTime<Utc>) -> Vec<Entry> {
    let mut entries = Entries::at(time, &FILE);
    // A path that couldn't be looked at says why, which is the error of
    // everything about it, as it has nothing else.
    let why = look.error.as_deref().filter(|why| !why.trim().is_empty());
    let said = [
        ("file.exists", values::flag(look.exists)),
        ("file.size", values::count(look.size_bytes)),
        ("file.age", values::number(look.age_secs)),
        ("file.folder", values::flag(look.is_folder)),
        ("file.entries", values::count(look.entries)),
    ];
    for (metric, value) in said {
        entries.value_or(metric, &[&look.path], value, why);
    }
    entries.done()
}

/// A path that can't be reached in time says nothing about whether it exists,
/// so it has no `exists` value, and an alert on it holds its state.
fn timed_out(watched: &WatchedPath) -> Look {
    Look::failed(&watched.path, "timed out")
}

/// A look that panicked says no more about the path than one that ran out of
/// time does.
fn panicked(path: &str) -> Look {
    Look::failed(path, FAILED_UNEXPECTEDLY)
}

fn age_secs(metadata: &Metadata, now: DateTime<Utc>) -> Option<f64> {
    let modified = DateTime::<Utc>::from(metadata.modified().ok()?);
    // A file dated in the future hasn't aged at all.
    Some((now - modified).max(TimeDelta::zero()).as_seconds_f64())
}

/// What's directly inside a folder, not counting sub-folders' contents.
fn folder_totals(path: &Path) -> Option<(u64, u64)> {
    let mut entries = 0;
    let mut size = 0_u64;
    for entry in fs::read_dir(path).ok()?.take(MAX_ENTRIES).flatten() {
        entries += 1;
        if let Ok(metadata) = entry.metadata()
            && metadata.is_file()
        {
            size = size.saturating_add(metadata.len());
        }
    }
    Some((entries, size))
}

/// Missing is a clear answer. Anything else, such as a dead network mount or a
/// path through a file, says nothing about whether it exists, so it says why.
fn unreadable(path: &str, error: &io::Error) -> Look {
    match error.kind() {
        io::ErrorKind::NotFound => Look {
            path: path.to_string(),
            exists: Some(false),
            ..Look::default()
        },
        io::ErrorKind::PermissionDenied => Look::failed(path, "not allowed"),
        _ => Look::failed(path, error.to_string()),
    }
}

fn inspect(path: &str, now: DateTime<Utc>) -> Look {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return unreadable(path, &error),
    };
    let mut look = Look {
        path: path.to_string(),
        exists: Some(true),
        is_folder: Some(metadata.is_dir()),
        age_secs: age_secs(&metadata, now),
        ..Look::default()
    };
    if metadata.is_dir() {
        if let Some((entries, size)) = folder_totals(Path::new(path)) {
            look.entries = Some(entries);
            look.size_bytes = Some(size);
        }
    } else {
        look.size_bytes = Some(metadata.len());
    }
    look
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use maxnines_collectors::entries::testing::{
        every_entry_is_for_its_metrics, every_metric_has_an_entry, said, time,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::background::testing::{
        each_is_for_a_series, error_of, read_after_breaking, read_once,
    };

    const FILE_METRICS: [&str; 5] = maxnines_protocol::descriptions::names_of(&FILE);

    /// So none is described and never read, or read under a name nothing describes.
    #[test]
    fn every_value_of_a_path_is_a_metric_it_describes() {
        let look = Look {
            path: "/srv".to_string(),
            ..Look::default()
        };
        let said: Vec<String> = look_entries(&look, time())
            .into_iter()
            .map(|entry| entry.metric)
            .collect();
        assert_eq!(said, FILE_METRICS);
    }

    fn path_of(path: &Path) -> String {
        path.to_str().unwrap().to_string()
    }

    /// Watching nothing, so nothing is looked at.
    fn watching_nothing() -> FileCollector {
        FileCollector::new(Vec::new(), Duration::from_secs(3600)).unwrap()
    }

    /// What each of these looks says.
    fn entries_of(looks: &[Look]) -> Vec<Entry> {
        looks
            .iter()
            .flat_map(|look| look_entries(look, time()))
            .collect()
    }

    #[test]
    fn file_entries_have_a_series_for_each_path() {
        let collector = watching_nothing();
        let looks = [
            Look {
                path: "/srv/backup.tar".into(),
                exists: Some(true),
                is_folder: Some(false),
                age_secs: Some(90.5),
                size_bytes: Some(5),
                ..Look::default()
            },
            Look {
                path: "/srv/backups".into(),
                exists: Some(true),
                is_folder: Some(true),
                age_secs: Some(0.0),
                entries: Some(3),
                size_bytes: Some(12),
                ..Look::default()
            },
            Look {
                path: "/srv/nope".into(),
                exists: Some(false),
                ..Look::default()
            },
            Look::failed("/mnt/nfs", "timed out"),
        ];
        let entries = entries_of(&looks);
        let timed_out = json!({ "error": "timed out" });
        assert_eq!(
            said(&entries),
            [
                ("file.exists[/srv/backup.tar]".to_string(), json!(true)),
                ("file.size[/srv/backup.tar]".to_string(), json!(5)),
                ("file.age[/srv/backup.tar]".to_string(), json!(90.5)),
                ("file.folder[/srv/backup.tar]".to_string(), json!(false)),
                ("file.entries[/srv/backup.tar]".to_string(), Value::Null),
                ("file.exists[/srv/backups]".to_string(), json!(true)),
                ("file.size[/srv/backups]".to_string(), json!(12)),
                ("file.age[/srv/backups]".to_string(), json!(0.0)),
                ("file.folder[/srv/backups]".to_string(), json!(true)),
                ("file.entries[/srv/backups]".to_string(), json!(3)),
                // A missing path has nothing else to say.
                ("file.exists[/srv/nope]".to_string(), json!(false)),
                ("file.size[/srv/nope]".to_string(), Value::Null),
                ("file.age[/srv/nope]".to_string(), Value::Null),
                ("file.folder[/srv/nope]".to_string(), Value::Null),
                ("file.entries[/srv/nope]".to_string(), Value::Null),
                // One that couldn't be looked at says why, and not that it's missing.
                ("file.exists[/mnt/nfs]".to_string(), timed_out.clone()),
                ("file.size[/mnt/nfs]".to_string(), timed_out.clone()),
                ("file.age[/mnt/nfs]".to_string(), timed_out.clone()),
                ("file.folder[/mnt/nfs]".to_string(), timed_out.clone()),
                ("file.entries[/mnt/nfs]".to_string(), timed_out),
            ]
        );
        every_metric_has_an_entry(&collector, &entries);

        each_is_for_a_series(&entries);
    }

    #[test]
    fn each_look_at_a_path_is_its_own_and_handed_over_once() {
        let missing = Look {
            path: "/srv/nope".into(),
            exists: Some(false),
            ..Look::default()
        };
        let mut collector = FileCollector {
            background: Background::holding([missing, Look::failed("/mnt/nfs", "timed out")]),
        };
        let read = read_once(&mut collector);
        assert_eq!(read.len(), 2 * FILE_METRICS.len());
        each_is_for_a_series(&read);
        every_entry_is_for_its_metrics(&collector, &read);
    }

    /// Nothing was published for it, so the path's look is still the one before,
    /// which is handed over too if it hadn't been.
    #[test]
    fn a_look_that_panics_as_it_is_published_is_an_error_on_the_paths_metrics() {
        let known = Look {
            path: "/srv/nope".into(),
            exists: Some(false),
            ..Look::default()
        };
        let mut collector = FileCollector {
            background: Background::unpublished_after(known.clone(), panicked("/srv/nope")),
        };
        assert_eq!(collector.background.newest(), [Some(known.clone())]);
        let broke = read_after_breaking(&mut collector, |_, time| look_entries(&known, time));
        every_entry_is_for_its_metrics(&collector, &broke);
        assert_eq!(broke.len(), FILE_METRICS.len());
        for metric in FILE_METRICS {
            assert_eq!(
                error_of(&broke, metric, &["/srv/nope"]),
                Some(FAILED_UNEXPECTEDLY),
                "{metric}"
            );
        }
    }

    #[test]
    fn what_looking_at_a_path_says_becomes_entries() {
        let collector = watching_nothing();
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("backup.tar");
        fs::write(&file, "12345").unwrap();
        let (file, missing) = (path_of(&file), path_of(&folder.path().join("nope")));
        // An hour on, so the file's age is known whatever its clock says.
        let later = maxnines_protocol::time::now() + TimeDelta::hours(1);
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);
        let looks = [
            inspect(&file, later),
            inspect(&missing, later),
            unreadable("/srv/secret", &refused),
        ];
        let entries = entries_of(&looks);
        every_metric_has_an_entry(&collector, &entries);
        let said = said(&entries);
        assert_eq!(said.len(), 3 * 5);
        for (name, value) in [
            (format!("file.exists[{file}]"), json!(true)),
            (format!("file.size[{file}]"), json!(5)),
            (format!("file.folder[{file}]"), json!(false)),
            (format!("file.entries[{file}]"), Value::Null),
            (format!("file.exists[{missing}]"), json!(false)),
            (format!("file.age[{missing}]"), Value::Null),
            (
                "file.exists[/srv/secret]".to_string(),
                json!({ "error": "not allowed" }),
            ),
        ] {
            assert!(said.contains(&(name.clone(), value)), "{name}: {said:?}");
        }
        let age = said
            .iter()
            .find(|(name, _)| name == &format!("file.age[{file}]"))
            .and_then(|(_, age)| age.as_f64());
        assert!(age >= Some(3590.0), "{said:?}");
    }

    #[test]
    fn watching_no_paths_says_nothing() {
        let mut collector = watching_nothing();
        assert_eq!(collector.read(time()).unwrap(), []);
    }

    #[test]
    fn a_file_reports_its_size_and_age() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("backup.tar");
        fs::write(&file, "12345").unwrap();

        let later = maxnines_protocol::time::now() + TimeDelta::hours(1);
        let look = inspect(&path_of(&file), later);

        assert_eq!(look.exists, Some(true));
        assert_eq!(look.is_folder, Some(false));
        assert_eq!(look.size_bytes, Some(5));
        let age = look.age_secs.unwrap();
        assert!((3590.0..3700.0).contains(&age), "{age}");
    }

    #[test]
    fn a_missing_path_is_a_clear_answer() {
        let folder = tempfile::tempdir().unwrap();
        let look = inspect(
            &path_of(&folder.path().join("nope")),
            maxnines_protocol::time::now(),
        );

        assert_eq!(look.exists, Some(false));
        assert_eq!(look.error, None);
    }

    #[test]
    fn a_folder_reports_what_is_directly_inside_it() {
        let folder = tempfile::tempdir().unwrap();
        fs::write(folder.path().join("a"), "123").unwrap();
        fs::write(folder.path().join("b"), "45").unwrap();
        fs::create_dir(folder.path().join("sub")).unwrap();
        fs::write(folder.path().join("sub/deep"), "ignored").unwrap();

        let look = inspect(&path_of(folder.path()), maxnines_protocol::time::now());

        assert_eq!(look.is_folder, Some(true));
        assert_eq!(look.entries, Some(3));
        assert_eq!(look.size_bytes, Some(5));
    }

    #[test]
    fn contents_are_never_reported() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("secret.txt");
        fs::write(&file, "the-password").unwrap();

        let look = inspect(&path_of(&file), maxnines_protocol::time::now());
        assert!(!format!("{look:?}").contains("the-password"));
    }

    #[test]
    fn a_file_dated_in_the_future_has_no_age() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("x");
        fs::write(&file, "").unwrap();

        let past = maxnines_protocol::time::now() - TimeDelta::hours(1);
        assert_eq!(inspect(&path_of(&file), past).age_secs, Some(0.0));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_cannot_be_read_is_not_called_missing() {
        // A file used as a folder is an error other than "not found".
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("file");
        fs::write(&file, "").unwrap();

        let look = inspect(
            &path_of(&file.join("inside")),
            maxnines_protocol::time::now(),
        );
        assert_eq!(look.exists, None, "{look:?}");
        // Says what's wrong, which isn't a matter of permissions.
        assert_eq!(
            look.error.unwrap(),
            io::Error::from_raw_os_error(libc::ENOTDIR).to_string()
        );
    }

    #[test]
    fn only_a_refusal_is_called_not_allowed() {
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);
        let path = "/srv/backups";
        assert_eq!(
            unreadable(path, &refused).error.as_deref(),
            Some("not allowed")
        );
        let stale = io::Error::other("Stale NFS file handle");
        assert_eq!(
            unreadable(path, &stale).error.as_deref(),
            Some("Stale NFS file handle")
        );
        assert_eq!(unreadable(path, &stale).exists, None);
    }

    #[test]
    fn a_path_that_times_out_says_nothing_about_existing() {
        let watched = WatchedPath {
            path: "/mnt/nfs".to_string(),
            busy: Arc::default(),
        };
        assert_eq!(timed_out(&watched).exists, None);
    }

    #[tokio::test]
    async fn a_path_still_stuck_from_before_is_not_tried_again() {
        let folder = tempfile::tempdir().unwrap();
        let watched = Arc::new(WatchedPath {
            path: path_of(folder.path()),
            busy: Arc::new(AtomicBool::new(true)),
        });

        let stuck = check_path(watched.clone()).await;
        assert_eq!(stuck.error.as_deref(), Some("timed out"));

        watched
            .busy
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(check_path(watched).await.exists, Some(true));
    }

    #[test]
    fn the_collector_reports_each_path() {
        let folder = tempfile::tempdir().unwrap();
        let collector = FileCollector::new(
            vec![path_of(folder.path()), path_of(&folder.path().join("nope"))],
            Duration::from_millis(20),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let looks = collector.background.newest();
            if let [Some(there), Some(missing)] = looks.as_slice() {
                assert_eq!(there.exists, Some(true));
                assert_eq!(missing.exists, Some(false));
                break;
            }
            assert!(Instant::now() < deadline, "{looks:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

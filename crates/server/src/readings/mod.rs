//! What a host's newest readings say about it beyond its numbers: its drives, its
//! RAID arrays and ZFS pools, its updates, its clock's sync and its services, from
//! what it last said of each. The host's pages
//! and the API both read them from here, so they can't come to say different things.
//! Agents send these, so nothing is trusted to be the right shape: anything unusable
//! is left out or blank.
//!
//! Each is read by its metrics' names from what the host said as entries, through
//! a [`Reader`], and from its collector's output for a host that has said none.

mod arrays;
mod drives;
mod said;
mod services;
mod time_sync;
mod updates;

use serde_json::Value;

pub use arrays::{Array, Arrays};
pub use drives::{Drive, Drives};
pub use said::{Reader, Said};
pub use services::{FailedServices, WatchedService};
pub use time_sync::TimeSync;
pub use updates::Updates;

/// A field that says something, which an empty one doesn't.
fn text(item: &Value, name: &str) -> Option<String> {
    item[name]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_problem_reading_says_what_it_knows() {
        let idle = TimeSync::of(&json!({
            "known": 0, "problem": "The Windows Time service isn't running now"
        }))
        .unwrap();
        assert_eq!((idle.synced, idle.sources), (None, None));
        assert!(idle.problem.is_some());
        let updates = Updates::of(&json!({
            "manager": "pacman", "asked": 0, "problem": "checkupdates isn't installed", "note": "",
        }))
        .unwrap();
        assert_eq!((updates.pending, updates.reboot_required), (None, None));
        assert_eq!(updates.manager.as_deref(), Some("pacman"));
        assert_eq!(updates.note, None);
    }
}

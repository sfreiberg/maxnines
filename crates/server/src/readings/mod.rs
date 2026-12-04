//! What a host's newest readings say about it beyond its numbers: its drives, its
//! RAID arrays and ZFS pools, its updates, its clock's sync and its services, from
//! what it last said of each. The host's pages
//! and the API both read them from here, so they can't come to say different things.
//! Agents send these, so nothing is trusted to be what it should be: anything
//! unusable is left out or blank.
//!
//! Each is read by its metrics' names from what the host last said, through a
//! [`Reader`].

mod arrays;
mod drives;
mod said;
mod services;
mod time_sync;
mod updates;

pub use arrays::{Array, Arrays};
pub use drives::{Drive, Drives};
pub use said::{Reader, Said};
pub use services::{FailedServices, WatchedService};
pub use time_sync::TimeSync;
pub use updates::Updates;

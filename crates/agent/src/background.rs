//! The runtime the agent's collectors read on: one thread running a small tokio
//! runtime, apart from the agent's main loop, which also answers the server and
//! can't wait on a dead host or a stuck network drive. Each collector is read by a
//! task of its own there, on its own schedule, so a slow one never holds up the
//! rest. Work that can only block goes to the runtime's blocking pool, whose
//! threads are limited, so blocking calls stuck on a dead network mount can't keep
//! adding threads. The files collector is the exception: each path gets a thread
//! of its own for each look, and never a second while one is stuck, so a dead
//! mount can't take the pool from everything else.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::runtime::{Builder, Handle, Runtime};

/// How many blocking calls can be stuck at once. Anything beyond this waits.
const MAX_BLOCKING_THREADS: usize = 8;

/// How long an idle blocking thread hangs around. Work is seconds apart, so keeping
/// them longer only holds memory.
const BLOCKING_THREAD_KEEP_ALIVE: Duration = Duration::from_secs(1);

/// The runtime every collector shares, once one has started.
static RUNTIME: Mutex<Option<Handle>> = Mutex::new(None);

/// Keeps work on the same schedule from all starting at once, whether that's in one
/// agent or across a fleet.
pub use maxnines_checks::jitter;

fn build_runtime() -> std::io::Result<Runtime> {
    Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .thread_keep_alive(BLOCKING_THREAD_KEEP_ALIVE)
        .build()
}

/// The shared runtime, started on its own thread the first time it's needed. It
/// runs for as long as the agent does.
pub fn runtime() -> Result<Handle> {
    let mut shared = RUNTIME.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(handle) = &*shared {
        return Ok(handle.clone());
    }
    let runtime = build_runtime().context("starting the collectors' runtime")?;
    let handle = runtime.handle().clone();
    thread::Builder::new()
        .name("background".to_string())
        .spawn(move || runtime.block_on(std::future::pending::<()>()))
        .context("starting the collectors' thread")?;
    *shared = Some(handle.clone());
    Ok(handle)
}

/// Marks something as busy until dropped. Blocking work can't be cancelled the
/// way a task can, so this is held by the blocking call itself, and stops a stuck
/// item from being started again on every round.
pub struct Busy(Arc<AtomicBool>);

impl Busy {
    /// `None` means it's still busy from before.
    pub fn try_start(flag: &Arc<AtomicBool>) -> Option<Self> {
        (!flag.swap(true, Ordering::Relaxed)).then(|| Self(flag.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn busy_items_cannot_start_twice_and_free_up_when_dropped() {
        let flag = Arc::new(AtomicBool::new(false));
        let first = Busy::try_start(&flag);
        assert!(first.is_some());
        assert!(Busy::try_start(&flag).is_none());

        drop(first);
        assert!(Busy::try_start(&flag).is_some());
    }

    #[test]
    fn the_blocking_pool_cannot_grow_past_its_limit() {
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let runtime = build_runtime().unwrap();

        runtime.block_on(async {
            let mut tasks = Vec::new();
            for _ in 0..(MAX_BLOCKING_THREADS * 3) {
                let (running, most) = (running.clone(), most.clone());
                tasks.push(tokio::task::spawn_blocking(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(20));
                    running.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        assert!(most.load(Ordering::SeqCst) <= MAX_BLOCKING_THREADS);
    }
}

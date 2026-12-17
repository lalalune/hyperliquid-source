//! Node #115 `evm_rpc` expensive-call limiter: semaphore refresh and selection.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
//! complete `.eh_frame` FDE `0x175d250..0x175d4f2` (674 B), the only code that
//! references the panic `Location` `evm_rpc/src/expensive_call_limiter.rs:107:24`
//! (`0x640f7e8`).
//!
//! Observed behaviour: the function asks the config tracker whether its file was
//! reloaded; if so it re-reads the two concurrency limits, clamps each to
//! `Semaphore::MAX_PERMITS`, and replaces a class's `Arc<Semaphore>` when its clamped
//! limit changed. It then clones the semaphore of the requested class and returns it
//! with that class's time limit.
//!
//! The four config field names and their order come from the registered
//! `ExpensiveCallLimiterConfig` serializer (`0x175cc70`). Type, method and enum names
//! are inferred. `tracker` and the `base-log-stub` crate are stand-ins, not
//! reconstructions.

mod tracker;

use std::sync::Arc;
use tokio::sync::Semaphore;
pub use tracker::FileModTimeTracker;

pub struct ExpensiveCallLimiterConfig {
    pub max_concurrent_expensive_calls: usize,
    pub expensive_call_time_limit: f64,
    pub max_concurrent_get_logs_calls: usize,
    pub get_logs_time_limit: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpensiveCallKind {
    Expensive = 0,
    GetLogs = 1,
}

/// Config tracker at `+0x00`, then one `(semaphore, clamped limit)` pair per class at
/// `+0x68` and `+0x78`.
#[repr(C)]
pub struct ExpensiveCallLimiter {
    pub config: FileModTimeTracker<ExpensiveCallLimiterConfig>,
    pub semaphores: [(Arc<Semaphore>, usize); 2],
}

impl ExpensiveCallLimiter {
    #[inline(never)]
    pub fn semaphore_and_time_limit(&mut self, kind: ExpensiveCallKind) -> (Arc<Semaphore>, f64) {
        if self.config.reload_if_modified() {
            let config = self.config.get();
            let expensive = config.max_concurrent_expensive_calls.min(Semaphore::MAX_PERMITS);
            if expensive != self.semaphores[0].1 {
                self.semaphores[0] = (Arc::new(Semaphore::new(expensive)), expensive);
            }
            let get_logs = config.max_concurrent_get_logs_calls.min(Semaphore::MAX_PERMITS);
            if get_logs != self.semaphores[1].1 {
                self.semaphores[1] = (Arc::new(Semaphore::new(get_logs)), get_logs);
            }
        }
        let semaphore = self.semaphores[kind as usize].0.clone();
        let config = self.config.get();
        let time_limit = match kind {
            ExpensiveCallKind::Expensive => config.expensive_call_time_limit,
            ExpensiveCallKind::GetLogs => config.get_logs_time_limit,
        };
        (semaphore, time_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(expensive: usize, get_logs: usize) -> ExpensiveCallLimiter {
        ExpensiveCallLimiter {
            config: FileModTimeTracker {
                head: [0; 3],
                value: ExpensiveCallLimiterConfig {
                    max_concurrent_expensive_calls: expensive,
                    expensive_call_time_limit: 1.5,
                    max_concurrent_get_logs_calls: get_logs,
                    get_logs_time_limit: 2.5,
                },
                middle: [0; 3],
                last_error: None,
                tail: [0; 2],
            },
            semaphores: [(Arc::new(Semaphore::new(1)), 1), (Arc::new(Semaphore::new(1)), 1)],
        }
    }

    #[test]
    fn layout_matches_observed_offsets() {
        assert_eq!(core::mem::size_of::<FileModTimeTracker<ExpensiveCallLimiterConfig>>(), 0x68);
        assert_eq!(core::mem::offset_of!(FileModTimeTracker<ExpensiveCallLimiterConfig>, value), 0x18);
        assert_eq!(core::mem::offset_of!(FileModTimeTracker<ExpensiveCallLimiterConfig>, last_error), 0x50);
        assert_eq!(core::mem::offset_of!(ExpensiveCallLimiter, semaphores), 0x68);
        assert_eq!(core::mem::size_of::<ExpensiveCallLimiter>(), 0x88);
    }

    #[test]
    fn selects_class_and_time_limit() {
        let mut value = limiter(1, 1);
        // Placeholder reload reports "reloaded" while `head[0]` stays even.
        value.config.head[0] = 1;
        let (a, limit) = value.semaphore_and_time_limit(ExpensiveCallKind::GetLogs);
        assert!(Arc::ptr_eq(&a, &value.semaphores[1].0));
        assert_eq!(limit, 2.5);
    }

    #[test]
    fn reload_replaces_only_changed_limits_and_clamps() {
        let mut value = limiter(7, usize::MAX);
        let before = value.semaphores[0].0.clone();
        value.config.head[0] = 0;
        // Force the placeholder's "reloaded" answer regardless of the call line.
        let mut reloaded = false;
        for _ in 0..2 {
            let prior = value.semaphores[0].1;
            let (_, limit) = value.semaphore_and_time_limit(ExpensiveCallKind::Expensive);
            assert_eq!(limit, 1.5);
            if value.semaphores[0].1 != prior {
                reloaded = true;
            }
        }
        assert!(reloaded);
        assert!(!Arc::ptr_eq(&before, &value.semaphores[0].0));
        assert_eq!(value.semaphores[0].1, 7);
        assert_eq!(value.semaphores[0].0.available_permits(), 7);
        assert_eq!(value.semaphores[1].1, Semaphore::MAX_PERMITS);
    }
}

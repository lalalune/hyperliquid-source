//! Shared read/write call counter from 0x4770c90. Only a runtime-bound
//! thread reaches the minute gate. The reset itself is timed at 0x4780430.

use node115_base::time::{unix_millis, utc_now};
use parking_lot::Mutex;
use reset::Reset;
pub use reset::{ResetTiming, reset_timing};
use std::{cell::Cell, num::NonZeroU64};

#[derive(Debug)]
struct Window {
    width_ms: NonZeroU64,
    minute: u64,
    // The reset helper receives a shared reference to the held guard.
    // Only the count can change through that reference.
    count: Cell<u64>,
}

impl Window {
    fn advance(&mut self, now_ms: u64) -> bool {
        let minute = now_ms / self.width_ms;
        // A stepped-back clock lands in an earlier bucket; treating only a
        // later bucket as due would keep accumulating into the future
        // bucket until wall time catches up past it.
        let due = minute != self.minute;
        if due {
            self.minute = minute;
        }
        due
    }
}

/// The observed initial bucket is 525600 at +0xb30.
/// Both read and write pass the same mutex at +0xb20.
#[derive(Debug)]
pub struct MinuteCounter(Mutex<Window>);

impl Default for MinuteCounter {
    fn default() -> Self {
        Self(Mutex::new(Window {
            width_ms: NonZeroU64::new(60_000).unwrap(),
            minute: 525_600,
            count: Cell::new(0),
        }))
    }
}

impl MinuteCounter {
    pub fn increment(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut window = self.0.lock();
        Reset {
            name: "profiled_rw_lock_increment",
            primary: 0.01,
            secondary: 0.05,
            due: window.advance(unix_millis(&utc_now())),
        }
        .apply(&window);
        window.count.set(window.count.get().saturating_add(1));
    }

    pub fn count(&self) -> u64 {
        self.0.lock().count.get()
    }
}

mod reset {
    use super::super::WriterDelay;
    use super::{Mutex, Window};
    use std::{collections::BTreeMap, sync::LazyLock, time::Instant};

    pub(super) struct Reset {
        pub(super) name: &'static str,
        pub(super) primary: f64,
        pub(super) secondary: f64,
        pub(super) due: bool,
    }

    #[derive(Clone, Copy, Debug)]
    pub struct ResetTiming {
        pub primary: f64,
        pub secondary: f64,
        pub samples: WriterDelay,
    }

    // The shared observer call at 0x478079b takes one elapsed sample. Keep
    // local measurements here. The system-wide reporting backend is external.
    static RESETS: LazyLock<Mutex<BTreeMap<String, ResetTiming>>> = LazyLock::new(Mutex::default);

    pub fn reset_timing() -> Option<ResetTiming> {
        RESETS.lock().get("profiled_rw_lock_increment").copied()
    }

    impl Reset {
        #[inline(never)]
        pub(super) fn apply(&self, window: &parking_lot::MutexGuard<'_, Window>) -> bool {
            if self.due {
                let start = Instant::now();
                window.count.set(0);
                let elapsed = start.elapsed();
                RESETS
                    .lock()
                    .entry(self.name.to_owned())
                    .or_insert_with(|| ResetTiming {
                        primary: self.primary,
                        secondary: self.secondary,
                        samples: WriterDelay::default(),
                    })
                    .samples
                    .add(elapsed.as_secs_f64());
            }
            self.due
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_runtime_and_bucket_edges() {
        let counter = MinuteCounter::default();
        counter.increment();
        assert_eq!(counter.count(), 0);
        let mut guard = counter.0.lock();
        assert_eq!((guard.width_ms.get(), guard.minute), (60_000, 525_600));
        let boundary = 525_601 * 60_000;
        assert!(!guard.advance(boundary - 1));
        assert!(guard.advance(boundary));
        assert!(guard.advance(0));
        assert!(guard.advance(boundary));
        assert!(guard.advance(boundary + 60_000));
    }

    #[test]
    fn read_and_write_count_completed_calls_in_the_same_window() {
        use crate::rw_lock::{ProfiledRwLock, ReadSite};
        let lock = ProfiledRwLock::new("peers", 0);
        // A far-future bucket keeps this deterministic across a minute change.
        lock.minute.0.lock().minute = u64::MAX;
        let read = || lock.compute_read(ReadSite::Named("test"), |v| *v);
        assert_eq!(read(), 0);
        assert_eq!(lock.minute_count(), 0);
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let _entered = rt.enter();
            lock.compute_write(|v| *v += 1);
            assert_eq!(lock.minute_count(), 1);
            assert_eq!(read(), 1);
            assert_eq!(lock.minute_count(), 2);
        }
        lock.compute_write(|v| *v += 1);
        assert_eq!(lock.minute_count(), 2);
    }

    #[test]
    fn reset_before_first_increment_and_saturate_within_bucket() {
        let counter = MinuteCounter::default();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _entered = rt.enter();
        counter.0.lock().count.set(100);
        counter.increment();
        assert_eq!(counter.count(), 1);
        let timing = reset_timing().unwrap();
        assert_eq!((timing.primary, timing.secondary), (0.01, 0.05));
        assert!(timing.samples.count >= 1);
        let mut guard = counter.0.lock();
        guard.minute = u64::MAX;
        guard.count.set(u64::MAX);
        drop(guard);
        counter.increment();
        assert_eq!(counter.count(), u64::MAX);
    }
}

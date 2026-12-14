//! Slow runner reads at 0x5648400 and 0x4fc4770 in the Linux #115 node.
use super::{READ_NAME, VisorAbciState};
use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime};
use net_utils::rw_lock::{ProfiledRwLock, ReadSite};
use node115_base::{
    bucket_guard::{BucketGuard, BucketObserver, observer::ObserverStats},
    time::{unix_millis, utc_now},
};
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard},
};

/// The projection of the locked engine before the wall clock is sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisorStateInput {
    pub hardfork_version: u64,
    pub initial_height: u64,
    pub height: u64,
    pub scheduled_freeze_height: Option<u64>,
    pub consensus_time: NaiveDateTime,
}

impl VisorStateInput {
    /// Accept a materialized compact engine box. The size, tag and clock
    /// checks protect this byte adapter. The native reader has typed inputs.
    pub fn from_compact_image(image: &[u8]) -> Option<Self> {
        if image.len() != 0x42c8 {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(image[at..at + 8].try_into().unwrap());
        let dword = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
        let packed = dword(0x60);
        let date = NaiveDate::from_yo_opt((packed as i32) >> 13, (packed >> 4) & 511)?;
        // Chrono stores the weekday preceding January 1, with Monday
        // encoded as 7, and sets bit 3 for a common year.
        let first = date.with_ordinal(1)?.weekday().num_days_from_monday();
        let flags = ((first + 5) % 7 + 1) | (u32::from(!date.leap_year()) << 3);
        if packed & 15 != flags {
            return None;
        }
        let time = NaiveTime::from_num_seconds_from_midnight_opt(dword(0x64), dword(0x68))?;
        Some(Self {
            // 0x4fc48ed swaps the two halves of the load at +0x10.
            hardfork_version: word(0x18),
            initial_height: word(0x10),
            height: word(0x28),
            scheduled_freeze_height: match word(0x10e8) {
                0 => None,
                1 => Some(word(0x10f0)),
                _ => return None,
            },
            consensus_time: date.and_time(time),
        })
    }
}

const RESET: &str = "slow_abci_engine_read_increment";

struct ReadCount {
    window: BucketGuard,
    count: u64,
}

impl ReadCount {
    fn increment(&mut self, now: NaiveDateTime) {
        self.window
            .decide(unix_millis(&now), RESET, 0.01, 0.05)
            .run(|| self.count = 0, reset_observers);
        self.count = self.count.saturating_add(1);
    }
}

/// Separate from the profiled lock's own read/write metric at +0xb20.
/// This counter at +0xb50 is shared by the slow runner's completed reads.
pub struct SlowAbciReader<T> {
    pub engine: ProfiledRwLock<T>,
    reads: Mutex<ReadCount>,
}

impl<T> SlowAbciReader<T> {
    pub fn new(engine: ProfiledRwLock<T>) -> Self {
        Self {
            engine,
            reads: Mutex::new(ReadCount {
                window: BucketGuard {
                    bucket_millis: 60_000,
                    last_bucket: 525_600,
                },
                count: 0,
            }),
        }
    }

    /// Last minute and completed reads in that minute. A clock rollback
    /// leaves the previously reached bucket in place.
    pub fn read_count(&self) -> (u64, u64) {
        let reads = self.reads.lock().unwrap();
        (reads.window.last_bucket, reads.count)
    }

    /// The second UTC sample at 0x564846b occurs with the count locked,
    /// after releasing the engine guard. Pool entry is caller-owned.
    pub fn read<R, C: FnMut() -> NaiveDateTime>(
        &self,
        name: &'static str,
        mut clock: C,
        compute: impl FnOnce(&T, &mut C) -> R,
    ) -> R {
        let result = self
            .engine
            .compute_read(ReadSite::Named(name), |engine| compute(engine, &mut clock));
        self.reads.lock().unwrap().increment(clock());
        result
    }

    pub fn get_visor_state(
        &self,
        project: impl FnOnce(&T) -> VisorStateInput,
        clock: impl FnMut() -> NaiveDateTime,
    ) -> VisorAbciState {
        self.read(READ_NAME, clock, |engine, now| {
            let input = project(engine);
            VisorAbciState {
                hardfork_version: input.hardfork_version,
                initial_height: input.initial_height,
                height: input.height,
                scheduled_freeze_height: input.scheduled_freeze_height,
                consensus_time: input.consensus_time,
                wall_clock_time: now(),
            }
        })
    }
}

// The timed reset uses the shared bucket registry even when other readers
// have their own counters. Keep local samples up to the reporting boundary.
fn reset_observers() -> MutexGuard<'static, BTreeMap<String, ResetTiming>> {
    static RESETS: Mutex<BTreeMap<String, ResetTiming>> = Mutex::new(BTreeMap::new());
    RESETS.lock().unwrap()
}

struct ResetTiming(ObserverStats);

impl BucketObserver for ResetTiming {
    fn create(threshold: f64, name: &str) -> Self {
        debug_assert_eq!(threshold, 0.01);
        debug_assert_eq!(name, "bucket_guard/slow_abci_engine_read_increment");
        Self(ObserverStats::new(utc_now(), utc_now().date(), false))
    }

    fn configure(self, secondary: f64, limit: u64) -> Self {
        debug_assert_eq!((secondary, limit), (0.05, 10));
        self
    }

    fn record(&mut self, count: u64, seconds: f64) {
        self.0.record(count, seconds, utc_now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_count_only_resets_after_the_bucket_advances() {
        let runner = SlowAbciReader::new(ProfiledRwLock::new("slow", ()));
        let mut reads = runner.reads.lock().unwrap();
        reads.count = u64::MAX;
        reads.increment("1971-01-01T00:00:59.999999999".parse().unwrap());
        assert_eq!(reads.count, u64::MAX);
        reads.increment("1971-01-01T00:01:00".parse().unwrap());
        assert_eq!(reads.count, 1);
        assert!(reset_observers()[RESET].0.day_totals().calls > 0);
    }
}

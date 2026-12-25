//! Cadence-gated writer-delay drain coupled to a `DailyLiner` stream,
//! mirroring `#115 0x47718a0..0x4771db9` (`1,305 B`).
//!
//! Execution order pinned against `#115 0x47718a0`:
//! 1. Sample UTC (`0x47718c3`) and advance `Cadence::tick` (`0x47718cf`) even
//!    when the accumulated delay map is empty.
//! 2. Return immediately unless `due && !by_reader.is_empty()` (`0x47718e7`).
//! 3. Take the accumulated `Delays` map (`0x47718ed..0x4771910`) and sort/collapse
//!    into an `L1Map<String, WriterDelay>` (`0x4771990` -> `0x476be20`).
//! 4. Sample UTC a second time (`0x477199a`) for bucket rotation, JSON timestamp,
//!    `DailyLiner::last_time` publication, and the optional extra-flush gate.

use crate::ip_semaphore::Cadence;
use crate::rw_lock::{Delays, ReadSite, WriterDelay};
use node115_base::{
    daily_liner::DailyLiner,
    time::{NaiveDateTime, Sample},
};

/// Owned cadence-gated drain state pairing a `DailyLiner` with accumulated
/// per-reader writer overlap delays (`#115 0x47718a0`).
pub struct DelayDrain {
    liner: DailyLiner,
    by_reader: Delays,
    cadence: Cadence,
}

impl DelayDrain {
    /// Create a drain state with an empty delay map and the given reporting
    /// cadence period in seconds.
    #[must_use]
    pub fn new(liner: DailyLiner, period_seconds: f64) -> Self {
        Self {
            liner,
            by_reader: Delays::new(),
            cadence: Cadence::new(period_seconds),
        }
    }

    /// Assemble a drain state from an explicit `DailyLiner`, initial `Delays`
    /// map, and reporting cadence period in seconds.
    #[must_use]
    pub fn with_delays(liner: DailyLiner, by_reader: Delays, period_seconds: f64) -> Self {
        Self {
            liner,
            by_reader,
            cadence: Cadence::new(period_seconds),
        }
    }

    /// Advance only the cadence gate at `now` without touching `by_reader`.
    pub fn tick_cadence(&mut self, now: &NaiveDateTime) -> bool {
        self.cadence.tick(Sample(*now))
    }

    /// Borrow the underlying `DailyLiner`.
    #[must_use]
    pub fn liner(&self) -> &DailyLiner {
        &self.liner
    }

    /// Mutably borrow the underlying `DailyLiner`.
    pub fn liner_mut(&mut self) -> &mut DailyLiner {
        &mut self.liner
    }

    /// Borrow the pending per-reader overlap map.
    #[must_use]
    pub fn delays(&self) -> &Delays {
        &self.by_reader
    }

    /// Mutably borrow the pending per-reader overlap map.
    pub fn delays_mut(&mut self) -> &mut Delays {
        &mut self.by_reader
    }

    /// Insert or replace an accumulated delay payload for `site`.
    pub fn insert_delay(&mut self, site: ReadSite, delay: WriterDelay) -> Option<WriterDelay> {
        self.by_reader.insert(site, delay)
    }

    /// Advance the cadence gate at `now` and take pending delays iff the cadence
    /// fired and the map is non-empty (`#115 0x47718cf..0x4771910`).
    pub fn take_due(&mut self, now: &NaiveDateTime) -> Option<Delays> {
        let due = self.cadence.tick(Sample(*now));
        if due && !self.by_reader.is_empty() {
            Some(std::mem::take(&mut self.by_reader))
        } else {
            None
        }
    }

    /// Execute the complete `#115 0x47718a0` drain-and-write step using two
    /// sequential UTC reads from `now`: the first drives `Cadence::tick`, and
    /// when `due && !by_reader.is_empty()`, the second drives `DailyLiner`
    /// bucket rotation, JSON report emission (`0x47744e0`), `last_time`
    /// publication, and the extra-flush gate.
    ///
    /// Returns `true` iff a non-empty snapshot was drained.
    #[cfg(feature = "tcp-reports")]
    pub fn drain_and_write(&mut self, mut now: impl FnMut() -> NaiveDateTime) -> bool {
        let first_now = now();
        let Some(drained) = self.take_due(&first_now) else {
            return false;
        };
        let second_now = now();
        crate::write_delay_report(&mut self.liner, second_now, drained);
        true
    }
}

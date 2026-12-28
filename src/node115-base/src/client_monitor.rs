//! Timing and restart decisions for the single production client in #115.
//! Entry setup is at 0x1564b30, start at 0x1565460 and dispatch at 0x1565f40.
//! The caller supplies UTC samples and file age, and owns the child process.
use crate::production::{ClientRestart, client_age_restart, client_age_window_open};
use chrono::{NaiveDateTime, Timelike};
use std::time::Duration;

/// Delay after a complete pass over the entries (0x15670f6).
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
const MAX_DELAY_SECS: f64 = 1_000_000.0;

/// A restart request from the monitor. The initial start uses code 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Age(ClientRestart),
    DelayElapsed,
}

impl Restart {
    /// The second argument passed to the start routine.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Age(reason) => reason as u8,
            Self::DelayElapsed => 3,
        }
    }
}

/// Timing state for the enabled, scaled watch list built by the client adapter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClientMonitor {
    started: NaiveDateTime,
    delay_secs: f64,
    restarts: u64,
}

// Chrono represents a negative fractional duration with a signed remainder
// here. Keep the node's two conversions and division before the final sum.
fn elapsed(now: NaiveDateTime, start: NaiveDateTime) -> f64 {
    let dt = now.signed_duration_since(start);
    let seconds = dt.num_seconds() as f64 + f64::from(dt.subsec_nanos()) / 1_000_000_000.0;
    seconds.max(0.0)
}

impl ClientMonitor {
    /// Timing samples of a successful start. The start time, the date
    /// selecting the next UTC midnight, and the time subtracted from it
    /// are three distinct reads at 0x156552b, 0x1565566 and 0x15655af.
    pub fn start(mut now: impl FnMut() -> NaiveDateTime) -> Self {
        let started = now();
        let midnight = now()
            .date()
            .succ_opt()
            .expect("next UTC day")
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let left = elapsed(midnight, now());
        let delay_secs = if left < MAX_DELAY_SECS {
            left + 0.1
        } else {
            MAX_DELAY_SECS
        };
        Self {
            started,
            delay_secs,
            restarts: 0,
        }
    }

    /// Poll one entry. A delay expiry takes precedence over the minute-zero
    /// exclusion. A watch which passes that exclusion samples elapsed time again.
    pub fn poll<E>(
        &self,
        mut now: impl FnMut() -> NaiveDateTime,
        age: impl FnOnce(&str) -> Result<f64, E>,
    ) -> Option<Restart> {
        if elapsed(now(), self.started) > self.delay_secs {
            // The expiry path reads the clock again at 0x156649c before
            // requesting reason 3. It does not sample a watched file.
            let _ = now();
            return Some(Restart::DelayElapsed);
        }
        if !client_age_window_open(now().num_seconds_from_midnight()) {
            return None;
        }
        client_age_restart(elapsed(now(), self.started), self.restarts, age).map(Restart::Age)
    }

    /// Apply the timing samples of a successful restart. A date change
    /// resets the count before reasons 1 and 2 increment it (0x1565b48).
    pub fn restarted(&mut self, reason: Restart, now: impl FnMut() -> NaiveDateTime) {
        let mut next = Self::start(now);
        if next.started.date() == self.started.date() {
            next.restarts = self.restarts;
        }
        if matches!(reason, Restart::Age(_)) {
            next.restarts = next.restarts.saturating_add(1);
        }
        *self = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_saturates_and_resets_before_increment() {
        let t = chrono::NaiveDate::from_ymd_opt(2025, 12, 31)
            .unwrap()
            .and_hms_opt(23, 59, 59)
            .unwrap();
        let mut state = ClientMonitor::start(|| t);
        state.restarts = u64::MAX;
        state.restarted(Restart::Age(ClientRestart::AgeError), || t);
        assert_eq!(state.restarts, u64::MAX);
        state.restarted(Restart::Age(ClientRestart::Stale), || {
            t + chrono::TimeDelta::seconds(1)
        });
        assert_eq!(state.restarts, 1);
    }
}

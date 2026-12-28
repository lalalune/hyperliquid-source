//! Timing and restart decisions for the single production client in #115.
//! Entry setup is at 0x1564b30, start at 0x1565460 and dispatch at 0x1565f40.
//! The caller supplies UTC samples and file age, and owns the child process.
use crate::production::{
    ClientRestart, Watched, WatchedPath, client_age_restart, client_age_window_open,
};
use chrono::{NaiveDate, NaiveDateTime, Timelike};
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

/// Timing state for an enabled entry in the client monitor.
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

// At 0x1566d18 the +0xa9 flag skips both multiplication and validation.
// The scaled path preserves either sign of zero and positive subnormals.
fn watch_limit(base: f64, restarts: u64, unscaled: bool) -> f64 {
    if unscaled {
        return base;
    }
    let scaled = base * restarts.saturating_add(1).min(3) as f64;
    if scaled >= 0.0 && scaled.is_finite() {
        scaled
    } else {
        0.0
    }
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
        match self.watch_time(&mut now) {
            Err(reason) => Some(reason),
            Ok(None) => None,
            Ok(Some(_)) => client_age_restart(elapsed(now(), self.started), self.restarts, age)
                .map(Restart::Age),
        }
    }

    fn watch_time(
        &self,
        now: &mut impl FnMut() -> NaiveDateTime,
    ) -> Result<Option<NaiveDateTime>, Restart> {
        if elapsed(now(), self.started) > self.delay_secs {
            // The expiry path reads the clock again at 0x156649c.
            let _ = now();
            return Err(Restart::DelayElapsed);
        }
        let time = now();
        Ok(client_age_window_open(time.num_seconds_from_midnight()).then_some(time))
    }

    /// Run one scan of this entry, including the start callback and the
    /// timing samples of a successful restart. The production hook returns
    /// [`crate::production::client_watched`] and uses `unscaled = false`.
    /// Each watch gets a new elapsed sample. The first restart ends the scan.
    pub fn poll_watches<E>(
        &mut self,
        unscaled: bool,
        mut now: impl FnMut() -> NaiveDateTime,
        watches: impl FnOnce(NaiveDate, u8) -> Vec<Watched>,
        mut age: impl FnMut(&WatchedPath) -> Result<f64, E>,
        restart: impl FnOnce(Restart),
    ) {
        let sample = self.watch_time(&mut now);
        let start = |state: &mut Self, reason, clock| {
            restart(reason);
            state.restarted(reason, clock);
        };
        let time = match sample {
            Err(reason) => return start(self, reason, &mut now),
            Ok(None) => return,
            Ok(Some(time)) => time,
        };
        for watch in watches(time.date(), time.hour() as u8) {
            let since_start = elapsed(now(), self.started);
            let limit = watch_limit(watch.max_age_secs, self.restarts, unscaled);
            if limit > since_start {
                continue;
            }
            match age(&watch.path) {
                Ok(seconds) if seconds > limit => {
                    return start(self, Restart::Age(ClientRestart::Stale), &mut now);
                }
                // The error is still live during start, including on unwind
                // (0x1566fad, cleanup at 0x156767b).
                Err(_error) => return start(self, Restart::Age(ClientRestart::AgeError), &mut now),
                Ok(_) => {}
            }
        }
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
    fn scaled_limit_matches_the_integer_filters() {
        // 0x1566d65..0x1566dbe. Sample both signs and each exponent
        // with the endpoints and interior of the significand range.
        for sign_exp in 0..4096_u64 {
            for fraction in [0, 1, 1 << 51, (1 << 52) - 1] {
                let raw = (sign_exp << 52) | fraction;
                let base = f64::from_bits(raw);
                for count in [0, 1, 2, 3, u64::MAX] {
                    assert_eq!(watch_limit(base, count, true).to_bits(), raw);
                    let product = base
                        * match count {
                            0 => 1.,
                            1 => 2.,
                            _ => 3.,
                        };
                    let bits = product.to_bits();
                    let mag = bits & 0x7fff_ffff_ffff_ffff;
                    let normal = (mag.wrapping_sub(1 << 52) >> 53) < 0x3ff;
                    let small = bits.wrapping_sub(1) < 0xf_ffff_ffff_ffff;
                    let keep = mag == 0 || small || (normal && bits >> 63 == 0);
                    assert_eq!(
                        watch_limit(base, count, false).to_bits(),
                        if keep { bits } else { 0 }
                    );
                }
            }
        }
    }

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

//! Shared time conversion and the line writer's flush decision in node #115.
use chrono::{NaiveDateTime, TimeDelta};
use std::sync::LazyLock;
use std::time::Duration;

/// Conversion used by the cadence check at 0x154ce88. The fallback at
/// 0x15ed96e rounds to microseconds, rejects nonfinite products and bounds
/// finite products before the unsigned conversion.
#[must_use]
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}

/// Body of the LINER_FLUSH_PERIOD initializer at 0x14c4770: NotPresent is
/// tested first, then Ok; any other error also yields 60 seconds.
#[inline]
fn parse_period(setting: Result<String, std::env::VarError>) -> f64 {
    if let Err(std::env::VarError::NotPresent) = setting {
        60.0
    } else if let Ok(text) = setting {
        checked_period(text.parse().unwrap()).unwrap()
    } else {
        60.0
    }
}
fn checked_period(value: f64) -> Option<f64> {
    (value.is_finite() && value >= 0.0).then_some(value)
}

static PERIOD: LazyLock<f64> = LazyLock::new(|| parse_period(std::env::var("LINER_FLUSH_PERIOD")));

/// Time state at offset 0x38 of the configured writer. A new gate has
/// no previous flush, even when the process-wide interval is already cached.
#[derive(Debug)]
pub struct FlushGate {
    interval: f64,
    last: Option<NaiveDateTime>,
}
impl FlushGate {
    pub fn with_interval(seconds: f64) -> Option<Self> {
        Some(Self {
            interval: checked_period(seconds)?,
            last: None,
        })
    }


    /// Use the process-wide period (60 seconds on environment lookup failure).
    ///
    /// # Panics
    ///
    /// Initialization panics on malformed, negative or nonfinite input.
    #[must_use]
    pub fn configured() -> Self {
        Self {
            interval: *PERIOD,
            last: None,
        }
    }

    /// Return true for the first record and for records strictly after the
    /// previous deadline. Only a true result updates the stored timestamp.
    /// This decides when to request a flush and performs no I/O.
    #[must_use]
    pub fn tick(&mut self, now: &NaiveDateTime) -> bool {
        if let Some(previous) = self.last {
            let duration = duration_from_seconds(self.interval);
            let nanos = duration.as_nanos().min(i64::MAX as u128) as i64;
            let deadline = previous.checked_add_signed(TimeDelta::nanoseconds(nanos));
            if deadline.as_ref().unwrap_or(&NaiveDateTime::MAX) >= now {
                return false;
            }
        }
        self.last = Some(*now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::VarError;

    #[test]
    fn only_environment_errors_select_the_default() {
        assert_eq!(parse_period(Err(VarError::NotPresent)), 60.0);
        assert_eq!(parse_period(Err(VarError::NotUnicode("bad".into()))), 60.0);
        for input in ["", " 60", "-1", "-5e-324", "inf", "-inf", "NaN"] {
            assert!(
                std::panic::catch_unwind(|| parse_period(Ok(input.into()))).is_err(),
                "{input}"
            );
        }
        assert_eq!(parse_period(Ok("-0".into())).to_bits(), 1u64 << 63);
        assert_eq!(parse_period(Ok("5e-324".into())).to_bits(), 1);
        assert_eq!(parse_period(Ok(f64::MAX.to_string())), f64::MAX);
    }

    #[test]
    fn conversion_rounds_to_even_then_uses_bounded_microseconds_on_failure() {
        assert_eq!(
            duration_from_seconds(1.0 / 1024.0),
            Duration::from_nanos(976_562)
        );
        assert_eq!(
            duration_from_seconds(3.0 / 1024.0),
            Duration::from_nanos(2_929_688)
        );
        assert_eq!(
            duration_from_seconds(1.999_999_999_9),
            Duration::from_secs(2)
        );
        for x in [
            -0.0,
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
        ] {
            assert_eq!(duration_from_seconds(x), Duration::ZERO);
        }
        let limit = 2.0_f64.powi(64);
        assert_eq!(
            duration_from_seconds(f64::from_bits(limit.to_bits() - 1)),
            Duration::from_secs(u64::MAX - 2047)
        );
        assert_eq!(
            duration_from_seconds(limit),
            Duration::from_micros(u64::MAX)
        );
    }

    #[test]
    fn first_record_rollback_midnight_equality_and_overflow() {
        let mut gate = FlushGate {
            interval: 60.0,
            last: None,
        };
        let t = chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_opt(23, 59, 0)
            .unwrap();
        let midnight = t + TimeDelta::minutes(1);
        assert!(gate.tick(&t));
        assert!(!gate.tick(&(t - TimeDelta::days(1))));
        assert!(!gate.tick(&midnight));
        assert!(gate.tick(&(midnight + TimeDelta::nanoseconds(1))));
        assert!(gate.tick(&NaiveDateTime::MAX));
        assert!(!gate.tick(&NaiveDateTime::MAX));

        let mut zero = FlushGate {
            interval: -0.0,
            last: None,
        };
        assert!(zero.tick(&t));
        assert!(!zero.tick(&t));
        assert!(zero.tick(&(t + TimeDelta::nanoseconds(1))));

        let mut saturated = FlushGate {
            interval: 1e16,
            last: Some(t),
        };
        let deadline = t + TimeDelta::nanoseconds(i64::MAX);
        assert!(!saturated.tick(&deadline));
        assert!(saturated.tick(&(deadline + TimeDelta::nanoseconds(1))));
    }
}

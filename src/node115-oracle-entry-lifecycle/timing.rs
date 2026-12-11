//! Stored oracle timestamps at entry +8/+20 and their subtraction at 0x162a290.
use crate::Entry;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeDifference {
    /// Floor seconds, including the day difference and fractional borrow.
    pub seconds: i64,
    /// Remainder in 0..1_000_000_000, even when the result is negative.
    pub nanoseconds: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OracleTiming {
    pub difference: TimeDifference,
    pub elapsed_seconds: f64,
    pub request_code_8: bool,
    pub returned_flag: bool,
}

struct Timestamp {
    day: i64,
    seconds: i64,
    nanos: i64,
}

impl Timestamp {
    fn read(bytes: &[u8; 12]) -> Option<Self> {
        let word = i32::from_le_bytes(bytes[..4].try_into().unwrap());
        let year = i64::from(word >> 13);
        let ordinal = i64::from((word >> 4) & 511);
        let cycle_year = year.rem_euclid(400);
        // The native 400-byte table counts leap years before this year,
        // including year zero. The low four packed date flags are unused.
        let leaps = (cycle_year + 3) / 4 - (cycle_year + 99) / 100 + (cycle_year + 399) / 400;
        let within_cycle = 365 * cycle_year + leaps + ordinal;
        if within_cycle == 0 {
            return None;
        }
        Some(Self {
            day: year.div_euclid(400) * 146_097 + within_cycle,
            seconds: u32::from_le_bytes(bytes[4..8].try_into().unwrap()).into(),
            nanos: u32::from_le_bytes(bytes[8..].try_into().unwrap()).into(),
        })
    }
}

impl TimeDifference {
    /// Return the native signed pair for two packed 12-byte inputs. A zero
    /// computed day within a cycle reaches the native non-returning edge.
    pub fn between(current: &[u8; 12], first: &[u8; 12]) -> Option<Self> {
        let current = Timestamp::read(current)?;
        let first = Timestamp::read(first)?;
        let billion = 1_000_000_000;
        let mut seconds = (current.day - first.day) * 86_400 + current.seconds - first.seconds;
        // The leap indicator is scoped to the time of day on each side.
        if current.seconds > first.seconds && first.nanos >= billion {
            seconds += 1;
        } else if current.seconds < first.seconds && current.nanos >= billion {
            seconds -= 1;
        }
        let fraction = current.nanos - first.nanos;
        Some(Self {
            seconds: seconds + fraction.div_euclid(billion),
            nanoseconds: fraction.rem_euclid(billion) as u32,
        })
    }
}

impl Entry {
    /// Selected normal-return path after write_selected has stored the
    /// incoming timestamp at +20. The caller still owns the code-8 dispatch.
    pub fn timing(&self, config_flag: u8) -> Option<OracleTiming> {
        let difference = TimeDifference::between(&self.latest, &self.first)?;
        // All negative pairs clamp to positive zero in the caller.
        let elapsed_seconds = if difference.seconds < 0 {
            0.0
        } else {
            difference.seconds as f64 + f64::from(difference.nanoseconds) / 1_000_000_000.0
        };
        let returned_flag = config_flag & 1 != 0;
        Some(OracleTiming {
            difference,
            elapsed_seconds,
            request_code_8: returned_flag && elapsed_seconds > self.threshold,
            returned_flag,
        })
    }
}

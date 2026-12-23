//! Timestamp inputs to the restart comparison at 0x2aeffc2.
use super::ReadyInputs;

/// Three words in frame order (+110, +114, +118 hex) or in the new sample.
/// Inputs are already packed. Calendar validity is the producer's contract.
#[derive(Clone, Copy, Debug)]
pub struct RestartStamp {
    pub date: i32,
    pub second: u32,
    pub nanos: u32,
}

impl RestartStamp {
    fn day(self) -> Option<i64> {
        let year = i64::from(self.date >> 13);
        let ordinal = i64::from((self.date >> 4) & 511);
        let y = year.rem_euclid(400);
        // Count preceding leap years in a cycle beginning with leap year 0.
        let leaps = (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400;
        let within = 365 * y + leaps + ordinal;
        (within != 0).then_some(year.div_euclid(400) * 146097 + within)
    }

    /// 0x162a290 returns floor seconds and a nonnegative fractional part.
    /// None represents either zero-day trap, without invoking panic machinery.
    pub fn difference(self, start: Self) -> Option<(i64, i32)> {
        const BILLION: i64 = 1_000_000_000;
        let days = self.day()? - start.day()?;
        let seconds = i64::from(self.second) - i64::from(start.second);
        // Leap adjustment uses the time-of-day ordering even across dates.
        let leap = match seconds.cmp(&0) {
            std::cmp::Ordering::Less if i64::from(self.nanos) >= BILLION => -1,
            std::cmp::Ordering::Greater if i64::from(start.nanos) >= BILLION => 1,
            _ => 0,
        };
        let fraction = i64::from(self.nanos) - i64::from(start.nanos);
        Some((
            days * 86400 + seconds + leap + fraction.div_euclid(BILLION),
            fraction.rem_euclid(BILLION) as i32,
        ))
    }
}

impl ReadyInputs {
    /// Construct the receive result from the saved and newly sampled words.
    /// Any negative interval clamps to +0, including negative subseconds.
    pub fn from_stamps(
        start: RestartStamp,
        now: RestartStamp,
        setting: u64,
        message_allocated: bool,
    ) -> Option<Self> {
        let (seconds, nanos) = now.difference(start)?;
        // For these bounded integer parts the sum is finite. Negative floor
        // seconds always clamp after the native signed-fraction conversion.
        let elapsed_for_comparison = if seconds < 0 {
            0.0
        } else {
            seconds as f64 + f64::from(nanos) / 1e9
        };
        Some(Self {
            elapsed_for_comparison,
            setting,
            message_allocated,
        })
    }
}

//! Value projection after the second lookup in node #115 at 0x433d96e.
use node115_packed_date_difference::{difference, Words};

/// Fields read or written relative to the lookup result. No layout guarantee.
pub struct ElapsedEntry {
    pub threshold: f64,
    pub first: Words,
    pub latest: Words,
}

/// Caller inputs named by their observed roles and register projections.
pub struct Selection {
    pub tag: u8,
    pub id: u64,
    pub mode: u8,
    pub flags: u8,
    pub limit_input: i64,
}

impl ElapsedEntry {
    /// Return the low byte at 0x433da42, or None at the date helper's guard.
    /// Both timestamp writes precede that guard, even for an invalid date.
    pub fn record(&mut self, current: Words, selection: Selection) -> Option<u8> {
        if self.first.date_word == 0 {
            self.first = current;
        }
        self.latest = current;
        let delta = difference(current, self.first)?;
        // Negative durations clamp to zero, including normalized (-1, positive nanos).
        // The bounded integer inputs cannot produce infinity.
        let elapsed = if delta.seconds < 0 {
            0.0
        } else {
            delta.seconds as f64 + f64::from(delta.nanos) / 1_000_000_000.0
        };
        if elapsed > self.threshold {
            if selection.tag == 1 && selection.mode == 2 && matches!(selection.id, 125 | 135) {
                return Some(0);
            }
            if selection.limit_input <= 10_000_000_000_000 && selection.flags & 1 != 0 {
                return Some(1);
            }
            return Some(2);
        }
        Some(0)
    }
}

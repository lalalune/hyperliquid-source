//! Connection input and timeout on the normal path following slot release.
//! Logical fields only, independent of the captured future's layout.
use crate::selection::Key;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub struct Attempt {
    pub key: Key,
    /// Bytes copied to the inner connection input at +0x2cf.
    pub flags: [u8; 2],
}

impl Attempt {
    /// The two mode bytes come from +0x10c and +0x10d, respectively.
    pub fn new(current: Key, flags: [u8; 2]) -> Self {
        Self {
            key: current,
            flags,
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(if self.flags[0] == 0 { 5 } else { 60 })
    }

    /// Supply the builder's second monotonic clock sample, with normalized
    /// nanoseconds. None denotes the overflow edge to the fallback helper.
    pub fn deadline(&self, seconds: i64, nanos: u32) -> Option<(i64, u32)> {
        let delta = self.timeout().as_secs() as i64;
        Some((seconds.checked_add(delta)?, nanos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_depends_only_on_first_byte() {
        for first in 0..=255 {
            for second in 0..=255 {
                let attempt = Attempt::new([9, 0, 1, 255], [first, second]);
                assert_eq!(attempt.flags, [first, second]);
                assert_eq!(
                    attempt.timeout().as_secs_f64().to_bits(),
                    if first == 0 {
                        0x4014000000000000
                    } else {
                        0x404e000000000000
                    }
                );
            }
        }
    }

    #[test]
    fn last_valid_deadline_and_overflow() {
        for (mode, delta) in [(0, 5), (1, 60), (255, 60)] {
            let attempt = Attempt::new([0; 4], [mode, 0]);
            let last = i64::MAX - delta;
            assert_eq!(
                attempt.deadline(last, 999_999_999),
                Some((i64::MAX, 999_999_999))
            );
            assert_eq!(attempt.deadline(last + 1, 0), None);
        }
    }
}

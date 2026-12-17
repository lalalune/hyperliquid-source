//! Follows the `consensus_override_fraction` setting, node #115 0x5a794a0.
//!
//! The task reads the setting every five seconds and forwards a value only when
//! it is finite and strictly below the last forwarded one. The last value is
//! replaced even if the receiver is gone.

/// Name the task passes to the settings lookup, 0x93b694.
pub const OVERRIDE_SETTING: &str = "consensus_override_fraction";
/// Pause before every read, in seconds.
pub const OVERRIDE_INTERVAL_SECS: f64 = 5.0;
/// Threshold before the first forwarded value, by the one-byte index at +0xd8 (table 0x458800).
/// The meaning of the index is not known.
pub const INITIAL_FRACTIONS: [f64; 4] = [0.6, 0.0, 0.001, 0.6];

#[derive(Debug, Clone)]
pub struct OverrideWatch {
    initial: f64,
    last: Option<f64>,
}

impl OverrideWatch {
    /// Returns `None` for an index outside the table.
    pub fn new(index: u8) -> Option<Self> {
        let initial = *INITIAL_FRACTIONS.get(usize::from(index))?;
        Some(Self {
            initial,
            last: None,
        })
    }

    /// Takes one read of the setting and returns the value to forward, if any.
    pub fn observe(&mut self, setting: Option<f64>) -> Option<f64> {
        let value = setting.filter(|v| v.is_finite() && *v < self.last.unwrap_or(self.initial))?;
        self.last = Some(value);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_only_finite_strict_decreases() {
        let mut watch = OverrideWatch::new(0).unwrap();
        for (read, forwarded) in [
            (None, None),
            (Some(0.6), None),
            (Some(f64::NAN), None),
            (Some(f64::NEG_INFINITY), None),
            (Some(0.5), Some(0.5)),
            (Some(0.5), None),
            (Some(0.55), None),
            (Some(0.5f64.next_down()), Some(0.5f64.next_down())),
            (Some(-1.0), Some(-1.0)),
            (Some(0.0), None),
        ] {
            assert_eq!(watch.observe(read), forwarded, "{read:?}");
        }
    }

    #[test]
    fn initial_threshold_comes_from_the_index() {
        for (index, below, at) in [(1, -0.1, 0.0), (2, 0.0009, 0.001), (3, 0.59, 0.6)] {
            assert_eq!(OverrideWatch::new(index).unwrap().observe(Some(at)), None);
            assert_eq!(
                OverrideWatch::new(index).unwrap().observe(Some(below)),
                Some(below)
            );
        }
        // A negative zero is not below zero.
        assert_eq!(OverrideWatch::new(1).unwrap().observe(Some(-0.0)), None);
        assert!(OverrideWatch::new(4).is_none());
    }
}

//! Per-key critical-message repeat state, node #115 0x1509d18..0x1509dbe.

use crate::cadence::FlushGate;
use chrono::NaiveDateTime;

#[derive(Debug, PartialEq, Eq)]
pub enum RepeatDecision {
    Proceed,
    Drain(u64),
    Suppress,
}

pub struct RepeatState {
    long: FlushGate,
    short: FlushGate,
    pending: u64,
}

impl Default for RepeatState {
    fn default() -> Self {
        Self {
            long: FlushGate::with_interval(300.0).unwrap(),
            short: FlushGate::with_interval(1.0).unwrap(),
            pending: 0,
        }
    }
}

impl RepeatState {
    /// Both calls use the same sample. The jump at 0x1509d8b bypasses
    /// both the short timer and the counter exchange on long-period success.
    #[must_use]
    pub fn record(&mut self, now: &NaiveDateTime) -> RepeatDecision {
        if self.long.tick(now) {
            RepeatDecision::Proceed
        } else if self.short.tick(now) {
            RepeatDecision::Drain(std::mem::take(&mut self.pending))
        } else {
            self.pending = self.pending.saturating_add(1);
            RepeatDecision::Suppress
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppressed_count_saturates_before_draining() {
        let mut state = RepeatState::default();
        let now = NaiveDateTime::MIN;
        assert_eq!(state.record(&now), RepeatDecision::Proceed);
        assert_eq!(state.record(&now), RepeatDecision::Drain(0));
        state.pending = u64::MAX - 1;
        for _ in 0..2 {
            assert_eq!(state.record(&now), RepeatDecision::Suppress);
        }
        let later = now + chrono::TimeDelta::seconds(2);
        assert_eq!(state.record(&later), RepeatDecision::Drain(u64::MAX));
    }
}

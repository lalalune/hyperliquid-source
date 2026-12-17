//! Per-site critical-message counts at node #115 0x1545390.

use crate::lock_id::CodeLocation;
use crate::time::{NaiveDateTime, calendar_hour};
use chrono::NaiveDate;
use std::collections::HashMap;

/// State protected by the lazy `crit_msg_n_occurrences` mutex.
#[derive(Default)]
pub struct CriticalMessageCounts {
    slots: HashMap<(CodeLocation, u8), (NaiveDate, u64)>,
}

impl CriticalMessageCounts {
    /// Count this event, including events below the caller's reporting threshold.
    /// Each hour keeps its own last date. A change in either date direction
    /// restarts only the selected slot.
    pub fn record(&mut self, site: CodeLocation, time: &NaiveDateTime) -> u64 {
        let key = (site, calendar_hour(time));
        let date = time.date();
        let slot = self.slots.entry(key).or_insert((date, 0));
        if slot.0 != date {
            *slot = (date, 0);
        }
        slot.1 = slot.1.saturating_add(1);
        slot.1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: CodeLocation = CodeLocation { fln: "a", line: 3 };

    fn at(day: u32, hour: u32, second: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2024, 2, day)
            .unwrap()
            .and_hms_opt(hour, second / 60, second % 60)
            .unwrap()
    }

    #[test]
    fn hour_is_part_of_the_key_and_date_is_per_slot() {
        let mut counts = CriticalMessageCounts::default();
        let end = at(28, 23, 3599);
        assert_eq!(counts.record(SITE, &end), 1);
        assert_eq!(counts.record(SITE, &at(29, 0, 0)), 1);
        assert_eq!(counts.record(SITE, &at(28, 23, 0)), 2);
        assert_eq!(counts.record(SITE, &at(29, 23, 0)), 1);
        assert_eq!(counts.record(SITE, &at(29, 0, 1)), 2);
        assert_eq!(counts.record(SITE, &end), 1);
        assert_eq!(counts.slots.len(), 2);
    }

    #[test]
    fn file_and_line_separate_counts_and_saturation_does_not_survive_date_change() {
        let mut counts = CriticalMessageCounts::default();
        let now = at(28, 8, 42);
        counts.slots.insert((SITE, 8), (now.date(), u64::MAX - 1));
        assert_eq!(counts.record(SITE, &now), u64::MAX);
        assert_eq!(counts.record(CodeLocation { line: 4, ..SITE }, &now), 1);
        assert_eq!(counts.record(CodeLocation { fln: "b", ..SITE }, &now), 1);
        assert_eq!(counts.record(SITE, &now), u64::MAX);
        assert_eq!(counts.record(SITE, &at(29, 8, 42)), 1);
    }
}

// Per-key critical-message repeat state, node #115 0x1509d18..0x1509dbe.

use crate::cadence::FlushGate;

#[derive(Debug, PartialEq, Eq)]
pub enum RepeatDecision {
    Proceed,
    Drain(u64),
    Suppress,
    Ignored,
}

impl RepeatDecision {
    /// After record_with_ignore, eligibility for 0x150a5cc on normal return.
    /// The tracker checks its own five-second interval using a fresh sample.
    #[must_use]
    pub fn should_poll_ignore_rules(&self, is_production: bool, crash_on_crit: bool) -> bool {
        matches!(self, Self::Proceed) && !crash_on_crit && is_production
    }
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
    /// Check the current rules only after a gate opens. A match rearms
    /// that gate and undoes a provisional drain (0x150a3e2, 0x150a8d5).
    #[must_use]
    pub fn record_with_ignore(
        &mut self,
        now: &NaiveDateTime,
        matches: impl FnOnce() -> bool,
    ) -> RepeatDecision {
        let decision = self.record(now);
        if decision == RepeatDecision::Suppress || !matches() {
            return decision;
        }
        if let RepeatDecision::Drain(count) = decision {
            self.short = Self::default().short;
            self.pending = count;
        } else {
            self.long = Self::default().long;
        }
        RepeatDecision::Ignored
    }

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
mod repeat_tests {
    use super::*;

    #[test]
    fn only_an_unmatched_production_long_hit_can_poll() {
        let mut state = RepeatState::default();
        let now = NaiveDateTime::MIN;
        let ignored = state.record_with_ignore(&now, || true);
        assert_eq!(ignored, RepeatDecision::Ignored);
        assert!(!ignored.should_poll_ignore_rules(true, false));

        // Clearing the long date allows another long hit at the same instant.
        let next = state.record_with_ignore(&now, || false);
        assert_eq!(next, RepeatDecision::Proceed);
        assert!(next.should_poll_ignore_rules(true, false));
        assert!(!next.should_poll_ignore_rules(false, false));
        assert!(!next.should_poll_ignore_rules(true, true));
        let short = state.record_with_ignore(&now, || false);
        assert_eq!(short, RepeatDecision::Drain(0));
        assert!(!short.should_poll_ignore_rules(true, false));
        let blocked = state.record_with_ignore(&now, || unreachable!());
        assert_eq!(blocked, RepeatDecision::Suppress);
        assert!(!blocked.should_poll_ignore_rules(true, false));
    }

    #[test]
    fn ignored_short_hit_restores_count_and_rearms_only_short() {
        let mut state = RepeatState::default();
        let now = NaiveDateTime::MIN;
        assert_eq!(state.record(&now), RepeatDecision::Proceed);
        assert_eq!(state.record(&now), RepeatDecision::Drain(0));
        assert_eq!(state.record(&now), RepeatDecision::Suppress);
        let later = now + chrono::TimeDelta::seconds(2);
        assert_eq!(
            state.record_with_ignore(&later, || true),
            RepeatDecision::Ignored
        );
        assert_eq!(
            state.record_with_ignore(&later, || false),
            RepeatDecision::Drain(1)
        );
    }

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

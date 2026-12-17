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

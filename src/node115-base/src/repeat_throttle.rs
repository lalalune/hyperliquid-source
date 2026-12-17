//! Critical-message repeat admission at node #115 0x1509d6e.

use crate::crit_msg::{RepeatDecision as Decision, RepeatState};
use crate::lock_id::CodeLocation;
use crate::time::NaiveDateTime;
use std::collections::HashMap;

/// The two paths that proceed have different effects on the saved count.
#[derive(Debug, PartialEq, Eq)]
pub enum RepeatDecision {
    /// The five-minute gate opened. Leave the short gate and count alone.
    Primary,
    /// The one-second gate opened. Take the count of suppressed calls.
    Drain(u64),
    Suppress,
}

type Rows = HashMap<(CodeLocation, bool), RepeatState>;

#[derive(Default)]
pub struct RepeatThrottle {
    rows: Rows,
}

impl RepeatThrottle {
    /// The first incoming flag forces the second at 0x15449ed. Only the
    /// resulting second flag joins the site in this table's key.
    #[must_use]
    #[inline]
    pub fn record(
        &mut self,
        site: CodeLocation,
        first: bool,
        second: bool,
        now: &NaiveDateTime,
    ) -> RepeatDecision {
        match self.record_with_ignore(site, first, second, now, || false) {
            Decision::Proceed => RepeatDecision::Primary,
            Decision::Drain(count) => RepeatDecision::Drain(count),
            Decision::Suppress => RepeatDecision::Suppress,
            Decision::Ignored => unreachable!("no ignore rules supplied"),
        }
    }

    /// Select or insert the row before admission (0x1509c3a). Only admitted
    /// messages consult the current rules. The match path at 0x150a3b2
    /// looks up the same key again, so keep the row borrowed across the check.
    #[must_use]
    pub fn record_with_ignore(
        &mut self,
        site: CodeLocation,
        first: bool,
        second: bool,
        now: &NaiveDateTime,
        matches: impl FnOnce() -> bool,
    ) -> Decision {
        self.rows
            .entry((site, first || second))
            .or_default()
            .record_with_ignore(now, matches)
    }
}

#[cfg(test)]
mod tests {
    use super::{RepeatDecision::*, *};
    use crate::time::from_unix_millis;

    const SITE: CodeLocation = CodeLocation {
        fln: "site",
        line: 2,
    };

    #[test]
    fn ignored_first_hit_keeps_the_inserted_row() {
        let mut table = RepeatThrottle::default();
        let now = NaiveDateTime::MIN;
        assert_eq!(
            table.record_with_ignore(SITE, true, false, &now, || true),
            Decision::Ignored
        );
        assert!(table.rows.contains_key(&(SITE, true)));
        assert_eq!(table.record(SITE, false, true, &now), Primary);
        assert_eq!(table.rows.len(), 1);
    }

    #[test]
    fn primary_skips_short_and_preserves_suppressed_count() {
        let mut table = RepeatThrottle::default();
        let mut event = |ms| table.record(SITE, false, false, &from_unix_millis(ms).unwrap());
        assert_eq!(event(0), Primary);
        assert_eq!(event(0), Drain(0));
        assert_eq!(event(1_000), Suppress);
        assert_eq!(event(1_001), Drain(1));
        assert_eq!(event(300_000), Drain(0));
        assert_eq!(event(300_000), Suppress);
        assert_eq!(event(300_001), Primary);
        assert_eq!(event(301_000), Suppress);
        assert_eq!(event(301_001), Drain(2));
        assert_eq!(event(302_002), Drain(0));
    }

    #[test]
    fn effective_flag_and_location_partition_the_table() {
        let mut table = RepeatThrottle::default();
        let now = from_unix_millis(0).unwrap();
        assert_eq!(table.record(SITE, true, false, &now), Primary);
        assert_eq!(table.record(SITE, false, true, &now), Drain(0));
        assert_eq!(table.record(SITE, true, true, &now), Suppress);
        assert_eq!(table.record(SITE, false, false, &now), Primary);
        for other in [
            CodeLocation { line: 4, ..SITE },
            CodeLocation { fln: "b", ..SITE },
        ] {
            assert_eq!(table.record(other, false, true, &now), Primary);
        }
    }

    #[test]
    fn earlier_readings_count_toward_the_next_short_drain() {
        let mut table = RepeatThrottle::default();
        let now = from_unix_millis(5_000).unwrap();
        assert_eq!(table.record(SITE, false, false, &now), Primary);
        assert_eq!(table.record(SITE, false, false, &now), Drain(0));
        assert_eq!(
            table.record(SITE, false, false, &from_unix_millis(0).unwrap()),
            Suppress
        );
        assert_eq!(
            table.record(SITE, false, false, &from_unix_millis(6_001).unwrap()),
            Drain(1)
        );
    }
}

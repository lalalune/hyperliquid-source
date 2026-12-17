//! Critical-message repeat admission at node #115 0x1509d6e.

use crate::cadence::FlushGate;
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

type Rows = HashMap<(CodeLocation, bool), (FlushGate, FlushGate, u64)>;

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
        let (primary, short, count) =
            self.rows.entry((site, first || second)).or_insert_with(|| {
                (
                    FlushGate::with_interval(300.0).unwrap(),
                    FlushGate::with_interval(1.0).unwrap(),
                    0,
                )
            });
        if primary.tick(now) {
            RepeatDecision::Primary
        } else if short.tick(now) {
            RepeatDecision::Drain(std::mem::take(count))
        } else {
            *count = count.saturating_add(1);
            RepeatDecision::Suppress
        }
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
    fn earlier_readings_saturate_and_the_next_short_tick_drains() {
        let mut table = RepeatThrottle::default();
        let now = from_unix_millis(5_000).unwrap();
        assert_eq!(table.record(SITE, false, false, &now), Primary);
        assert_eq!(table.record(SITE, false, false, &now), Drain(0));
        table.rows.get_mut(&(SITE, false)).unwrap().2 = u64::MAX;
        assert_eq!(
            table.record(SITE, false, false, &from_unix_millis(0).unwrap()),
            Suppress
        );
        assert_eq!(
            table.record(SITE, false, false, &from_unix_millis(6_001).unwrap()),
            Drain(u64::MAX)
        );
    }
}

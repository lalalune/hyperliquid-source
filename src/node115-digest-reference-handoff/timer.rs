//! Pending tree decisions after threshold construction (0x51520f0).
use crate::{ReferenceRow, Registry, TrackerProjection};
use alloc::{collections::BTreeMap, vec::Vec};

/// Native comparison order. The first word alone compares as signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Clock(pub i32, pub u32, pub u32);

/// All three fallback words from node #115 at 0x4679d0.
pub const FALLBACK: Clock = Clock(0x7fff_d6de, 86_399, 999_999_999);

/// Supply the two constructed thresholds. None selects the range/error
/// fallback, including the zero helper result. No epoch conversion here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    pub primary: Option<Clock>,
    pub secondary: Option<Clock>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Extract,
    Evict,
    Keep,
}

/// Snapshot once per scan. Primary removals never consume secondary room.
pub struct Budget(usize);

impl Budget {
    pub fn new(pending: usize) -> Self {
        Self(pending.saturating_sub(1000))
    }

    pub fn decide(&mut self, now: Clock, thresholds: Thresholds) -> Action {
        if now >= thresholds.primary.unwrap_or(FALLBACK) {
            Action::Extract
        } else if now >= thresholds.secondary.unwrap_or(FALLBACK) && self.0 != 0 {
            self.0 -= 1;
            Action::Evict
        } else {
            Action::Keep
        }
    }
}

impl TrackerProjection {
    /// Visit the supplied pending tree in height order on normal return.
    /// Removal applies only to pending timers, including a primary lookup miss.
    /// The final queue filter includes rows queued before this pass.
    pub fn drain_pending_tree(
        &mut self,
        pending: &mut BTreeMap<u64, Thresholds>,
        now: Clock,
        registry: &Registry,
        context: u64,
    ) -> Vec<ReferenceRow> {
        let mut budget = Budget::new(pending.len());
        pending.retain(
            |&height, thresholds| match budget.decide(now, *thresholds) {
                Action::Extract => {
                    self.extract_selected(height, registry, context);
                    false
                }
                Action::Evict => false,
                Action::Keep => true,
            },
        );
        self.drain_ready()
    }
}

/// Days preceding January 1, relative to year zero. Use Euclidean
/// division because the packed year is signed.
fn year_start(year: i64) -> i64 {
    365 * year + (year + 3).div_euclid(4) - (year + 99).div_euclid(100)
        + (year + 399).div_euclid(400)
}

impl Clock {
    /// Shift a canonical native date (0x16290d0), retaining time of day.
    /// Reject malformed calendar fields at this API boundary. Native
    /// callers are assumed to supply valid packed words.
    pub fn shift_days(self, days: i32) -> Option<Self> {
        let year = i64::from(self.0 >> 13);
        let ordinal = i64::from((self.0 >> 4) & 511);
        let flags = |y| {
            let start = year_start(y);
            let common = year_start(y + 1) - start == 365;
            (i32::from(common) << 3) | ((start + 3).rem_euclid(7) as i32 + 1)
        };
        const FIRST: i64 = -262143;
        const END: i64 = 262143;
        let start = year_start(year);
        if !(FIRST..END).contains(&year)
            || self.0 & 15 != flags(year)
            || !(1..=year_start(year + 1) - start).contains(&ordinal)
        {
            return None;
        }
        let day = start + ordinal - 1 + i64::from(days);
        if !(year_start(FIRST)..year_start(END)).contains(&day) {
            return None;
        }
        if days == 0 {
            return Some(self);
        }
        // Invert the absolute day without relying on native lookup tables.
        let (mut lo, mut hi) = (FIRST, END);
        while hi - lo > 1 {
            let mid = (lo + hi).div_euclid(2);
            if year_start(mid) <= day {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let ordinal = (day - year_start(lo) + 1) as i32;
        Some(Self(
            ((lo as i32) << 13) | (ordinal << 4) | flags(lo),
            self.1,
            self.2,
        ))
    }
}

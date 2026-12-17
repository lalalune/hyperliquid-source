//! Pending tree threshold construction and decisions (0x51520f0).
use crate::{Digest, ReferenceRow, Registry, ReplayHandoff, TrackerProjection, replay_handoff};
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
        self.scan(pending, now, registry, context, |t| t);
        self.drain_ready()
    }

    /// Finalization through the replay comparison prefix for the pending tree.
    /// Each pass samples one delay and one registry context. Kept entries
    /// retain their insertion clock so a later pass can use different settings.
    /// Reject malformed packed clocks before changing either collection.
    pub fn replay_pending_tree(
        &mut self,
        pending: &mut BTreeMap<u64, Clock>,
        now: Clock,
        delay_seconds: f64,
        registry: &Registry,
        context: u64,
        local_history: &BTreeMap<u64, Digest>,
    ) -> Option<ReplayHandoff> {
        self.scan_insertions(pending, now, delay_seconds, registry, context)?;
        Some(replay_handoff(&self.drain_ready(), local_history))
    }

    fn scan_insertions(
        &mut self,
        pending: &mut BTreeMap<u64, Clock>,
        now: Clock,
        delay_seconds: f64,
        registry: &Registry,
        context: u64,
    ) -> Option<()> {
        now.validate()?;
        pending.values().try_for_each(|clock| clock.validate())?;
        let delay = delay_nanos(delay_seconds);
        self.scan(pending, now, registry, context, |clock| {
            clock.deadlines(delay)
        });
        Some(())
    }

    fn scan<T: Copy>(
        &mut self,
        pending: &mut BTreeMap<u64, T>,
        now: Clock,
        registry: &Registry,
        context: u64,
        deadlines: impl Fn(T) -> Thresholds,
    ) {
        let mut budget = Budget::new(pending.len());
        pending.retain(
            |&height, thresholds| match budget.decide(now, deadlines(*thresholds)) {
                Action::Extract => {
                    self.extract_selected(height, registry, context);
                    false
                }
                Action::Evict => false,
                Action::Keep => true,
            },
        );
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

impl Thresholds {
    /// Construct the configured and fixed 60-second deadlines for the same
    /// insertion. The outer None rejects noncanonical clocks. Inner None selects FALLBACK.
    pub fn from_insertion(inserted: Clock, delay_seconds: f64) -> Option<Self> {
        inserted.validate()?;
        Some(inserted.deadlines(delay_nanos(delay_seconds)))
    }
}

fn delay_nanos(delay_seconds: f64) -> u64 {
    // 0x15ed96e retries in rounded microseconds. On this edge the
    // only positive finite inputs are >= 2^64 seconds, so every
    // finite positive product saturates after the caller's ns cap.
    // A nonfinite product resets to zero before that cap.
    match core::time::Duration::try_from_secs_f64(delay_seconds) {
        Ok(duration) => duration.as_nanos().min(i64::MAX as u128) as u64,
        Err(_) if delay_seconds > 0.0 && (delay_seconds * 1e6).is_finite() => i64::MAX as u64,
        Err(_) => 0,
    }
}

impl Clock {
    fn validate(self) -> Option<()> {
        self.shift_days(0)?;
        if self.1 >= 86_400
            || self.2 >= 2_000_000_000
            || (self.2 >= 1_000_000_000 && self.1 % 60 != 59)
        {
            return None;
        }
        Some(())
    }

    fn deadlines(self, delay: u64) -> Thresholds {
        Thresholds {
            primary: self.after_nanos(delay),
            secondary: self.after_nanos(60_000_000_000),
        }
    }

    // Validated inputs only. At most i64::MAX ns plus one day fits u64.
    fn after_nanos(self, delay: u64) -> Option<Self> {
        const SECOND: u64 = 1_000_000_000;
        const DAY: u64 = 86_400 * SECOND;
        let mut fraction = u64::from(self.2);
        if fraction >= SECOND {
            // In a leap second the fraction may stay above one billion
            // until the next second begins (0x162a9c9..0x162aa12).
            if fraction + delay < 2 * SECOND {
                return Some(Self(self.0, self.1, (fraction + delay) as u32));
            }
            fraction -= SECOND;
        }
        let total = u64::from(self.1) * SECOND + fraction + delay;
        let date = self.shift_days((total / DAY) as i32)?;
        Some(Self(
            date.0,
            ((total % DAY) / SECOND) as u32,
            (total % SECOND) as u32,
        ))
    }
}

/// Non-tree pending storage at tracker +0x60. Capacity is the slice length.
/// Only the logical prefix starting at head needs initialized clock fields.
/// The trailing four bytes per slot are opaque and travel with swaps.
pub struct PendingRing<'a> {
    pub slots: &'a mut [[u8; 24]],
    pub head: usize,
    pub len: usize,
}

impl PendingRing<'_> {
    fn index(&self, offset: usize) -> usize {
        let raw = self.head + offset;
        if raw >= self.slots.len() {
            raw - self.slots.len()
        } else {
            raw
        }
    }

    fn entry(&self, offset: usize) -> (u64, Clock) {
        let bytes = &self.slots[self.index(offset)];
        let height = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let inserted = Clock(
            i32::from_le_bytes(bytes[8..12].try_into().unwrap()),
            u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        );
        (height, inserted)
    }
}

impl TrackerProjection {
    /// Non-sentinel dispatch at 0x4de05f7. Reject invalid descriptors and
    /// noncanonical clocks before changing storage or draining the queue.
    pub fn replay_pending_ring(
        &mut self,
        pending: &mut PendingRing<'_>,
        now: Clock,
        delay_seconds: f64,
        registry: &Registry,
        context: u64,
        local_history: &BTreeMap<u64, Digest>,
    ) -> Option<ReplayHandoff> {
        now.validate()?;
        if pending.len > pending.slots.len() || pending.head >= pending.slots.len().max(1) {
            return None;
        }
        for offset in 0..pending.len {
            pending.entry(offset).1.validate()?;
        }
        let delay = delay_nanos(delay_seconds);
        let mut budget = Budget::new(pending.len);
        let mut retained = 0;
        for offset in 0..pending.len {
            let (height, inserted) = pending.entry(offset);
            match budget.decide(now, inserted.deadlines(delay)) {
                Action::Extract => self.extract_selected(height, registry, context),
                Action::Evict => {}
                Action::Keep => {
                    if retained != offset {
                        let from = pending.index(offset);
                        let to = pending.index(retained);
                        pending.slots.swap(from, to);
                    }
                    retained += 1;
                }
            }
        }
        pending.len = retained;
        Some(replay_handoff(&self.drain_ready(), local_history))
    }
}

/// Pending storage across finalization passes. A tree's leading native
/// sentinel selects the ordered scan. A flat descriptor keeps its allocation
/// and head across removals.
#[derive(Debug, PartialEq, Eq)]
pub enum PendingStorage {
    Tree(BTreeMap<u64, Clock>),
    Ring {
        slots: Vec<[u8; 24]>,
        head: usize,
        len: usize,
    },
}

impl TrackerProjection {
    /// Dispatch once per pass. On the tree path the conversion threshold
    /// uses the surviving count, before the next pass can inspect storage.
    pub fn replay_pending(
        &mut self,
        pending: &mut PendingStorage,
        now: Clock,
        delay_seconds: f64,
        registry: &Registry,
        context: u64,
        local_history: &BTreeMap<u64, Digest>,
    ) -> Option<ReplayHandoff> {
        match pending {
            PendingStorage::Ring { slots, head, len } => {
                let mut ring = PendingRing {
                    slots,
                    head: *head,
                    len: *len,
                };
                let result = self.replay_pending_ring(
                    &mut ring,
                    now,
                    delay_seconds,
                    registry,
                    context,
                    local_history,
                )?;
                *len = ring.len;
                Some(result)
            }
            PendingStorage::Tree(tree) => {
                self.scan_insertions(tree, now, delay_seconds, registry, context)?;
                if tree.len() < 32 {
                    // 0x5b86994 stops on a zero date. It cannot occur in
                    // the canonical clocks validated before this pass.
                    let slots = tree
                        .iter()
                        .map(|(&height, &Clock(date, seconds, nanos))| {
                            let mut raw = [0; 24];
                            raw[..8].copy_from_slice(&height.to_le_bytes());
                            raw[8..12].copy_from_slice(&date.to_le_bytes());
                            raw[12..16].copy_from_slice(&seconds.to_le_bytes());
                            raw[16..20].copy_from_slice(&nanos.to_le_bytes());
                            raw
                        })
                        .collect();
                    *pending = PendingStorage::Ring {
                        slots,
                        head: 0,
                        len: tree.len(),
                    };
                }
                Some(replay_handoff(&self.drain_ready(), local_history))
            }
        }
    }
}

//! Pending tree threshold construction and decisions (0x51520f0).
use crate::{Digest, ReferenceRow, Registry, ReplayHandoff, TrackerProjection, replay_handoff};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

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
                    *pending = PendingStorage::from_small_tree(tree);
                }
                Some(replay_handoff(&self.drain_ready(), local_history))
            }
        }
    }
}

fn packed_slot(height: u64, Clock(date, seconds, nanos): Clock) -> [u8; 24] {
    let mut raw = [0; 24];
    raw[..8].copy_from_slice(&height.to_le_bytes());
    raw[8..12].copy_from_slice(&date.to_le_bytes());
    raw[12..16].copy_from_slice(&seconds.to_le_bytes());
    raw[16..20].copy_from_slice(&nanos.to_le_bytes());
    raw
}

impl PendingStorage {
    // 0x5b86994 stops on a zero date, excluded by validation.
    fn from_small_tree(tree: &BTreeMap<u64, Clock>) -> Self {
        Self::Ring {
            slots: tree.iter().map(|(&h, &c)| packed_slot(h, c)).collect(),
            head: 0,
            len: tree.len(),
        }
    }

    /// Update tracker +0x60. The outer None rejects invalid snapshots.
    /// The inner option is the prior clock (zero date on native vacancy).
    pub fn upsert(&mut self, height: u64, clock: Clock) -> Option<Option<Clock>> {
        clock.validate()?;
        if let Self::Tree(tree) = self {
            tree.values().try_for_each(|c| c.validate())?;
            if tree.len() >= 32 {
                return Some(tree.insert(height, clock));
            }
            *self = Self::from_small_tree(tree);
        }
        let Self::Ring { slots, head, len } = self else {
            unreachable!()
        };
        let cap = slots.len();
        if *len > cap || *head >= cap.max(1) {
            return None;
        }
        let ring = PendingRing {
            slots,
            head: *head,
            len: *len,
        };
        let mut previous = None;
        let mut rank = 0;
        for i in 0..*len {
            let (key, old) = ring.entry(i);
            old.validate()?;
            if previous.is_some_and(|p| p >= key) {
                return None;
            }
            previous = Some(key);
            rank += usize::from(key < height);
        }
        let raw = packed_slot(height, clock);
        if rank < *len && ring.entry(rank).0 == height {
            let old = ring.entry(rank).1;
            let index = ring.index(rank);
            slots[index][8..20].copy_from_slice(&raw[8..20]);
            return Some(Some(old));
        }
        if *len >= 64 {
            let mut tree: BTreeMap<_, _> = (0..*len).map(|i| ring.entry(i)).collect();
            tree.insert(height, clock);
            *self = Self::Tree(tree);
            return Some(None);
        }
        if *len == cap {
            let new_cap = (cap * 2).max(4);
            slots.resize(new_cap, [0; 24]);
            // 0x57fe600 moves the shorter segment, breaking ties
            // in favor of moving the logical prefix to the new end.
            let prefix = cap - *head;
            if *head != 0 && prefix <= *head {
                slots.copy_within(*head..cap, new_cap - prefix);
                *head = new_cap - prefix;
            } else {
                slots.copy_within(..*head, cap);
            }
        }
        let size = slots.len();
        if *len - rank < rank {
            for i in (rank..*len).rev() {
                slots[(*head + i + 1) % size] = slots[(*head + i) % size];
            }
        } else {
            *head = (*head + size - 1) % size;
            for i in 0..rank {
                slots[(*head + i) % size] = slots[(*head + i + 1) % size];
            }
        }
        slots[(*head + rank) % size] = raw;
        *len += 1;
        Some(None)
    }
}

fn live_heights(rows: &[[u8; 104]]) -> impl Iterator<Item = u64> + '_ {
    rows.iter()
        .take_while(|row| {
            u64::from_le_bytes(row[8..16].try_into().unwrap()) != 0x8000_0000_0000_0001
        })
        .map(|row| u64::from_le_bytes(row[..8].try_into().unwrap()))
}

/// Fields at tracker +0x60, +0x80 and +0x90 on the 0x5afa3b0 path.
/// Keep the last field as a word: a match overwrites both bytes.
pub struct PendingProducer {
    pub pending: PendingStorage,
    pub watermark: u64,
    pub match_word: u16,
}

impl PendingProducer {
    /// Consume the already produced 0x68-byte rows from 0x5373e40.
    /// Supply state +0x10 and +0x60 sampled for this pass. Only the key
    /// and stop marker are read. Assumes valid descriptors, normal prefix
    /// processing and no intervening mutations. Returns rows consumed.
    pub fn apply_rows(
        &mut self,
        tracker: &mut TrackerProjection,
        state_key: u64,
        now: Clock,
        rows: &[[u8; 104]],
    ) -> Option<usize> {
        self.apply_selected(&mut tracker.heights, state_key, now, live_heights(rows))
    }

    /// Apply the completed recheck batch directly to the original vote
    /// history. The caller supplies only live keys in producer order.
    /// No support headers are synthesized or dropped from retained heights.
    /// As with apply_rows, a validation failure keeps earlier updates.
    pub fn apply_selected<T>(
        &mut self,
        heights: &mut BTreeMap<u64, T>,
        state_key: u64,
        now: Clock,
        keys: impl IntoIterator<Item = u64>,
    ) -> Option<usize> {
        self.apply_selected_lazy(heights, state_key, now, keys, || {})
    }

    /// Include the shared LazyLock at 0x64f01c0. Supply a closure forcing the same cell
    /// across passes. Its initializer and value are external to the tracker.
    /// A panic or poison leaves this key's watermark visible before insertion.
    pub fn apply_selected_lazy<T>(
        &mut self,
        heights: &mut BTreeMap<u64, T>,
        state_key: u64,
        now: Clock,
        keys: impl IntoIterator<Item = u64>,
        force: impl Fn(),
    ) -> Option<usize> {
        self.apply_and_prune(state_key, now, keys, force, |cutoff| {
            *heights = heights.split_off(&cutoff);
        })
    }

    /// Retain the flat history descriptor across a completed selection batch.
    /// Supply a valid ascending ring and resolved live keys in producer order.
    /// Rows carry opaque data only. Native prefix destruction is external.
    pub fn apply_flat_selected(
        &mut self,
        history: &mut VecDeque<HistoryRow>,
        state_key: u64,
        now: Clock,
        keys: impl IntoIterator<Item = u64>,
    ) -> Option<usize> {
        self.apply_and_prune(
            state_key,
            now,
            keys,
            || {},
            |cutoff| {
                let rank = history_rank(history, &cutoff);
                *history = history.split_off(rank);
            },
        )
    }

    fn apply_and_prune(
        &mut self,
        state_key: u64,
        now: Clock,
        keys: impl IntoIterator<Item = u64>,
        force: impl Fn(),
        mut retain: impl FnMut(u64),
    ) -> Option<usize> {
        let mut count = 0;
        for key in keys {
            let previous = self.watermark;
            self.watermark = previous.max(key);
            force();
            // Local snapshot rejection is outside native behavior.
            if self.pending.upsert(key, now).is_none() {
                self.watermark = previous;
                return None;
            }
            if key == state_key {
                self.match_word = 1;
            }
            // 0x5afa4e1 uses this row's key even when the maximum is higher.
            // Only the >= suffix replaces tracker +0x18. The removed
            // prefix's auxiliary return vector is discarded by the caller.
            retain(key.saturating_sub(50_000));
            count += 1;
        }
        Some(count)
    }
}

/// Inputs at the normal return from 0x537b870. Only the first word
/// and, for a live result, the last 32 bytes are interpreted.
pub struct SingleVoteResult<'a> {
    pub height: u64,
    pub submitted: &'a Digest,
    pub result: &'a [u8; 96],
}

impl PendingProducer {
    /// Continue at 0x5afab94 with the already updated vote history.
    /// Return the three initialized status bytes. An unequal digest
    /// records tag 10 at the line 123 site and still advances the tracker.
    /// Supply a stable state snapshot and the same force operation as
    /// apply_selected_lazy. Local snapshot rejection returns None.
    pub fn apply_single<T>(
        &mut self,
        heights: &mut BTreeMap<u64, T>,
        state_key: u64,
        now: Clock,
        vote: SingleVoteResult<'_>,
        record: impl FnOnce(u8),
        force: impl Fn(),
    ) -> Option<[u8; 3]> {
        vote.finish(record, |key| {
            self.apply_selected_lazy(heights, state_key, now, [key], force)
        })
    }

    /// The same result path with the physical history representation at +0x18.
    /// 0x5376580 can replace a tree with a flat suffix before the next batch.
    /// Pass a valid ordered history after admission, as for apply_history_rows.
    pub fn apply_single_history(
        &mut self,
        history: &mut VoteHistory,
        state_key: u64,
        now: Clock,
        vote: SingleVoteResult<'_>,
        record: impl FnOnce(u8),
        force: impl Fn(),
    ) -> Option<[u8; 3]> {
        vote.finish(record, |key| {
            self.apply_and_prune(state_key, now, [key], force, |cutoff| {
                *history = history.split_off(cutoff);
            })
        })
    }
}

impl SingleVoteResult<'_> {
    fn finish(
        self,
        record: impl FnOnce(u8),
        update: impl FnOnce(u64) -> Option<usize>,
    ) -> Option<[u8; 3]> {
        let marker = u64::from_le_bytes(self.result[..8].try_into().unwrap());
        let live = marker != 0x8000_0000_0000_0001;
        if live {
            if self.result[64..] != *self.submitted {
                record(10);
            }
            update(self.height)?;
        }
        Some([0xa2, 1, u8::from(live)])
    }
}

/// Physical 80-byte history row used by the flat branch at 0x4de4614.
/// The nine words model the copied extent, without dereferencing any fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct HistoryRow(pub u64, pub [u64; 9]);

#[inline(never)]
fn history_rank(rows: &VecDeque<HistoryRow>, key: &u64) -> usize {
    rows.partition_point(|row| row.0 < *key)
}

/// Tracker +0x18 after selection. Flat input must be strictly ordered.
/// The nine words are opaque except for the tree iterator stop marker.
pub enum VoteHistory {
    Tree(BTreeMap<u64, [u64; 9]>),
    Flat(VecDeque<HistoryRow>),
}

impl VoteHistory {
    /// Keep the prefix here and return the inclusive suffix. The sentinel
    /// tree branch at 0x4de5751 and 0x4de5864 tests each side separately.
    pub fn split_off(&mut self, cutoff: u64) -> Self {
        match self {
            Self::Flat(rows) => Self::Flat(rows.split_off(history_rank(rows, &cutoff))),
            Self::Tree(tree) => {
                let right = tree.split_off(&cutoff);
                if tree.len() < 32 {
                    *self = Self::demote(core::mem::take(tree));
                }
                if right.len() < 32 {
                    Self::demote(right)
                } else {
                    Self::Tree(right)
                }
            }
        }
    }

    fn demote(tree: BTreeMap<u64, [u64; 9]>) -> Self {
        // 0x5b8e9c4 reserves for the entire side. 0x5b8eb3a can
        // terminate before the corresponding 80-byte store.
        let mut rows = VecDeque::with_capacity(tree.len());
        for (key, value) in tree {
            if value[0] == 0x8000_0000_0000_0001 {
                break;
            }
            rows.push_back(HistoryRow(key, value));
        }
        Self::Flat(rows)
    }
}

impl PendingProducer {
    /// Continue the completed 0x5373e40 batch through 0x5376fc0.
    /// Supply the shared force operation as in apply_selected_lazy.
    /// Each returned descriptor replaces the history for the next row.
    pub fn apply_history_rows(
        &mut self,
        history: &mut VoteHistory,
        state_key: u64,
        now: Clock,
        rows: &[[u8; 104]],
        force: impl Fn(),
    ) -> Option<usize> {
        self.apply_and_prune(state_key, now, live_heights(rows), force, |cutoff| {
            *history = history.split_off(cutoff);
        })
    }
}

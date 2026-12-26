//! Sub-level priority-order queue splicing, in-place size modification with L4 diff emission,
//! and binary-grounded node #115 `Book`/`PerpDex`/`Slab` layout constants.
//!
//! Binary evidence (`RE-006-node115-priority-level-and-books`):
//! - `0x5911890` (`l1/src/book/book/impl_insert_order.rs:537:45`, `l1/src/book/level.rs:32:54`):
//!   inserts a resting order into its price level. Non-priority orders append at the level tail
//!   and initialize `level.cursor` (`first_non_priority` at `level + 0x20`) if `None`. Priority
//!   orders (`priority = Some(p)`) query `priority_orders` (`level + 0x50`) with
//!   `(Excluded(key), Unbounded)` via `0x4dce580` (`Reverse(priority)` then `oid` ascending),
//!   splicing via `0x58df360` before the first strictly-lower-priority (or later-OID equal-priority)
//!   order, or before `level.cursor` if none exists, then record the order in `priority_orders`
//!   (`0x4dbe910`) and append a 32-byte entry to `priority_ring` (`level + 0x30..0x48`).
//! - `0x58df360` (`l1/src/book/book_orders.rs:81,89`, `l1/src/slab/slab.rs:78`):
//!   `OrderSlab::insert_and_link` with `insert_before`, `0x110`-byte slab slots, and `0x2b8`-byte
//!   insert diff record emission.
//! - `0x58dfbc0` (`l1/src/book/book_orders.rs:137,145`, `l1/src/book/level.rs:32`):
//!   `OrderSlab::unlink` advancing `level.cursor` (`level + 0x20`) to `removed.next`, removing
//!   from `priority_orders` (`0x4de02d0`), and saturating-decrementing `level.total_sz`/`order_count`.
//! - `0x5192060` (`l1/src/book/level.rs:32`, `qtys/impl_sz.rs:9`, `qtys/mod.rs:831`): in-place order
//!   size modification with fast-return on `new_sz == old_sz`, and `sat_sub(old_sz)` ->
//!   `sat_add(new_sz)` on both `book_total` and `level.total_sz`. insert_order `0x5901dd0` calls it
//!   at `0x59031fd`, `0x5904d05` and `0x5905009` with its journal argument, and it pushes a `0x2b8`-byte
//!   record into the same journal as the insert. The copies `0x25da200` and `0x5192240` build the same
//!   record into `0x2c8`-byte journals (`RE-006-node115-modify-replace-slot-reuse`, section (d)).
//! - `0x22e7590` & `0x276e000` (`l1/src/books.rs:14,19`, `perp_dex.rs:29`):
//!   `Book` stride `0x120` (288 B) and `PerpDex` stride `0x200` (512 B).

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, Bound, VecDeque};

use node115_assets::pdi::Side;
use node115_assets::qtys::{OverflowSink, Px, Sz};
use node115_fees::UserAddress;
use node115_mid_market_order_builder::{PackedTime, time_millis};

use crate::slab::{Level, OrderRecord, OrderSlab, SlabError, SlabIndex, UnlinkResult};

/// Verified node #115 `Book<A>` element stride in `Books` (`(idx + idx*8) << 5 = 288`, `0x22e75b9`/`0x276e05c`).
pub const BOOK_STRUCT_STRIDE_BYTES: usize = 288;

/// Verified node #115 `PerpDex` element stride in `PerpDexs` (`pdi << 9 = 512`, `0x276e03d`).
pub const PERP_DEX_STRUCT_STRIDE_BYTES: usize = 512;

/// Verified node #115 `OrderSlab` slot stride (`0x110 = 272`, `0x58df3d0`/`0x58dfbe1`).
pub const SLAB_ENTRY_STRIDE_BYTES: usize = 272;

/// Verified node #115 insert diff record size (`0x2b8 = 696`, `0x58df4df`).
pub const LEVEL_INSERT_DIFF_BYTES: usize = 696;

/// Record size of the `0x2c8`-byte size-modify copies (`0x2c8 = 712`, `0x25da200` at `0x25da2a7`,
/// `0x5192240`). The copy that insert_order `0x5901dd0` calls (`0x5192060`, `0x5192107`) pushes
/// `LEVEL_INSERT_DIFF_BYTES` records into the insert's journal instead.
pub const LEVEL_MODIFY_DIFF_BYTES: usize = 712;

/// Verified node #115 per-level priority ring entry stride (`1 << 5 = 32`, `0x5911abe`).
pub const PRIORITY_RING_ENTRY_BYTES: usize = 32;

/// Fallback when decoding a missing Locus `msc.apw` (#115 0x3290413, 0x332fc27).
/// Pass a supplied window through to `expire_priority` even when it is zero.
pub const DEFAULT_PRIORITY_WINDOW_SECONDS: f64 = 0.4;

/// Ordering key for node #115 `level.priority_orders` (`0x4dce5c7..0x4dce629`):
/// sorts primarily by **`priority` descending** (`Reverse(priority)`), breaking ties by
/// **`oid` ascending** (strict FIFO within equal priority).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityKey {
    pub oid: u64,
    pub priority: u32,
}

impl Ord for PriorityKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        Reverse(self.priority)
            .cmp(&Reverse(other.priority))
            .then_with(|| self.oid.cmp(&other.oid))
    }
}

impl PartialOrd for PriorityKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Logical projection of the 32-byte ring record pushed at `0x5911a80..0x5911ad4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityRingEntry {
    pub oid: u64,
    pub priority: u32,
    pub timestamp: u64,
}

/// Logical projection of the `0x2b8`-byte L4 book-level diff records that the insert (`0x58df360`),
/// the unlink (`0x58dff20`) and the size modify (`0x5192060`) push into the book step's journal.
///
/// `asset` is the book's `asset` field (`Book + 0x110`, serde field 4 of
/// `struct Book with 8 elements`). The caller passes it to the insert (`0x58df360`, RDX), to
/// the unlink (`0x58dff20`, RCX) and to the size modify (`0x5192060`, RSI), and each stores it at
/// record `+0x28`. The insert record has no timestamp, the removal record has no size, and the
/// size-modify record has no timestamp
/// (`RE-006-node115-modify-replace-slot-reuse`, sections (c) and (d)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LevelDiffEvent {
    OrderInserted {
        oid: u64,
        user: UserAddress,
        side: Side,
        px: Px,
        sz: Sz,
        insert_before_oid: Option<u64>,
        asset: u64,
    },
    OrderSizeModified {
        oid: u64,
        user: UserAddress,
        side: Side,
        px: Px,
        old_sz: Sz,
        new_sz: Sz,
        asset: u64,
    },
    OrderRemoved {
        oid: u64,
        user: UserAddress,
        side: Side,
        px: Px,
        asset: u64,
    },
}

/// Sub-level priority-aware FIFO queue matching `#115` `0x5911890`, `0x58df360`, `0x58dfbc0`,
/// and `0x25da200`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PriorityLevelQueue {
    pub level: Level,
    /// `level + 0x50`: priority orders indexed by `(Reverse(priority), oid) -> SlabIndex`.
    pub priority_orders: BTreeMap<PriorityKey, SlabIndex>,
    /// `level + 0x30..0x48`: chronological ring of priority insertions.
    pub priority_ring: VecDeque<PriorityRingEntry>,
}

impl PriorityLevelQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Age priority before selecting an insertion point (#115 0x23fea20).
    /// Supply the caller's time and the stored timestamps in epoch milliseconds.
    /// Only insertion eligibility changes, never slab links or resting quantities.
    pub fn expire_priority(&mut self, slab: &OrderSlab, now_ms: u64, window_seconds: f64) {
        let millis = (window_seconds * 1000.0).round();
        let delay = if millis.is_finite() { millis as u64 } else { 0 };
        let due = |start: u64| start.saturating_add(delay) <= now_ms;

        // 0x23fea43 and 0x23ff380: an invalid first slot alone does not reset
        // priority. Crossing even one ordinary order protects everything before it.
        let mut crossed = false;
        while let Some(slot) = self.level.cursor {
            match slab.get(slot) {
                Some(record) if due(record.timestamp) => {
                    self.level.cursor = record.next;
                    crossed = true;
                }
                Some(_) => break,
                None => {
                    self.level.cursor = None;
                    break;
                }
            }
        }
        if crossed {
            self.priority_orders.clear();
            self.priority_ring.clear();
            return;
        }

        // 0x23fed41..0x23fef58: consume in ring order. Only a live key
        // establishes a cutoff in the separately sorted insertion index.
        while self
            .priority_ring
            .front()
            .is_some_and(|entry| due(entry.timestamp))
        {
            let entry = self.priority_ring.pop_front().unwrap();
            let cutoff = PriorityKey {
                oid: entry.oid,
                priority: entry.priority,
            };
            if self.priority_orders.remove(&cutoff).is_none() {
                continue;
            }
            while let Some(first) = self.priority_orders.first_entry() {
                if first.key() >= &cutoff {
                    break;
                }
                first.remove();
            }
        }
    }

    /// Resting branch of #115 0x23ebea0 for a selected price level.
    /// The order already carries the builder's epoch milliseconds (+0x98,
    /// slab +0xb8). The later Locus +0x60 sample at 0x23ee127 supplies both
    /// expiry and the logical ring timestamp, even if the two samples differ.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_resting_at(
        &mut self,
        slab: &mut OrderSlab,
        order: OrderRecord,
        priority: Option<u32>,
        now: PackedTime,
        window_seconds: f64,
        asset: u64,
        book_total: &mut Sz,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> Result<SlabIndex, SlabError> {
        // The price guard at 0x23ee233 precedes any change to priority.
        if (order.limit_px.raw() as i64) < 0 {
            return Err(SlabError::NegativePriceKey);
        }
        let now_ms = time_millis(now);
        self.expire_priority(slab, now_ms, window_seconds);
        self.insert_resting(
            slab, order, priority, now_ms, asset, book_total, diffs, sink,
        )
    }

    /// Insert a resting order with optional `priority`, matching `#115` `0x5911890` -> `0x58df360`.
    ///
    /// `asset` is the owning book's `asset` (`[book+0x110]`). Ring append loads it at `0x59118c5`
    /// and the insert stores it at record `+0x28` (`0x58df4b2`). `timestamp` only feeds the
    /// priority ring entry.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_resting(
        &mut self,
        slab: &mut OrderSlab,
        order: OrderRecord,
        priority: Option<u32>,
        timestamp: u64,
        asset: u64,
        book_total: &mut Sz,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> Result<SlabIndex, SlabError> {
        let (slot, insert_before_oid) =
            self.link_resting(slab, order, priority, timestamp, book_total, sink)?;
        let row = slab.get(slot).ok_or(SlabError::MissingNeighbour(slot))?;
        diffs.push(LevelDiffEvent::OrderInserted {
            oid: row.oid,
            user: row.user,
            side: row.side,
            px: row.limit_px,
            sz: row.sz,
            insert_before_oid,
            asset,
        });
        Ok(slot)
    }

    /// Shared with the perpetual caller at 0x23ee90e. It needs the ID of
    /// the successor for the level record before returning to the exchange.
    pub(crate) fn link_resting(
        &mut self,
        slab: &mut OrderSlab,
        order: OrderRecord,
        priority: Option<u32>,
        timestamp: u64,
        book_total: &mut Sz,
        sink: &mut impl OverflowSink,
    ) -> Result<(SlabIndex, Option<u64>), SlabError> {
        if (order.limit_px.raw() as i64) < 0 {
            return Err(SlabError::NegativePriceKey);
        }
        let oid = order.oid;
        let Some(priority) = priority else {
            let slot = slab.insert_and_link(order, &mut self.level, None, book_total, sink)?;
            self.level.cursor.get_or_insert(slot);
            return Ok((slot, None));
        };
        let key = PriorityKey { oid, priority };
        // The splice target must be the live order the index (or cursor)
        // names: a stale entry whose slot was freed and reused would
        // splice this order before an unrelated order, and a vacant
        // cursor would silently tail-append it behind the orders it
        // should precede. Reject before mutating slab, level, index,
        // ring, or totals (the `0x5911890` splice only ever names a
        // live level slot).
        let insert_before = match self
            .priority_orders
            .range((Bound::Excluded(key), Bound::Unbounded))
            .next()
        {
            Some((indexed_key, &slot)) => {
                if slab.get(slot).map(|record| record.oid) != Some(indexed_key.oid) {
                    return Err(SlabError::MissingNeighbour(slot));
                }
                Some(slot)
            }
            None => match self.level.cursor {
                Some(slot) if slab.get(slot).is_none() => {
                    return Err(SlabError::MissingNeighbour(slot));
                }
                cursor => cursor,
            },
        };
        let insert_before_oid = insert_before.and_then(|s| slab.get(s).map(|r| r.oid));
        let slot = slab.insert_and_link(order, &mut self.level, insert_before, book_total, sink)?;
        self.priority_orders.insert(key, slot);
        self.priority_ring.push_back(PriorityRingEntry {
            oid,
            priority,
            timestamp,
        });
        Ok((slot, insert_before_oid))
    }

    /// Modify a resting order's size in place, matching `#115` `0x5192060` (`l1/src/book/level.rs:32`).
    ///
    /// Returns `Ok(false)` on fast no-op (`new_sz == old_sz`), `Ok(true)` after emitting an
    /// `OrderSizeModified` diff and updating both `book_total` and `level.total_sz` via
    /// `sat_sub(old_sz)` -> `sat_add(new_sz)`. `asset` is the owning book's `asset`
    /// (`[book+0x110]`, RSI at `0x5904d05` and `0x5905009`), stored at record `+0x28` (`0x51920dc`).
    #[allow(clippy::too_many_arguments)]
    pub fn modify_order_sz(
        &mut self,
        slab: &mut OrderSlab,
        slot: SlabIndex,
        new_sz: Sz,
        asset: u64,
        book_total: &mut Sz,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> Result<bool, SlabError> {
        let Some(rec) = slab.get_mut(slot) else {
            return Ok(false);
        };
        Ok(rec.modify_sz(
            new_sz,
            asset,
            book_total,
            Some(&mut self.level),
            diffs,
            sink,
        ))
    }

    /// Cancel on a selected level with the resting order's priority tag.
    /// At #115 0x23cf954 expiry still sees the occupied slot and live key.
    /// Unlinking first would turn a due key into a stale ring entry and
    /// let a later priority insertion jump its predecessors.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_order_at(
        &mut self,
        slab: &mut OrderSlab,
        slot: SlabIndex,
        priority: Option<u32>,
        now: PackedTime,
        window_seconds: f64,
        asset: u64,
        book_total: &mut Sz,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<UnlinkResult>, SlabError> {
        // 0x23cf52f..0x23cf55e screens the slot before looking up the level.
        let Some(order) = slab.get(slot) else {
            return Ok(None);
        };
        if (order.limit_px.raw() as i64) < 0 {
            return Err(SlabError::NegativePriceKey);
        }
        self.expire_priority(slab, time_millis(now), window_seconds);
        self.remove_order(slab, slot, priority, asset, book_total, diffs, sink)
    }

    /// Remove `slot` from the slab, level doubly-linked list, and `priority_orders` map
    /// (when `priority = Some(p)`), matching `#115` `0x58dfbc0`.
    ///
    /// `asset` is the owning book's `asset` (`[book+0x110]`). Both unlink twins store their RCX
    /// argument at record `+0x28`. For `0x58dff20`, the removal `0x58e2a80` passes `[book+0x110]`
    /// (`0x58e314b`), and the store is at `0x58e0017`. The record has no size field.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_order(
        &mut self,
        slab: &mut OrderSlab,
        slot: SlabIndex,
        priority: Option<u32>,
        asset: u64,
        book_total: &mut Sz,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<UnlinkResult>, SlabError> {
        let Some(res) = slab.unlink(slot, Some(&mut self.level), book_total, sink)? else {
            return Ok(None);
        };
        if let Some(prio) = priority {
            self.priority_orders.remove(&PriorityKey {
                oid: res.removed.oid,
                priority: prio,
            });
        }
        diffs.push(LevelDiffEvent::OrderRemoved {
            oid: res.removed.oid,
            user: res.removed.user,
            side: res.removed.side,
            px: res.removed.limit_px,
            asset,
        });
        Ok(Some(res))
    }
}

impl OrderRecord {
    /// Apply the #115 size change at 0x5192060 to an occupied record.
    ///
    /// # Panics
    /// With no level, a changed size and a sign-set price reach the unwrap
    /// at 0x25da397 after the record, diff and book total have been updated.
    pub fn modify_sz(
        &mut self,
        new_sz: Sz,
        asset: u64,
        book_total: &mut Sz,
        level: Option<&mut Level>,
        diffs: &mut Vec<LevelDiffEvent>,
        sink: &mut impl OverflowSink,
    ) -> bool {
        let old_sz = self.sz;
        if new_sz == old_sz {
            return false;
        }
        self.sz = new_sz;
        diffs.push(LevelDiffEvent::OrderSizeModified {
            oid: self.oid,
            user: self.user,
            side: self.side,
            px: self.limit_px,
            old_sz,
            new_sz,
            asset,
        });

        if let Some(level) = level {
            level.replace_size(book_total, old_sz, new_sz, sink);
        } else {
            *book_total = book_total.sat_sub(old_sz, sink).sat_add(new_sz, sink);
            // Only null r9 reaches the signed comparison at 0x25da35e.
            u64::try_from(self.limit_px.raw() as i64).unwrap();
        }
        true
    }
}

#[test]
fn default_priority_window_expires_at_400_ms() {
    let mut queue = PriorityLevelQueue::new();
    let slab = OrderSlab::default();
    // A cancelled order can still have a ring entry until its deadline.
    queue.priority_ring.push_back(PriorityRingEntry {
        oid: 7,
        priority: 1,
        timestamp: 1_000,
    });
    queue.expire_priority(&slab, 1_399, DEFAULT_PRIORITY_WINDOW_SECONDS);
    assert_eq!(queue.priority_ring.len(), 1);
    queue.expire_priority(&slab, 1_400, DEFAULT_PRIORITY_WINDOW_SECONDS);
    assert!(queue.priority_ring.is_empty());
}

//! Node #115 `l1/src/bridge2.rs:477` deposit validator statistics updater
//! (`0x5afedf0` / `0x5aff7c0` twins).
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//! Evidence: `research/work-items/RE-011-i3917-bridge-stats-emulation-115/`
//!
//! Both `.eh_frame` FDEs (`0x5afedf0..0x5aff7bd` and `0x5aff7c0..0x5b0018d`,
//! 2,509 B / 518 instructions each) are monomorphizations of a single generic
//! `Bridge2` method differing only in the 4th-argument context's `IndexMap<H160, Val>`
//! field offset (`+0x14d8` in Twin A vs `+0x968` in Twin B) and the closure
//! monomorphization passed to `SmallMap::retain` (`0x4de2a50` vs `0x4de15e0`).
//!
//! Exact execution order proven by offline x86-64 emulation:
//! 1. Prune `self.dvs` (`Bridge2 +0x180`) to entries present in `all_members`
//!    (`0x4de2a50` / `0x4de15e0`), even if no pending deposit matures.
//! 2. Loop on `pop_matured_event` (`0x57f2610` over `self.dvp` at `+0x60`,
//!    `self.dvpd` at `+0x1c0`, and `cur_time`; `None` encoded as niche tag `6`
//!    at `+0x48` of the 80-byte return slot).
//! 3. For each popped `(ts, event)`:
//!    - Call `take_deposit_signers` (`0x53758a0` on `self.eth_id_to_deposit_votes`
//!      at `+0x18`, passing caller `Location` `l1/src/bridge2.rs:477:60` at `0x64bc8a8`).
//!    - Unconditionally store `ts` into `self.lfd` (`Bridge2 +0x1d8`), even when
//!      `take_deposit_signers` returns `None`.
//!    - If `Some(signers)`:
//!      - For every signer in `signers`, look up the signer in `ctx`'s
//!        `IndexMap<H160, Val>` (stride `0x60`, key at `+0x48`, counter at `+0x10`)
//!        and decrement the `u64` counter by `2` (saturating).
//!      - For every member `addr` in `all_members`, obtain or insert default
//!        `DvsValue` in `self.dvs` (`0x4dc7930` + `0x4da4470`):
//!        - `ne = ne.saturating_add(1)` (always)
//!        - if `signers.contains(&addr)`: `nv = nv.saturating_add(1)`, `ms = None`
//!        - else if `ms.is_none()`: `ms = Some(ts)` (existing `Some` is preserved).

use std::collections::{BTreeMap, BTreeSet};

use crate::dvp::{matures_at, DvpRecord};
use crate::dvs::DvsValue;
use crate::eth_event::EthEventId;
use crate::machine::{Bridge2State, BridgeTime, EthEventKey};
use crate::small_map::{Entry, SmallMap};

/// Exact `.eh_frame` half-open extent `[start, end)` of bridge statistics Twin A (`2,509 B`).
pub const BRIDGE_STATS_TWIN_A_RANGE: (u64, u64) = (0x5afedf0, 0x5aff7bd);

/// Exact `.eh_frame` half-open extent `[start, end)` of bridge statistics Twin B (`2,509 B`).
pub const BRIDGE_STATS_TWIN_B_RANGE: (u64, u64) = (0x5aff7c0, 0x5b0018d);

/// Byte offset of `IndexMap<H160, Val>` inside the 4th-argument context of Twin A (`0x5afedf0`).
pub const BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A: usize = 0x14d8;

/// Byte offset of `IndexMap<H160, Val>` inside the 4th-argument context of Twin B (`0x5aff7c0`).
pub const BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B: usize = 0x968;

/// Byte stride of each `IndexMap<H160, Val>` bucket (`0x60` = 96 B, `lea (%rdi,%rdi,2); shl $5`).
pub const BRIDGE_STATS_INDEXMAP_BUCKET_STRIDE: usize = 0x60;

/// Byte offset of the decremented `u64` counter inside an `IndexMap<H160, Val>` bucket (`+0x10`).
pub const BRIDGE_STATS_INDEXMAP_COUNTER_OFFSET: usize = 0x10;

/// Byte offset of the 20-byte `H160` key inside an `IndexMap<H160, Val>` bucket (`+0x48`).
pub const BRIDGE_STATS_INDEXMAP_KEY_OFFSET: usize = 0x48;

/// Amount subtracted (saturating) from each signer's context counter (`sub $0x2, %rcx; cmovae`).
pub const BRIDGE_STATS_SIGNER_COUNTER_DECREMENT: u64 = 2;

/// `#[track_caller]` `Location` passed to `0x53758a0` (`0x64bc8a8` via `.rela.dyn`).
pub const BRIDGE_STATS_CALLER_LOCATION: (&str, u32, u32) = ("l1/src/bridge2.rs", 477, 60);

/// Niche discriminant byte written at `+0x48` of the 80-byte `Option<DvpRecord>` slot
/// when `0x57f2610` returns `None` (`cmpb $0x6, 0x198(%rsp)`).
pub const BRIDGE_STATS_DVP_NONE_NICHE_TAG: u8 = 6;

/// Identifies which of the two monomorphized `#115` bridge statistics twins is referenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BridgeStatsTwin {
    /// `0x5afedf0..0x5aff7bd`: context `IndexMap` at `ctx + 0x14d8`, caller `0x54a9c70` (`0x54b3e09`).
    TwinA,
    /// `0x5aff7c0..0x5b0018d`: context `IndexMap` at `ctx + 0x968`, caller `0x54b66b0` (`0x54c03d3`).
    TwinB,
}

impl BridgeStatsTwin {
    /// Exact `.eh_frame` half-open `[start, end)` extent of this twin in node `#115`.
    #[inline]
    pub const fn fde_range(self) -> (u64, u64) {
        match self {
            Self::TwinA => BRIDGE_STATS_TWIN_A_RANGE,
            Self::TwinB => BRIDGE_STATS_TWIN_B_RANGE,
        }
    }

    /// Byte offset of the context's `IndexMap<H160, Val>` field for this twin.
    #[inline]
    pub const fn ctx_indexmap_offset(self) -> usize {
        match self {
            Self::TwinA => BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A,
            Self::TwinB => BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B,
        }
    }
}

/// Mutable lookup surface of the 4th-argument context (`ctx.vals.get_mut(&signer)`).
pub trait BridgeStatsContext {
    /// Returns a mutable reference to the `u64` counter stored at bucket `+0x10`
    /// for `signer`, or `None` if `signer` is absent from the context map.
    fn validator_counter_mut(&mut self, signer: &[u8; 20]) -> Option<&mut u64>;
}

/// Order-preserving address-to-counter map modeling the context `IndexMap<H160, Val>`
/// accessed by both `0x5afedf0` (`+0x14d8`) and `0x5aff7c0` (`+0x968`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorCounterMap {
    entries: Vec<([u8; 20], u64)>,
    indices: BTreeMap<[u8; 20], usize>,
}

impl ValidatorCounterMap {
    /// Constructs an empty counter map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates a validator counter while preserving insertion order.
    pub fn insert(&mut self, addr: [u8; 20], counter: u64) -> Option<u64> {
        if let Some(&idx) = self.indices.get(&addr) {
            let prev = self.entries[idx].1;
            self.entries[idx].1 = counter;
            Some(prev)
        } else {
            let idx = self.entries.len();
            self.entries.push((addr, counter));
            self.indices.insert(addr, idx);
            None
        }
    }

    /// Returns the stored counter for `addr`, if present.
    pub fn get(&self, addr: &[u8; 20]) -> Option<u64> {
        self.indices.get(addr).map(|&idx| self.entries[idx].1)
    }

    /// Returns the entries in insertion order.
    pub fn entries(&self) -> &[([u8; 20], u64)] {
        &self.entries
    }

    /// Number of entries in the map.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the map contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl BridgeStatsContext for ValidatorCounterMap {
    #[inline]
    fn validator_counter_mut(&mut self, signer: &[u8; 20]) -> Option<&mut u64> {
        let &idx = self.indices.get(signer)?;
        Some(&mut self.entries[idx].1)
    }
}

/// Execution telemetry returned by [`update_deposit_validator_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeStatsUpdateSummary {
    /// Number of matured `(BridgeTime, EthEventId)` records popped from `dvp`.
    pub events_popped: usize,
    /// Number of popped events for which `0x53758a0` returned `Some(signers)`.
    pub events_with_signers: usize,
    /// Number of context counter lookups that matched a validator entry.
    pub signer_counter_hits: usize,
}

/// Reconstructed body of node `#115` bridge statistics twins `0x5afedf0` / `0x5aff7c0`
/// (`l1/src/bridge2.rs:477`).
///
/// Prunes `dvs` against `all_members`, then drains every matured deposit event from
/// `pop_matured_event` (`0x57f2610`), updating `lfd`, decrementing signer counters
/// in `ctx` by [`BRIDGE_STATS_SIGNER_COUNTER_DECREMENT`] (saturating), and updating
/// every active member's [`DvsValue`] (`nv`, `ne`, `ms`).
pub fn update_deposit_validator_stats<C, Pop, TakeSigners>(
    dvs: &mut SmallMap<[u8; 20], DvsValue>,
    lfd: &mut Option<BridgeTime>,
    all_members: &BTreeSet<[u8; 20]>,
    ctx: &mut C,
    mut pop_matured_event: Pop,
    mut take_deposit_signers: TakeSigners,
) -> BridgeStatsUpdateSummary
where
    C: BridgeStatsContext,
    Pop: FnMut() -> Option<DvpRecord>,
    TakeSigners: FnMut(&EthEventId) -> Option<BTreeSet<[u8; 20]>>,
{
    dvs.retain(|addr, _| all_members.contains(addr));

    let mut summary = BridgeStatsUpdateSummary::default();
    while let Some((ts, event)) = pop_matured_event() {
        summary.events_popped += 1;
        let signers_opt = take_deposit_signers(&event);
        *lfd = Some(ts);

        if let Some(signers) = signers_opt {
            summary.events_with_signers += 1;
            for signer in &signers {
                if let Some(counter) = ctx.validator_counter_mut(signer) {
                    *counter = counter.saturating_sub(BRIDGE_STATS_SIGNER_COUNTER_DECREMENT);
                    summary.signer_counter_hits += 1;
                }
            }
            for &addr in all_members {
                let entry = match dvs.entry(addr) {
                    Entry::Occupied(occupied) => occupied.into_mut(),
                    Entry::Vacant(vacant) => vacant.insert(DvsValue::default()),
                };
                entry.ne = entry.ne.saturating_add(1);
                if signers.contains(&addr) {
                    entry.nv = entry.nv.saturating_add(1);
                    entry.ms = None;
                } else if entry.ms.is_none() {
                    entry.ms = Some(ts);
                }
            }
        }
    }
    summary
}

impl Bridge2State {
    /// `0x5afedf0` / `0x5aff7c0` with their callees: take every deposit out of `dvp` that finished
    /// at least `dvpd` seconds before the block time `now`, drop its votes, and count for each
    /// address of `all_members` whether it reported the deposit. Only the head of the ring is
    /// looked at, so a record waits for all earlier ones (`0x57f2610`).
    pub fn settle_deposits(
        &mut self,
        all_members: &BTreeSet<[u8; 20]>,
        ctx: &mut impl BridgeStatsContext,
        now: BridgeTime,
    ) -> BridgeStatsUpdateSummary {
        let Self { dvs, lfd, dvp, dvpd, eth_id_to_deposit_votes, .. } = self;
        update_deposit_validator_stats(
            dvs,
            lfd,
            all_members,
            ctx,
            || dvp.pop_front_if(|(time, _)| matures_at(time, *dvpd) <= now),
            |event| eth_id_to_deposit_votes.take_member_voters(&EthEventKey::from(event)),
        )
    }

    /// Runs the reconstructed `#115` `0x5afedf0` / `0x5aff7c0` deposit validator
    /// statistics pass against `self.dvs` (`+0x180`) and `self.lfd` (`+0x1d8`).
    pub fn update_deposit_validator_stats<C, Pop, TakeSigners>(
        &mut self,
        all_members: &BTreeSet<[u8; 20]>,
        ctx: &mut C,
        pop_matured_event: Pop,
        take_deposit_signers: TakeSigners,
    ) -> BridgeStatsUpdateSummary
    where
        C: BridgeStatsContext,
        Pop: FnMut() -> Option<DvpRecord>,
        TakeSigners: FnMut(&EthEventId) -> Option<BTreeSet<[u8; 20]>>,
    {
        update_deposit_validator_stats(
            &mut self.dvs,
            &mut self.lfd,
            all_members,
            ctx,
            pop_matured_event,
            take_deposit_signers,
        )
    }
}

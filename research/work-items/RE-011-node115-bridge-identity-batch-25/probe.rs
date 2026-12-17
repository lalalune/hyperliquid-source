//! Probe for 11 previously unregistered node #115 bridge FDEs:
//! - 0x4353110: saturating stake sum over SmallMap<[u8; 32], u64> iterator
//! - 0x35beca0 / 0x45544d0: EthKey -> UniqueKeyState<UserUsd> BTree search & VecDeque binary_search_by
//! - 0x3ccbbb0 / 0x35be700 / 0x4556720 / 0x45450e0: bridge::small_map::SmallMap<EthKey, FinishedDeposit>::entry and lookup callees
//! - 0x451f3b0: BTreeSet<[u8; 20]>::from_iter over SmallMap<[u8; 20], ()> keys
//! - 0x4557490: VecDeque<(WithdrawalKey, BridgeTime)>::binary_search_by
//! - 0x46ef6d0: Display forwarding via write!(f, "{self:?}")
//! - 0x54c9b80: LazyLock + saturating_add(50_000) freeze-height range check
//!
//! Pure std + local `bridge` crate (zero crates.io dependencies).
#![allow(dead_code)]

use bridge::finalize_vote::WithdrawalKey;
use bridge::small_map::{Entry, SmallMap};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, vec_deque, BTreeSet};
use std::fmt;
use std::num::NonZeroI32;
use std::sync::LazyLock;

struct Native;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 8 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Native {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        if f == 0 {
            unsafe { _rjem_malloc(l.size()) }
        } else {
            unsafe { _rjem_mallocx(l.size(), f) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, l: Layout) {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { _rjem_sdallocx(at, l.size(), f) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        let f = layout_to_flags(l.align(), new_size);
        if f == 0 {
            unsafe { _rjem_realloc(ptr, new_size) }
        } else {
            unsafe { _rjem_rallocx(ptr, new_size, f) }
        }
    }
}

#[global_allocator]
static NATIVE: Native = Native;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvTag {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthKey {
    pub block_number: u64,
    pub t: u64,
    pub tag: EvTag,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct BridgeTime {
    pub days: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct FinishedDeposit {
    pub usd: u64,
    pub finalized_time: BridgeTime,
    pub user: [u8; 20],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UserUsd {
    pub user: [u8; 20],
    pub usd: u64,
}

pub struct VotersLocal<A, B, Sig> {
    pub b: SmallMap<B, Sig>,
    pub a: SmallMap<A, Sig>,
}

pub struct UniqueKeyState<V, A, B, Sig> {
    pub unique_v: Option<V>,
    pub v_to_voters: SmallMap<V, VotersLocal<A, B, Sig>>,
}

pub struct TrackerRust<K, V, A, B, Sig> {
    pub name: String,
    pub entries: SmallMap<K, UniqueKeyState<V, A, B, Sig>>,
    pub f0: f64,
    pub f1: f64,
}

// --- 1) 0x4353110 (374 B): saturating stake sum over MapIter<[u8; 32], u64> ---
pub enum MapIter<'a, K, V> {
    Flat(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Flat(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Tree(rows) => tree_step(rows),
        }
    }
}

#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}

#[inline(never)]
#[no_mangle]
pub fn sat_sum_3110(rows: MapIter<'_, [u8; 32], u64>) -> u64 {
    let mut total = 0u64;
    for stake in rows.map(|(_, stake)| stake).map(|stake| *stake) {
        let (sum, carry) = total.overflowing_add(stake);
        total = if carry {
            total.saturating_add(stake)
        } else {
            sum
        };
    }
    total
}

// --- 2) 0x35beca0 (376 B) + 0x45544d0 (311 B): EthKey -> UniqueKeyState<UserUsd> ---
#[inline]
fn sm_get<'a, K: Ord, V>(m: &'a SmallMap<K, V>, k: &K) -> Option<&'a V> {
    match m {
        SmallMap::Flat(rows) => rows
            .binary_search_by(|r| r.0.cmp(k))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|r| &r.1),
        SmallMap::Tree(tree) => tree.get(k),
    }
}

#[inline]
fn sm_contains_key<K: Ord, V>(m: &SmallMap<K, V>, k: &K) -> bool {
    match m {
        SmallMap::Flat(rows) => rows.binary_search_by(|r| r.0.cmp(k)).is_ok(),
        SmallMap::Tree(tree) => tree.contains_key(k),
    }
}

#[inline(never)]
#[no_mangle]
pub fn has_vote_probe(
    tracker: &TrackerRust<EthKey, UserUsd, [u8; 20], [u8; 32], ()>,
    key: &EthKey,
    val: &UserUsd,
) -> bool {
    sm_get(&tracker.entries, key).is_some_and(|e| sm_contains_key(&e.v_to_voters, val))
}

// --- 3) 0x3ccbbb0 (1,181 B) + 0x35be700 (376 B) + 0x4556720 (297 B) + 0x45450e0 (414 B) ---
#[inline(never)]
#[no_mangle]
pub fn finished_deposit_entry_3ccbbb0(
    map: &mut SmallMap<EthKey, FinishedDeposit>,
    key: EthKey,
    val: FinishedDeposit,
) -> bool {
    match map.entry(key) {
        Entry::Occupied(_) => false,
        Entry::Vacant(v) => {
            v.insert(val);
            true
        }
    }
}

// --- 4) 0x4557490 (812 B): VecDeque<(WithdrawalKey, BridgeTime)>::binary_search_by ---
#[no_mangle]
pub static FINISHED_WITHDRAWAL_INSERT: fn(
    &mut SmallMap<WithdrawalKey, BridgeTime>,
    WithdrawalKey,
    BridgeTime,
) -> Option<BridgeTime> = SmallMap::insert;

// --- 5) 0x451f3b0 (425 B): BTreeSet<[u8; 20]>::from_iter over SmallMap<[u8; 20], ()> keys ---
#[inline(never)]
#[no_mangle]
pub fn collect_hot_voters_451f3b0(m: &SmallMap<[u8; 20], ()>) -> BTreeSet<[u8; 20]> {
    m.keys().copied().collect()
}

// --- 6) 0x46ef6d0 (58 B): Display forwarding via write!(f, "{self:?}") ---
pub struct DebugDisplay;

impl fmt::Debug for DebugDisplay {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DebugDisplay")
    }
}

impl fmt::Display for DebugDisplay {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[no_mangle]
pub static DISPLAY_46EF6D0: fn(&DebugDisplay, &mut fmt::Formatter<'_>) -> fmt::Result =
    <DebugDisplay as fmt::Display>::fmt;

// --- 7) 0x54c9b80 (235 B): LazyLock + saturating_add(50_000) freeze-height range check ---
#[repr(C)]
pub struct FreezeState {
    pub pad0: [u8; 0x28],
    pub base: u64,
    pub pad1: [u8; 0x1c58 - 0x30],
    pub pending: Option<u64>,
}

#[repr(u16)]
pub enum FreezeErr {
    Pad([u128; 6]) = 0,
    OutOfRange(u64) = 0x76,
    AlreadyQueued(u64) = 0x77,
    Last = 417,
}

static FREEZE_LAZY: LazyLock<[u64; 3]> = LazyLock::new(|| std::hint::black_box([1, 2, 3]));

#[inline(never)]
#[no_mangle]
pub fn set_freeze_54c9b80(state: &mut FreezeState, target: u64) -> Result<(), FreezeErr> {
    let _ = *FREEZE_LAZY;
    if let Some(prev) = state.pending {
        if target >= prev {
            return Err(FreezeErr::AlreadyQueued(prev));
        }
    }
    let base = state.base;
    if target < base {
        return Err(FreezeErr::OutOfRange(target));
    }
    let (sum, carry) = base.overflowing_add(50_000);
    let max = if carry {
        base.saturating_add(50_000)
    } else {
        sum
    };
    if target <= max {
        state.pending = Some(target);
        Ok(())
    } else {
        Err(FreezeErr::OutOfRange(target))
    }
}

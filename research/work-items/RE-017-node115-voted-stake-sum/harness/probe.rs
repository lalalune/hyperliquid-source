//! Clean-room probe for node #115 bridge pruning, quorum, and member range
//! checks. Derived from RE-011-node115-bridge-identity-batch-24/probe.rs for RE-017-node115-voted-stake-sum

use bridge::finalize_set::members::Members;
use bridge::small_map::SmallMap;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, btree_set, vec_deque, VecDeque};
use std::num::NonZeroI32;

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
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let flags = layout_to_flags(layout.align(), layout.size());
        if flags == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), flags) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        let flags = layout_to_flags(layout.align(), layout.size());
        unsafe { _rjem_sdallocx(at, layout.size(), flags) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let flags = layout_to_flags(layout.align(), new_size);
        if flags == 0 {
            unsafe { _rjem_realloc(ptr, new_size) }
        } else {
            unsafe { _rjem_rallocx(ptr, new_size, flags) }
        }
    }
}

#[global_allocator]
static NATIVE: Native = Native;

#[repr(u16)]
pub enum Failure {
    Payload([u128; 6]) = 0,
    AmountOutOfRange(u64) = 0x154,
    Last = 417,
}

#[repr(C)]
pub struct UpdateCheck {
    pub members: Members,
    pub epoch: u64,
}

const MAX_VAL: u64 = 0x0ccc_cccc_cccc_cccc;

#[no_mangle]
pub static MEMBERS_CLONE: fn(&Members) -> Members = <Members as Clone>::clone;
#[no_mangle]
pub static MEMBERS_EQ: fn(&Members, &Members) -> bool = <Members as PartialEq>::eq;

/// `0x364cc80` (614 B): checks that every validator power and the target epoch
/// fit below `0x0ccc_cccc_cccc_cccc`.
#[inline(never)]
#[no_mangle]
pub fn check_range_m(update: &UpdateCheck) -> Result<(), Failure> {
    let epoch = update.epoch;
    update.members.iter().try_for_each(|row| {
        if row.power < MAX_VAL {
            Ok(())
        } else {
            Err(Failure::AmountOutOfRange(row.power))
        }
    })?;
    if epoch < MAX_VAL {
        Ok(())
    } else {
        Err(Failure::AmountOutOfRange(epoch))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvTag {
    A,
    B,
    C,
    D,
    E,
    F,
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

#[repr(C)]
pub struct FinishedDeposit {
    pub pad0: u64,
    pub finalized_time: BridgeTime,
    pub pad1: [u8; 20],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawKey {
    pub address: [u8; 20],
    pub word: u64,
}

#[repr(C)]
pub struct BridgePruneView {
    pub pad_head: [u8; 0x160],
    pub finished_deposits_data: SmallMap<EthKey, FinishedDeposit>,
    pub pad_mid: [u8; 0x20],
    pub finished_withdrawal_to_time: SmallMap<WithdrawKey, BridgeTime>,
    pub pad_tail: [u8; 0x10],
    pub last_pruned_deposit_block_number: u64,
}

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
            Self::Tree(rows) => {
                #[inline(never)]
                fn step<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
                    it.next()
                }
                step(rows)
            }
        }
    }
}

/// `0x44d7860` (688 B): advances `last_pruned_deposit_block_number` and retains
/// deposits and withdrawals newer than the cutoff.
#[inline(never)]
#[no_mangle]
pub fn prune_44d7860(view: &mut BridgePruneView, cutoff: &BridgeTime) {
    let mut max_block = view.last_pruned_deposit_block_number;
    let it = match &view.finished_deposits_data {
        SmallMap::Flat(rows) => MapIter::Flat(rows.iter()),
        SmallMap::Tree(tree) => MapIter::Tree(tree.iter()),
    };
    for (event, deposit) in it {
        if deposit.finalized_time <= *cutoff {
            max_block = max_block.max(event.block_number);
        }
    }
    view.finished_deposits_data
        .retain(|event, _| event.block_number > max_block);
    view.finished_withdrawal_to_time
        .retain(|_, time| *time > *cutoff);
    view.last_pruned_deposit_block_number = max_block;
}

#[inline(never)]
fn bset_next<'a>(it: &mut btree_set::Iter<'a, [u8; 32]>) -> Option<&'a [u8; 32]> {
    it.next()
}

#[inline(never)]
fn bsearch_stake(rows: &VecDeque<([u8; 32], u64)>, key: &[u8; 32]) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}

#[repr(C)]
pub struct VotedIter<'a> {
    pub it: btree_set::Iter<'a, [u8; 32]>,
    pub stakes: &'a SmallMap<[u8; 32], u64>,
}

#[inline]
fn stake_of<'a>(stakes: &'a SmallMap<[u8; 32], u64>, key: &[u8; 32]) -> Option<&'a u64> {
    match stakes {
        SmallMap::Flat(rows) => bsearch_stake(rows, key).ok().and_then(|i| rows.get(i)).map(|row| &row.1),
        SmallMap::Tree(tree) => tree.get(key),
    }
}

#[inline(never)]
fn voted_stake_helper(v: &mut VotedIter<'_>) -> Option<u64> {
    let stakes = v.stakes;
    core::iter::from_fn(|| bset_next(&mut v.it))
        .filter_map(|key| stake_of(stakes, key))
        .try_fold(0u64, |sum, &stake| sum.checked_add(stake))
}

/// `0x422e0f0` (387 B): checks strict 2/3 stake quorum (`total * 2 < voted * 3`)
/// over validator stakes with overflow rejection.
#[inline(never)]
#[no_mangle]
pub fn has_quorum_422e0f0(v: &mut VotedIter<'_>, total: MapIter<'_, [u8; 32], u64>) -> bool {
    let voted = voted_stake_helper(v);
    let mut total_sum = 0u64;
    for (_, &stake) in total {
        let Some(next) = total_sum.checked_add(stake) else {
            return false;
        };
        total_sum = next;
    }
    match voted {
        Some(voted) => u128::from(total_sum) * 2 < u128::from(voted) * 3,
        None => false,
    }
}

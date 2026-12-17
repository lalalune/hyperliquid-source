//! Independent Rust for four node #115 staking functions: the delegated total
//! at 0x4221a90 and its checked sum at 0x434f410, the epoch quorum check at
//! 0x36c7f70, and the epoch profile set at 0x36c7b30. Names are ours, except
//! `profiles` and `validator_profile`, which the node's assertion text gives.
//!
//! Some helpers have no `#[inline]` on purpose: they must be simplified by
//! LLVM before it inlines them, as in the node.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box;
use std::panic::Location;

// The node releases memory through the sized jemalloc entry point.
unsafe extern "C" {
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { mallocx(layout.size(), 0) }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { sdallocx(ptr, layout.size(), 0) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

pub type ValidatorKey = [u8; 32];

// --- hybrid map ------------------------------------------------------------

/// Sorted ring while small, B-tree once large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => tree_step(rows),
        }
    }
}

pub struct Values<'a, K, V>(Iter<'a, K, V>);

impl<'a, K, V> Iterator for Values<'a, K, V> {
    type Item = &'a V;

    #[inline]
    fn next(&mut self) -> Option<&'a V> {
        self.0.next().map(|(_, v)| v)
    }
}

/// Contract for the B-tree iterator steps.
#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}

/// Contract for the ring searches.
#[inline(never)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.get(search(rows, key).ok()?).map(|(_, v)| v),
            Self::Large(rows) => rows.get(key),
        }
    }

    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }

    fn values(&self) -> Values<'_, K, V> {
        Values(self.iter())
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Small(rows) => rows.is_empty(),
            Self::Large(rows) => rows.is_empty(),
        }
    }
}

/// Contract for 0x3bcb550.
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        let rows: BTreeMap<K, V> = rows.into_iter().collect();
        if rows.len() > 16 { Self::Large(rows) } else { Self::Small(rows.into_iter().collect()) }
    }
}

// --- delegated total -------------------------------------------------------

pub struct Delegation {
    wei: u64,
    locked_until: [u32; 3],
}

pub struct Delegations {
    by_user: L1Map<Address, L1Map<Address, Delegation>>,
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn checked_sum(rows: Values<'_, Address, Delegation>) -> Option<u64> {
    rows.map(|row| Some(row.wei)).try_fold(0u64, |total, wei| total.checked_add(wei?))
}

/// Zero when the user has no row, and also when the sum overflows.
#[unsafe(no_mangle)]
pub fn delegated_wei(delegations: &Delegations, user: Address) -> u64 {
    delegations.by_user.get(&user).and_then(|rows| checked_sum(rows.values())).unwrap_or(0)
}

// --- epoch snapshots -------------------------------------------------------

#[repr(C)]
pub struct Validator {
    stakes: L1Map<Address, u64>,
    signer: Address,
    other: Address,
}

pub struct Snapshot {
    validators: L1Map<ValidatorKey, Validator>,
    tail: [u64; 2],
}

pub struct Snapshots {
    by_epoch: L1Map<u64, Snapshot>,
}

/// 112 bytes, 16-aligned. Discriminants are the observed status words.
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    NoSnapshot(Option<u64>) = 0x9b,
    Last = 0x1a1,
}

/// The quorum check writes no second word, so it needs its own variant shape.
#[repr(u16)]
pub enum QuorumError {
    Wide([u128; 6]) = 0,
    NoSnapshot = 0x9b,
    Last = 0x1a1,
}

impl Drop for QuorumError {
    #[inline]
    fn drop(&mut self) {
        drop_error(self)
    }
}

/// Contract for 0x36dae30.
#[inline(never)]
fn drop_error(error: &mut QuorumError) {
    black_box(error);
}

impl Snapshots {
    #[inline]
    fn at_epoch<E>(&self, epoch: u64, missing: impl FnOnce() -> E) -> Result<&Snapshot, E> {
        self.by_epoch.get(&epoch).ok_or_else(missing)
    }
}

/// Stands for work inside 0x3bcb550, which this packet does not examine.
#[inline(never)]
fn validator_stake(validator: &Validator) -> u64 {
    black_box(validator);
    black_box(0)
}

impl Snapshot {
    fn stakes(&self) -> L1Map<ValidatorKey, u64> {
        self.validators.iter().map(|(key, validator)| (*key, validator_stake(validator))).collect()
    }
}

/// Contract for 0x422e0f0, the threshold comparison.
#[inline(never)]
#[track_caller]
fn exceeds_threshold(selected: impl Iterator<Item = u64>, all: impl Iterator<Item = u64>) -> bool {
    black_box(Location::caller());
    black_box(selected.sum::<u64>()) > black_box(all.sum::<u64>())
}

#[inline]
fn selected_stakes<'a>(
    keys: &'a BTreeSet<ValidatorKey>,
    stakes: &'a L1Map<ValidatorKey, u64>,
) -> impl Iterator<Item = u64> + 'a {
    keys.iter().filter_map(|key| stakes.get(key).copied())
}

#[unsafe(no_mangle)]
pub fn has_quorum(snapshots: &Snapshots, epoch: u64, keys: &BTreeSet<ValidatorKey>) -> bool {
    let Ok(snapshot) = snapshots.at_epoch(epoch, || QuorumError::NoSnapshot) else { return false };
    let stakes = snapshot.stakes();
    // Called through a pointer so that rustc does not inline it first.
    let is_empty: fn(&L1Map<ValidatorKey, u64>) -> bool = L1Map::is_empty;
    if is_empty(&stakes) {
        return false;
    }
    exceeds_threshold(selected_stakes(keys, &stakes), stakes.values().copied())
}

/// Ordered by stake first, as the set insert at 0x3901070 compares it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Profile {
    stake: u64,
    signer: Address,
    other: Address,
}

pub struct Profiles {
    rows: BTreeSet<Profile>,
    epoch: u64,
}

/// Contract for 0x4351de0, rebuilt in batch 1.
#[inline(never)]
#[track_caller]
fn saturating_sum(stakes: Values<'_, Address, u64>) -> u64 {
    black_box(Location::caller());
    stakes.fold(0, |total, stake| total.saturating_add(*stake))
}

/// Panics when two validators of the epoch give the same profile.
#[unsafe(no_mangle)]
pub fn epoch_profiles(snapshots: &Snapshots, epoch: u64) -> Result<Profiles, UserError> {
    let snapshot = snapshots.at_epoch(epoch, || UserError::NoSnapshot(None))?;
    let mut profiles = BTreeSet::new();
    for validator in snapshot.validators.values() {
        let signer = validator.signer;
        let other = validator.other;
        let validator_profile = Profile { signer, other, stake: saturating_sum(validator.stakes.values()) };
        assert!(profiles.insert(validator_profile));
    }
    Ok(Profiles { rows: profiles, epoch })
}

/// Second callers, so the contracts keep their general signatures.
#[unsafe(no_mangle)]
pub fn keep_searches(
    users: &VecDeque<(Address, L1Map<Address, Delegation>)>,
    user: &Address,
    epochs: &VecDeque<(u64, Snapshot)>,
    epoch: &u64,
) -> bool {
    search(users, user).is_ok() && search(epochs, epoch).is_ok()
}

#[unsafe(no_mangle)]
pub fn keep_steps(
    delegations: &mut btree_map::Iter<'static, Address, Delegation>,
    validators: &mut btree_map::Iter<'static, ValidatorKey, Validator>,
    rows: Values<'static, Address, Delegation>,
) -> bool {
    tree_step(delegations).is_some() && tree_step(validators).is_some() && checked_sum(rows).is_some()
}

#[unsafe(no_mangle)]
pub fn keep_threshold(keys: &BTreeSet<ValidatorKey>, stakes: &L1Map<ValidatorKey, u64>) -> bool {
    exceeds_threshold(selected_stakes(keys, stakes), stakes.values().copied())
}

#[unsafe(no_mangle)]
pub fn keep_profiles(
    profiles: &mut BTreeSet<Profile>,
    profile: Profile,
    other: BTreeSet<Profile>,
    stakes: Values<'static, Address, u64>,
) -> u64 {
    drop(other);
    profiles.insert(profile) as u64 + saturating_sum(stakes)
}

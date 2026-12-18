//! Independent Rust for the node #115 active-validator check at 0x36c8430.
//! MIT. Adapted from the repository batch-3 and worker-36 closure probes.
//! Search and tree iteration are concrete; only drop_error remains opaque.
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Address([u8; 20]);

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
            Self::Large(rows) => rows.next(),
        }
    }
}

/// Extra test/ABI caller. The measured Large arm calls rows.next() directly.
#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}

// MIT. Concrete replacement for the batch-3 probe's opaque ring search.
// VecDeque uses the two physical spans, including its pivot equality shortcut.
#[inline(always)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(candidate, _)| candidate.cmp(key))
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }

    #[inline]
    fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.get(search(rows, key).ok()?).map(|(_, v)| v),
            Self::Large(rows) => rows.get(key),
        }
    }
}

/// 112 bytes, 16-aligned. Discriminants are the observed status words.
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    NotValidator = 0x2b,
    NoSnapshot(Option<u64>) = 0x9b,
    Last = 0x1a1,
}

impl Drop for UserError {
    #[inline]
    fn drop(&mut self) {
        drop_error(self)
    }
}

/// Contract for 0x36dae30.
#[inline(never)]
fn drop_error(error: &mut UserError) {
    black_box(error);
}

#[repr(C)]
pub struct Validator {
    head: [u64; 4],
    signer: Address,
    tail: [u32; 5],
}

pub struct Snapshot {
    validators: L1Map<[u8; 32], Validator>,
    tail: [u64; 2],
}

impl Snapshot {
    /// Every row is compared; there is no early exit.
    #[inline]
    fn has_signer(&self, signer: &Address) -> bool {
        let mut found = false;
        for (_, validator) in self.validators.iter() {
            found |= validator.signer == *signer;
        }
        found
    }
}

#[repr(C)]
pub struct Snapshots {
    by_epoch: L1Map<u64, Snapshot>,
    middle: [u64; 7],
    epoch: u64,
}

impl Snapshots {
    /// The epoch is passed by value, which gives the node's stack copy.
    #[inline]
    fn at_epoch(&self, epoch: u64) -> Result<&Snapshot, UserError> {
        self.by_epoch.get(&epoch).ok_or_else(|| UserError::NoSnapshot(None))
    }

    #[inline]
    fn check_signer(&self, signer: &Address) -> Result<(), UserError> {
        if self.at_epoch(self.epoch)?.has_signer(signer) { Ok(()) } else { Err(UserError::NotValidator) }
    }
}

#[unsafe(no_mangle)]
pub fn is_active_validator(snapshots: &Snapshots, signer: &Address) -> bool {
    snapshots.check_signer(signer).is_ok()
}

/// Second caller, so the contracts keep their general signatures.
#[unsafe(no_mangle)]
pub fn keep_contracts(
    rows: &mut btree_map::Iter<'static, [u8; 32], Validator>,
    ring: &VecDeque<(u64, Snapshot)>,
    key: &u64,
) -> bool {
    tree_step(rows).is_some() && search(ring, key).is_ok()
}

#[unsafe(no_mangle)]
pub static SEARCH_ABI: fn(&VecDeque<(u64, Snapshot)>, &u64) -> Result<usize,usize> = search;

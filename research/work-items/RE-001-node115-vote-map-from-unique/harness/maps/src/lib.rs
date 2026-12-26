//! `L1Map::from_unique` for maps whose key is a governance vote action.
//! The keys are the typed actions. The values are layout stand-ins of the right size.
#![allow(dead_code, non_camel_case_types)]

mod action;
mod l1_map;

use action::{ValidatorL1VoteAction, VoteGlobalAction};
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::VecDeque;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD }
}

/// A map of the rows, or nothing when two rows have one key.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

/// Value of the map keyed by `VoteGlobalAction`: 64 bytes.
type Votes = (L1Map<Bytes<20>, u64>, L1Map<u64, u64>);

/// Value of the map keyed by `ValidatorL1VoteAction`: 128 bytes.
#[repr(C)]
pub struct Vote(String, L1Map<String, (u64, u64)>, [u64; 2], L1Map<u64, [u64; 3]>, [u64; 3]);

const _: () = assert!(size_of::<(VoteGlobalAction, Votes)>() == 304 && size_of::<VoteGlobalAction>() == 240);
const _: () = assert!(size_of::<(ValidatorL1VoteAction, Vote)>() == 304 && size_of::<ValidatorL1VoteAction>() == 176);

/// The two constructors as function values. Not inlined, so that they are compiled in this library.
#[inline(never)]
pub fn keep() {
    black_box(from_unique_rows::<VoteGlobalAction, Votes> as *const ());
    black_box(from_unique_rows::<ValidatorL1VoteAction, Vote> as *const ());
}

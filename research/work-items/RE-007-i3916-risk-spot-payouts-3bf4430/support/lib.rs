//! Clean-room MIT support types for RE-007 #3916 (`SpotClearinghouse` outcome
//! payout collector at node #115 `0x3bf4430..0x3bf48df`).
#![forbid(unsafe_code)]

use rayon::iter::FromParallelIterator;
use rayon::prelude::*;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::num::NonZeroU64;
use std::panic::Location;

pub type User = [u8; 20];

/// 0x68-byte outcome descriptor with niche so `indexmap::Bucket<u64, OutcomeInfo>`
/// places `value` at `+0x00`, `hash` at `+0x68`, and `key` at `+0x70` (`0x78` stride).
pub struct OutcomeInfo {
    pub pre: [u64; 5],
    pub quote_token: u64,
    pub tail: [u64; 6],
    pub nz: NonZeroU64,
}

/// 0x90-byte token descriptor with niche so `indexmap::Bucket<u64, TokenInfo>`
/// places `value` at `+0x00`, `hash` at `+0x90`, and `key` at `+0x98` (`0xa0` stride).
pub struct TokenInfo {
    pub pre: [u64; 2],
    pub tok: u64,
    pub tail: [u64; 14],
    pub nz: NonZeroU64,
}

const _: () = assert!(std::mem::size_of::<OutcomeInfo>() == 0x68);
const _: () = assert!(std::mem::size_of::<TokenInfo>() == 0x90);
const _: () = assert!(std::mem::offset_of!(OutcomeInfo, quote_token) == 0x30);
const _: () = assert!(std::mem::offset_of!(TokenInfo, tok) == 0x18);

/// Compact two-representation ordered map (`Small` ring or `Large` B-tree).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Borrowed iterator over `L1Map` entries (`Small` ring inlined; `Large` step out-of-line).
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => next_large(it),
        }
    }
}

#[inline(never)]
fn next_large<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(d) => Iter::Small(d.iter()),
            Self::Large(t) => Iter::Large(t.iter()),
        }
    }
}

impl<K: Ord + Send, V: Send> FromParallelIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_par_iter<I>(par_iter: I) -> Self
    where
        I: IntoParallelIterator<Item = (K, V)>,
    {
        let mut items: Vec<(K, V)> = par_iter.into_par_iter().collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        if items.len() <= 16 {
            L1Map::Small(VecDeque::from(items))
        } else {
            L1Map::Large(items.into_iter().collect())
        }
    }
}

/// Call boundary for node #115 `0x4524e40` (GOT `0x64e4ea8`), kept unwind-capable
/// so the call site inside the saturating-add loop matches the target exception table.
#[inline(never)]
pub fn overflow_event(kind: u8, loc: &'static Location<'static>) {
    if std::hint::black_box(kind) == 255 {
        panic!("overflow at {loc}");
    }
}

#[track_caller]
#[inline]
pub fn sat_add_warn(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            overflow_event(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

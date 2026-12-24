#![forbid(unsafe_code)]
//! Token pairs seen so far.

use std::collections::BTreeSet;
use std::hint::black_box;

use indexmap::IndexMap;

/// Boundary for `0x3902c90` (tree search).
#[inline(never)]
fn contains(set: &BTreeSet<u64>, token: &u64) -> bool {
    set.contains(token)
}

#[repr(C)]
pub struct Side {
    pub token: u64,
    pub words: [u64; 3],
}

#[repr(C)]
pub struct Pair {
    pub name: [u64; 3],
    pub sides: [Side; 2], // +0x18
}

#[repr(u8)]
pub enum Reason {
    Repeated = 0x1b,
    Unknown = 0x1c,
}

pub struct Seen<'a> {
    pub value: &'a u64,
    pub known: &'a BTreeSet<u64>,
    pub seen: &'a mut IndexMap<u64, u64>,
}

/// Target `0x46dfe20` (259 B).
#[inline(never)]
pub fn pair_46dfe20(pair: &Pair, captured: &mut Seen<'_>) -> [((bool, Reason), u64); 2] {
    let mut check = |side: &Side| {
        let token = side.token;
        let result = if captured.seen.insert(token, *captured.value).is_some() {
            (true, Reason::Repeated)
        } else {
            (!contains(captured.known, &token), Reason::Unknown)
        };
        (result, token)
    };
    [check(&pair.sides[0]), check(&pair.sides[1])]
}

#[inline(never)]
pub fn seen_aux(seen: &mut IndexMap<u64, u64>, set: &BTreeSet<u64>) -> bool {
    seen.insert(1, 2);
    *seen.entry(5).or_insert(6) += 1;
    seen.swap_remove(&7);
    seen.shift_remove(&8);
    seen.get(&3).is_some() ^ seen.contains_key(&4) ^ contains(set, &6) ^ seen.get_full(&9).is_some()
}

#[inline(never)]
pub fn anchor() {
    black_box(pair_46dfe20 as fn(&Pair, &mut Seen<'_>) -> [((bool, Reason), u64); 2]);
    black_box(seen_aux as fn(&mut IndexMap<u64, u64>, &BTreeSet<u64>) -> bool);
}

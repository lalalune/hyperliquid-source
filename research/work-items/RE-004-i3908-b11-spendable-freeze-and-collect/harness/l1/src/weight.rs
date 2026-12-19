#![forbid(unsafe_code)]
//! Scale assigned to a spot pair.

use std::collections::BTreeSet;
use std::hint::black_box;

use indexmap::IndexMap;

#[repr(C)]
pub struct Meta {
    pub spot_infos: Vec<[usize; 4]>,      // +0x00
    pub pad18: [u64; 6],                  // +0x18
    pub quotes: IndexMap<usize, usize>,   // +0x48
    pub pad90: [u64; 9],                  // +0x90
    pub dexes: IndexMap<usize, [u64; 2]>, // +0xd8
    pub pad120: [u64; 28],                // +0x120
    pub listed: BTreeSet<usize>,          // +0x200
}

/// Target `0x3d1a070` (395 B).
#[inline(never)]
pub fn scale_3d1a070(meta: &Meta, spot: usize) -> u64 {
    let token = crate::spot_meta::spot(&meta.spot_infos, spot)[0];
    if meta.listed.contains(&token) {
        return 100_000_000;
    }
    let Some(&dex) = meta.quotes.get(&token) else { return 1_000_000_000 };
    let _ = meta.dexes.get(&dex);
    100_000_000
}

#[inline(never)]
pub fn dexes_aux(map: &mut IndexMap<usize, [u64; 2]>, a: usize, b: usize) -> usize {
    map.insert(a, [0; 2]);
    map.get_index_of(&b).unwrap_or(0) + usize::from(map.contains_key(&a)) + map.get_full(&a).map_or(0, |(i, _, _)| i)
}

#[inline(never)]
pub fn quotes_aux(map: &mut IndexMap<usize, usize>, a: usize, b: usize) -> usize {
    map.insert(a, b);
    map.get_index_of(&b).unwrap_or(0) + usize::from(map.contains_key(&a)) + map.get_full(&a).map_or(0, |(i, _, _)| i)
}

#[inline(never)]
pub fn anchor() {
    black_box(quotes_aux as fn(&mut IndexMap<usize, usize>, usize, usize) -> usize);
    black_box(dexes_aux as fn(&mut IndexMap<usize, [u64; 2]>, usize, usize) -> usize);
    black_box(scale_3d1a070 as fn(&Meta, usize) -> u64);
}

//! Independently authored reconstruction of the node #115 `SpotClearinghouse`
//! keyed refresh `0x3bfa110..0x3bfa26e` (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Observed in #115 (bytes, offsets, call targets): see the work item
//! `research/work-items/RE-007-node115-risk-spot-keyed-refresh`. Names of types,
//! fields and functions are inferences. `key` is an opaque 32-bit argument; its
//! meaning (and the meaning of the 16-byte map values) is not established.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use std::hash::RandomState;
use std::hint::black_box;

/// #115 frees with jemalloc `sdallocx` (GOT `0x64df4a0`); the allocator call is
/// inlined through ThinLTO, which needs the same global allocator here.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two-representation ordered map (same shape as in
/// `src/node115-risk-spot-hold-reserve`). Here K is 4 bytes and V 16 bytes:
/// #115 frees the small form as `cap * 24` bytes and its B-tree leaf node
/// (via `IntoIter::dying_next` `0x390e190`) holds 11 x 16-byte and 11 x 4-byte
/// slots before `parent_idx`/`len` at `+0xe4`/`+0xe6`.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Placeholder 16-byte map value; only its size and alignment are observed.
#[derive(Copy, Clone)]
pub struct Entry16(pub [u64; 2]);

/// Placeholder user state; only the `IndexMap` bucket stride matters here.
#[repr(C)]
pub struct SpotUserState {
    pub words: [u64; 10],
}

/// `SpotClearinghouse` prefix: user-state `IndexMap` at `+0x370` (entries
/// pointer `+0x378`, length `+0x380`) and the keyed map at `+0x4d0`.
#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x370],
    pub user_states: IndexMap<[u8; 20], SpotUserState, RandomState>,
    pub mid: [u8; 0x4d0 - 0x3b8],
    pub keyed: SmallMap<u32, Entry16>,
}

/// Call boundary: #115 `0x3ceb880` (1572 B, 2 direct callers) builds the new
/// keyed map from the old one and `&key`. Placeholder body; not a reconstruction.
#[inline(never)]
fn rebuild_keyed(map: &SmallMap<u32, Entry16>, key: &u32) -> SmallMap<u32, Entry16> {
    black_box((map, key));
    // #115 0x3ceb880 can unwind (its cleanup path ends in `_Unwind_Resume`
    // at 0x3cebe99), so the placeholder must not be inferred `nounwind`:
    // #115 lists the call at 0x3bfa13e in the caller's exception table
    // (#11364). Without this branch the table loses its first call-site row.
    if black_box(false) {
        panic!("placeholder");
    }
    black_box(SmallMap::Small(VecDeque::new()))
}

/// Call boundary: per-user work, reached inside the rayon bridge
/// (`Callback::callback` `0x3ddbb40`). Placeholder body; not a reconstruction.
#[inline(never)]
fn refresh_user(user: &mut SpotUserState, key: u32) {
    black_box((user, key));
}

/// Node #115 `0x3bfa110..0x3bfa26e` (350 B): replace the keyed map with one
/// rebuilt from it and `key` (old map dropped after the rebuild), then visit
/// every user state in parallel with the same `key`.
#[inline(never)]
pub fn spot_keyed_refresh(sc: &mut SpotClearinghouse, key: u32) {
    sc.keyed = rebuild_keyed(&sc.keyed, &key);
    sc.user_states.par_values_mut().for_each(|user| refresh_user(user, key));
}

/// Call-graph context, not a window: #115 has 81 direct callers of this
/// `IntoIter::dying_next` instantiation; a consuming iteration is a second
/// user here, which keeps it out of line as in #115.
#[inline(never)]
pub fn fold_keyed(map: BTreeMap<u32, Entry16>) -> u64 {
    map.into_iter().map(|(k, v)| (k as u64) ^ v.0[0] ^ v.0[1]).fold(0, |a, b| a ^ b)
}

/// Call-graph context, not a window: further drops of the same map type.
#[inline(never)]
pub fn discard_keyed(map: SmallMap<u32, Entry16>) {
    drop(black_box(map));
}

#[inline(never)]
pub fn replace_keyed(sc: &mut SpotClearinghouse, map: SmallMap<u32, Entry16>) {
    sc.keyed = map;
}

#[inline(never)]
fn make() -> SpotClearinghouse {
    SpotClearinghouse {
        head: [0; 0x370],
        user_states: IndexMap::default(),
        mid: [0; 0x118],
        keyed: SmallMap::Large(BTreeMap::new()),
    }
}

fn main() {
    black_box(fold_keyed(black_box(BTreeMap::new())));
    discard_keyed(black_box(SmallMap::Large(BTreeMap::new())));
    let mut sc = black_box(make());
    replace_keyed(&mut sc, black_box(SmallMap::Large(BTreeMap::new())));
    spot_keyed_refresh(&mut sc, black_box(3));
    black_box(&sc);
}

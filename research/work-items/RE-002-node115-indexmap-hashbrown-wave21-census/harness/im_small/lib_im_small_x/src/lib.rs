#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! Wave-21 lane `im_small`, program x: `IndexMap::get` over 16-byte keys in a crate with
//! many indexmap/hashbrown instantiations, so the `indexmap::map::core` and
//! `hashbrown::table` codegen units are large enough not to be merged together
//! (independently authored callers; unmodified crate code).

use core::hint::black_box;
use std::collections::hash_map::RandomState;
use std::hash::Hash;

use indexmap::IndexMap;

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct H16(pub [u8; 16]);
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct U2(pub [u64; 2]);

/// 16-byte keys compared field-wise (two words / four u32s).
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P2 {
    pub a: u64,
    pub b: u64,
}
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P4 {
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub d: u32,
}
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P2b(pub [u8; 8], pub [u8; 8]);

/// Word-array keys used only to give the crate many monomorphizations.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WK<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for WK<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[inline(never)]
pub fn ex_get<K, V>(seed: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(seed, RandomState::new());
    m.insert(K::default(), V::default());
    let k = black_box(K::default());
    black_box(m.get(&k).is_some());
    black_box(&mut m);
}

#[inline(never)]
pub fn ex_bulk<K, V>(seed: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(seed, RandomState::new());
    m.insert(K::default(), V::default());
    let k = black_box(K::default());
    black_box(m.get(&k).is_some());
    black_box(m.get_index_of(&k));
    black_box(m.get_full(&k).is_some());
    black_box(m.contains_key(&k));
    m.entry(k.clone()).or_insert_with(V::default);
    black_box(m.swap_remove(&k).is_some());
    black_box(m.shift_remove(&k).is_some());
    m.retain(|_, _| black_box(true));
    black_box(&mut m);
}

// Concrete instantiations live in the `hl_w21_ihb_bin_im_small_x` crate (its post-ThinLTO
// object names stay short enough for the census object glob).

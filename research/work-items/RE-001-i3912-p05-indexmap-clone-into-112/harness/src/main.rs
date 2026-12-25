//! Clone of nested `IndexMap`s: the outer `<[Bucket<K, V>] as SpecCloneIntoVec>::clone_into` with a 112-byte bucket (#115 0x5b53c40).
//! K = [u8; 20] and V = Wrapped(u64, IndexMap<u64, (NonZeroU64, u64, u64, u64, u64, u64, u32)>) are layout stand-ins: the value
//! (80 B, map first, then the u64) at +0, hash at +0x50, a 20-byte key at +0x58. The direct hashbrown dependency turns on its
//! default features, which the inlined drop of the old inner map needs. clone_inner and the by-value drop functions are company
//! users that keep IndexMap::clone and the inner drop out of line, as in #115.
use indexmap::IndexMap;
use std::hint::black_box;
use std::num::NonZeroU64;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Inner = IndexMap<u64, (NonZeroU64, u64, u64, u64, u64, u64, u32)>;

#[derive(Clone)]
pub struct Wrapped(pub u64, pub Inner);

#[inline(never)]
pub fn clone_outer(m: &IndexMap<[u8; 20], Wrapped>) -> IndexMap<[u8; 20], Wrapped> {
    m.clone()
}

#[inline(never)]
pub fn clone_inner(m: &Inner) -> Inner {
    m.clone()
}

#[inline(never)]
pub fn drop_inner(m: Inner) {
    drop(m)
}

#[inline(never)]
pub fn drop_wrapped(m: Wrapped) {
    drop(m)
}

#[inline(never)]
pub fn drop_vec(m: Vec<Wrapped>) {
    drop(m)
}

#[inline(never)]
pub fn drop_option(m: Option<Inner>) {
    drop(m)
}

fn main() {
    black_box(clone_outer(black_box(&IndexMap::new())));
    black_box(clone_inner(black_box(&IndexMap::new())));
    drop_inner(black_box(IndexMap::new()));
    drop_wrapped(black_box(Wrapped(0, IndexMap::new())));
    drop_vec(black_box(Vec::new()));
    drop_option(black_box(None));
}

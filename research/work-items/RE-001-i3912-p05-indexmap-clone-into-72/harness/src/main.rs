//! Clone of nested `IndexMap`s: the inner `<[Bucket<K, V>] as SpecCloneIntoVec>::clone_into` with a 72-byte bucket (#115 0x5b54a80).
//! V = (NonZeroU64, u64, u64, u64, u64, u64, u32) is a layout stand-in: a niche at the start puts the value before hash and key,
//! as in #115. The by-value drop functions are company users of the inner map drop glue; with them and 4 codegen units the
//! inner clone_into keeps len * 72 in a callee-saved register across the reserve call, as #115 does.
use indexmap::IndexMap;
use std::hint::black_box;
use std::num::NonZeroU64;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Inner = IndexMap<u64, (NonZeroU64, u64, u64, u64, u64, u64, u32)>;

#[derive(Clone)]
pub struct Wrapped(pub Inner);

#[inline(never)]
pub fn clone_outer(m: &IndexMap<(u64, u64, u64, u64), Wrapped>) -> IndexMap<(u64, u64, u64, u64), Wrapped> {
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
    drop_inner(black_box(IndexMap::new()));
    drop_wrapped(black_box(Wrapped(IndexMap::new())));
    drop_vec(black_box(Vec::new()));
    drop_option(black_box(None));
}

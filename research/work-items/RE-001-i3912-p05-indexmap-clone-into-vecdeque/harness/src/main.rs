//! Clone of an `IndexMap` whose value wraps a `VecDeque`: `<[Bucket<K, V>] as SpecCloneIntoVec>::clone_into` (#115 0x5b51ee0).
//! K is a 20-byte Copy key (the size of a User address) and V a derived-Clone newtype over `VecDeque<u64>`: a layout stand-in.
//! `Bare` (the `VecDeque` itself as the value) is the negative control: it uses the specialised `VecDeque::clone_from`.
use indexmap::IndexMap;
use std::collections::VecDeque;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key20(pub [u8; 20]);

#[derive(Clone)]
pub struct Queue(pub VecDeque<u64>);

#[inline(never)]
pub fn clone_wrapped(m: &IndexMap<Key20, Queue>) -> IndexMap<Key20, Queue> {
    m.clone()
}

#[inline(never)]
pub fn clone_bare(m: &IndexMap<Key20, VecDeque<u64>>) -> IndexMap<Key20, VecDeque<u64>> {
    m.clone()
}

fn main() {
    black_box(clone_wrapped(black_box(&IndexMap::new())));
    black_box(clone_bare(black_box(&IndexMap::new())));
}

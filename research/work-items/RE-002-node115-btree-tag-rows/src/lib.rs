//! B-tree row of node 115 with a 16-byte key whose first byte is a three-value tag and a 0x38-byte value: a
//! `Vec`-or-B-tree enum followed by three plain words. The types are layout stand-ins read from the node's
//! `insert_entry` 0x3709690, its caller 0x3f189f0 and the value drops 0x34a49c0 / 0x36d2310 (see README.md).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::BTreeMap;
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct P2<A, B>(A, B);

/// Three values in one byte: the caller 0x3f189f0 reads `Entry::Occupied` as 3 in the key's first byte.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Tag { A, B, C }

/// 16 bytes, alignment 8, more than two fields so it is passed by reference; the tag byte (and its niche) is at
/// offset 0, which puts the key before the map reference in `VacantEntry` as in the node.
pub type Key = (Tag, u32, u64);

/// 0x20 bytes: a `Vec` of 48-byte rows without drop glue (capacity at +0) and a word, or a B-tree at +8 under the
/// niche tag 0x8000000000000000 (the value drops free `capacity * 0x30` bytes or walk the tree with 0x3904b80).
pub enum Rows { Rows(Vec<[u64; 6]>, u64), Map(BTreeMap<u64, u64>) }

/// 0x38-byte value.
pub type Value = P2<Rows, [u64; 3]>;

pub mod call {
    use super::*;
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn tree_insert_again<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { black_box(1u8); tree.insert(key, value) }
    pub fn value_drop<V>(value: V) { drop(value) }
}

macro_rules! trees { ($($k:ty => $v:ty),*) => { $(
    black_box(call::tree_insert::<$k, $v> as *const ());
    black_box(call::tree_insert_again::<$k, $v> as *const ());
    black_box(call::value_drop::<$v> as *const ());
)* } }

const _: () = assert!(std::mem::size_of::<Key>() == 0x10 && std::mem::size_of::<Value>() == 0x38);

pub fn keep() {
    trees!(Key => Value);
}

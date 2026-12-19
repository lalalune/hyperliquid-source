//! B-tree rows of node 115 whose key starts with a `bytes::Bytes` and whose value is a four-variant enum with a
//! `Bytes` in variant 0. The types are layout stand-ins read from the node code (see README.md).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bytes::Bytes;
use std::collections::BTreeMap;
use std::hint::black_box;

/// 40-byte key: the `Bytes` at +0 and one word at +0x20 (declaration order is memory order).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Key(Bytes, u64);

/// 48-byte value: a word-sized tag, variant 0 holds a word at +8 and a `Bytes` at +0x10; the other three own nothing.
/// Four variants put the `Option<SplitResult>` niche of `insert_recursing` at tag 4, as in the node.
pub enum Value { A(u64, Bytes), B(u64), C, D }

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

pub fn keep() {
    trees!(Key => Value);
}

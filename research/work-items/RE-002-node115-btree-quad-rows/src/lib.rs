//! B-tree row of node 115 with a 32-byte key and a 376-byte value whose first word is a `Vec` capacity. The types are
//! layout stand-ins read from the node's value drops 0x1c5fe10, 0x1c5d950 and 0x1c54d90 (see README.md).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::BTreeMap;
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct P2<A, B>(A, B);

/// 32-byte key without drop glue, stored at `len * 32` from the leaf start.
pub type Key = [u64; 4];

/// B-tree with 0x400-byte leaves (key plus value 92 bytes) whose elements need no drop (dying_next 0x2448aa0).
pub type MapA = BTreeMap<[u32; 5], [u32; 18]>;
/// B-tree with 0x458-byte leaves (an 80-byte and a 20-byte element) that only frees its nodes (0x247e180).
pub type MapC = BTreeMap<[u8; 20], [u64; 10]>;

/// 0x20 bytes: a `Vec` of 96-byte rows (capacity at +0) and a plain word, or a map at +8 under the niche tag
/// 0x8000000000000000. The map only fits behind the niche when the dataful variant is 0x20 bytes, hence the word.
pub enum RowsA { Rows(Vec<[u64; 12]>, u64), Map(MapA) }
/// 0x20 bytes: a `Vec` of 0x68-byte rows and a plain word, or a map at +8 under the niche tag 0x8000000000000000.
pub enum RowsC { Rows(Vec<[u64; 13]>, u64), Map(MapC) }

/// The 0x160-byte body of the dataful variant: dropped fields at +0, +0x68 and +0x90, plain words elsewhere.
#[repr(C)]
pub struct Body { a: RowsA, p1: [u64; 9], c: RowsC, p2: u64, d: Option<RowsA>, p3: [u64; 22] }

/// 0x160 bytes: tag 0x8000000000000001 in the first word selects `Other`, whose `RowsA` sits at +8.
pub enum Tail { Body(Body), Other(RowsA) }

/// 0x178-byte value: `Vec` of 32-byte rows at +0 (its capacity is the `Option<SplitResult>` niche), the rest at +0x18.
#[repr(C)]
pub struct Value(Vec<[u64; 4]>, Tail);

/// Stand-in for a value drop the optimizer cannot see through: without it LLVM forwards the by-move argument and
/// drops the copy that the node makes on entry to `insert_recursing` (README.md, negative results).
impl Drop for Value {
    fn drop(&mut self) { black_box(&self.0); }
}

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

const _: () = assert!(std::mem::size_of::<Value>() == 0x178 && std::mem::size_of::<Tail>() == 0x160);

pub fn keep() {
    trees!(Key => Value);
}

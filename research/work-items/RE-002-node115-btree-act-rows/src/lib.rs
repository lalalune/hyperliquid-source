//! B-tree row of node 115 with a zero-sized key and a 0x110-byte value: an optional 134-variant enum with a
//! word-sized tag (None 0x86) and a deque-or-B-tree field at +0xf0. The types are layout stand-ins read from the
//! node's value drop 0x1c56b50 (see README.md).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct P2<A, B>(A, B);

/// Zero-sized key with alignment 4 (the leaf is 0xbc0 bytes with the parent link at +0xbb0).
pub type Key = [char; 0];

macro_rules! act { ($($v:ident)*) => {
    /// 134 variants whose payloads start with a word, so rustc widens the tag to a word: `Option<Act>` is None at
    /// 0x86 and `Option<SplitResult>` takes 0x87 (the node's `cmp $0x87`). 0xf0 bytes. `Shared` holds an `Arc`, whose
    /// drop passes the field's address to the out-of-line `Arc::drop_slow`; the node's enum drop 0x1c5df90 also hands
    /// field addresses to out-of-line drops. Without such a field LLVM forwards the by-move argument instead of
    /// copying it on entry to `insert_recursing` as the node does (README.md).
    pub enum Act { Big([u64; 29]), Shared(std::sync::Arc<String>), $($v(u64)),* }
} }
act!(A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11 A12 A13 A14 A15 A16 A17 A18 A19 A20 A21 A22 A23 A24 A25 A26 A27 A28 A29 A30
     A31 A32 A33 A34 A35 A36 A37 A38 A39 A40 A41 A42 A43 A44 A45 A46 A47 A48 A49 A50 A51 A52 A53 A54 A55 A56 A57 A58
     A59 A60 A61 A62 A63 A64 A65 A66 A67 A68 A69 A70 A71 A72 A73 A74 A75 A76 A77 A78 A79 A80 A81 A82 A83 A84 A85 A86
     A87 A88 A89 A90 A91 A92 A93 A94 A95 A96 A97 A98 A99 A100 A101 A102 A103 A104 A105 A106 A107 A108 A109 A110 A111
     A112 A113 A114 A115 A116 A117 A118 A119 A120 A121 A122 A123 A124 A125 A126 A127 A128 A129 A130 A131 A132);

/// 0x20 bytes: a `VecDeque` of 0x130-byte rows that own a heap buffer (capacity at +0, dropped by 0x24fd190) or a
/// B-tree at +8 under the niche tag 0x8000000000000000 (dropped by 0x247fd40).
pub enum Rows { Deque(VecDeque<P2<String, [u64; 35]>>), Map(BTreeMap<u64, u64>) }

/// 0x110-byte value.
#[repr(C)]
pub struct Value(Option<Act>, Rows);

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

const _: () = assert!(std::mem::size_of::<Value>() == 0x110 && std::mem::size_of::<Option<Act>>() == 0xf0);

pub fn keep() {
    trees!(Key => Value);
}

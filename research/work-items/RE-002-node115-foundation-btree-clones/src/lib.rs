//! Key and value layouts for B-tree copies of node #115 (see README.md).
//!
//! Every type here is a stand-in for a size, a set of separately copied fields and a destructor shape. The names say
//! nothing about the node's types. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
pub use l1_map::L1Map;
pub use std::collections::BTreeMap;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>(pub [u8; N]);

/// One byte with three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Choice { A, B, C }

/// Two fields in the order that rustc picks, copied one after the other.
#[derive(Clone)]
pub struct Pair<A, B>(pub A, pub B);

/// Declaration order is memory order in the numbered tuples.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Two<A, B>(pub A, pub B);
#[derive(Clone)]
#[repr(C)]
pub struct Three<A, B, C>(pub A, pub B, pub C);

/// Two strings, a 20-byte array, a word, a half word and a one-byte enum, copied in this order.
#[derive(Clone)]
pub struct Record {
    number: u32,
    left: String,
    right: String,
    choice: Choice,
    word: u64,
    bytes: Bytes<20>,
}

/// Plain words whose copy and destructor are separate functions. It stands in for a type that the node copies by calling
/// one function; what that type really is, is not known.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct OutOfLine<const N: usize>(pub [u64; N]);

impl<const N: usize> Clone for OutOfLine<N> {
    #[inline(never)]
    fn clone(&self) -> Self {
        black_box(&self.0);
        Self(self.0)
    }
}

impl<const N: usize> Drop for OutOfLine<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

pub fn copy<K: Clone, V: Clone>(tree: &BTreeMap<K, V>) -> BTreeMap<K, V> {
    tree.clone()
}

/// Emit the tree copy for every row.
#[macro_export]
macro_rules! copies {
    ($($key:ty => $value:ty;)*) => {$( std::hint::black_box($crate::copy::<$key, $value> as *const ()); )*};
}

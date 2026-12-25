//! Sequence-encoded IndexMap wrapper for the RE-006 / #3916 probe (project-authored, MIT).
//! It lives in its own crate, as an upstream utility type would, and its `Serialize` is
//! `inline`, so the sequence writer is inlined into `serialize_entry` (as at 0x4667d20).
use indexmap::IndexMap;
use serde::{Serialize, Serializer};

pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);

impl<K, V, S> SeqMap<K, V, S> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<K: Serialize, V: Serialize, S> Serialize for SeqMap<K, V, S> {
    #[inline]
    fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> {
        s.collect_seq(self.0.iter())
    }
}

/// Generic skip predicate (a monomorphic `*x == 0` threads the empty-struct path differently).
pub fn is_default<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}

/// The node115 base hybrid map (copy of src/node115-base/src/l1_map.rs); the Serialize impl
/// below is a stand-in that only shapes the callee 0x4664840.
pub mod l1_map;
pub use l1_map::L1Map;

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> {
        s.collect_map(self.iter())
    }
}

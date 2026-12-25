//! One book side: `levels`, a map kept as a ring while small and a tree when large.
use orderbook_retracement_serde::SmallMap;
use serde::{Serialize, Serializer};

#[derive(Serialize)]
pub struct Levels<K, V> {
    pub levels: SmallMap<K, V>,
}

/// Opaque 8-byte price key and 128-byte level (136-byte ring slot).
pub struct PriorityKey(u64);
pub struct Level([u64; 16]);
impl Serialize for PriorityKey {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(std::hint::black_box(self).0)
    }
}
impl Serialize for Level {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(std::hint::black_box(self).0[0])
    }
}

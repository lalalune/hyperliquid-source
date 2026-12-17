#![forbid(unsafe_code)]
//! Spot index map, built as one codegen unit.
//!
//! The target's `l1` crate is large enough for rustc to merge the two `indexmap`
//! modules that hold the lookup, which lets one be inlined into the other.

use std::hash::{BuildHasherDefault, Hasher};

use indexmap::IndexMap;

/// Multiply-and-rotate hasher read from `0x4ef4010`.
#[derive(Clone, Copy, Default)]
pub struct Fast(u64);

impl Hasher for Fast {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_u64(u64::from(*byte));
        }
    }
    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.0 = self.0.wrapping_add(value).wrapping_mul(0xf135_7aea_2e62_a9c5);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}

pub type FastMap<V> = IndexMap<u64, V, BuildHasherDefault<Fast>>;

pub fn spot_index<'a>(map: &'a FastMap<usize>, spot: &u64) -> Option<&'a usize> {
    map.get(spot)
}

#[inline(never)]
pub fn spots_aux(map: &FastMap<usize>, a: u64, b: u64) -> usize {
    map.get_index_of(&b).unwrap_or(0) + usize::from(map.contains_key(&a))
}

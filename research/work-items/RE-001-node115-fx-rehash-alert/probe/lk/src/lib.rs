//! Six std HashMap instantiations hashed with rustc-hash 2.x FxBuildHasher.
//!
//! The element layouts are read from #115: key fields and the hash order from the inlined hasher, value size and
//! drop from the element size and the drop pointer handed to rehash_in_place. Value types are stand-ins of the
//! same size and drop behaviour; Timing stands for the 608-byte value whose drop #115 calls timing::Timing's.
pub use rustc_hash::FxBuildHasher;
use std::collections::HashMap;

pub type M<K, V> = HashMap<K, V, FxBuildHasher>;
pub type S = &'static str;

/// 608 bytes, dropped through its own drop_in_place.
pub struct Timing {
    pub v: Vec<u8>,
    pub rest: [u64; 73],
}

/// A string and five words (64 bytes).
pub struct V5 {
    pub s: String,
    pub r: [u64; 5],
}

/// A string and four words (56 bytes).
pub struct V4 {
    pub s: String,
    pub r: [u64; 4],
}

/// Hashed id first, stored after the call site.
#[derive(PartialEq, Eq, Hash)]
pub struct KA {
    pub id: u64,
    pub loc: (S, u32),
}

macro_rules! ins {
    ($n:ident, $k:ty, $v:ty) => {
        #[inline(never)]
        pub fn $n(m: &mut M<$k, $v>, k: $k, v: $v) {
            m.insert(k, v);
        }
    };
}

ins!(a1, (S, u32), [u64; 3]);
ins!(a2, ((S, u32), u8), [u64; 2]);
ins!(a3, String, Timing);
ins!(a4, KA, String);
ins!(a5, (S, u32), V5);
ins!(a6, ((S, u32), u8), [u64; 7]);
ins!(a7, (S, u32), V4);

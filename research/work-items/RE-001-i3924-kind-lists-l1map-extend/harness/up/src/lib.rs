//! Stand-in for the foundation L1Map and the 16-byte ordered key (see RE-001-node115-foundation-l1map-insert-wave4).
//! Names are stand-ins; only layouts and the Extend body matter here.
use std::num::NonZeroU64;

/// Three-variant u8 enum: Option<Kind>::None is the niche value 3 seen in the node iterator.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind { A, B, C }

/// 16-byte key: u8 tag, u8 kind, u64 at +8 (tag 1 = B in the node caller and fold).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Key { A(Kind), B(Kind, u64) }

pub struct L1Map<K, V> { pub w: [u64; 4], pub p: std::marker::PhantomData<(K, V)> }

impl<K, V> L1Map<K, V> {
    /// Out-of-line stand-in for L1Map::insert_direct (node 0x2dbdb20 / 0x4dd9bd0); key, value and map stay live.
    #[inline(never)]
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        std::hint::black_box((&*self, &k, &v));
        None
    }
}

impl<K, V> Extend<(K, V)> for L1Map<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        for (k, v) in iter {
            self.insert(k, v);
        }
    }
}

/// Three lists of (u64, NonZeroU64) rows, contiguous (0x48 bytes), as at caller rsp+0x1e0..0x228.
pub struct Lists { pub lists: [Vec<(u64, NonZeroU64)>; 3] }

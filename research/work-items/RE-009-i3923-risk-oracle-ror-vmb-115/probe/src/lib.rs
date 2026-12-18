#![forbid(unsafe_code)]
//! Node #115 abci (#3923): rmp_serde Serialize for a {v, m, b} record whose b is a bucket guard (0x2d21190).

pub use base_l1map::{L1Map, L1MapIter};
use serde::ser::SerializeStruct;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

/// Same-crate `L1Map` variant (emits `cmp [r14+0xb], 0; je` for intra-crate abci copies).
pub enum LocalL1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum LocalL1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct LocalL1MapIter<'a, K, V>(LocalL1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for LocalL1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            LocalL1MapIterInner::Large(it) => it.next(),
            LocalL1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            LocalL1MapIterInner::Large(it) => it.size_hint(),
            LocalL1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for LocalL1MapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            LocalL1MapIterInner::Large(it) => it.len(),
            LocalL1MapIterInner::Small(it) => it.len(),
        }
    }
}

impl<K, V> LocalL1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> LocalL1MapIter<'_, K, V> {
        let inner = match self {
            LocalL1Map::Large(m) => LocalL1MapIterInner::Large(m.iter()),
            LocalL1Map::Small(d) => LocalL1MapIterInner::Small(d.iter()),
        };
        LocalL1MapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for LocalL1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

pub struct BigVal<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for BigVal<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BigVal", 5)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
        st.end()
    }
}

#[repr(C)]
/// Bucket guard {last_bucket, bucket_millis}; its serializer stays out of line (0x2c7dd90 in the target).
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: u64,
}
impl Serialize for BucketGuard {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Build device: keeps &self as a pointer argument (the target calls 0x2c7dd90 with a pointer), not a claim about the node.
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BucketGuard", 2)?;
        st.serialize_field("last_bucket", &self.last_bucket)?;
        st.serialize_field("bucket_millis", &self.bucket_millis)?;
        st.end()
    }
}

/// v/m/b record (789 B at 0x2d21190). Field order in memory read from the target: v @0, b @0x20, m @0x30.
#[repr(C)]
pub struct VmbRecord {
    pub v: LocalL1Map<u64, BigVal<5>>,
    pub b: BucketGuard,
    pub m: Option<std::num::NonZeroU64>,
}
impl Serialize for VmbRecord {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("VmbRecord", 3)?;
        st.serialize_field("v", &self.v)?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("b", &self.b)?;
        st.end()
    }
}

pub mod m1 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}

pub mod m2 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}

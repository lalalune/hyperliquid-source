#![forbid(unsafe_code)]
//! External-crate hybrid Small-VecDeque / Large-BTreeMap container (`l1_map`)
//! used by `TwapTracker::user_to_id_to_state` and `TwapTracker::user_to_id_to_waiting`.

use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

pub enum ExtHybridMap<K, V> {
    BTree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}

enum ExtHybridMapIterInner<'a, K, V> {
    BTree(std::collections::btree_map::Iter<'a, K, V>),
    Deque(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct ExtHybridMapIter<'a, K, V>(ExtHybridMapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for ExtHybridMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            ExtHybridMapIterInner::BTree(it) => it.next(),
            ExtHybridMapIterInner::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            ExtHybridMapIterInner::BTree(it) => it.size_hint(),
            ExtHybridMapIterInner::Deque(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for ExtHybridMapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            ExtHybridMapIterInner::BTree(it) => it.len(),
            ExtHybridMapIterInner::Deque(it) => it.len(),
        }
    }
}

impl<K, V> ExtHybridMap<K, V> {
    #[inline]
    pub fn iter(&self) -> ExtHybridMapIter<'_, K, V> {
        let inner = match self {
            ExtHybridMap::BTree(m) => ExtHybridMapIterInner::BTree(m.iter()),
            ExtHybridMap::Deque(d) => ExtHybridMapIterInner::Deque(d.iter()),
        };
        ExtHybridMapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for ExtHybridMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

#[derive(Serialize)]
pub struct SideMap(pub [u64; 8]);
#[derive(Serialize)]
pub struct BookOrders(pub [u64; 5]);
#[derive(Serialize)]
pub struct Px(pub u64);
#[derive(Serialize)]
pub struct Sz(pub u64);
#[derive(Serialize)]
pub struct UserStateVal(pub [u64; 11]);
#[derive(Serialize)]
pub struct UserKey(pub [u64; 3]);

pub struct OidToKey(pub [u64; 7]);
pub struct OidIter<'a>(&'a OidToKey);
impl<'a> Iterator for OidIter<'a> {
    type Item = (u64, u64);
    fn next(&mut self) -> Option<Self::Item> {
        if self.0 .0[0] == 0 { None } else { Some((self.0 .0[0], self.0 .0[1])) }
    }
}
impl Serialize for OidToKey {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(OidIter(self))
    }
}

pub struct CloidTracker(pub std::cell::Cell<u64>, pub [u64; 8]);
impl Serialize for CloidTracker {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(std::hint::black_box(self).0.get())
    }
}

#[repr(C)]
pub struct Book {
    pub oid_to_key: OidToKey,                          // +0x00 (0x38)
    pub cloid_tracker: CloidTracker,                   // +0x38 (0x48)
    pub bod: BookOrders,                               // +0x80 (0x28)
    pub halfs: SideMap,                                // +0xa8 (0x40)
    pub user_states: ExtHybridMap<UserKey, UserStateVal>, // +0xe8 (0x20)
    pub last_trade_px: Px,                             // +0x108 (0x08)
    pub asset: u64,                                    // +0x110 (0x08)
    pub total_sz: Sz,                                  // +0x118 (0x08)
}

impl Serialize for Book {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Book", 8)?;
        state.serialize_field("halfs", &self.halfs)?;
        state.serialize_field("oid_to_key", &self.oid_to_key)?;
        state.serialize_field("cloid_tracker", &self.cloid_tracker)?;
        state.serialize_field("bod", &self.bod)?;
        state.serialize_field("asset", &self.asset)?;
        state.serialize_field("user_states", &self.user_states)?;
        state.serialize_field("last_trade_px", &self.last_trade_px)?;
        state.serialize_field("total_sz", &self.total_sz)?;
        state.end()
    }
}

pub struct ProbeU64;
impl Serialize for ProbeU64 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("ProbeU64", 1)?;
        fn take_fn<T: SerializeStruct>(_: &T) {
            let f: fn(&mut T, &'static str, &u64) -> Result<(), T::Error> = T::serialize_field::<u64>;
            std::hint::black_box(f);
        }
        take_fn(&st);
        st.serialize_field("x", &0u64)?;
        st.end()
    }
}

pub struct BookOrdersDirect(pub [u64; 5]);
impl Serialize for BookOrdersDirect {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(std::hint::black_box(self).0[0])
    }
}

#[repr(C)]
pub struct BookDirect {
    pub oid_to_key: OidToKey,
    pub cloid_tracker: CloidTracker,
    pub bod: BookOrdersDirect,
    pub halfs: SideMap,
    pub user_states: ExtHybridMap<UserKey, UserStateVal>,
    pub last_trade_px: Px,
    pub asset: u64,
    pub total_sz: Sz,
}

impl Serialize for BookDirect {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Book", 8)?;
        state.serialize_field("halfs", &self.halfs)?;
        state.serialize_field("oid_to_key", &self.oid_to_key)?;
        state.serialize_field("cloid_tracker", &self.cloid_tracker)?;
        state.serialize_field("bod", &self.bod)?;
        state.serialize_field("asset", &self.asset)?;
        state.serialize_field("user_states", &self.user_states)?;
        state.serialize_field("last_trade_px", &self.last_trade_px)?;
        state.serialize_field("total_sz", &self.total_sz)?;
        state.end()
    }
}

pub struct OptV {
    pub v0: Option<u64>, pub v1: Option<u64>, pub v2: Option<u64>, pub v3: Option<u64>,
    pub v4: Option<u64>, pub v5: Option<u64>, pub v6: Option<u64>, pub v7: Option<u64>,
}
impl serde::Serialize for OptV {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("OptV", 8)?;
        st.serialize_field("v", &self.v0)?;
        st.serialize_field("v", &self.v1)?;
        st.serialize_field("v", &self.v2)?;
        st.serialize_field("v", &self.v3)?;
        st.serialize_field("v", &self.v4)?;
        st.serialize_field("v", &self.v5)?;
        st.serialize_field("v", &self.v6)?;
        st.serialize_field("v", &self.v7)?;
        st.end()
    }
}

/// Bucket guard (last_bucket, bucket_millis); out of line by pointer (0x2c7dea0 in the target).
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: u64,
}
impl Serialize for BucketGuard {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("BucketGuard", 2)?;
        st.serialize_field("last_bucket", &self.last_bucket)?;
        st.serialize_field("bucket_millis", &self.bucket_millis)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct RowVal(pub [u64; 5]);
#[repr(C)]
pub struct VmbRecord {
    pub v: ExtHybridMap<u64, RowVal>,
    pub b: BucketGuard,
    pub m: Option<std::num::NonZeroU64>,
}
impl Serialize for VmbRecord {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("VmbRecord", 3)?;
        st.serialize_field("v", &self.v)?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("b", &self.b)?;
        st.end()
    }
}

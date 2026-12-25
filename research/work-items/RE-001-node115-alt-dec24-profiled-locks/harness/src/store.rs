//! States behind the profiled mutex and the closures that use them.
use crate::{lock::Id, mutex::ProfiledMutex};
use sampler::{Block, Hash, Owned, Payload};
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    sync::Arc,
};

/// `base/src/l1_map`, reduced to its lookup: a sorted ring for few rows, a tree above that.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    /// The pair is found first and the key dropped afterwards.
    pub fn get(&self, key: &K) -> Option<&V> {
        let (_, value) = match self {
            Self::Small(rows) => {
                let at = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.get(at).map(|(k, v)| (k, v))
            }
            Self::Large(tree) => tree.get_key_value(key),
        }?;
        Some(value)
    }
}

/// First-in first-out store: ring of keys, sorted map, bound and six words without a known meaning.
#[repr(C)]
pub struct Store<V> {
    pub order: VecDeque<Hash>,
    pub map: L1Map<Hash, V>,
    pub limit: usize,
    pub rest: [u64; 6],
}

/// 0x178-byte record. The part with its own clone comes first; the rest is copied as words.
#[derive(Clone)]
pub struct Record {
    pub tail: [u64; 9],
    pub body: Body,
}
#[repr(C)]
pub struct Body {
    pub bytes: Vec<u8>,
    pub shared: Arc<Owned<4>>,
    pub words: [u64; 34],
}
impl Clone for Body {
    #[inline(never)]
    fn clone(&self) -> Self {
        assert!(black_box(true));
        Body { bytes: self.bytes.clone(), shared: self.shared.clone(), words: self.words }
    }
}

#[inline(never)]
fn c_4fbbf50(l: &ProfiledMutex<Store<Record>>, key: &Hash) -> Option<Record> {
    l.compute(|s| s.map.get(key).cloned())
}
/// Its caller shares the unit, so the result address is not returned in a register.
#[inline(never)]
pub fn w_4fbbf50(id: &Id, l: &ProfiledMutex<Store<Record>>, key: &Hash) -> Option<Record> {
    if !id.1 {
        return c_4fbbf50(l, key);
    }
    let held = black_box(id.0);
    let r = c_4fbbf50(l, key);
    black_box(held);
    r
}
#[inline(never)]
pub fn c_4fbba00(l: &ProfiledMutex<Store<Block>>, key: &Hash) -> Option<Block> {
    l.compute(|s| s.map.get(key).cloned())
}

#[repr(C)]
pub struct Peers {
    pub shared: Payload,
    pub rest: [u64; 5],
}
#[inline(never)]
pub fn c_4fbc5a0(l: &ProfiledMutex<Peers>, new: Payload) -> Payload {
    l.compute(|s| std::mem::replace(&mut s.shared, new))
}

pub fn keep() {
    black_box((w_4fbbf50 as *const (), c_4fbba00 as *const (), c_4fbc5a0 as *const (), sampler::release as *const ()));
}

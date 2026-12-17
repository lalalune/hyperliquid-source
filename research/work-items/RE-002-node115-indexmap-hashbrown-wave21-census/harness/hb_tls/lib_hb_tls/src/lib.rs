#![forbid(unsafe_code)]
//! Wave-21 lane hb_tls probe harness (independently authored callers).
//!
//! Hypothesis tested: the lane FDEs (IndexMapCore + std `RandomState` built from the
//! `RandomState::new` KEYS thread-local, hashbrown 0.15.2 overflow-check Locations) are
//! crate-owned serde visitors (indexmap `IndexMapVisitor::visit_map` /
//! `IndexSetVisitor::visit_seq` with `S = std::hash::RandomState`) driven by serde_json,
//! serde_core `MapDeserializer` / `SeqDeserializer` over byte slices.
//! Harness payload types are plain std / harness types; labels name harness types only.
use indexmap::{IndexMap, IndexSet};
use serde::de::value::{Error as VErr, MapDeserializer, SeqDeserializer};
use serde::Deserialize;
use std::hash::RandomState;

type M<K, V> = IndexMap<K, V, RandomState>;
type St<T> = IndexSet<T, RandomState>;

/// Harness payloads with an owned field (non-trivial drop) and extra words.
#[derive(Deserialize, Hash, PartialEq, Eq, Clone, Debug, Default)]
pub struct HPay16 {
    pub s: String,
    #[serde(skip)]
    pub w: [u64; 16],
}
#[derive(Deserialize, Hash, PartialEq, Eq, Clone, Debug, Default)]
pub struct HPay14 {
    pub s: String,
    #[serde(skip)]
    pub w: [u64; 14],
}

#[inline(never)]
fn json_map<K, V>(x: &[u8]) -> usize
where
    K: for<'de> Deserialize<'de> + std::hash::Hash + Eq,
    V: for<'de> Deserialize<'de>,
{
    match serde_json::from_slice::<M<K, V>>(x) {
        Ok(m) => core::hint::black_box(m.len()),
        Err(_) => 0,
    }
}

#[inline(never)]
fn json_set<T>(x: &[u8]) -> usize
where
    T: for<'de> Deserialize<'de> + std::hash::Hash + Eq,
{
    match serde_json::from_slice::<St<T>>(x) {
        Ok(m) => core::hint::black_box(m.len()),
        Err(_) => 0,
    }
}

#[inline(never)]
fn bytes_set<T>(x: &[u8]) -> usize
where
    T: for<'de> Deserialize<'de> + std::hash::Hash + Eq,
{
    let d: SeqDeserializer<_, VErr> = SeqDeserializer::new(x.iter().copied());
    match St::<T>::deserialize(d) {
        Ok(m) => core::hint::black_box(m.len()),
        Err(_) => 0,
    }
}

#[inline(never)]
fn bytes_map<V>(x: &[u8]) -> usize
where
    V: for<'de> Deserialize<'de>,
{
    let it = x.chunks_exact(2).map(|c| (c[0], c[1]));
    let d: MapDeserializer<_, VErr> = MapDeserializer::new(it);
    match M::<u8, V>::deserialize(d) {
        Ok(m) => core::hint::black_box(m.len()),
        Err(_) => 0,
    }
}

#[inline(never)]
fn ops<K: std::hash::Hash + Eq + Clone, V: Default>(keys: &[K]) -> usize {
    let mut m: M<K, V> = IndexMap::default();
    for k in keys {
        m.insert(k.clone(), V::default());
    }
    let n = m.len();
    if let Some(k) = keys.first() {
        core::hint::black_box(m.get(k).is_some());
        core::hint::black_box(m.swap_remove(k).is_some());
    }
    n
}

#[inline(never)]
pub fn run_all(x: &[u8]) -> usize {
    let mut t = 0usize;
    t += json_map::<String, u64>(x);
    t += json_map::<String, String>(x);
    t += json_map::<u64, String>(x);
    t += json_map::<String, HPay16>(x);
    t += json_map::<u64, HPay14>(x);
    t += json_set::<String>(x);
    t += json_set::<u64>(x);
    t += json_set::<HPay16>(x);
    t += bytes_set::<u8>(x);
    t += bytes_set::<u64>(x);
    t += bytes_map::<u8>(x);
    t += bytes_map::<u64>(x);
    let ks: Vec<String> = x.iter().map(|b| b.to_string()).collect();
    t += ops::<String, u64>(&ks);
    t += ops::<String, HPay16>(&ks);
    let ku: Vec<u64> = x.iter().map(|b| *b as u64).collect();
    t += ops::<u64, String>(&ku);
    let mut m: IndexMap<u64, u64> = IndexMap::new();
    for (i, b) in x.iter().enumerate() {
        m.insert(*b as u64, i as u64);
    }
    t += m.len();
    core::hint::black_box(t)
}

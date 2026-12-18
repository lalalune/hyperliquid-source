// MIT. Oracle key adapted from RE-007-risk-oracle-tracker-remove/erase.rs.
#![allow(dead_code)]
#[path="../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
#[cfg(test)]
pub use l1_map::L1Map;
#[cfg(not(test))]
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;
#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum ReferenceOracleKey {
    Special(Special),
    Perp(usize, OracleKind),
}

#[cfg(tagged)]
type Key = ReferenceOracleKey;
#[cfg(tagged)]
type Value = [u64; 4];
#[cfg(any(left, right))]
type Key = [u8; 20];
#[cfg(left)]
type Value = (u64, std::num::NonZeroU32, u64);
#[cfg(right)]
type Value = (i64, std::num::NonZeroU32, u64);
#[cfg(any(owner, exported))]
type Key = String;
#[cfg(any(owner, exported))]
type Value = [u8; 20];
type Map = L1Map<Key, Value>;

#[cfg(any(owner, exported))]
#[inline(never)]
#[cfg_attr(exported, unsafe(no_mangle))]
fn erase(map: &mut Map, key: &Key) -> Option<Value> {
    map.remove(key)
}

#[cfg(any(owner, exported))]
#[unsafe(no_mangle)]
pub fn consume(map: &mut Map, key: &Key) {
    erase(map, key);
}

pub fn keep() {
    #[cfg(not(any(owner, exported)))]
    black_box(Map::remove as *const ());
    black_box(Map::entry as *const ());
    black_box(BTreeMap::<Key, Value>::remove::<Key> as *const ());
}

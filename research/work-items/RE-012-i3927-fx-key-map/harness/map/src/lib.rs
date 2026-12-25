//! A map from a 32-byte key to a u64 with the FxHasher of rustc-hash 2.1.0. Names are ours.
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::{Hash, Hasher};

/// Writes its bytes once, without the length prefix of `[u8; 32]`.
#[derive(PartialEq, Eq, Clone, Copy)]
pub struct Key(pub [u8; 32]);

impl Hash for Key {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

type Map = FxHashMap<Key, u64>;

#[inline(never)]
pub fn put(map: &mut Map, key: Key, value: u64) -> Option<u64> {
    map.insert(key, value)
}

#[inline(never)]
pub fn take(map: &mut Map, key: &Key) -> Option<u64> {
    map.remove(key)
}

/// Another user of the table constructor, which stays out of line in `reserve_rehash`.
#[inline(never)]
pub fn with_capacity(n: usize) -> Map {
    Map::with_capacity_and_hasher(n, Default::default())
}

#[inline(never)]
pub fn other_map(map: &mut FxHashMap<u64, u64>, key: u64, value: u64) -> Option<u64> {
    map.insert(key, value)
}

#[inline(never)]
pub fn reserve(map: &mut Map, n: usize) -> bool {
    map.try_reserve(n).is_ok()
}

/// A write of any length. Without such a user in the unit the first product has its operands swapped.
#[cfg(not(feature = "no-other-write"))]
#[inline(never)]
pub fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut state = FxHasher::default();
    state.write(bytes);
    state.finish()
}

pub fn keep() -> [*const (); 6] {
    [
        put as *const (),
        take as *const (),
        with_capacity as *const (),
        other_map as *const (),
        reserve as *const (),
        #[cfg(not(feature = "no-other-write"))]
        (hash_bytes as *const ()),
        #[cfg(feature = "no-other-write")]
        (core::ptr::null::<FxHasher>() as *const ()),
    ]
}

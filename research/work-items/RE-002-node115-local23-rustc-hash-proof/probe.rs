use rustc_hash::FxHashMap;
use std::hash::{Hash, Hasher};

#[derive(PartialEq, Eq)]
pub struct Key([u8; 32]);

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[no_mangle]
pub fn take(map: &mut FxHashMap<Key, u64>, key: &Key) -> Option<u64> {
    map.remove(key)
}

#[no_mangle]
pub fn put(map: &mut FxHashMap<Key, u64>, key: Key, value: u64) -> Option<u64> {
    map.insert(key, value)
}

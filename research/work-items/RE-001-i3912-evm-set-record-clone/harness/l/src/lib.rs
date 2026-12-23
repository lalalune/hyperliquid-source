//! Probe for node 115 0x3ec4290: derived Clone of a record holding a u64 and a std HashSet
//! of 20-byte Copy keys with a zero-sized hasher. MIT. Field names, the key type and the
//! hasher are inferred; only the layout and the clone order are observed.
use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
pub struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.0 = self.0.rotate_left(5) ^ *x as u64;
        }
    }
}

#[derive(Clone)]
pub struct SetRecord {
    pub x: u64,
    pub set: HashSet<[u8; 20], BuildHasherDefault<KeyHasher>>,
}

#[inline(never)]
pub fn clone_record(s: &SetRecord) -> SetRecord {
    s.clone()
}

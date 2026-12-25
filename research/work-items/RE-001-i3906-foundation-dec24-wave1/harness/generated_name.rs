//! 0x155ced0: the ten letters made for a long name. MIT, independently written.
//! Letter i is 'A' plus the hash of (name, i) with the zero-key std hasher, modulo 26.
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[inline(always)]
fn hash_of(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[inline(never)]
pub fn generated_name(name: &str) -> String {
    (0..10).map(|i| (b'A' + (hash_of(&(name, i)) % 26) as u8) as char).collect()
}

pub fn keep() -> usize {
    generated_name as *const () as usize
}

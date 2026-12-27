#![forbid(unsafe_code)]
use std::collections::BTreeMap;
#[repr(C)]
pub struct Staged {
    users: [u64; 4],
    rest: [u64; 7],
}
pub fn lookup(map: &BTreeMap<u64, Staged>, token: u64) -> Option<&Staged> {
    map.get(&token)
}

pub fn balance<'a>(map: &'a BTreeMap<[u8; 20], u64>, key: &[u8; 20]) -> Option<&'a u64> {
    map.get(key)
}

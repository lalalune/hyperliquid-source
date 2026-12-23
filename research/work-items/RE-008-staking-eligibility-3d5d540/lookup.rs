#![allow(dead_code)]
pub mod map;
use map::L1Map;
pub type Key = [u8; 20];
pub type Row = (Key, u64);
pub type Profile = [u64; 11];
pub type Inner = L1Map<Key, [u64; 3]>;
pub type Outer = L1Map<Key, Inner>;
#[repr(C)]
pub struct State {
    before: [u64; 26],
    pub profiles: L1Map<Key, Profile>,
    pub outer: Outer,
    gap: [u64; 63],
    pub threshold: u64,
}
const _: () = assert!(std::mem::offset_of!(State, threshold) == 0x308);
pub fn lookup<'a>(map: &'a Outer, key: &Key) -> Option<&'a Inner> {
    map.get(key)
}

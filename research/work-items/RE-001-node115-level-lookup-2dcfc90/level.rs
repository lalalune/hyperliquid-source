#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
// Only the total at +0x70 is used by the checked pointer consumers.
#[repr(C)]
pub struct Level {
    prefix: [u64; 14],
    total: u64,
    tail: u64,
}
const _: () = assert!(size_of::<Level>() == 128 && std::mem::offset_of!(Level, total) == 112);

pub fn lookup<'a>(map: &'a L1Map<i64, Level>, key: &i64) -> Option<&'a Level> {
    map.get(key)
}
pub fn lookup_mut<'a>(map: &'a mut L1Map<i64, Level>, key: &i64) -> Option<&'a mut Level> {
    map.get_mut(key)
}

pub fn unsigned<'a>(map: &'a L1Map<u64, Level>, key: &u64) -> Option<&'a Level> {
    map.get(key)
}

pub fn narrow<'a>(map: &'a L1Map<i64, [u64; 15]>, key: &i64) -> Option<&'a [u64; 15]> {
    map.get(key)
}

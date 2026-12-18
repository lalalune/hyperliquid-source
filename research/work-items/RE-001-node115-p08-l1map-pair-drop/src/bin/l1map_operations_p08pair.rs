#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;
use layouts::*;

/// A map row: a word key followed by two maps of 0x60-byte rows that need no destructor (layout stand-in).
#[repr(C)]
pub struct WordAndTwoMaps(pub u64, pub L1Map<u64, Words<11>>, pub L1Map<u64, Words<11>>);

/// Other users of the same map, so its tree iterator stays out of line.
mod others {
    operations! {
        u64_words11: u64 => Words<11>;
    }
}

pub fn main() {
    others::main();
    black_box(std::ptr::drop_in_place::<WordAndTwoMaps> as unsafe fn(*mut WordAndTwoMaps));
}

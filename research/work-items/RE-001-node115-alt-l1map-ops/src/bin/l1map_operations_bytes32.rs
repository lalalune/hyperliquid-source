#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    mw4: Bytes<32> => (L1Map<u64, u64>, Words<4>);
    b1: Bytes<32> => [u8; 1];
    e3: Bytes<32> => Three;
    m3: Bytes<32> => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    m: Bytes<32> => L1Map<u64, u64>;
}

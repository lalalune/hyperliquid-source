#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    w9: (Bytes<20>, u64) => Words<9>;
    w8: (Bytes<20>, u64) => Words<8>;
    b32: (Bytes<20>, u64) => Bytes<32>;
}

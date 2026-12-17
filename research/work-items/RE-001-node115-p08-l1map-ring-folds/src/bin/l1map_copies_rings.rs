#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

copies! {
    bu_w9: (Bytes<20>, u64) => Words<9>;
    t_w8: (i32, u32, u32) => Words<8>;
}

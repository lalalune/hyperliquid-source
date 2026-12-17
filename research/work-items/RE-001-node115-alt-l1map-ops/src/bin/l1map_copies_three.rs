#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    p20b: Three => (Bytes<20>, bool);
    b20: Three => Bytes<20>;
    b32: Three => Bytes<32>;
}

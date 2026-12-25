#![allow(dead_code)]
#[path = "../l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

operations! {
    k32s: Bytes<32> => Pair<Vec<u8>, Words<44>>;
}

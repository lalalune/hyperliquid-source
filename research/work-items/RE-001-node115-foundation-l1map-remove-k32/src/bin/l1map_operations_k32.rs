#![allow(dead_code)]
#[path = "../l1_map_padded.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;
operations! {
    n13: Bytes<20> => L1Map<u64, Words<13>>;
    nb11: Bytes<20> => L1Map<Bytes<20>, Words<11>>;
    k32: Bytes<32> => Pair<Vec<u8>, Words<44>>;
}

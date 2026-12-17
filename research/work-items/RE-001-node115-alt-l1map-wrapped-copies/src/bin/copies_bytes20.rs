#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

trees! {
    v0: Bytes<20> => One<L1Map<u64, u64>>;
    v1: Bytes<20> => One<L1Map<u64, Bytes<20>>>;
    v2: Bytes<20> => One<L1Map<u64, Words<3>>>;
    v3: Bytes<20> => One<L1Map<u64, (u64, bool)>>;
    v4: Bytes<20> => One<L1Map<u64, String>>;
    v5: Bytes<20> => One<L1Map<u64, Words<7>>>;
}

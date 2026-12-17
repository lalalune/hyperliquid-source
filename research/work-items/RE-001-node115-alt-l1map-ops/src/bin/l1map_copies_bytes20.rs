#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    mw2: Bytes<20> => (L1Map<u64, u64>, Words<2>);
    b4: Bytes<20> => [u8; 4];
    o3: Bytes<20> => Option<(u64, u64, u64)>;
    a3: Bytes<20> => AddressChoice;
    a3q: Bytes<20> => Pair<AddressChoice, u32>;
}

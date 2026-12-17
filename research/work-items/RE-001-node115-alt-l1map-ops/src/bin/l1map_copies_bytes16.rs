#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    w8: Bytes<16> => Words<8>;
    ow4: Bytes<16> => Option<Words<4>>;
    bm: Bytes<16> => BTreeMap<u64, u64>;
    w5b: Bytes<16> => (Words<5>, bool);
    q10: Bytes<16> => [u32; 10];
    bm2: Bytes<16> => (BTreeMap<u64, u64>, Words<2>);
}

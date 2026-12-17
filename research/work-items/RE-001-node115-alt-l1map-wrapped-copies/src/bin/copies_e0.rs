#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../probe_layouts.rs"]
mod layouts;

trees! {
    v0: Bytes<20> => (u64, [u32; 3]);
    v1: Bytes<20> => (f64, [u32; 3]);
    v2: u64 => (Option<Vec<Words<3>>>, u64);
    v3: Bytes<20> => (u8, bool);
    v4: [u32; 3] => Vec<Words<4>>;
    v5: Bytes<20> => (BTreeMap<u64, Words<3>>, u64);
    v6: Bytes<20> => ([u32; 3], AddressChoice);
    v7: Bytes<20> => Vec<(u64, String)>;
    v8: u64 => (Words<7>, Words<1>, f64);
}

#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    ow4: (u64, u64) => Option<Words<4>>;
    m3: (u64, u64) => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    m: (u64, u64) => L1Map<u64, u64>;
    ostr: (u64, u64) => Option<String>;
    str: (u64, u64) => String;
}

#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    o3: String => Option<(u64, u64, u64)>;
    w3: String => Words<3>;
    b32: String => Bytes<32>;
    b20: String => Bytes<20>;
    s2: String => (String, String);
}

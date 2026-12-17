#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    b16: String => Bytes<16>;
    a28b: String => Pair<Bytes<20>, u64>;
    s3: String => (String, String, String);
    ostr: String => Option<String>;
    b20: String => Bytes<20>;
}

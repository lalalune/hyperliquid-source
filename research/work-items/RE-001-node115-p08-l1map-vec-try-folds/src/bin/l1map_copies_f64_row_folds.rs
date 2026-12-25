#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// A Copy row of a 24-byte value, an f64 and a 12-byte value. The key is (), so the row has exactly this layout.
copies! {
    w3_f64_b12: () => (Words<3>, f64, Bytes<12>);
}

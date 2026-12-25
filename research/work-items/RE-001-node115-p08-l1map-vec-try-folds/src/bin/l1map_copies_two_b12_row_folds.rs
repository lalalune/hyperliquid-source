#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// A Copy row of a 16-byte value, an f64 and two 12-byte values. The key is (), so the row has exactly this layout.
copies! {
    w2_f64_b12_b12: () => (Words<2>, f64, Bytes<12>, Bytes<12>);
}

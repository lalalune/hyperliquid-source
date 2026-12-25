#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// A Copy row of a u64 key, a 48-byte value, a (u64, u64) pair and an f64. The pair is a scalar pair, so it is copied
// with the 48-byte memcpy but stored in its own order; an array of two words in its place gives another store order.
copies! {
    w6_pair_f64: u64 => (Words<6>, (u64, u64), f64);
}

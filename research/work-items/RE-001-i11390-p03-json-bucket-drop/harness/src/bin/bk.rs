// MIT. Keeps the serde_json 1.0.154 (preserve_order) Value, Vec<Value> and Map drops, which makes rustc emit
// drop_in_place::<indexmap::Bucket<String, Value>> (#115 0x2314c40; issue 11390, rust-core-p03). common.rs is copied
// from RE-002-node115-rust-core-p02-state-drops. Built with the release profile (codegen-units = 2).
#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;
fn main() {
    json(&std::env::args().next().unwrap_or_default());
    keep::<serde_json::Value>();
    keep::<Vec<serde_json::Value>>();
    keep::<serde_json::Map<String, serde_json::Value>>();
}

#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    json(&std::env::args().next().unwrap_or_default());
    keep::<S5<Im<U, W<4>>, Im<U, Vec<S2<Str, W<4>>>>, Im<u64, W<4>>, Im<H, Vec<u64>>, Im<U, BTreeMap<u64, W<3>>>>>();
    keep::<S2<Im<U, Vec<S2<Str, W<5>>>>, Im<u64, W<4>>>>();
    keep::<serde_json::Value>();
    keep::<Im<U, Vec<S2<Str, W<4>>>>>();
    keep::<Im<u64, W<4>>>();
    keep::<Im<H, Vec<u64>>>();
    keep::<Im<U, BTreeMap<u64, W<3>>>>();
    keep::<Im<U, Vec<S2<Str, W<5>>>>>();
}

//! `serde_json::Value` read into serde's buffered `Content`, as every untagged enum does that is read from a `Value`.
#![allow(dead_code)]
use serde::Deserialize;
use serde_json::{from_value, Value};
use std::{collections::BTreeMap, hint::black_box as bb};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// One value or a list of them, as in `alloy_rpc_types_eth::filter::ValueOrArray`.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}
#[derive(Deserialize)]
pub struct Pair { a: u32, b: Option<String> }
#[derive(Deserialize)]
pub enum Kind { A, B(u32), C(u32, u32), D { x: u32 } }
#[derive(Deserialize)]
#[serde(tag = "t")]
pub enum Tagged { A { x: u32 }, B { y: String } }
fn main() {
    let v: Value = serde_json::from_str(bb("[1]")).unwrap();
    // the readers of the node's caller 0x26fdcd0 and its twin 0x26fe030
    bb(from_value::<OneOrMany<Option<[u8; 20]>>>(bb(v.clone())).is_ok());
    bb(from_value::<OneOrMany<Option<[u8; 32]>>>(bb(v.clone())).is_ok());
    // other users of the same helpers: with them the helpers stay functions of their own
    bb(from_value::<Vec<Value>>(bb(v.clone())).is_ok());
    bb(from_value::<BTreeMap<String, Value>>(bb(v.clone())).is_ok());
    bb(from_value::<Pair>(bb(v.clone())).is_ok());
    if let Value::Object(x) = bb(v.clone()) { for y in x { bb(y); } }
    bb(from_value::<Kind>(bb(v.clone())).is_ok());
    bb(from_value::<Tagged>(bb(v.clone())).is_ok());
    bb(from_value::<Vec<String>>(bb(v.clone())).is_ok());
    bb(OneOrMany::<u64>::deserialize(bb(&v)).is_ok());
    bb(v);
}

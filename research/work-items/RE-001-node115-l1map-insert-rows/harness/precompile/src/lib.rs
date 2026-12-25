//! 0x3cda570: precompile input (bytes, gas) to its result (types of RE-001-precompile-promote-3881700).
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Input(pub bytes::Bytes, pub u64);
pub enum Outcome {
    Ok { gas_used: u64, bytes: bytes::Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}
type Key = Input;
type Value = Outcome;

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

//! JSON reader of the spot state of one user in a small crate.
//! Crate split, extra users and unit count are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_macros)]
extern crate fam_a_decode as p05_json;
use p05_json::{exch, exchange, misc, small, spot_evm, L1Map, Px, Time, User, Wei};
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type State = p05_json::book::SpotUserState;

#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }

fn read<T: serde::de::DeserializeOwned>(b: &[u8]) {
    if let Ok(text) = std::str::from_utf8(b) { let _ = black_box(serde_json::from_str::<T>(text)); }
}


fn dropper<T>() { black_box(std::ptr::drop_in_place::<T> as *const ()); }
macro_rules! ten { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }

/// Takes the address of a reader, so that its result pointer stays part of its interface.
fn address<T: serde::Deserialize<'static>>() { black_box(<T as serde::Deserialize>::deserialize::<&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>> as fn(&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>) -> Result<T, serde_json::Error> as *const ()); }

#[inline(never)]
fn solo(b: &[u8]) {
    read::<State>(b);
    dropper::<State>();
    read::<p05_json::book::PerpUserState>(b);
    walk::<p05_json::Token, exch::UserBalance>(black_box(BTreeMap::new()));
    read::<exchange::PriorityTracker>(b);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

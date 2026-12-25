//! JSON reader of a quorum of signatures over a hash in a small crate.
//! Crate split, extra users and unit count are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_macros)]
extern crate fam_a_decode as p05_json;
use p05_json::{exch, exchange, misc, small, spot_evm, L1Map, Px, Time, User, Wei};
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod fill;
type Second = p05_json::HashHardQuorum<p05_json::L1Hash>;
type Quorum = p05_json::HashHardQuorum<p05_json::AbciDigest>;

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
    read::<Quorum>(b);
    address::<Second>();
    read::<(p05_json::HashSignatureTracker<p05_json::AbciDigest>, p05_json::HashSignatureTracker<p05_json::L1Hash>)>(b);
    address::<Quorum>();
    read::<(Quorum, u8)>(b);
    walk::<p05_json::CValidator, p05_json::Signature>(black_box(BTreeMap::new()));
    read::<L1Map<p05_json::H160, p05_json::Signature>>(b);
    dropper::<Quorum>();
    read::<exchange::PriorityTracker>(b);
    read::<misc::ActionDelayer>(b);
    fill::run(b.len() as u64);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

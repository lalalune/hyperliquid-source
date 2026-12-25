//! JSON readers of the priority tracker and of the delayed actions, each read alone in a small crate.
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
type Delayer = misc::ActionDelayer;
type Priority = exchange::PriorityTracker;

#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }

fn read<T: serde::de::DeserializeOwned>(b: &[u8]) {
    if let Ok(text) = std::str::from_utf8(b) { let _ = black_box(serde_json::from_str::<T>(text)); }
}

/// Two users of the drop of `io::Error` in the unit of the deserializer, so that the reader opens the drop of `ErrorCode` around it.
mod second {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
    impl KeepIoDrop for Reader {
        #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() { std::hint::black_box(<Reader as KeepIoDrop>::one::<u8> as *const ()); std::hint::black_box(<Reader as KeepIoDrop>::two::<u8> as *const ()); }
}

fn dropper<T>() { black_box(std::ptr::drop_in_place::<T> as *const ()); }
macro_rules! ten { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }
mod f0 { #[inline(never)] pub fn run(x: u64) { use std::hint::black_box as b; ten!{ten!{ten!{b(x)}}} } }
mod f1 { #[inline(never)] pub fn run(x: u64) { use std::hint::black_box as b; ten!{ten!{ten!{b(x)}}} ten!{ten!{ten!{b(x)}}} ten!{ten!{ten!{b(x)}}} } }

/// Takes the address of a reader, so that its result pointer stays part of its interface.
fn address<T: serde::Deserialize<'static>>() { black_box(<T as serde::Deserialize>::deserialize::<&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>> as fn(&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>) -> Result<T, serde_json::Error> as *const ()); }

#[inline(never)]
fn solo(b: &[u8]) {
    second::keep();
    read::<Priority>(b);
    read::<(Priority, Priority)>(b);
    read::<exch::SeqMap<User, exch::Share>>(b);
    { let m: exch::SeqMap<User, exch::Share> = black_box(exch::SeqMap(Default::default())); for r in m.0 { black_box(r); } }
    fill::run(b.len() as u64);
    address::<Priority>();
    read::<Delayer>(b);
    f0::run(b.len() as u64);
    f1::run(b.len() as u64);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

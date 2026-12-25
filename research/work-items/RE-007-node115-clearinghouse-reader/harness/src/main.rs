//! MessagePack reader of the perpetual clearinghouse record in a small crate of its own.
//! Crate split, extra users and unit count are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
use p05_json::{exch::Perp, oracle_hip3::Clearinghouse};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
#[cfg(up)]
extern crate up as _;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }
#[inline(never)]
fn walk_set<K>(m: BTreeSet<K>) { for key in m { black_box(key); } }
fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = black_box(rmp_serde::from_slice::<T>(b)); }

#[inline(never)]
fn solo(b: &[u8]) {
    read::<Vec<Clearinghouse>>(b);
    #[cfg(one)]
    read::<Clearinghouse>(b);
    #[cfg(opt)]
    read::<Option<Clearinghouse>>(b);
    #[cfg(pair)]
    read::<(Clearinghouse, Clearinghouse)>(b);
    #[cfg(wset)]
    walk_set::<Perp>(black_box(BTreeSet::new()));
    #[cfg(wday)]
    walk::<p05_json::exch::Date, p05_json::book::AddCrossScaledVlm>(black_box(BTreeMap::new()));
    #[cfg(wor)]
    {
        use p05_json::{oracle_hip3 as o, small, trackers, CValidator, Px, Time, User, exch::Spot};
        walk::<Perp, o::PxEmaTracker>(black_box(BTreeMap::new()));
        walk::<Perp, small::DeterministicEma>(black_box(BTreeMap::new()));
        walk::<Perp, Px>(black_box(BTreeMap::new()));
        walk::<Perp, Spot>(black_box(BTreeMap::new()));
        walk::<o::ReferenceOracleKey, small::ErrDurGuard>(black_box(BTreeMap::new()));
        walk::<o::ReferenceOracleKey, trackers::ReferenceOracleConfigChange>(black_box(BTreeMap::new()));
        walk::<o::ReferenceOracleKey, o::MedianStreamTracker<Px>>(black_box(BTreeMap::new()));
        walk::<CValidator, small::LatestValue<Px>>(black_box(BTreeMap::new()));
        walk::<User, Time>(black_box(BTreeMap::new()));
    }
    #[cfg(wus)]
    {
        walk_set::<p05_json::User>(black_box(BTreeSet::new()));
        walk::<Perp, p05_json::Szi>(black_box(BTreeMap::new()));
    }
    #[cfg(wmap)]
    walk::<Perp, f64>(black_box(BTreeMap::new()));
}

/// Weight on the unit of a type's module: a method goes into the unit of its self type.
trait Weight { fn weight(x: u64); }
macro_rules! x4 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* } }
macro_rules! x64 { ($($t:tt)*) => { x4! { x4! { x4! { $($t)* } } }; } }
#[cfg(any(t1, t2))]
impl Weight for p05_json::Time {
    #[inline(never)]
    fn weight(x: u64) {
        x64! { black_box(x); }
        #[cfg(t2)]
        { x4! { x4! { x64! { black_box(x); } } } }
    }
}
#[cfg(o1)]
impl Weight for Clearinghouse {
    #[inline(never)]
    fn weight(x: u64) { x4! { x4! { x64! { black_box(x); } } } }
}
#[cfg(d1)]
impl Weight for rmp_serde::decode::Error {
    #[inline(never)]
    fn weight(x: u64) { x4! { x4! { x64! { black_box(x); } } } }
}
#[inline(never)]
fn weights(x: u64) {
    #[cfg(any(t1, t2))]
    <p05_json::Time as Weight>::weight(x);
    #[cfg(o1)]
    <Clearinghouse as Weight>::weight(x);
    #[cfg(d1)]
    <rmp_serde::decode::Error as Weight>::weight(x);
    #[cfg(tv)]
    read::<Vec<p05_json::Time>>(&x.to_le_bytes());
    #[cfg(ut)]
    read::<Vec<p05_json::exch::Perp>>(&x.to_le_bytes());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); weights(a.len() as u64); }
}

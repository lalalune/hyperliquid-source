//! JSON readers of four `L1Map` values: `L1Map::deserialize` with `serde_json`'s `deserialize_any` inlined.
#![allow(dead_code)]
use serde::Deserialize;
use state_map::L1Map;
use std::collections::{BTreeSet, VecDeque};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type E = serde_json::Error;

mod types;
use types::*;
pub type Sets<K> = L1Map<K, BTreeSet<User>>;

#[inline(never)]
fn read<'a, T: Deserialize<'a>>(text: &'a str) {
    let _ = black_box(serde_json::from_str::<T>(text));
}
macro_rules! each { ($m:ident) => {
    $m!(OutcomeAction, BTreeSet<User>); $m!(Hip3Action, BTreeSet<User>); $m!(Spot, ReserveAccumulator); $m!(Ipv4Addr, FirewallEntry);
} }

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    let t = text.as_str();
    read::<DeployerState>(t);
    read::<Vec<DeployerState>>(t);
    read::<Hip3Schema>(t);
    read::<Exchange>(t);
    #[cfg(v0)] { read::<Hip3Sets>(t); read::<Vec<Hip3Sets>>(t); }
    #[cfg(v1)] { read::<Reserves>(t); read::<Vec<Reserves>>(t); }
    #[cfg(v2)] { read::<Vec<Hip3Schema>>(t); read::<Vec<Exchange>>(t); }
    read::<FirewallIps>(t);
    #[cfg(d0)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<Result<L1Map<$k, $v>, E>> as *const ()); } } each!(m); }
    #[cfg(d1)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<L1Map<$k, $v>> as *const ()); } } each!(m); }
    #[cfg(d2)] { black_box(drop_in_place::<E> as *const ()); }
    #[cfg(d3)] { black_box(drop_in_place::<std::io::Error> as *const ()); }
    #[cfg(d4)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<[($k, $v)]> as *const ()); } } each!(m); }
    #[cfg(d5)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<VecDeque<($k, $v)>> as *const ()); } } each!(m); }
    #[cfg(d6)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<Vec<($k, $v)>> as *const ()); } } each!(m); }
    #[cfg(d7)] { black_box(drop_in_place::<Option<std::io::Error>> as *const ()); let _ = black_box(std::fs::read_to_string(t)); }
    #[cfg(d8)] { macro_rules! m { ($k:ty, $v:ty) => { let _ = black_box(serde_json::from_slice::<L1Map<$k, $v>>(t.as_bytes())); } } each!(m); }
    #[cfg(d9)] { macro_rules! m { ($k:ty, $v:ty) => { let _ = black_box(serde_json::from_reader::<_, L1Map<$k, $v>>(t.as_bytes())); } } each!(m); }
    #[cfg(d10)] { read::<Vec<u64>>(t); read::<std::collections::BTreeMap<String, u64>>(t); read::<Vec<String>>(t); read::<(u64, f64)>(t); }
    #[cfg(d11)] { read::<BTreeSet<User>>(t); read::<Vec<BTreeSet<User>>>(t); }
    #[cfg(d12)] { macro_rules! m { ($k:ty, $v:ty) => { read::<L1Map<$k, $v>>(t); } } each!(m); }
    #[cfg(d13)] { macro_rules! m { ($k:ty, $v:ty) => { read::<Option<L1Map<$k, $v>>>(t); } } each!(m); }
    #[cfg(d14)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(Vec::<Result<L1Map<$k, $v>, E>>::new())); } } each!(m); }
    #[cfg(d15)] { drop(black_box(Vec::<E>::new())); drop(black_box(Vec::<std::io::Error>::new())); }
    #[cfg(d16)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(VecDeque::<($k, $v)>::new())); } } each!(m); }
    #[cfg(d17)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(std::collections::BTreeMap::<$k, $v>::new())); } } each!(m); }
    #[cfg(d18)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(drop_in_place::<std::collections::btree_map::IntoIter<$k, $v>> as *const ()); } } each!(m); }
    #[cfg(d19)] { let _ = black_box(serde_json::from_str::<serde_json::Value>(t)); }
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(t.len() as u64);
}
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;

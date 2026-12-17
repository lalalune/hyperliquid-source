//! Compile-only BTreeMap collection probes. Concrete row types are stand-ins.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
#[allow(non_camel_case_types, non_snake_case, unused_imports)]
mod action;
mod l1_map;
use action::VoteGlobalAction;
use l1_map::L1Map;
type Votes = (L1Map<Address, u64>, L1Map<u64, u64>);

use std::sync::Arc;
use std::hint::black_box;
use std::num::NonZeroU32;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Pair<A, B>(A, B);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind { A, B, C, D, E, F }

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Event(u64, u64, Kind, u64, [u8; 32]);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Code { Byte(u8), Number(u64, u8) }

#[repr(C)]
pub struct Value([u64; 4], u32, NonZeroU32, u64);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Scalar { A, B }

pub struct Config {
    number: Option<usize>,
    name: Option<String>,
    keep: Option<bool>,
    mode: Option<bool>,
}

pub enum Hybrid {
    Ring(VecDeque<(u64, u64)>),
    Tree(BTreeMap<u64, u64>),
}

type Strings = (String, String, Option<String>, Vec<String>, u64, u64);
#[derive(Eq, PartialEq, Ord, PartialOrd)]
#[repr(align(8))]
pub struct AlignedHash([u8; 32]);

type Map = BTreeMap<u64, u64>;
type Address = [u8; 20];

#[inline(never)]
pub fn collect<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}

#[inline(never)]
pub fn keep() {

    black_box(collect::<Scalar, Config> as *const ());
    black_box(collect::<Address, Pair<Option<String>, [u64; 2]>> as *const ());
    black_box(collect::<u64, Pair<Option<String>, u64>> as *const ());
    black_box(collect::<u64, Pair<u64, String>> as *const ());
    black_box(collect::<u64, Pair<Vec<String>, [u64; 11]>> as *const ());
    black_box(collect::<u64, Pair<VecDeque<u64>, [u64; 10]>> as *const ());
    black_box(collect::<Address, (Address, u64, bool)> as *const ());
    black_box(collect::<Pair<[u64; 7], Kind>, [u64; 5]> as *const ());
    black_box(collect::<Code, (Option<u64>, [u64; 3])> as *const ());
    black_box(collect::<Pair<u64, bool>, Map> as *const ());
    black_box(collect::<u64, Option<Option<[u64; 11]>>> as *const ());
    black_box(collect::<[u8; 12], Vec<Arc<String>>> as *const ());
    black_box(collect::<[u8; 12], Vec<Arc<Config>>> as *const ());
    black_box(collect::<Address, Pair<String, Pair<Map, [u64; 5]>>> as *const ());
    black_box(collect::<[u8; 8], Pair<Option<u64>, Pair<Map, [u64; 4]>>> as *const ());
    black_box(collect::<Address, Value> as *const ());
    black_box(collect::<Address, Pair<String, Pair<Map, [u64; 4]>>> as *const ());
    black_box(collect::<VoteGlobalAction, Votes> as *const ());
    black_box(collect::<u64, Strings> as *const ());
    black_box(collect::<Code, Pair<Option<String>, Pair<Map, u64>>> as *const ());
    black_box(collect::<u64, Pair<(Hybrid, Hybrid), [u64; 12]>> as *const ());
    black_box(collect::<u64, Pair<Option<u64>, Pair<Map, [u64; 11]>>> as *const ());
    black_box(collect::<[u8; 32], Pair<String, Pair<Map, [u64; 10]>>> as *const ());
    black_box(collect::<AlignedHash, Pair<String, Pair<Map, [u64; 10]>>> as *const ());
    black_box(collect::<[u64; 4], Pair<String, Pair<Map, [u64; 10]>>> as *const ());

    // Alternate key, value and cleanup layouts.
    black_box(collect::<String, Pair<bool, u64>> as *const ());
    black_box(collect::<Event, [u64; 5]> as *const ());
    black_box(collect::<Pair<bool, u64>, Map> as *const ());
    black_box(collect::<[u8; 12], Vec<String>> as *const ());
    black_box(collect::<Address, Pair<Vec<String>, [u64; 8]>> as *const ());
    black_box(collect::<[u8; 24], Pair<Option<u64>, Pair<Map, [u64; 2]>>> as *const ());
    black_box(collect::<Address, Pair<[u64; 1], Pair<String, Pair<Map, [u64; 3]>>>> as *const ());
    black_box(collect::<Code, Pair<u64, Pair<Option<Vec<String>>, Map>>> as *const ());
}

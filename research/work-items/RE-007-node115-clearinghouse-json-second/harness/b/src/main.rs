//! Reads one record, `Clearinghouse`, from a JSON string in all contexts, in a crate of its own.
//! `walk`, `walk_set` and `KeepIoDrop` are build devices chosen by comparison with the node: a tree type that a second function takes
//! by value has its drop opened inside the reader instead of called, and two more users of the `io::Error` drop keep that drop a
//! function that takes its value by reference. They say nothing about the node's own callers.
#![forbid(unsafe_code)]
use p05_json::{contexts, exch::{Perp, Spot}, small::{DeterministicEma, ErrDurGuard}, trackers::ReferenceOracleConfigChange, Px, Szi, Time, User};
use p05_json::{book::AddCrossScaledVlm, exch::Date, oracle_hip3::{Clearinghouse, PxEmaTracker, ReferenceOracleKey}};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
impl KeepIoDrop for Reader {
    #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { black_box(core::mem::size_of::<T>()); drop(e) }
    #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { black_box(core::mem::size_of::<T>()); drop(e) }
}

// Defined here and not in the library: rustc takes an `inline(never)` generic that the library compiled from the library.
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }
#[inline(never)]
fn walk_set<K>(m: BTreeSet<K>) { for key in m { black_box(key); } }
fn walked<K, V>() { walk::<K, V>(black_box(BTreeMap::new())); }

#[inline(never)]
fn solo(b: &[u8]) {
    black_box([<Reader as KeepIoDrop>::one::<u8> as *const (), <Reader as KeepIoDrop>::two::<u8> as *const ()]);
    contexts::<Clearinghouse>(b);
    walk_set::<Perp>(black_box(BTreeSet::new()));
    walked::<Date, AddCrossScaledVlm>();
    walked::<Perp, Szi>();
    walked::<Perp, Px>();
    walked::<Perp, PxEmaTracker>();
    walked::<Perp, DeterministicEma>();
    walked::<Perp, Spot>();
    walked::<ReferenceOracleKey, ErrDurGuard>();
    walked::<ReferenceOracleKey, ReferenceOracleConfigChange>();
    walked::<User, Time>();
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

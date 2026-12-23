//! Reads one record in this small crate alone, so that its codegen units hold nothing but the reader and its own helpers.
//! The two walkers give five tree types a second user that takes them by value. That decides which tree drops the reader opens.
//! Crate split, walkers and unit count are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
use p05_json::{contexts, small::EvmContract, spot_evm::SpotClearinghouse, Token, User, Wei};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// These must be defined here: rustc takes an `inline(never)` generic that a library already compiled from that library, and
// then the tree helpers of this crate keep a single caller.
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }
#[inline(never)]
fn walk_set<K>(m: BTreeSet<K>) { for key in m { black_box(key); } }

#[inline(never)]
fn solo(b: &[u8]) {
    contexts::<SpotClearinghouse>(b);
    walk_set::<User>(black_box(BTreeSet::new()));
    walk_set::<Token>(black_box(BTreeSet::new()));
    walk::<Token, Wei>(black_box(BTreeMap::new()));
    walk::<Token, EvmContract>(black_box(BTreeMap::new()));
    walk::<User, BTreeSet<Token>>(black_box(BTreeMap::new()));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

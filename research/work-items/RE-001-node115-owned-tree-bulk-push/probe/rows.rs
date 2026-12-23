//! MIT. Layout stand-ins that make Rust 1.95.0 emit BTreeMap bulk construction for the Vault row of node #115.
//! Compile only. Names follow the readers that already identify it; sizes, heap fields and niches
//! are what the code fixes.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::{hint::black_box, ptr::drop_in_place};

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Relationship {
    Normal,
    Child,
    Parent(BTreeSet<Address>),
}

/// 184 bytes: two strings, a small map of 72-byte rows and a three-way tag whose last case owns a set.
pub struct Vault {
    name: String,
    description: String,
    time: [u32; 3],
    vault: Address,
    leader: Address,
    states: L1Map<Address, [u64; 6]>,
    commission: f64,
    closed: bool,
    duration: f64,
    allowed: bool,
    relationship: Relationship,
    close: bool,
    status: bool,
}

#[inline(never)]
pub fn collect<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}

#[inline(never)]
pub fn walk<T: IntoIterator>(items: T, f: &mut dyn FnMut(T::Item)) {
    for item in items {
        f(item)
    }
}

#[inline(never)]
pub fn count<T: IntoIterator>(items: T) -> usize {
    items.into_iter().count()
}

#[inline(never)]
pub fn keep() {
    black_box(collect::<Address, Vault> as *const ());
    black_box(drop_in_place::<Vault> as *const ());
    // More than one user keeps the set iterator out of line, as in the node.
    black_box(walk::<BTreeSet<Address>> as *const ());
    black_box(count::<BTreeSet<Address>> as *const ());
    // A second, plain tree. It only moves codegen-unit borders.
    #[cfg(company)]
    black_box(collect::<u64, [u64; 1]> as *const ());
}

//! Owned tree maps of per-user book rows, collected into vectors.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type User = [u8; 20];

/// Ring of rows up to a limit, tree above it.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// 88 bytes: an id ring, a ring-or-tree map and a tree.
pub struct UserRow {
    pub ids: VecDeque<u64>,
    pub open: L1Map<u64, [u64; 2]>,
    pub cloids: BTreeMap<u64, u64>,
}

pub type Map = BTreeMap<User, UserRow>;

#[inline(never)]
fn to_vec(m: Map) -> Vec<(User, UserRow)> {
    m.into_iter().collect()
}

/// Demotion: the tree has become small, its rows go back into a ring.
#[inline(never)]
fn demote(m: &mut L1Map<User, UserRow>) {
    let L1Map::Tree(t) = m else { return };
    if t.len() > 8 {
        return;
    }
    let rows: Vec<_> = std::mem::take(t).into_iter().collect();
    *m = L1Map::Ring(rows.into());
}

/// The row's drop glue has a second user, so the collector calls it.
fn keep() {
    black_box(std::ptr::drop_in_place::<UserRow> as unsafe fn(*mut _));
}

fn main() {
    keep();
    let m: Map = black_box(BTreeMap::new());
    black_box(to_vec(m));
    demote(&mut black_box(L1Map::Tree(BTreeMap::new())));
}

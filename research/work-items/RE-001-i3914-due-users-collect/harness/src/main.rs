//! The users of a row table that are kept at this step, collected in parallel (#115 0x2a8ccc0).
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::LinkedList;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    /// The 20 bytes, without a length.
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// 96-byte row; the user is at +0x48.
#[repr(C)]
pub struct Row {
    pub head: [u64; 9],
    pub user: Address,
    pub tail: u32,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    A,
    B,
    C,
    D,
    E,
}

#[repr(C)]
pub struct State {
    pub head: [u64; 1931],
    /// At +0x3c58.
    pub known: IndexMap<Address, u64>,
}

impl State {
    /// Stand-in for 0x2c32960, a lookup by kind and user.
    #[inline(never)]
    pub fn pending(&self, kind: Kind, user: Address) -> Option<&u64> {
        black_box((kind as u8, user));
        black_box(self.head.get(user.0[0] as usize))
    }
}

/// Each user has one of 40 slots.
fn slot(user: &Address) -> u64 {
    u64::from_le_bytes(user.0[12..].try_into().unwrap()) % 40
}

/// Users of `rows` whose slot is not `now`, or with something pending of any kind, or with an entry in `known`.
#[inline(never)]
pub fn due_users(rows: &Vec<Row>, now: &u64, state: &State) -> IndexMap<Address, ()> {
    let keep = |user: &Address| {
        slot(user) != *now
            || [Kind::A, Kind::B, Kind::C, Kind::D, Kind::E].into_iter().any(|kind| state.pending(kind, *user).is_some())
            || state.known.get(&{ *user }).is_some()
    };
    rows.par_iter().map(|row| (row.user, ())).filter(|(user, _)| keep(user)).collect()
}

/// A second collect into the same map type. With it `IndexMap::extend` stays a call until link time.
#[inline(never)]
pub fn all_users(rows: &Vec<Row>) -> IndexMap<Address, ()> {
    rows.par_iter().map(|row| (row.user, ())).collect()
}

/// The signature of `due_users`, kept as written by a call through a pointer.
type Collect = fn(&Vec<Row>, &u64, &State) -> IndexMap<Address, ()>;

/// Second users of the functions that the target calls, so that they stay functions.
fn main() {
    let rows = black_box(Vec::<Row>::new());
    let state = black_box(State { head: [0; 1931], known: IndexMap::new() });
    black_box(&black_box(due_users as Collect)(&rows, &black_box(1), &state));
    black_box(&all_users(&rows));
    let mut other: IndexMap<Address, ()> = black_box(IndexMap::new());
    other.insert(black_box(Address([1; 20])), ());
    other.reserve(black_box(3));
    black_box(&other);
    drop(black_box(LinkedList::<Vec<Address>>::new()));
    black_box(&rows.par_iter().map(|row| row.head[0]).collect::<Vec<u64>>());
}

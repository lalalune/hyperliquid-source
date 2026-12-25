//! The users of a table that are kept at this step, collected in parallel; its leaf is #115 0x24e5f90.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::LinkedList;
use std::hint::black_box;
use user::Address;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// 96-byte entries with the user at +0x48. What the 64-byte value holds is open.
pub type Rows = IndexMap<Address, [u64; 8]>;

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
    /// Whether one of the five kinds has something for `user`.
    #[inline]
    pub fn busy(&self, user: Address) -> bool {
        self.pending(Kind::A, &user).is_some()
            || self.pending(Kind::B, &user).is_some()
            || self.pending(Kind::C, &user).is_some()
            || self.pending(Kind::D, &user).is_some()
            || self.pending(Kind::E, &user).is_some()
    }
    /// Stand-in for 0x2c32960, a lookup by kind and user.
    #[inline(never)]
    pub fn pending(&self, kind: Kind, user: &Address) -> Option<&u64> {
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
pub fn kept_users(rows: &Rows, now: &u64, state: &State) -> IndexMap<Address, ()> {
    let keep = |user: &Address| slot(user) != *now || state.busy(*user) || state.known.get(&{ *user }).is_some();
    rows.par_keys().filter_map(|user| if keep(user) { Some((*user, ())) } else { None }).collect()
}

/// A second collect into the same map type. With it `IndexMap::extend` stays a call until link time.
#[inline(never)]
pub fn all_users(rows: &Rows) -> IndexMap<Address, ()> {
    rows.par_keys().map(|user| (*user, ())).collect()
}

/// The signature of `kept_users`, kept as written by a call through a pointer.
type Collect = fn(&Rows, &u64, &State) -> IndexMap<Address, ()>;

/// Second users of the functions that the target calls, so that they stay functions.
fn main() {
    let rows = black_box(Rows::new());
    let state = black_box(State { head: [0; 1931], known: IndexMap::new() });
    black_box(&black_box(kept_users as Collect)(&rows, &black_box(1), &state));
    black_box(&all_users(&rows));
    let mut other: IndexMap<Address, ()> = black_box(IndexMap::new());
    other.insert(black_box(Address([1; 20])), ());
    other.reserve(black_box(3));
    black_box(&other);
    drop(black_box(LinkedList::<Vec<Address>>::new()));
    black_box(&rows.par_values().map(|row| row[0]).collect::<Vec<u64>>());
}

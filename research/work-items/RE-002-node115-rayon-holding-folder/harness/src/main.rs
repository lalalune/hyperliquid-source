//! Parallel collects over users and assets: the rayon join closures, bridge helpers and list appends behind them.
#![allow(dead_code)]
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::{BTreeSet, LinkedList};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod rows;
mod user_rows;
use rows::*;

macro_rules! rows_of { ($m:ident) => { $m!((User, Vec<Fill>)); $m!((User, Vec<(usize, u64)>)); $m!(User); $m!((u64, Mark)); $m!((user_state::User, user_state::View)); } }

fn main() {
    let state = black_box(State::new());
    let ctx = black_box(Fees { state: &state, day: 1, tier: 2, extra: [3, 4] });
    black_box(black_box(fills as fn(&State, &Fees) -> Vec<(User, Vec<Fill>)>)(&state, &ctx));
    black_box(black_box(holdings as fn(&State, &Reader) -> Vec<(User, Vec<(usize, u64)>)>)(&state, &black_box(Reader { rules: &black_box(Rules { head: [0; 41], unified: false, standard: false }), dexes: &state.dexes, tag: &black_box(1) })));
    black_box(black_box(empty_users as fn(&[(User, Orders)]) -> BTreeSet<User>)(&black_box(Vec::new())));
    black_box(black_box(empty_users_2 as fn(&[(User, Orders)], &u64) -> BTreeSet<User>)(&black_box(Vec::new()), &black_box(1)));
    black_box(black_box(marks as fn(Vec<u64>, &State) -> Vec<(u64, Mark)>)(black_box(Vec::new()), &state));
    let chain = black_box(user_state::State::new());
    user_rows::run(&black_box(IndexMap::new()), &chain, &black_box(user_state::SecondState::new()));
    #[cfg(d0)] { macro_rules! m { ($t:ty) => { drop(black_box(LinkedList::<Vec<$t>>::new())); } } rows_of!(m); }
    #[cfg(d1)] { macro_rules! m { ($t:ty) => { let mut l = black_box(LinkedList::<Vec<$t>>::new()); l.push_back(black_box(Vec::new())); black_box(l); } } rows_of!(m); }
    #[cfg(d2)] { macro_rules! m { ($t:ty) => { let mut l = black_box(LinkedList::<Vec<$t>>::new()); black_box(l.pop_front()); black_box(l); } } rows_of!(m); }
    #[cfg(d3)] { macro_rules! m { ($t:ty) => { let mut l = black_box(LinkedList::<Vec<$t>>::new()); let mut k = black_box(LinkedList::<Vec<$t>>::new()); l.append(&mut k); black_box((l, k)); } } rows_of!(m); }
    #[cfg(d4)] { macro_rules! m { ($t:ty) => { black_box(std::ptr::drop_in_place::<Vec<$t>> as *const ()); } } rows_of!(m); }
    #[cfg(d5)] { macro_rules! m { ($t:ty) => { black_box(std::ptr::drop_in_place::<LinkedList<Vec<$t>>> as *const ()); } } rows_of!(m); }
    #[cfg(d6)] { macro_rules! m { ($t:ty) => { let mut v = black_box(Vec::<$t>::new()); v.append(&mut black_box(Vec::<$t>::new())); black_box(v); } } rows_of!(m); }
    #[cfg(d7)] { macro_rules! m { ($t:ty) => { let mut v = black_box(Vec::<$t>::new()); v.reserve(black_box(9)); black_box(v); } } rows_of!(m); }
    #[cfg(d8)] { macro_rules! m { ($t:ty) => { black_box(std::ptr::drop_in_place::<[$t]> as *const ()); } } rows_of!(m); }
    #[cfg(d9)] { black_box(more::due(&black_box(Vec::new()), &black_box(1))); }
    #[cfg(d10)] { black_box(more::pairs(&state)); }
    #[cfg(d11)] { black_box(more::refs(black_box(Vec::new()))); }
    #[cfg(d12)] { black_box(more::words(black_box(Vec::new()))); }
    #[cfg(d13)] { more::ll0(3); }
    #[cfg(d14)] { more::ll1(3); }
    #[cfg(d15)] { black_box(more::sums(&state)); }
    #[cfg(d16)] { black_box(rayon::join(|| black_box(1u32), || black_box(2u64))); }
    #[cfg(d17)] { black_box(more::each(&state)); }
    #[cfg(any(g0, g1, g2, g3))]
    glue::keep();
    #[cfg(any(w0, w1, w2, w3, w4, w5, w6, w7))]
    weight::keep();
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(black_box(3));
}
mod more;
#[cfg(any(w0, w1, w2, w3, w4, w5, w6, w7))]
mod weight;
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;
#[cfg(any(g0, g1, g2, g3))]
mod glue;

//! Stand-in row layouts for node #115 rayon bridge helpers `0x29f8bc0` and `0x29fb660`.
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;
pub use u::{Orders, Row112, User};

#[repr(C)]
pub struct UserState {
    pub head: [u64; 7],
    pub mode: u64,
}

#[repr(C)]
pub struct Out80 {
    pub v: Vec<u64>,
    pub rest: [u64; 7],
}

impl Drop for Out80 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

pub struct State {
    pub users: IndexMap<User, UserState>,
}
impl State {
    pub fn new() -> Self {
        Self { users: IndexMap::new() }
    }
    #[inline(never)]
    pub fn eval96(&self, user: &User, s: &UserState) -> Vec<u64> {
        black_box((self, user, s));
        black_box(Vec::new())
    }
}

/// Target #115 `0x29f8bc0` & `0x29fb660` (883 B each):
/// `bridge_producer_consumer::helper<IterProducer<Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>>`.
#[inline(never)]
pub fn filter_rows_112(rows: &[Row112]) -> Vec<User> {
    rows.par_iter()
        .map(|r| (&r.user, &r.orders))
        .filter_map(|(u, o)| if o.u[2] == 0 && o.b[2] == 0 { Some(*u) } else { None })
        .collect()
}

#[inline(never)]
pub fn filter_pairs_16(refs: Vec<(&User, &Orders)>) -> BTreeSet<User> {
    refs.into_par_iter()
        .filter_map(|(u, o)| if o.u[2] == 0 && o.b[2] == 0 { Some(*u) } else { None })
        .collect()
}

#[inline(never)]
pub fn map_filter_map_96(state: &State) -> Vec<Out80> {
    state
        .users
        .par_iter()
        .filter_map(|(u, s)| {
            let v = state.eval96(u, s);
            if v.is_empty() { None } else { Some(Out80 { v, rest: s.head }) }
        })
        .collect()
}

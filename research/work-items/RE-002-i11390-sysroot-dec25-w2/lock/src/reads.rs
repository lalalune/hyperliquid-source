//! Compared body: the scope closure inside `Lock::read_whole`, instantiated by `r_4fc1660`.
use crate::{lock::*, model::State};
use std::sync::{Arc, atomic::AtomicU64};

#[inline(never)]
pub fn r_4fc1660(id: &Id, lock: &Lock<State>, site: &Site) -> Arc<AtomicU64> {
    lock.field(id, |state| &state.counter, site)
}

pub fn keep() {
    std::hint::black_box(r_4fc1660 as *const ());
}

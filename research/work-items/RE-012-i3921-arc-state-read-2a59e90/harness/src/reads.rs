//! Compared body: the scope closure inside `Lock::read_whole`, instantiated by `r_2a59e90`.
use crate::{lock::*, model::State};

#[inline(never)]
pub fn r_2a59e90(id: &Id, lock: &Lock<State>, site: &Site) -> State {
    lock.cloned(id, site)
}

pub fn keep() {
    std::hint::black_box(r_2a59e90 as *const ());
}

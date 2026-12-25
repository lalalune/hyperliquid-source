//! Compared body: the scope closure inside `Lock::compute_read`, instantiated by `r_4fc4770`.
use crate::{lock::*, model::*};
use chrono::Utc;

#[inline(always)]
fn status(r: &Record) -> Status {
    Status { c: r.x18, d: r.x10, e: r.x28, ab: r.x10e8, f: r.x60, now: Utc::now() }
}
#[inline(never)]
pub fn r_4fc4770(id: &Id, lock: &Lock<Engine>, owner: &Owner, site: &Site) -> Status {
    lock.compute_read(id, move |state| owner.pool.install(move || status(state.record)), site)
}
pub fn keep() {
    std::hint::black_box(r_4fc4770 as *const ());
}

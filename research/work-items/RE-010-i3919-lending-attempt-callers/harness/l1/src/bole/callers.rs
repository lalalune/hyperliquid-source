//! Build device: callers in a codegen unit of their own.
use crate::bole::attempts::*;
use std::hint::black_box;

/// Build device: two callers for each function.
#[inline(never)]
pub fn enter(state: &State, req: Request<'_>) -> bool {
    black_box(simulate(state, req)).is_ok()
}
#[inline(never)]
pub fn enter2(state: &State, req: Request<'_>) -> bool {
    black_box(2);
    black_box(simulate(state, req)).is_ok()
}
#[inline(never)]
pub fn enter3(state: &State, req: PlainRequest<'_>) -> bool { black_box(plain(state, req)).is_ok() }
#[inline(never)]
pub fn enter4(state: &State, req: PlainRequest<'_>) -> bool { black_box(4); black_box(plain(state, req)).is_ok() }
#[inline(never)]
pub fn anchor() {
    black_box((enter as *const (), enter2 as *const (), enter3 as *const (), enter4 as *const ()));
}

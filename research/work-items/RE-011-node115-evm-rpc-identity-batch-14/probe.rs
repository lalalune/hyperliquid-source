#![forbid(unsafe_code)]
use model::*;
use std::hint::black_box;
fn start<R: Send + 'static, F: FnOnce() -> R + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, R> as fn(F) -> _);
}
fn go<const C: bool, R: Send + 'static>(i: Inputs<C>, name: &'static str, s: ServerRef, p: Permit) { start(job::<C, R>(i, name, s, p)) }
#[inline(never)]
pub fn entry() {
    #[cfg(not(call))]
    black_box(go::<false, Gas> as fn(_, _, _, _));
    #[cfg(call)]
    black_box(go::<true, Outcome> as fn(_, _, _, _));
}

use std::{hint::black_box, panic::Location};
type Capture<'a> = (&'a u64, &'a u64, &'a u64, &'a (&'static str, u32));
#[track_caller]
#[inline(never)]
pub fn scope(id: &u64, x: Capture, flag: bool) -> bool {
    black_box((id, x, flag, Location::caller())).2
}
#[track_caller]
#[inline(never)]
pub fn forward(id: &u64, a: &u64, b: &u64) -> bool {
    let loc = Location::caller();
    let site = (loc.file(), loc.line());
    let c = (id, a, b, &site);
    scope(id, c, false)
}
fn main() {
    let x = black_box(1);
    black_box(forward(&x, &x, &x));
    black_box(forward(&x, &x, &x));
    black_box(scope(&x, (&x, &x, &x, &("other", 1)), true));
}

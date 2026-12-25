//! Uses the reload of `base`, so that its code is generated. Never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    black_box(base::crit::reload as fn(&mut _) -> _);
    black_box(base::crit::unchanged as fn(&mut _) -> _);
    black_box(base::crit::start as fn() -> _);
    black_box(base::u::ext_a::is as fn(&str) -> bool);
    black_box(base::u::ext_b::is as fn(&str) -> bool);
}

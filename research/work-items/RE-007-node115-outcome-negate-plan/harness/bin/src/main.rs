//! Keeps the compared functions; the program is not run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use l1::outcome::Registry as R;
    for f in [R::negate_filtered as *const (), R::negate as *const ()] { black_box(f); }
    use l1::users::*;
    for f in [a as *const (), b as *const (), c as *const (), d as *const (), e as *const (), f as *const (), g as *const (), h as *const ()] { black_box(f); }
}

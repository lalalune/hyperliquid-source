//! Keeps the three instances in the optimized objects. Never run.
use spot_side::*;
include!("record.rs");
fn main() {
    std::hint::black_box(first as *const ());
    std::hint::black_box(both::<2> as *const ());
    std::hint::black_box(second as *const ());
}

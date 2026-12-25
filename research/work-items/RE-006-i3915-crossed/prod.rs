// MIT. Retain the Rust callback and order-ID monomorphization.
include!("cross.rs");
fn main() {
    std::hint::black_box(check as fn(_, _));
    std::hint::black_box(slots::position as fn(_, _) -> _);
}

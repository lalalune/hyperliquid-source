#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

// Reaches <secp256k1::Error as Display>::fmt through a trait object so the published body is kept.
fn main() {
    let e: &dyn std::fmt::Display = &secp256k1::Error::InvalidTweak;
    println!("{}", black_box(e));
}

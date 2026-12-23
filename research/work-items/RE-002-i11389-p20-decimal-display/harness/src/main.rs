//! rust_decimal 1.36.0 (default features off, arrayvec 0.7.6): Decimal Display and its digit worker
//! to_str_internal, compared with node 115 0x5c449c0 and 0x5c43040. The harness only gives the published crate a
//! caller. Static analysis only; never run. MIT.
use rust_decimal::Decimal;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let d: Decimal = black_box(Decimal::new(12345, 2));
    black_box(format!("{}", d));
    black_box(format!("{:.4}", black_box(d)));
}

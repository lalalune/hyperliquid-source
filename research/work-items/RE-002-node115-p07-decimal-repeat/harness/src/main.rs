//! Copy of the RE-002-i11389-p20-decimal-display harness (rust_decimal 1.36.0, default features off, arrayvec 0.7.6).
//! Only Cargo.toml differs: rust_decimal is compiled with 12 codegen units. Compared with node 115 0x5c461a0
//! (<[u8]>::repeat) and, as evidence, 0x5c45ca0, 0x5c45d60, 0x5c449c0 and 0x5c43040. The harness only gives the
//! published crate a caller. Static analysis only; never run. MIT.
use rust_decimal::Decimal;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let d: Decimal = black_box(Decimal::new(12345, 2));
    black_box(format!("{}", d));
    black_box(format!("{:.4}", black_box(d)));
}

//! anyhow 1.0.86 Error from core::num::TryFromIntError, for the ErrorVTable at 0x6444ca8 in node 115 (MIT).
//! Built with four codegen units (build.sh), rustc inlines the LazyLock<Capture> drop into object_drop as node 115 does.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn narrow(x: u64) -> anyhow::Result<u32> {
    Ok(u32::try_from(x)?)
}
fn main() {
    let r = narrow(black_box(u64::MAX));
    println!("err {}", r.is_err());
}

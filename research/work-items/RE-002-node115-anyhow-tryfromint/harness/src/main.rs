//! anyhow 1.0.86 Error from core::num::TryFromIntError, for the ErrorVTable instance in node 115 (MIT).
//! Run, it prints TypeId::of::<TryFromIntError>() as 16 little-endian bytes in hex.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn narrow(x: u64) -> anyhow::Result<u32> {
    Ok(u32::try_from(x)?)
}
fn main() {
    let r = narrow(black_box(u64::MAX));
    let id: [u8; 16] = unsafe { std::mem::transmute(std::any::TypeId::of::<core::num::TryFromIntError>()) };
    let hex: String = id.iter().map(|b| format!("{:02x}", b)).collect();
    println!("TypeId TryFromIntError {} err {}", hex, r.is_err());
}

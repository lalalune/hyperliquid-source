//! Driver for the 0x176b890 model. MIT.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use hlevm::{EvmBlock, EvmBlockWire};
#[inline(never)]
fn convert(b: EvmBlock) -> usize {
    let w = EvmBlockWire::Reth115(std::hint::black_box(b).into());
    let EvmBlockWire::Reth115(s) = w;
    s.body.transactions.len() + s.header.hash[0] as usize
}
fn main() {
    let p = std::hint::black_box(std::ptr::null::<EvmBlock>());
    if !p.is_null() {
        let b = unsafe { std::ptr::read(p) };
        std::process::exit((convert(b)) as i32);
    }
}

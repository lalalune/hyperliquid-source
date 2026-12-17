//! Driver for the 0x176b890 (node -> wire) and 0x176cc20 (wire -> node) models. MIT.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use hlevm::{EvmBlock, EvmBlockWire};
#[inline(never)]
fn convert(b: EvmBlock) -> usize {
    let w = EvmBlockWire::Reth115(std::hint::black_box(b).into());
    let EvmBlockWire::Reth115(s) = w;
    s.body.transactions.len() + s.header.hash[0] as usize
}
#[inline(never)]
fn back(w: hlevm::SealedBlockWire) -> usize {
    let b: EvmBlock = std::hint::black_box(w).into();
    b.body.transactions.len() + b.body.ommers.len()
}
fn main() {
    let q = std::hint::black_box(std::ptr::null::<hlevm::SealedBlockWire>());
    if !q.is_null() {
        let w = unsafe { std::ptr::read(q) };
        std::process::exit((back(w)) as i32);
    }
    let p = std::hint::black_box(std::ptr::null::<EvmBlock>());
    if !p.is_null() {
        let b = unsafe { std::ptr::read(p) };
        std::process::exit((convert(b)) as i32);
    }
}

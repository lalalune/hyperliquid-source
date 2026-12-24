#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box as b;
pub use sx::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// The recording copy (0x557d3e0) has one field 0xb70 bytes longer between 0x90 and 0x7c0.
#[cfg(not(recording))]
const EXTRA: usize = 0;
#[cfg(recording)]
const EXTRA: usize = 0xb70;
#[repr(C)]
pub struct State {
    pub head: [u64; 18],
    pub meta: Meta,
    pub pad1: [u8; 0x7c0 - 0x90 - 64 + EXTRA],
    pub dexes: Dexes,
    pub pad2: [u8; 0x42ac - 0x7c0 - 64],
    pub disabled: bool,
}
pub mod sa;
fn main() {
    b(sa::entry as fn(&mut State, &Texts) -> Result<u64, Error>);
    ext::anchor();
}

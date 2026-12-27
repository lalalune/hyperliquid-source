#![no_main]
#[cfg(not(spot))]
include!("alloc.rs");
extern crate p;
#[unsafe(no_mangle)]
pub extern "C" fn main() -> usize {
    std::hint::black_box(p::POINTER as *const ()) as usize
}

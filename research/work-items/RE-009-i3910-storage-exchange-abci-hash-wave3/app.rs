//! ThinLTO binary entry point compiling both Exchange<()> and Exchange<[u8; 0xb70]> monomorphizations.
extern crate jem_shim;
extern crate mid_crate;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::hint::black_box;

fn main() {
    let e0 = black_box(Box::new(unsafe { std::mem::zeroed::<mid_crate::Exchange<()>>() }));
    let e1 = black_box(Box::new(unsafe { std::mem::zeroed::<mid_crate::Exchange<[u8; 0xb70]>>() }));
    black_box(mid_crate::run_all(&e0, &e1));
}

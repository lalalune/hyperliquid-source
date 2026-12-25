#![forbid(unsafe_code)]
use alloc_dep as _;
use std::hint::black_box as bb;
fn main() {
    hl_hf_probe::drive(bb(std::env::args().count()));
    let mut a = Vec::new(); hl_hf_probe::grow64(&mut a, bb(3)); let mut c = Vec::new(); hl_hf_probe::grow24(&mut c, bb(3)); println!("{} {}", a.capacity(), c.capacity());
}

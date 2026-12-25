// SPDX-License-Identifier: MIT
//! Vec<(u64, u64)>::from_iter over (start..end).map(f1).map(f2): f1 holds one reference, f2 two words, the
//! iterator layout #115 passes to 0x3d73330. The closures are stand-ins with a body large enough that the fold
//! stays out of line, as #115 has it (0x37bf240). Built only; never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Ctx { pub w: [u64; 12] }
pub fn rows(ctx: &Ctx, a: u64, b: u64, r: std::ops::Range<usize>) -> Vec<(u64, u64)> {
    r.map(|i| 10000u64.checked_mul(ctx.w[10]).unwrap().checked_add(i as u64).unwrap()).map(|x| {
        let mut y = x;
        for k in 0..black_box(a) { y = y.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(k as u32) ^ b; if black_box(y) == 7 { panic!("p {}", y) } }
        (x, y / 10000)
    }).collect()
}
fn main() {
    let c = Ctx { w: [black_box(3); 12] };
    let v = rows(&c, black_box(2), black_box(3), black_box(1..9));
    println!("{}", v.len());
}

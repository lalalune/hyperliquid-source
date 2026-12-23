// SPDX-License-Identifier: MIT
//! Vec<&Row>::from_iter(Filter<slice::Iter<Row>, F>) for a 32-byte row and a one-word closure, as #115 0x3d71420
//! builds it with the predicate out of line. Row, closure and predicate body are stand-ins. Built only; never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Row(pub [u64; 4]);
pub struct Ctx(pub [u64; 12]);
pub fn kept(rows: &[Row], ctx: Ctx) -> Vec<&Row> {
    rows.iter().filter(|r| {
        let mut y = r.0[0] ^ ctx.0[3];
        for k in 0..black_box(ctx.0[2]) {
            y = y.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(k as u32) ^ r.0[(k % 4) as usize];
            y = black_box(y);
        }
        for k in 0..black_box(ctx.0[5]) { y ^= black_box(ctx.0[(k % 12) as usize]).wrapping_mul(y | 1); y = black_box(y.rotate_right(7)); }
        for k in 0..black_box(ctx.0[6]) { y = y.wrapping_add(black_box(r.0[(k % 4) as usize]) * 31); y = black_box(y ^ (y >> 13)); }
        y % 3 == 0
    }).collect()
}
fn main() {
    let rows: Vec<Row> = (0..black_box(6u64)).map(|i| Row([i; 4])).collect();
    let c = Ctx([black_box(3); 12]);
    black_box(kept(black_box(&rows), c).len());
}

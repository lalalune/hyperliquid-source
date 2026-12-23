// SPDX-License-Identifier: MIT
//! Vec<Option<String>>::from_iter over rows.into_iter().map(f) with 112-byte, 16-aligned rows and a closure that
//! holds one reference, as #115 0x3d72990 receives it. Row type and closure are stand-ins. Built only; never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Ctx { pub w: [u64; 12], pub names: Vec<String> }
pub enum R112 { A(u128, String, [u64; 9]), B }
pub fn names(rows: Vec<R112>, ctx: &Ctx) -> Vec<Option<String>> {
    rows.into_iter().map(|r| match r {
        R112::A(t, s, w) => {
            let mut y = t as u64 ^ w[3];
            for k in 0..black_box(ctx.w[2]) { y = y.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(k as u32); if black_box(y) == 7 { panic!("p {}", y) } }
            if y % 3 == 0 { Some(format!("{}{}", s, ctx.names[(y % 5) as usize])) } else { Some(s) }
        }
        R112::B => None,
    }).collect()
}
fn main() {
    let c = Ctx { w: [black_box(3); 12], names: vec![String::new(); 5] };
    let rows: Vec<R112> = (0..black_box(4)).map(|i| if i % 2 == 0 { R112::A(i as u128, String::from("a"), [7; 9]) } else { R112::B }).collect();
    let v = names(black_box(rows), &c);
    println!("{}", v.len());
}

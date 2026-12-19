// MIT. Clean-room harness, issue 3925 (vaults-p01): drop glue of an eight-variant enum with a tag byte, #115 0x44e1bb0.
// The variants are a layout-equivalent stand-in, not the node's type: 0-3 and 5 own nothing, 4 owns a B-tree map at +8,
// 6 a B-tree map at +0x10 and 7 a Vec of 32-byte elements at +0x10. The node's map key and value types are not known.
// use_m and the panic path are extra users that keep the map's drop out of line (build devices).
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type M = BTreeMap<[u64; 3], u64>;
pub enum E { V0, V1(u32), V2(u64), V3, V4(M), V5(u8), V6(u64, M), V7(u64, Vec<[u64; 4]>) }
#[inline(never)]
fn mk(k: usize) -> E {
    match k { 0 => E::V0, 1 => E::V1(3), 2 => E::V2(4), 3 => E::V3, 4 => E::V4(M::new()), 5 => E::V5(1), 6 => E::V6(2, M::new()), _ => E::V7(3, vec![[1; 4]; k]) }
}
#[inline(never)]
fn use_m(m: M) -> usize { m.len() }
fn main() {
    let k = black_box(std::env::args().count());
    let e = mk(k);
    let r = match &e { E::V4(m) => m.len(), E::V7(_, v) => v.len(), _ => 0 };
    println!("{}", r);
    drop(black_box(e));
    let mut m = M::new(); m.insert([k as u64; 3], 1);
    println!("{}", use_m(black_box(m.clone())) + use_m(black_box(m)));
    let e2 = mk(k + 1);
    if k > 3 { panic!("x"); }
    drop(e2);
}

//! Unwind guards of two-element array builds ([Half; 2], [WideHalf; 2]) whose 0x120- and 0x128-byte elements are layout stand-ins.
//! Compiled only, never run: core::ptr::drop_in_place::<core::array::Guard<Half>> is compared with node 115.
//! K and Leg are the stand-ins of research/work-items/RE-002-node115-p08-order-row-box-drop/probe/main.rs; Half
//! reorders the 0x120-byte half of that packet so that it starts at the array element (fields inferred from destruction). MIT.
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type H = [u8; 32];
/// Two-variant enum with a u64 tag: its tag niche outranks a Vec capacity niche, so rustc places it first.
pub enum K<const N: usize> { A([u64; N]), B([u64; N]) }
pub struct Leg { k: K<4>, v: Option<Vec<H>> }
/// Layout (rustc 1.95.0): k +0, b +0x30 (None = tag 2), m +0x70, a +0xb8, c +0xd0. Drop order: a, then b.
pub struct Half { a: Option<Vec<H>>, b: Option<Leg>, m: Option<K<8>>, k: K<5>, c: [u64; 10] }
const _: () = assert!(std::mem::size_of::<Half>() == 0x120);
/// The 0x128-byte variant: a 0x38-byte header shifts b to +0x38, m to +0x78 and a to +0xc0.
pub struct WideHalf { a: Option<Vec<H>>, b: Option<Leg>, m: Option<K<8>>, k: K<6>, c: [u64; 10] }
const _: () = assert!(std::mem::size_of::<WideHalf>() == 0x128);
#[inline(never)]
fn make(i: usize) -> Half {
    black_box(Half { a: Some(vec![[i as u8; 32]]), b: None, m: None, k: K::A([i as u64; 5]), c: [0; 10] })
}
/// array::from_fn keeps a Guard over the initialised prefix; its drop runs when make() unwinds.
#[inline(never)]
fn pair(n: usize) -> [Half; 2] {
    std::array::from_fn(|i| make(n + i))
}
#[inline(never)]
fn make_wide(i: usize) -> WideHalf {
    black_box(WideHalf { a: Some(vec![[i as u8; 32]]), b: None, m: None, k: K::A([i as u64; 6]), c: [0; 10] })
}
#[inline(never)]
fn pair_wide(n: usize) -> [WideHalf; 2] {
    std::array::from_fn(|i| make_wide(n + i))
}
fn main() {
    black_box(pair(black_box(3)));
    black_box(pair_wide(black_box(4)));
}

//! Map::fold of two collect() calls over 0x278- and 0x288-byte rows whose closure clones a two-element array of
//! 0x120- or 0x128-byte halves and exchanges the two u64 at +0x240 / +0x248 (+0x250 / +0x258 in the wide row).
//! Compiled only, never run: <Map<slice::Iter<Row2>, F> as Iterator>::fold and the Row version are compared with node 115.
//! K, Leg, Half and WideHalf are the layout stand-ins of research/work-items/RE-002-node115-p08-half-guard-drop (with
//! derive(Clone) added). Row field names and types are stand-ins inferred from how the fold reads and writes them. MIT.
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Hh = [u8; 32];
#[derive(Clone)]
pub enum K<const N: usize> { A([u64; N]), B([u64; N]) }
#[derive(Clone)]
pub struct Leg { k: K<4>, v: Option<Vec<Hh>> }
#[derive(Clone)]
pub struct Half { a: Option<Vec<Hh>>, b: Option<Leg>, m: Option<K<8>>, k: K<5>, c: [u64; 10] }
#[derive(Clone)]
pub struct WideHalf { a: Option<Vec<Hh>>, b: Option<Leg>, m: Option<K<8>>, k: K<6>, c: [u64; 10] }
/// 0x288 bytes: h at +0, then a +0x250, b +0x258, q +0x260, r +0x270, s +0x278, u +0x284.
pub struct Row { u: bool, a: u64, b: u64, q: (u64, u64), h: [WideHalf; 2], r: u64, s: [u32; 3] }
/// 0x278 bytes: the same tail after a 0x240-byte [Half; 2].
pub struct Row2 { u: bool, a: u64, b: u64, q: (u64, u64), h: [Half; 2], r: u64, s: [u32; 3] }
const _: () = assert!(std::mem::size_of::<Row>() == 0x288);
const _: () = assert!(std::mem::size_of::<Row2>() == 0x278);
#[inline(never)]
pub fn cl(v: &[Row]) -> Vec<Row> { v.iter().map(|x| Row { u: x.u, a: x.b, b: x.a, q: x.q, h: x.h.clone(), r: x.r, s: x.s }).collect() }
#[inline(never)]
pub fn cl2(v: &[Row2]) -> Vec<Row2> { v.iter().map(|x| Row2 { u: x.u, a: x.b, b: x.a, q: x.q, h: x.h.clone(), r: x.r, s: x.s }).collect() }
fn main() {
    let va: Vec<Row> = Vec::new(); let a = black_box(&va);
    black_box(cl(a));
    let vb: Vec<Row2> = Vec::new(); let b = black_box(&vb);
    black_box(cl2(b));
}

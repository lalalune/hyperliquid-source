//! Drop glue of a node startup struct S<P> (flat base fields, tail P inside a std Mutex), node 115:
//! 0x2aa2510 / 0x2c8e280, 0x2aa5eb0 / 0x2c90c60, 0x2a9e9b0 / 0x2c8b790 (P3, not matched yet). Layout stand-ins (see README).
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;
use std::collections::{BTreeMap, HashMap, VecDeque};
use up::{Gr, Lk};
#[unsafe(no_mangle)]
pub extern "C" fn lock_forget(p: *mut Lk) { black_box(p); }
pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
pub type Zs<const ID: usize> = (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>);
/// Opaque stand-in with out-of-line drop glue and a one-value niche at offset 0 (size 24 + 8 N).
#[repr(C)]
pub struct Out<const ID: usize, const N: usize> { pub nz: NonZeroU64, pub z: Zs<ID>, pub p: [u64; N] }
/// Thin owned pointer whose pointee starts with its vtable (anyhow::Error shape).
pub struct VT { pub drop: unsafe fn(*mut Hd) }
pub struct Hd { pub vt: &'static VT }
pub struct Thin(pub std::ptr::NonNull<Hd>);
impl Drop for Thin {
    fn drop(&mut self) { unsafe { ((*self.0.as_ptr()).vt.drop)(self.0.as_ptr()) } }
}
/// Opaque stand-in with out-of-line drop glue and no niche (size 24 + 8 N).
#[repr(C)]
pub struct Opq<const ID: usize, const N: usize> { pub p0: u64, pub z: Zs<ID>, pub p: [u64; N] }
#[derive(Default)]
pub struct Hs(pub u64);
impl std::hash::BuildHasher for Hs { type Hasher = std::collections::hash_map::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
pub struct A97 { pub a: u64, pub map: HashMap<[u64; 2], [u64; 4], Hs>, pub x: Opq<1, 18>, pub b: u64, pub y: (NonZeroU64, [u64; 2]), pub t: Duration }
/// 32-byte, 16-aligned head with the largest niche of Inner at offset 0 (so the base keeps its start-biased layout).
#[repr(C)]
pub struct F0 { pub t: Tag, pub w: [u64; 3] }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Tag { A = 0 }
#[derive(Clone, Copy)]
pub enum E3 { A, B, C }
pub struct S<P> { pub m: std::sync::Mutex<P>, pub f0: F0, pub d: Vec<u8>, pub e: Lk, pub f: Out<2, 82>, pub g: Out<2, 82>, pub h: Option<A97> }
pub struct G1 { pub arc: Arc<Gr>, pub v: Vec<u8>, pub x: (E3, [u8; 7]) }
pub type P1 = Option<G1>;
pub struct P2 { pub a: Vec<u8>, pub b: Vec<u32>, pub pad: [u64; 7], pub c: Option<Thin> }
/// 40-byte row whose last 16 bytes are an Arc guard with its own Drop impl (the node slice glue 0x24abbb0 shape).
pub struct Gd { pub arc: Arc<Gr>, pub w: u64 }
impl Drop for Gd {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.w); }
}
#[repr(C)]
pub struct Row { pub w: [u64; 3], pub g: Gd }
pub type Z16<const ID: usize> = (Zs<ID>, Z<ID, 12>, Z<ID, 13>, Z<ID, 14>, Z<ID, 15>);
pub struct W3(pub NonZeroU64, pub Z16<3>);
pub enum En { A(W3), B(VecDeque<Row>) }
pub struct P3 { pub e: En, pub m: BTreeMap<u64, u64> }
#[inline(never)]
pub fn dw(w: W3) -> u8 { black_box(&w); 0 }
#[inline(never)]
pub fn dr(v: Vec<Row>) -> usize { black_box(v.len()) }
fn pin<X>() -> usize { black_box(std::ptr::drop_in_place::<X> as *const () as usize) }
fn main() { black_box(pin::<S<P1>>() ^ pin::<S<P2>>() ^ pin::<S<P3>>() ^ dw as fn(_) -> _ as usize ^ dr as fn(_) -> _ as usize ^ up::release_gr as fn(_, _) -> _ as usize); }

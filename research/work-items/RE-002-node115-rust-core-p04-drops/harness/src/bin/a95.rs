//! Drop glue of a 0xb70-byte consensus struct, node 115: 0x2a95520 and its copies 0x2c83b40, 0x2dd8f00.
//! Layout stand-ins: opaque fields keep their glue out of line (those bodies are the unresolved callees); the
//! L1Maps, the Vec, the Option tests, the Arcs and the signing-key zeroize are dropped inline as in the node.
//! Niche sizes of the stand-in heads (2^64-1, 2^64-2, 2^64-3 from one-, two- and three-variant u64 enums;
//! 2^63 from a Vec, 2^63-1 from an Option<Vec> or an L1Map; 253; 1) put every field at its node offset while
//! declaration order gives the node drop order.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::ptr::NonNull;
use std::sync::Arc;
use std::collections::{BTreeMap, VecDeque};
use up::{A, B, C, Gr, Lk};
#[unsafe(no_mangle)]
pub extern "C" fn lock_forget(p: *mut Lk) { black_box(p); }
pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
pub type Zs<const ID: usize> = (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>);
/// Opaque stand-in with out-of-line drop glue whose head H sets the niche at offset 0.
#[repr(C)]
pub struct St<H, const ID: usize, const N: usize> { pub h: H, pub z: Zs<ID>, pub p: [u64; N] }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum T1 { A }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum T2 { A, B }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum T3 { A, B, C }
#[derive(Clone, Copy)]
pub enum E3 { A, B, C }
/// Copy head with the niche of a Vec capacity (valid 0..=i64::MAX, 2^63 spare values).
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum N63 { A = 0, B = 0x7fff_ffff_ffff_ffff }
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum E2 { A, B }
pub enum L1Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
/// L1Map of 0x60-byte rows without drop glue, followed by plain data.
pub struct W60 { pub m: L1Map<[u64; 4], [u64; 8]>, pub pad: [u64; 9] }
/// Optional Arc record: u32 tag (2 = None), Arc at +0x30, then a field with a 2^64-2 niche.
#[repr(C)]
pub struct H38 { pub t: E2, pub w: [u32; 11], pub arc: Arc<Gr> }
#[repr(C)]
pub struct G { pub o: Option<H38>, pub big: T2 }
/// Owned handle released through one out-of-line function taking the pointer by value.
pub struct P1(pub NonNull<u8>, pub [u64; 3]);
pub struct P2(pub NonNull<u8>, pub u64);
#[inline(never)]
pub fn release(p: *mut u8) { if black_box(p).is_null() { panic!(); } }
impl Drop for P1 { fn drop(&mut self) { release(self.0.as_ptr()) } }
impl Drop for P2 { fn drop(&mut self) { release(self.0.as_ptr()) } }
/// Layout stand-in for k256 0.13 Scalar and elliptic-curve 0.13 NonZeroScalar / ecdsa 0.16 SigningKey drop.
#[derive(Clone, Copy, Default)]
pub struct Scalar(pub [u64; 4]);
impl Scalar { pub const ONE: Scalar = Scalar([1, 0, 0, 0]); }
#[inline(always)]
fn volatile_write<T: Copy>(dst: &mut T, src: T) { unsafe { std::ptr::write_volatile(dst, src) } }
pub struct NonZeroScalar { pub scalar: Scalar }
impl NonZeroScalar {
    fn zeroize(&mut self) {
        volatile_write(&mut self.scalar, Scalar::default());
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.scalar = Scalar::ONE;
    }
}
pub struct SigningKey { pub secret_scalar: NonZeroScalar, pub verifying_key: [u64; 11] }
impl Drop for SigningKey { fn drop(&mut self) { self.secret_scalar.zeroize(); } }
#[repr(C)]
pub struct Fl { pub e: E3, pub rest: [u8; 31] }
pub type X = St<N63, 7, 19>;
pub type Pv = St<N63, 8, 19>;
#[repr(C)]
pub struct E178 { pub p0: u64, pub z: Zs<4>, pub p: [u64; 44] }
/// Layout stand-in for the struct whose drop glue is 0x2a95520 (0xb70 bytes).
pub struct State {
    pub m60: W60,
    pub f1: St<T3, 1, 94>,
    pub f0: St<T1, 2, 12>,
    pub v178: Vec<E178>,
    pub s788: St<Option<N63>, 5, 15>,
    pub p1: P1,
    pub p2: P2,
    pub s818: St<Option<N63>, 6, 21>,
    pub pv: Option<Pv>,
    pub pad: [u64; 3],
    pub sk: SigningKey,
    pub a1: Arc<A>,
    pub a2: Arc<B>,
    pub a3: Arc<C>,
    pub x1: X,
    pub x2: X,
    pub g: G,
    pub m32: L1Map<[u8; 32], ()>,
    pub md: L1Map<[u64; 3], L1Map<[u8; 32], ()>>,
    pub s538: St<N63, 10, 48>,
    pub s6d0: St<N63, 11, 7>,
    pub ox: Option<X>,
    pub fl: Fl,
}
/// Other users of the map iterators and of the deque row slice drop, so dying_next and drop_in_place::<[T]> stay out of line.
#[inline(never)]
pub fn k60(m: BTreeMap<[u64; 4], [u64; 8]>) -> u64 { m.into_iter().map(|(k, v)| k[0] ^ v[1]).fold(0, |a, x| a ^ x) }
#[inline(never)]
pub fn k60b(m: BTreeMap<[u64; 4], [u64; 8]>) -> u64 { m.into_iter().next_back().map_or(0, |(k, _)| k[1]) }
#[inline(never)]
pub fn k32(m: BTreeMap<[u8; 32], ()>) -> u8 { m.into_iter().map(|(k, _)| k[0]).fold(0, |a, x| a ^ x) }
#[inline(never)]
pub fn k32b(m: BTreeMap<[u8; 32], ()>) -> u8 { m.into_iter().next_back().map_or(0, |(k, _)| k[1]) }
#[inline(never)]
pub fn dv(v: Vec<([u64; 3], L1Map<[u8; 32], ()>)>) -> usize { black_box(v.len()) }
#[inline(never)]
pub fn dpv(p: Pv) -> u64 { black_box(p.p[0]) }
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
fn main() { black_box(pin::<State>() ^ k60 as fn(_) -> _ as usize ^ k60b as fn(_) -> _ as usize ^ k32 as fn(_) -> _ as usize ^ k32b as fn(_) -> _ as usize ^ dv as fn(_) -> _ as usize ^ dpv as fn(_) -> _ as usize ^ up::release_abc as fn(_, _, _) -> _ as usize ^ up::release_gr as fn(_, _) -> _ as usize); }

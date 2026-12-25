//! Drop glue of a consensus struct (node 115: 0x2a97d80 and its copy 0x2c86020), from layout stand-ins.
//! Field types other than the k256 signing key, the BTreeSets and the Arcs are opaque stand-ins whose glue stays
//! out of line (their bodies are the unresolved callees). Niche-bearing filler fields put every field at its
//! node offset while declaration order gives the node drop order.
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::collections::BTreeSet;
use up::{A, B, C};

pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
pub type Zs<const ID: usize> = (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>);
/// Opaque stand-in with out-of-line drop glue and a one-value niche at offset 0.
#[repr(C)]
pub struct Out<const ID: usize, const N: usize> { pub nz: NonZeroU64, pub z: Zs<ID>, pub p: [u64; N] }
#[derive(Clone, Copy)]
pub enum E3 { A, B, C }
/// Opaque stand-in with a 253-value niche at offset 0.
#[repr(C)]
pub struct Big<const ID: usize, const N: usize> { pub e: E3, pub z: Zs<ID>, pub p: [u64; N] }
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
pub struct A20(pub [u8; 20]);
pub struct B20(pub [u8; 20]);
pub struct View { pub m1: BTreeSet<A20>, pub m2: BTreeSet<B20> }
#[repr(C)]
pub struct P16 { pub e: E3, pub rest: [u8; 15] }
#[repr(C)]
pub struct ViewG { pub view: View, pub pad: P16 }
pub struct Skg { pub sk: SigningKey, pub arc_a: Arc<A>, pub pad: [u64; 7] }
pub struct Pad24(pub [u64; 3]);
#[repr(C)]
pub struct HeadPad { pub flag: bool, pub rest: [u8; 0x2f] }
#[repr(C)]
pub struct HeadG { pub head: HeadPad, pub arc_c: Arc<C>, pub pad: u64 }
/// Layout stand-in for the consensus struct whose drop glue is 0x2a97d80 / 0x2c86020 (0x2b0 bytes).
pub struct State {
    pub skg: Skg, pub s90: Big<1, 16>, pub links: Out<2, 7>, pub c1: Out<3, 1>, pub c2: Out<4, 1>, pub c3: Out<5, 1>,
    pub arc_b: Arc<B>, pub pad: Pad24, pub map: BTreeSet<B20>, pub viewg: ViewG, pub headg: HeadG,
}
fn pin<X>() -> usize { black_box(std::ptr::drop_in_place::<X> as *const () as usize) }
/// Other users of the B20 set iterator, so its dying_next stays out of line as in the node.
#[inline(never)]
pub fn first_b(s: BTreeSet<B20>) -> u8 { s.into_iter().map(|b| b.0[0]).fold(0, |a, x| a ^ x) }
#[inline(never)]
pub fn last_b(s: BTreeSet<B20>) -> u8 { s.into_iter().next_back().map_or(0, |b| b.0[1]) }
fn main() { black_box(pin::<State>() ^ pin::<View>() ^ first_b as fn(_) -> _ as usize ^ last_b as fn(_) -> _ as usize); }

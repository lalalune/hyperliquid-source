//! Independent layout model for the drop glue at node 115 0x5a3ded0 (365 bytes): the S<P> record of
//! RE-002-node115-rust-core-p04-drops with a 16-byte head and P = (X, Arc<8-byte payload>, opaque 0x450-byte value).
//! Names are stand-ins; fields whose drop is a call are opaque. MIT.
#![allow(dead_code)]
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;
use std::collections::HashMap;
use s5up::Lk;
pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
pub type Zs<const ID: usize> = (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>);
/// Opaque, out-of-line glue, one-value niche at offset 0 (size 24 + 8 N).
#[repr(C)]
pub struct Out<const ID: usize, const N: usize> { pub nz: NonZeroU64, pub z: Zs<ID>, pub p: [u64; N] }
/// Opaque, out-of-line glue, no niche (size 24 + 8 N).
#[repr(C)]
pub struct Opq<const ID: usize, const N: usize> { pub p0: u64, pub z: Zs<ID>, pub p: [u64; N] }
/// Opaque, out-of-line glue, 253-value niche at offset 0 (size 16 + 8 N).
#[repr(C)]
pub struct Opn<const ID: usize, const N: usize> { pub e: E3, pub z: Zs<ID>, pub p: [u64; N] }
#[derive(Default)]
pub struct Hs(pub u64);
impl std::hash::BuildHasher for Hs { type Hasher = std::collections::hash_map::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
/// The optional 0x108-byte record (A97 layout): a hash table of 48-byte buckets, the nanosecond niche of a Duration.
pub struct A97 { pub a: u64, pub map: HashMap<[u64; 2], [u64; 4], Hs>, pub x: Opq<1, 18>, pub b: u64, pub y: (NonZeroU64, [u64; 2]), pub t: Duration }
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Tag { A = 0 }
#[derive(Clone, Copy)]
pub enum E3 { A, B, C }
/// 16-byte head with the largest niche at offset 0 (keeps the start-biased layout).
#[repr(C)]
pub struct F5 { pub t: Tag, pub w: u64 }
pub struct S5<P> { pub m: std::sync::Mutex<P>, pub f0: F5, pub d: Vec<u8>, pub e: Lk, pub f: Out<2, 82>, pub g: Out<2, 82>, pub h: Option<A97> }
/// Owned handle released by an out-of-line function that takes the raw pointer (node 0x5a52a00 is called with the word).
pub struct Xp(pub std::ptr::NonNull<u64>);
#[inline(never)]
fn xrelease(p: std::ptr::NonNull<u64>) { if black_box(p.as_ptr() as usize) == 1 { panic!(); } black_box(p); }
impl Drop for Xp { fn drop(&mut self) { xrelease(self.0) } }
pub struct P5<A> { pub x: Xp, pub a: Arc<A>, pub y: Opn<5, 136> }
/// Second user of the Opq glue: in the node the glue of this field (0x5a4d200) has several callers.
#[inline(never)]
pub fn dq(x: Opq<1, 18>) -> u8 { black_box(&x); 0 }
fn pin<X>() -> usize { black_box(std::ptr::drop_in_place::<X> as *const () as usize) }
#[inline(never)]
pub fn keep() -> usize { pin::<S5<P5<u64>>>() ^ dq as fn(_) -> _ as usize }

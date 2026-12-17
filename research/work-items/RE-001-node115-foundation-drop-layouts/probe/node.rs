#![allow(dead_code)]
// Independent layout models for drop glue seen in node 115. A type named A<n> models the glue that is n bytes
// long in the 16-unit build; field names, row contents and the meaning of the types are unknown.
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::ptr::NonNull;
use std::sync::Arc;
use std::time::Duration;
extern "C" { fn quiet(p: *mut u8); }
extern "C-unwind" { fn loud(p: *mut u8); }
// Opaque payloads. The drop method is inlined into a drop glue too large to inline again, so users call
// the glue directly. N cannot unwind, U and UP can; UP has a pointer niche. P words of padding follow.
macro_rules! x20 { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }
pub struct N<const P: usize>(u64, [u64; P]);
pub struct U<const P: usize>(u64, [u64; P]);
pub struct UP<const P: usize>(NonNull<u8>, [u64; P]);
impl<const P: usize> Drop for N<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(quiet(self as *mut _ as *mut u8)); } } }
impl<const P: usize> Drop for U<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
impl<const P: usize> Drop for UP<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
// Rows whose glue is small enough to inline into Vec::drop, C calls each.
pub struct Nq<const C: usize, const P: usize>([u64; P]);
pub struct Ul<const C: usize, const P: usize>([u64; P]);
impl<const C: usize, const P: usize> Drop for Nq<C, P> { #[inline(always)] fn drop(&mut self) { let p = self as *mut _ as *mut u8; let mut i = 0; while i < C { unsafe { quiet(p) }; i += 1 } } }
impl<const C: usize, const P: usize> Drop for Ul<C, P> { #[inline(always)] fn drop(&mut self) { let p = self as *mut _ as *mut u8; let mut i = 0; while i < C { unsafe { loud(p) }; i += 1 } } }
pub struct Zu;
impl Drop for Zu { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
pub type B32 = [u8; 32];
pub enum L1<K, V> { Flat(Vec<(K, V)>, u64), Tree(BTreeMap<K, V>) }
type Hid<T> = UnsafeCell<T>;
#[repr(C)] pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;

pub struct A39<const C: usize>(pub Vec<Nq<C, 28>>);
pub enum A67 { X((Vec<[u64; 9]>, Option<Vec<B32>>)), Y, Z(u64) }

#[repr(C)] pub struct Tx(Zu, Arc<[u64; 9]>);
#[repr(C)] pub struct A87([u64; 3], Tx, u64);
pub struct A91(Option<UP<3>>, Option<UP<3>>);
#[repr(C, u8)] pub enum A98 { No, Yes([u64; 4], Option<UP<3>>, Option<UP<3>>) }
#[repr(C, align(8))] pub struct Q8(bool, [u32; 1]);
pub struct A97i { t: At<0, M<[u64; 3], [u64; 3]>, 3>, w: At<1, U<20>, 1>, q: Q8, d: Duration }
pub struct A97(Option<A97i>);
pub struct A101<const P: usize>(Vec<N<P>>);
pub struct A103i { a: At<1, Arc<[u64; 9]>, 0>, s: String }
#[repr(C)] pub struct A103(u64, Option<A103i>);
#[repr(C)] pub struct A129(Vec<u8>, At<0, U<5>, 0>, L1<[u8; 16], [u8; 16]>);
#[repr(C)] pub struct A132r(u64, L1<[u8; 16], [u8; 16]>, [u64; 2]);
#[repr(C, u8)] pub enum A139 { No, Yes(BTreeMap<u32, u32>) }
#[repr(C)] pub struct A162([u64; 16], L1<[u8; 16], [u8; 16]>, L1<u64, [u64; 6]>);
pub struct A174<const C: usize> { m: BTreeMap<u64, u64>, v: At<3, Vec<u64>, 1>, l: L1<u64, Nq<C, 27>> }
pub struct A209<const C: usize> { m: BTreeMap<u64, u64>, v: At<3, Vec<u64>, 1>, l: L1<u64, Ul<C, 27>> }
#[derive(Clone, Copy)] #[repr(u32)] pub enum T2 { A, B }
type OV = Hid<Option<Vec<B32>>>;
#[repr(C)] pub struct In<const Q: usize>(T2, [u64; 4], OV, [u64; Q]);
#[repr(C)] pub struct Hd<const P: usize, const Q: usize>(T2, [u64; P], Option<In<Q>>);
pub struct Sd<const P: usize, const Q: usize, const R: usize> { v: At<0, OV, R>, o: Hd<P, Q> }
#[repr(C)] pub struct A185(Sd<6, 9, 10>, Sd<6, 9, 10>);
pub struct A194(Option<A185>);
#[repr(C)] pub struct A194bi(Sd<5, 9, 10>, Sd<5, 9, 10>);
pub struct A194b(Option<A194bi>);
#[repr(C)] pub struct A200(u64, L1<[u8; 16], [u8; 16]>, BTreeMap<u32, u64>);
macro_rules! keep { ($($t:ty),* $(,)?) => { #[inline(never)] pub fn keep() { $( std::hint::black_box(std::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* } } }
keep!(A39<8>, A67, A87, [A87], A91, A98, A97, A101<80>, A101<5>, A103, A129, [A132r], A139, A162, A174<8>, A209<8>, A185, A194, A194b, A200);
#[inline(never)] pub fn keep2() { uses(); }
macro_rules! uses { ($($t:ty),*) => { #[inline(never)] fn uses() { $( std::hint::black_box(std::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* } } }
type It<K, V> = std::collections::btree_map::IntoIter<K, V>;
uses!(BTreeMap<u64, u64>, BTreeMap<[u8; 16], [u8; 16]>, N<80>, N<5>, U<1>, U<2>, U<5>, U<20>, UP<3>, Zu, 
    (u64, Vec<Nq<8, 28>>));
#[cfg(not(iters))] #[inline(never)] pub fn keep3() {}
#[cfg(iters)] #[inline(never)] pub fn keep3() { its(); }
macro_rules! its { ($($t:ty),*) => { #[cfg(iters)] #[inline(never)] fn its() { $( std::hint::black_box(std::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* } } }
its!(It<u32, u32>, It<u32, u64>, It<u64, Nq<8, 27>>);

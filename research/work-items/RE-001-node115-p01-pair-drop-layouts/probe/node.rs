#![allow(dead_code)]
// Independent layout models for two drop glues seen in node 115 (0x2aa2510 / 0x2c8e280 and 0x2a9e9b0 / 0x2c8b790).
// Both drop one record layout R<T> of 0x6c0 bytes plus a first-dropped field T at +0x6c0. Names and meanings are
// unknown; fields that need no drop are padding. Fields whose drop is a call are opaque stand-ins.
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
use std::time::Duration;
extern "C-unwind" { fn loud(p: *mut u8); }
macro_rules! x20 { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }
// U: opaque payload whose glue is too large to inline, so users call it; it can unwind.
pub struct U<const P: usize>(u64, [u64; P]);
impl<const P: usize> Drop for U<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
// Zu: zero-sized opaque payload (as in the foundation model of A87 rows).
pub struct Zu;
impl Drop for Zu { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
// Ex: a field whose drop is one call to code in another crate (a GOT call); it can unwind.
#[repr(C)] pub struct Ex(u64, bool, [u64; 3]);
impl Drop for Ex { #[inline(always)] fn drop(&mut self) { unsafe { loud(self as *mut _ as *mut u8) } } }
// Al: a strong count whose slow path is code in another crate.
pub struct Al(NonNull<AtomicUsize>);
impl Drop for Al {
    #[inline(always)]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) != 1 { return; }
        fence(Ordering::Acquire);
        unsafe { loud(self as *mut _ as *mut u8) }
    }
}
type Hid<T> = UnsafeCell<T>;
#[repr(C)] pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
// A97 as modelled in RE-001-node115-foundation-drop-layouts (glue 0x2ac80c0).
#[repr(C, align(8))] pub struct Q8(bool, [u32; 1]);
pub struct A97i { t: At<0, M<[u64; 3], [u64; 3]>, 3>, w: At<1, U<20>, 1>, q: Q8, d: Duration }
pub struct A97(Option<A97i>);
// 40-byte rows (A87 in the foundation model, slice glue 0x24abbb0).
#[repr(C)] pub struct Tx(Zu, std::sync::Arc<[u64; 9]>);
#[repr(C)] pub struct A87([u64; 3], Tx, u64);
// The record. Drop order is declaration order; the layout is chosen by rustc.
// Tg puts the largest niche at offset 0, so rustc keeps the start-biased field order.
#[derive(Clone, Copy)] #[repr(u64)] pub enum Tg { A, B }
#[repr(C)] pub struct Sp(Tg, [u64; 3], String);
#[repr(C)] pub struct X(U<82>, bool, u64);
pub struct R<T> { t: Hid<T>, sp: Sp, g: Ex, x1: X, x2: At<0, X, 1>, a: A97 }
// T of 0x2aa2510: optional (String, word, count); the count is dropped first.
pub struct Oi { w: u64, c: Hid<Al>, s: String }
pub type T1 = Option<Oi>;
// T of 0x2a9e9b0: an L1Map whose small form is a ring of 40-byte rows, then a map of plain values.
pub enum L1q<K, V> { Small(VecDeque<A87>), Large(BTreeMap<K, V>) }
#[repr(C)] pub struct T2(L1q<[u8; 16], A87>, BTreeMap<u64, u64>);
pub type R1 = R<T1>;
pub type R2 = R<T2>;
const _: () = {
    assert!(std::mem::offset_of!(R1, sp) == 0);
    assert!(std::mem::offset_of!(R1, a) == 0x38);
    assert!(std::mem::offset_of!(R1, g) == 0x140);
    assert!(std::mem::offset_of!(R1, x1) == 0x168);
    assert!(std::mem::offset_of!(R1, x2) == 0x410);
    assert!(std::mem::offset_of!(R1, t) == 0x6c0);
    assert!(std::mem::offset_of!(R2, t) == 0x6c0);
};
macro_rules! keep { ($($t:ty),* $(,)?) => { #[inline(never)] pub fn keep() { $( std::hint::black_box(std::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* } } }
keep!(R1, R2, A97, [A87]);
#[inline(never)] pub fn keep2() { uses(); }
macro_rules! uses { ($($t:ty),*) => { #[inline(never)] fn uses() { $( std::hint::black_box(std::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* } } }
uses!(U<20>, U<82>, Zu, BTreeMap<[u8; 16], A87>);
#[inline(never)] pub fn keep3() {}

#![allow(dead_code)]
// Independent layout model for the 336-byte drop glue at 0x2a9d3c0, 0x2c8a8e0 and 0x5a41320 in node 115.
// Names, field meanings and the real types are unknown; each field reproduces an offset, a niche that
// rustc's field ordering depends on, and the way the target drops it. A97 and the opaque payloads are
// copied from RE-001-node115-foundation-drop-layouts/probe/node.rs.
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::ptr::NonNull;
use std::time::Duration;
extern "C-unwind" { fn loud(p: *mut u8); fn release(p: *mut u8); }
macro_rules! x20 { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }
extern "C" { fn quiet(p: *mut u8); }
pub struct N<const P: usize>(u64, [u64; P]);
pub struct U<const P: usize>(u64, [u64; P]);
pub struct UP<const P: usize>(NonNull<u8>, [u64; P]);
impl<const P: usize> Drop for N<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(quiet(self as *mut _ as *mut u8)); } } }
impl<const P: usize> Drop for U<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
impl<const P: usize> Drop for UP<P> { #[inline(always)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
// Rows whose glue is inlined into Vec::drop, C calls each (as in the source packet).
pub struct Ul<const C: usize, const P: usize>([u64; P]);
impl<const C: usize, const P: usize> Drop for Ul<C, P> { #[inline(always)] fn drop(&mut self) { let p = self as *mut _ as *mut u8; let mut i = 0; while i < C { unsafe { loud(p) }; i += 1 } } }
// A field whose Drop impl is one call to a function of another crate, through the GOT.
pub struct Rel(NonNull<u8>, [u64; 4]);
impl Drop for Rel { #[inline(always)] fn drop(&mut self) { unsafe { release(self as *mut _ as *mut u8) } } }
type Hid<T> = UnsafeCell<T>;
#[repr(C)] pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
#[repr(C, align(8))] pub struct Q8(bool, [u32; 1]);
pub struct A97i { t: At<0, M<[u64; 3], [u64; 3]>, 3>, w: At<1, U<20>, 1>, q: Q8, d: Duration }
pub struct A97(Option<A97i>);
// 0x6c8 bytes. Declaration order is drop order: v, s, r, x1, x2, a. f only needs a niche larger than a
// Vec capacity (std::alloc::Layout stands in); p and the UnsafeCell around v have no niche.
pub struct A336 { p: u64, v: Hid<Vec<Ul<5, 15>>>, f: std::alloc::Layout, s: String, r: Rel, x1: UP<84>, x2: UP<84>, a: A97 }
const _: () = assert!(size_of::<A336>() == 0x6c8);
const _: () = assert!(std::mem::offset_of!(A336, f) == 0 && std::mem::offset_of!(A336, s) == 0x10);
const _: () = assert!(std::mem::offset_of!(A336, a) == 0x28 && std::mem::offset_of!(A336, r) == 0x130);
const _: () = assert!(std::mem::offset_of!(A336, x1) == 0x158 && std::mem::offset_of!(A336, x2) == 0x400);
const _: () = assert!(std::mem::offset_of!(A336, p) == 0x6a8 && std::mem::offset_of!(A336, v) == 0x6b0);
#[inline(never)] pub fn keep() { std::hint::black_box(std::ptr::drop_in_place::<A336> as unsafe fn(*mut A336)); }
#[inline(never)] pub fn keep2() { std::hint::black_box(std::ptr::drop_in_place::<A97> as unsafe fn(*mut A97)); std::hint::black_box(std::ptr::drop_in_place::<U<20>> as unsafe fn(*mut U<20>)); }
#[inline(never)] pub fn keep3() { std::hint::black_box(std::ptr::drop_in_place::<Vec<Ul<5, 15>>> as unsafe fn(*mut Vec<Ul<5, 15>>)); }

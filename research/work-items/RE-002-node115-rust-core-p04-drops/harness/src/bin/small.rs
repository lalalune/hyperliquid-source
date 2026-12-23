//! Drop glue of a four-way value (two boxed states, a u32 vector, an empty state) that only unwind paths drop,
//! so LLVM promotes its pointer argument to the two words it reads (project-authored, MIT).
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
/// Stand-in for the large boxed record; its own drop is not the subject here.
pub struct Big { a: [Vec<Vec<String>>; 64], b: [u64; 16] }
/// Two boxed variants, the vector that carries the niche, and a variant without data.
pub enum E { A(Box<Big>), B(Box<Big>), C(Vec<u32>), D }
pub static mut HOOK: fn() -> u64 = || 0;
fn may() -> u64 { let f = unsafe { std::ptr::read_volatile(&raw const HOOK) }; f() }
/// A record whose member is moved out across a call that may unwind; only the unwind path drops it.
pub struct S<T> { pub n: u64, pub e: T }
#[inline(never)] pub fn hold_e(s: &mut S<E>) -> u64 { let e = std::mem::replace(&mut s.e, E::D); let r = may(); s.e = e; r }
#[inline(never)] pub fn hold_e2(s: &mut S<E>) -> u64 { let e = std::mem::replace(&mut s.e, E::D); let r = may() + s.n; s.e = e; r }
fn main() {
    black_box(hold_e as fn(&mut S<E>) -> u64); black_box(hold_e2 as fn(&mut S<E>) -> u64);
}

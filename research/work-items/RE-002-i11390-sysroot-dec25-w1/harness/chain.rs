//! `<Chain<vec::IntoIter<Row>, vec::IntoIter<Row>> as Iterator>::fold` under `Vec::extend`. Compiled only, never run.
//! WideHalf and Leg are the layout stand-ins of RE-002-node115-p08-half-guard-drop.
#![allow(dead_code)]
use std::hint::black_box;
use std::mem::{size_of, MaybeUninit};
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
extern "C" { fn ext(p: *mut u8); }
/// A value the compiler knows nothing about.
#[inline(never)]
fn any<T>() -> T { let mut m = MaybeUninit::<T>::uninit(); unsafe { ext(m.as_mut_ptr().cast()); m.assume_init() } }
type H = [u8; 32];
/// Two-variant enum with a u64 tag, so its tag niche is preferred over a Vec capacity niche.
pub enum K<const N: usize> { A([u64; N]), B([u64; N]) }
pub struct Leg { k: K<4>, v: Option<Vec<H>> }
pub struct WideHalf { a: Option<Vec<H>>, b: Option<Leg>, m: Option<K<8>>, k: K<6>, c: [u64; 10] }
#[repr(C)] pub struct Row { halves: [WideHalf; 2], rest: [u64; 7] }
const _: () = assert!(size_of::<Row>() == 0x288);
#[inline(never)]
fn join(v: &mut Vec<Row>, a: Vec<Row>, b: Vec<Row>) { v.extend(a.into_iter().chain(b)) }
fn main() { let mut v = any(); join(&mut v, any(), any()); black_box(&v); drop(any::<Vec<Row>>()); drop(any::<std::vec::IntoIter<Row>>()); drop(any::<Box<[Row]>>()); }

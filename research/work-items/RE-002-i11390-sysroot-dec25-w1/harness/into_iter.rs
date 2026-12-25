//! `<vec::IntoIter<([u8; 32], Block)> as Drop>::drop`. Compiled only, never run.
//! Block and Parent are layout stand-ins: #115 frees a Vec of 32-byte items at +0x20 and drops the value at +0x38.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;
use std::mem::{size_of, MaybeUninit};
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
extern "C" { fn ext(p: *mut u8); }
/// A value the compiler knows nothing about.
#[inline(never)]
fn any<T>() -> T { let mut m = MaybeUninit::<T>::uninit(); unsafe { ext(m.as_mut_ptr().cast()); m.assume_init() } }
type H = [u8; 32];
pub mod block {
    use super::*;
    pub struct Head([u64; 26]);
    impl Drop for Head { #[inline(never)] fn drop(&mut self) { unsafe { ext(self.0.as_mut_ptr().cast()) } } }
    pub enum Map { Rows([u64; 3], Vec<[u8; 96]>), Tree(BTreeMap<u64, [u64; 11]>) }
    #[repr(C)] pub struct Parent { head: Head, a: Map, b: Map, rest: [u64; 6] }
    #[repr(C)] pub struct Block { hashes: Vec<H>, parent: Parent }
    #[inline(never)] pub fn end(b: Block) { black_box(&b); }
}
const _: () = assert!(size_of::<(H, block::Block)>() == 0x198);
fn main() { block::end(any()); drop(any::<std::vec::IntoIter<(H, block::Block)>>()); }

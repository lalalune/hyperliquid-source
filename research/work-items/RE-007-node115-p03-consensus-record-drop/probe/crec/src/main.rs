//! Drop glue of a consensus record that ends in an optional hash-table record (layout models). Compiled only, never run.
#![allow(unused, non_camel_case_types)]
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::hint::black_box;
use std::mem::{offset_of, size_of, ManuallyDrop};
use std::num::NonZeroU64;
use std::time::Duration;

/// The allocator has its own unit, as in the owner's probe (RE-002-node115-locus-state-drop).
mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

type P = *mut u8;
#[inline(never)] fn sink(a: u32, p: P) { if black_box((a, p)).0 == 0 { panic!() } }
/// A field whose node drop is an out-of-line call that can unwind; the stand-in is named after the node callee.
macro_rules! leaf { ($n:ident, $f:ident, $p:ty) => {
    pub struct $n(pub $p);
    impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn $f(p: P) { sink(line!(), *(p as *const P)) }
}; }
/// A field whose drop is a function of another crate, reached through the GOT as in the node (0x15516f0).
extern "C-unwind" { fn n115_15516f0(p: P); }
pub struct G(pub NonZeroU64, pub [u64; 4]);
impl Drop for G { #[inline] fn drop(&mut self) { unsafe { n115_15516f0(self as *mut _ as P) } } }

#[repr(C)] pub struct At<const A: usize, T, const B: usize>([u64; A], T, [u64; B]);
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
leaf!(L24b3bd0, n115_24b3bd0, [u64; 20]);
leaf!(L24a9f30, n115_24a9f30, (NonZeroU64, [u64; 84]));
leaf!(L24b3f00, n115_24b3f00, [u64; 11]);
/// The optional record of 0x24b6bb0: a 48-byte-bucket table dropped first, then a payload, empty in the nanoseconds.
pub struct A97i { t: At<1, M<[u64; 3], [u64; 3]>, 4>, w: At<1, L24b3bd0, 1>, d: Duration }
/// The record dropped by 0x24ab6a0, fields in drop order.
pub struct R {
    f0: L24b3f00,
    z: ManuallyDrop<(Vec<u8>, u64)>,
    v: Vec<u8>,
    g: G,
    h1: L24a9f30,
    h2: L24a9f30,
    o: Option<A97i>,
    y: NonZeroU64,
}
#[no_mangle] pub static K_R: unsafe fn(*mut R) = std::ptr::drop_in_place::<R>;
#[no_mangle] pub static K_A97: unsafe fn(*mut Option<A97i>) = std::ptr::drop_in_place::<Option<A97i>>;

fn main() {
    if std::env::args().count() > 5 {
        println!("size {:x} f0 {:x} z {:x} v {:x} g {:x} h1 {:x} h2 {:x} o {:x} y {:x} | A97 {:x} t {:x} w {:x} d {:x}",
            size_of::<R>(), offset_of!(R, f0), offset_of!(R, z), offset_of!(R, v), offset_of!(R, g), offset_of!(R, h1),
            offset_of!(R, h2), offset_of!(R, o), offset_of!(R, y), size_of::<Option<A97i>>(), offset_of!(A97i, t),
            offset_of!(A97i, w), offset_of!(A97i, d));
    }
    macro_rules! keep { ($($p:path),*) => { $( black_box(unsafe { std::ptr::read_volatile(&raw const $p) }); )* } }
    keep!(K_R, K_A97);
}

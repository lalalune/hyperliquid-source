#![allow(dead_code)]
use std::hint::black_box;
use std::time::Duration;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use lru::LruCache;
extern "C-unwind" { fn loud(p: *mut u8); fn xdrop(p: *mut u8); }
macro_rules! x20 { ($e:expr) => { $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; } }
pub struct U<const P: usize>(u64, [u64; P]);
impl<const P: usize> Drop for U<P> { #[inline(never)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
#[repr(C)] pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
#[repr(C, align(8))] pub struct Q8(bool, [u32; 1]);
pub struct A97i { t: At<0, M<[u64; 3], [u64; 3]>, 3>, w: At<1, U<20>, 1>, q: Q8, d: Duration }
pub struct Ext(std::num::NonZeroU64, [u64; 4]);
impl Drop for Ext { #[inline(always)] fn drop(&mut self) { unsafe { xdrop(self as *mut _ as *mut u8) } } }
pub struct X(std::num::NonZeroU64, [u64; 84]);
impl Drop for X { #[inline(never)] fn drop(&mut self) { unsafe { x20!(loud(self as *mut _ as *mut u8)); } } }
pub struct Big { lru: std::sync::Mutex<LruCache<u64, u64>>, bytes: Vec<u8>, ext: Ext, x1: X, x2: X, opt: Option<A97i>, a: u128 }
#[global_allocator]
static A: base::Jemalloc = base::Jemalloc;
fn main() {
    let o = [std::mem::offset_of!(Big, lru), std::mem::offset_of!(Big, bytes), std::mem::offset_of!(Big, ext), std::mem::offset_of!(Big, x1), std::mem::offset_of!(Big, x2), std::mem::offset_of!(Big, opt), std::mem::offset_of!(Big, a), std::mem::size_of::<Big>()];
    black_box(o);
    black_box(std::ptr::drop_in_place::<Big> as unsafe fn(*mut Big));
}

#![allow(dead_code, improper_ctypes, improper_ctypes_definitions)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::atomic::AtomicPtr;
extern "C" { fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32); fn _rjem_malloc(size: usize) -> *mut u8; }
extern "C-unwind" { fn opaque(kind: usize, ptr: *mut u8); }
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator] static A: Jemalloc = Jemalloc;
#[inline(never)] pub fn keep<T: ?Sized>(f: unsafe fn(*mut T)) { black_box(f); }
pub struct Vtable { pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool, pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize) }
#[repr(C)] pub struct Bytes { pub vtable: &'static Vtable, pub ptr: *const u8, pub len: usize, pub data: AtomicPtr<()> }
impl Drop for Bytes { #[inline] fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } } }
/// Stand-in for the dataful variant (revm CallOutcome layout in #115: Vec<Log> capacity at 0x0, the niche).
pub struct Outcome { pub v: ManuallyDrop<Vec<u8>>, pub rest: [u64; 8] }
impl Drop for Outcome { #[inline(never)] fn drop(&mut self) { unsafe { opaque(1, self as *mut Self as *mut u8) } } }
/// Stand-in for the variant whose #115 drop is 0x4356ea0 (registered as a revm_interpreter drop copy).
pub struct Init { pub rest: [u64; 7] }
impl Drop for Init { #[inline(never)] fn drop(&mut self) { unsafe { opaque(2, self as *mut Self as *mut u8) } } }
/// 0x4355760 (93 B): drop_in_place::<Result<G3, String>>, G3 = { G(G), C(Init) }, G = { A(Outcome), B(Bytes) }.
/// The niche at 0x0 is shared: 0x8000000000000000 = G::B (Bytes at 0x8), +1 = G3::C (Init at 0x8), +2 = Err(String).
pub enum G { A(Outcome), B(Bytes) }
pub enum G3 { G(G), C(Init) }
pub type R = Result<G3, String>;
fn main() { keep(core::ptr::drop_in_place::<R> as unsafe fn(*mut R)); }

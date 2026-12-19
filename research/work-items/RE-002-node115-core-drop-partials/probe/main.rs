// Compiled by build.sh, never run. Each drop_in_place instance below is compared with a node #115 FDE.
// Types are layout-equivalent stand-ins; a stand-in named n115_<address> stands for the node function there.
#![allow(non_camel_case_types, dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::sync::Arc;

// The node links jemalloc through its sized-deallocation ABI; this allocator calls the same entry points.
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
#[inline]
fn flags(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(&l);
        if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), flags(&l)) }
}
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// Stand-in drops pass their own address to an external function, so they take a pointer and may unwind like
// the node functions they stand for.
extern "Rust" { fn opaque(x: *const u8); }

// 0x29e8e80: drops of two 16-byte values at +0x18 and +0x50, each by the out-of-line drop at 0x29e7ff0
// (registered there as rayon DrainProducer::drop).
pub struct n115_29e7ff0(pub *mut u8, pub usize);
impl Drop for n115_29e7ff0 {
    #[inline(never)]
    fn drop(&mut self) { unsafe { opaque(self as *const Self as *const u8) } }
}
#[repr(C)]
pub struct Pair29e8e80 { pub head: [u64; 3], pub left: n115_29e7ff0, pub mid: [u64; 5], pub right: n115_29e7ff0 }

// 0x29e7670: ArcInner<Vec<T>>, T of 0x30 bytes whose only owned field is a byte buffer at +0.
#[repr(C)]
pub struct Row30 { pub s: Vec<u8>, pub a: [u64; 3] }
// 0x29e8ff0: ArcInner<Vec<T>>, T of 0x40 bytes whose only owned field is a byte buffer at +0x10.
#[repr(C)]
pub struct Row40 { pub a: [u64; 2], pub s: Vec<u8>, pub b: [u64; 3] }

// 0x2ddd5b0: Result<Vec<[u64; 2]>, Box<ErrorImpl>>, Err in the Vec capacity niche; ErrorImpl of 0x28 bytes is
// a code enum (0 = message Box<str>, 1 = an io::Error-sized value dropped out of line by 0x2df7230, a
// registered drop_in_place<std::io::Error>; others without drop glue) and two words.
pub struct n115_2df7230(pub u64);
impl Drop for n115_2df7230 {
    #[inline(never)]
    fn drop(&mut self) { unsafe { opaque(self as *const Self as *const u8) } }
}
pub enum Code { Message(Box<str>), Io(n115_2df7230), A, B, C, D, E, F, G, H }
pub struct ErrorImpl { pub code: Code, pub line: usize, pub column: usize }
pub type R2ddd5b0 = Result<Vec<[u64; 2]>, Box<ErrorImpl>>;

#[inline(never)]
pub fn sink<T>(x: T) { drop(black_box(x)); }

// Several direct drop sites keep drop_in_place::<R2ddd5b0> out of line without taking its address, so LLVM
// may promote its pointer argument to the two words it reads, as the node function shows.
#[inline(never)]
pub fn sink2(n: usize) {
    for i in 0..n {
        let r: R2ddd5b0 = black_box(Ok(Vec::new()));
        match i % 5 {
            0 => drop(r),
            1 => { unsafe { opaque(&r as *const R2ddd5b0 as *const u8) }; drop(r) }
            2 => { let q = black_box(r); drop(q) }
            3 => { if let Ok(v) = &r { black_box(v.len()); } drop(r) }
            _ => { unsafe { opaque(std::ptr::null()) }; drop(r) }
        }
    }
}

// Taking the address keeps an out-of-line drop_in_place::<T>, as the node has.
pub fn keep<T>() { black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T)); }

fn main() {
    let n = black_box(3usize);
    keep::<Pair29e8e80>();
    sink(black_box(Pair29e8e80 { head: [1; 3], left: n115_29e7ff0(std::ptr::null_mut(), n), mid: [2; 5], right: n115_29e7ff0(std::ptr::null_mut(), n) }));
    sink(black_box(Arc::new(vec![Row30 { s: vec![1; n], a: [0; 3] }])));
    sink(black_box(Arc::new(vec![Row40 { a: [0; 2], s: vec![1; n], b: [0; 3] }])));
    let r: R2ddd5b0 = if n > 2 { Ok(vec![[1, 2]; n]) } else { Err(Box::new(ErrorImpl { code: Code::A, line: 0, column: 0 })) };
    sink(black_box(r));
    sink2(n);
}

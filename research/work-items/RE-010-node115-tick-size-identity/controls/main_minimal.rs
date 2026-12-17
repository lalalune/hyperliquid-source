use std::hint::black_box;
use std::alloc::{GlobalAlloc, Layout};
use indexmap::IndexMap;

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { unsafe { _rjem_mallocx(layout.size(), 0) } }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { _rjem_sdallocx(ptr, layout.size(), 0) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub struct Asset { pub quote: usize, pub base: usize, pub x: u64, pub y: u64 }
#[repr(C)]
pub struct Token { pub pad: [u64; 9], pub quote_decimals: u8, pub base_decimals: u8, pub rest: [u8; 270] }
#[repr(C)]
pub struct Book { pub assets: Vec<Asset>, pub tokens: Vec<Token>, pub pad: [u64; 3], pub fixed: IndexMap<u64, u64> }


mod tk { use super::*; include!("tick.rs"); }
use tk::tick;


fn main() {
    let b: Book = Book { assets: black_box(Vec::new()), tokens: black_box(Vec::new()), pad: [0;3], fixed: black_box(IndexMap::new()) };
    let b = black_box(b);
    let mut v: Vec<(Option<u64>, u64)> = black_box(Vec::new()); jem::touch(&mut v, 2);
    println!("{}", tick(&b, black_box(1), black_box(2)));
}

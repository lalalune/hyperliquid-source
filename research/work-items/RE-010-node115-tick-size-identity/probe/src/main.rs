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


#[inline(never)]
pub fn user_e(m: &IndexMap<u64, u64>, k: u64) -> Option<usize> { m.get_full(&k).map(|x| x.0) }
#[inline(never)]
pub fn user_f(m: &mut IndexMap<u64, u64>, k: u64) -> Option<u64> { m.swap_remove(&k) }
#[inline(never)]
pub fn user_g(m: &mut IndexMap<u64, u64>, k: u64) { *m.entry(k).or_insert(0) += 1; }
#[inline(never)]
pub fn user_h(m: &mut std::collections::HashMap<u64, u64>, k: u64) -> Option<u64> { m.insert(k, 1); m.get(&(k+1)).copied() }
#[inline(never)]
pub fn user_i(m: &indexmap::IndexSet<u64>, k: u64) -> bool { m.contains(&k) }
#[inline(never)]
pub fn user_j(m: &IndexMap<u64, String>, k: u64) -> Option<usize> { m.get(&k).map(|s| s.len()) }

mod tk { use super::*; include!("tick.rs"); }
use tk::tick;

#[inline(never)]
pub fn user_a(m: &IndexMap<u64, u64>, k: u64) -> Option<u64> { m.get(&k).copied() }
#[inline(never)]
pub fn user_b(m: &IndexMap<u64, u64>, k: u64) -> bool { m.contains_key(&k) }
#[inline(never)]
pub fn user_c(m: &mut IndexMap<u64, u64>, k: u64) { m.insert(k, k); }
#[inline(never)]
pub fn user_d(m: &IndexMap<u64, u64>, k: u64) -> Option<usize> { m.get_index_of(&k) }


fn main() {
    let b: Book = Book { assets: black_box(Vec::new()), tokens: black_box(Vec::new()), pad: [0;3], fixed: black_box(IndexMap::new()) };
    let b = black_box(b);
    let mut v: Vec<(Option<u64>, u64)> = black_box(Vec::new()); jem::touch(&mut v, 2);
    let mut m2: IndexMap<u64,u64> = black_box(IndexMap::new()); user_c(&mut m2, 3); println!("{:?} {} {:?}", user_a(&m2, 1), user_b(&m2, 2), user_d(&m2, 4));
    let mut hm = black_box(std::collections::HashMap::new()); let s2: indexmap::IndexSet<u64> = black_box(Default::default()); let m3: IndexMap<u64,String> = black_box(IndexMap::new());
    println!("{:?} {:?} {:?} {} {:?}", user_e(&m2, 5), user_f(&mut m2, 6), user_h(&mut hm, 7), user_i(&s2, 8), user_j(&m3, 9)); user_g(&mut m2, 1);
    println!("{}", tick(&b, black_box(1), black_box(2)));
}

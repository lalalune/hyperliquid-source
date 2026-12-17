//! Rebuild of node 115 consensus helper 0x24cdad0: VecDeque<T>::iter for a 0x198-byte T, outlined.
//! The target calls it from four large functions (FDEs of 5 to 30 KB, three referencing consensus/mempool.rs),
//! where it stays out of line. Here it stays out of line only when every call site is cold, so the three
//! callers reach it behind std::hint::cold_path(); the target's reason for outlining is not known. With codegen-units=1 the instance is internal to
//! one unit and LLVM drops the sret return of the output pointer (no mov rax, rdi), so the bytes differ.
//! 0x2e066f0: drop of Hv = { a: Vec<[u8; 32]>, k: u64, b: UnsafeCell<Hs> }, Hs = { M(BTreeSet<[u8; 32]>), L(Vec<[u8; 32]>, u64) }
//! (niche-encoded on L's capacity; UnsafeCell keeps b after k). dropset consumes a set with a for loop so that
//! IntoIter::dying_next has a second caller and stays out of line while the BTreeSet drop is inlined into Hv's drop.
use std::collections::VecDeque;
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct E { pub a: [u64; 51] }
#[inline(never)] pub fn s1(v: &VecDeque<E>, k: u64) -> u64 { let mut t = 0; if k == 5 { std::hint::cold_path(); for e in v.iter() { t += e.a[black_box(3)]; } } t }
#[inline(never)] pub fn s2(v: &VecDeque<E>, k: u64) -> u64 { if k == 6 { std::hint::cold_path(); return v.iter().map(|e| e.a[7] ^ e.a[9]).max().unwrap_or(0) } 1 }
#[inline(never)] pub fn s3(v: &VecDeque<E>, k: u64) -> usize { if k == 7 { std::hint::cold_path(); return v.iter().filter(|e| e.a[1] > black_box(5)).count() } 2 }
pub enum Hs { M(std::collections::BTreeSet<[u8; 32]>), L(Vec<[u8; 32]>, u64) }
pub struct Hv { pub a: Vec<[u8; 32]>, pub k: u64, pub b: std::cell::UnsafeCell<Hs> }
#[inline(never)] pub fn mkhv(n: u8, m: bool) -> Hv { let a = vec![[n; 32]]; if m { let s: std::collections::BTreeSet<[u8; 32]> = [[n; 32]].into_iter().collect(); Hv { a, k: n as u64, b: Hs::M(s).into() } } else { let v = vec![[n; 32]]; Hv { a, k: 1, b: Hs::L(v, n as u64).into() } } }
#[inline(never)] pub fn dropset(s: std::collections::BTreeSet<[u8; 32]>) -> usize { let mut n = 0; for k in s { n += k[0] as usize; } n }
#[inline(never)] pub fn eathv(t: Hv) -> usize { let r = black_box(&t) as *const Hv as usize; if black_box(r) == 7 { panic!("t") } r }
fn main() {
    let nh = black_box(2u8); black_box(eathv(mkhv(nh, true))); black_box(eathv(mkhv(nh, false))); black_box(dropset([[nh; 32]].into_iter().collect()));
    let mut v: VecDeque<E> = VecDeque::new();
    for i in 0..black_box(10u64) { v.push_back(E { a: [i; 51] }); v.push_front(E { a: [i; 51] }); }
    let k = black_box(5u64);
    black_box(s1(&v, k)); black_box(s2(&v, k)); black_box(s3(&v, k));
}

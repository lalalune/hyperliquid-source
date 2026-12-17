//! Rebuild of node 115 consensus helper 0x24cdad0: VecDeque<T>::iter for a 0x198-byte T, outlined.
//! The target calls it from four large functions (FDEs of 5 to 30 KB, three referencing consensus/mempool.rs),
//! where it stays out of line. Here it stays out of line only when every call site is cold, so the three
//! callers reach it behind std::hint::cold_path(); the target's reason for outlining is not known. With codegen-units=1 the instance is internal to
//! one unit and LLVM drops the sret return of the output pointer (no mov rax, rdi), so the bytes differ.
use std::collections::VecDeque;
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct E { pub a: [u64; 51] }
#[inline(never)] pub fn s1(v: &VecDeque<E>, k: u64) -> u64 { let mut t = 0; if k == 5 { std::hint::cold_path(); for e in v.iter() { t += e.a[black_box(3)]; } } t }
#[inline(never)] pub fn s2(v: &VecDeque<E>, k: u64) -> u64 { if k == 6 { std::hint::cold_path(); return v.iter().map(|e| e.a[7] ^ e.a[9]).max().unwrap_or(0) } 1 }
#[inline(never)] pub fn s3(v: &VecDeque<E>, k: u64) -> usize { if k == 7 { std::hint::cold_path(); return v.iter().filter(|e| e.a[1] > black_box(5)).count() } 2 }
fn main() {
    let mut v: VecDeque<E> = VecDeque::new();
    for i in 0..black_box(10u64) { v.push_back(E { a: [i; 51] }); v.push_front(E { a: [i; 51] }); }
    let k = black_box(5u64);
    black_box(s1(&v, k)); black_box(s2(&v, k)); black_box(s3(&v, k));
}

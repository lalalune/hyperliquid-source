//! Rebuild of node 115 consensus helper 0x24cdad0: VecDeque<T>::iter for a 0x198-byte T, outlined.
//! The target calls it from four large functions (FDEs of 5 to 30 KB, three referencing consensus/mempool.rs),
//! where it stays out of line. Here it stays out of line only when every call site is cold, so the three
//! callers reach it behind std::hint::cold_path(); the target's reason for outlining is not known. With codegen-units=1 the instance is internal to
//! one unit and LLVM drops the sret return of the output pointer (no mov rax, rdi), so the bytes differ.
//! 0x2e066f0: drop of Hv = { a: Vec<[u8; 32]>, k: u64, b: UnsafeCell<Hs> }, Hs = { M(BTreeSet<[u8; 32]>), L(Vec<[u8; 32]>, u64) }
//! (niche-encoded on L's capacity; UnsafeCell keeps b after k). dropset consumes a set with a for loop so that
//! IntoIter::dying_next has a second caller and stays out of line while the BTreeSet drop is inlined into Hv's drop.
//! 0x262da90: <It as Iterator>::next for It = { Map(btree_map::Iter<K, V>), Deq(vec_deque::Iter<(K, V)>) } with
//! K 32 bytes and V 0x178 bytes ((K, V) is 0x198 bytes, the element size of 0x24cdad0). next is kept out of line
//! with #[inline(never)]; b1..b3 give btree_map::Iter::next further callers so it stays out of line (0x238f9a0).
use std::collections::{BTreeMap, VecDeque};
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
pub struct K { pub k: [u8; 32] }
impl PartialEq for K { fn eq(&self, o: &K) -> bool { self.k == o.k } }
impl Eq for K {}
impl PartialOrd for K { fn partial_cmp(&self, o: &K) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for K { fn cmp(&self, o: &K) -> std::cmp::Ordering { self.k.cmp(&o.k) } }
pub struct V { pub a: [u64; 47] }
pub enum It<'a> { Map(std::collections::btree_map::Iter<'a, K, V>), Deq(std::collections::vec_deque::Iter<'a, (K, V)>) }
impl<'a> Iterator for It<'a> {
    type Item = (&'a K, &'a V);
    #[inline(never)] fn next(&mut self) -> Option<(&'a K, &'a V)> { match self { It::Map(i) => i.next(), It::Deq(i) => i.next().map(|(k, v)| (k, v)) } }
}
#[inline(never)] pub fn mk<'a>(m: &'a BTreeMap<K, V>, d: &'a VecDeque<(K, V)>, f: bool) -> It<'a> { if f { It::Map(m.iter()) } else { std::hint::cold_path(); It::Deq(d.iter()) } }
#[inline(never)] pub fn t1(it: It<'_>) -> u64 { let mut t = 0; for (k, v) in it { t += k.k[0] as u64 + v.a[black_box(3)]; } t }
#[inline(never)] pub fn t2(it: It<'_>) -> usize { it.filter(|(_, v)| v.a[1] > black_box(5)).count() }
#[inline(never)] pub fn b1(m: &BTreeMap<K, V>) -> u64 { m.iter().map(|(k, v)| k.k[1] as u64 ^ v.a[2]).sum() }
#[inline(never)] pub fn b2(m: &BTreeMap<K, V>) -> u64 { m.iter().map(|(k, v)| k.k[3] as u64 + v.a[5]).max().unwrap_or(0) }
#[inline(never)] pub fn b3(m: &BTreeMap<K, V>) -> usize { m.iter().filter(|(k, _)| k.k[2] > black_box(4)).count() }
fn main() {
    let mut dv: VecDeque<(K, V)> = VecDeque::new();
    let mut dm = BTreeMap::new();
    for i in 0..black_box(10u64) { dv.push_back((K { k: [i as u8; 32] }, V { a: [i; 47] })); dm.insert(K { k: [i as u8; 32] }, V { a: [i; 47] }); }
    let df = black_box(true);
    black_box(t1(mk(&dm, &dv, df))); black_box(b1(&dm)); black_box(b2(&dm)); black_box(b3(&dm)); black_box(t2(mk(&dm, &dv, !df)));
    let nh = black_box(2u8); black_box(eathv(mkhv(nh, true))); black_box(eathv(mkhv(nh, false))); black_box(dropset([[nh; 32]].into_iter().collect()));
    let mut v: VecDeque<E> = VecDeque::new();
    for i in 0..black_box(10u64) { v.push_back(E { a: [i; 51] }); v.push_front(E { a: [i; 51] }); }
    let k = black_box(5u64);
    black_box(s1(&v, k)); black_box(s2(&v, k)); black_box(s3(&v, k));
}

//! Generic ordered-map operations for the key types and row widths used by the l1 crate. All code here is ours; row
//! widths stand in for the real value types.
use base::{Address, Digest, L1Map, Time};
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct J;
#[inline(always)] fn fl(l: Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(l); if f == 0 { base::je_malloc(l.size()) } else { base::je_mallocx(l.size(), f) } }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { base::je_sdallocx(p, l.size(), fl(l)) }
}
#[global_allocator] static G: J = J;


#[inline(never)]
fn put<K: Ord, V>(m: &mut L1Map<K, V>, k: K, v: V) -> bool { m.insert(k, v).is_some() }
#[inline(never)]
fn read<K: Ord + Clone, V: Clone>(m: &L1Map<K, V>, k: &K) -> Option<(L1Map<K, V>, V)> { m.get(k).map(|v| (m.clone(), v.clone())) }
#[inline(never)]
fn fill<K: Ord, V: Default>(m: &mut L1Map<K, V>, k: K) -> *const V { m.entry(k).or_default() }
#[inline(never)]
fn take<K: Ord, V>(m: &mut L1Map<K, V>, k: &K) -> Option<V> { m.remove(k) }
#[inline(never)]
fn keys<K: Ord + Clone, V>(m: &L1Map<K, V>) -> Vec<K> { m.iter().map(|(k, _)| k.clone()).collect() }
fn all<K: Ord + Clone, V: Clone + Default>() {
    black_box(put::<K, V> as *const ()); black_box(read::<K, V> as *const ()); black_box(fill::<K, V> as *const ());
    black_box(take::<K, V> as *const ()); black_box(keys::<K, V> as *const ());
}
#[derive(Clone)]
struct Votes<A, B, V>(L1Map<A, V>, L1Map<B, V>);
impl<A, B, V> Default for Votes<A, B, V> { fn default() -> Self { Votes(L1Map::default(), L1Map::default()) } }
#[derive(Clone)]
struct Record<D, A, B, V>(L1Map<D, Votes<A, B, V>>, Option<D>);
impl<D, A, B, V> Default for Record<D, A, B, V> { fn default() -> Self { Record(L1Map::default(), None) } }
#[derive(Clone)]
struct Row<const N: usize>([u64; N]);
impl<const N: usize> Default for Row<N> { fn default() -> Self { Row([0; N]) } }
macro_rules! widths { ($k:ty: $($n:literal)*) => { $( all::<$k, Row<$n>>(); )* } }
fn main() {
    widths!(u64: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 18 20 22 24 26 28 30 31 32 33 34);
    widths!(Address: 0 1 2 3 4 5 6 7 8 9 10 11 12 14 16 18 20 22 24 26 28 30);
    widths!(Digest: 0 1 2 3 4 5 6 7 8 9 10 11 12 14 16);
    widths!(u32: 0 1 2 3 4 5 6 7 8 10 12);
    widths!((Address, u64): 0 1 2 3 4 5 6 8);
    all::<u64, L1Map<Address, u64>>(); all::<Address, L1Map<u64, u64>>(); all::<Digest, L1Map<Address, u64>>(); all::<u64, Vec<u64>>(); all::<Address, Vec<u64>>(); all::<u64, String>();
    all::<Digest, Votes<Address, Address, Time>>(); all::<Digest, Votes<Digest, Address, [u64; 9]>>(); 
    all::<u64, Record<Digest, Address, Address, Time>>(); all::<Address, Record<Digest, Digest, Address, [u64; 9]>>(); all::<Address, Record<(), Address, Address, Time>>();
}

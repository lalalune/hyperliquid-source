//! Layout-equivalent representatives for node #115 drop glue (project-authored, MIT).
//! Field offsets, strides and B-tree node sizes come from #115; names and element types do not.
pub use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub use std::hint::black_box;
pub use std::iter::Peekable;
pub use std::ptr::drop_in_place;
pub use std::vec::IntoIter;

#[global_allocator]
pub static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type JsonErr = serde_json::Error;
pub type W<const N: usize> = [u64; N];
pub type U = [u8; 20];
pub type H = [u8; 32];
pub type Str = Vec<u8>;

/// Small ring or large tree, niche in the ring capacity.
pub enum L1<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

#[repr(C)] pub struct S2<A, B>(A, B);
#[repr(C)] pub struct S3<A, B, C>(A, B, C);
#[repr(C)] pub struct S4<A, B, C, D>(A, B, C, D);
#[repr(C)] pub struct S5<A, B, C, D, E>(A, B, C, D, E);
#[repr(C)] pub struct S6<A, B, C, D, E, F>(A, B, C, D, E, F);
#[repr(C)] pub struct S7<A, B, C, D, E, F, G>(A, B, C, D, E, F, G);
#[repr(C)] pub struct S8<A, B, C, D, E, F, G, I>(A, B, C, D, E, F, G, I);

pub static mut HOOK: fn(*mut u8) = |_| {};
/// Out-of-line droppable member of N words whose drop may unwind (callee not identified).
#[repr(C)] pub struct X<const K: usize, const ID: u32>([u64; K]);
impl<const K: usize, const ID: u32> Drop for X<K, ID> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(ID);
        let f = unsafe { std::ptr::read_volatile(&raw const HOOK) };
        f(self as *mut Self as *mut u8)
    }
}
/// Same, but the drop cannot unwind.
#[repr(C)] pub struct N<const K: usize, const ID: u32>([u64; K]);
impl<const K: usize, const ID: u32> Drop for N<K, ID> {
    #[inline(never)]
    fn drop(&mut self) { black_box(ID); black_box(self as *mut Self); }
}

/// bytes::Bytes layout: vtable, pointer, length, data.
#[repr(C)] pub struct VTable { f: [usize; 4], drop: unsafe fn(&mut *mut (), *const u8, usize) }
#[repr(C)] pub struct Bytes { vtable: &'static VTable, ptr: *const u8, len: usize, data: *mut () }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
}
/// EVM log: topics, data, address.
#[repr(C)] pub struct Log { topics: Vec<H>, data: Bytes, address: U }

/// Two equally laid out payload variants.
pub enum Ab<A, B> { A(A), B(B) }
/// One callback payload variant next to a plain one.
pub enum Cb { A(u64, Bytes), B(W<5>) }
#[derive(Clone, Copy)] #[repr(u32)] pub enum C6 { A, B, C, D, E, F }

/// Record tails seen behind the tagged head.
pub type Ea = S2<E1<4, 2>, W<12>>;
pub type Eb = S2<E1<4, 2>, W<11>>;
pub type L96 = L1<Q<U>, W<9>>;
pub type Pair = S2<L96, L96>;
pub type L70 = L1<W<6>, Pair>;
pub type L58 = L1<S2<Bytes, u64>, Cb>;
pub type Qr = S5<Ab<L96, L96>, W<8>, L1<U, W<10>>, u64, S2<Option<L96>, W<22>>>;
pub type Tri = S3<L1<Q<U>, u64>, L1<Q<u64>, u64>, BTreeSet<Q<U>>>;
pub type Two = S3<Option<u64>, L1<U, W<2>>, BTreeSet<Q<U>>>;
pub type In = S3<Str, Vec<Str>, Option<Str>>;
pub struct Row { a: L1<Q<u64>, W<2>>, b: S2<Vec<H>, u64>, c: W<2> }
pub struct F2 { a: BTreeSet<u64>, b: S2<Vec<u64>, u64>, c: Option<L1<u64, Ab<Ea, Ea>>>, d: L1<u64, Eb> }

/// Tree set and vector record whose declared order differs from its layout order.
pub struct F<V> { a: BTreeSet<u64>, b: S2<Vec<u64>, u64>, c: L1<u64, V> }
pub struct Prop { a: Str, b: Str, c: L1<U, W<2>>, d: W<6> }

/// Tagged head (first word 0 or 1), vector of words, optional vector of 32-byte rows.
#[repr(C)] pub struct E1<const A: usize, const B: usize> { head: Option<u64>, p: [u64; A], v: Vec<u64>, q: [u64; B], o: Option<Vec<H>> }

pub fn keep<T>() { black_box(drop_in_place::<T> as *const ()); }
pub type R<T> = Result<T, JsonErr>;
pub type Pk<T> = Peekable<IntoIter<T>>;
pub type OO<T> = Option<Option<T>>;
/// Three-way state with one payload variant.
pub enum T3<T> { A, B, C(T) }
/// Key wrapper that gives an otherwise equal map its own instantiation.
#[repr(transparent)] pub struct Q<T>(T);

/// Keeps dying_next out of line, as in maps that are also iterated by value.
pub type Im<K, V> = indexmap::IndexMap<K, V>;
pub fn next<K, V>() { black_box(<std::collections::btree_map::IntoIter<K, V> as Iterator>::next as *const ()); }
/// Same for sets, whose value type is the private zero-sized SetValZST.
pub fn snext<T>() { black_box(<std::collections::btree_set::IntoIter<T> as Iterator>::next as *const ()); }
pub fn into<K, V>() { next::<K, V>(); keep::<std::collections::btree_map::IntoIter<K, V>>(); black_box(drop_in_place::<[(K, V)]> as *const ()); }
pub fn vdrop<T>() { keep::<Vec<T>>(); keep::<Option<Vec<T>>>(); keep::<S2<u64, Vec<T>>>(); }
pub fn pk<T>() { keep::<Pk<T>>(); keep::<IntoIter<T>>(); keep::<T>(); keep::<OO<T>>(); black_box(<IntoIter<T> as Iterator>::next as *const ()); }
pub fn json(s: &str) { black_box(serde_json::from_str::<serde_json::Value>(s).is_ok()); black_box(serde_json::from_str::<Vec<String>>(s).is_ok()); }

/// Seven-way record enum; the two-vector variant carries the niche (first word).
pub enum Ac2 { A, B, C, D(Vec<W<2>>), E(Option<Vec<u32>>), F(Vec<W<7>>, Option<Vec<H>>), G(Str) }
/// The seven-way enum or a string map, tagged with the next free niche value.
pub enum Ac { A(Ac2), B(L1<Str, Str>) }

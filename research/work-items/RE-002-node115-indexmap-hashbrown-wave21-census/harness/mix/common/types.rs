// Independently authored harness types (layout chosen from disassembly evidence:
// size / alignment / niche position only). Shared by the lane's harness programs via include!.
use core::hint::black_box;
use std::hash::{BuildHasher, Hash, Hasher};

use indexmap::IndexMap;

/// Construct a value from a seed (keeps callers opaque to the optimizer).
pub trait Mk {
    fn mk(x: u64) -> Self;
}
impl Mk for u64 {
    fn mk(x: u64) -> Self {
        x
    }
}
impl Mk for u32 {
    fn mk(x: u64) -> Self {
        x as u32
    }
}
impl Mk for f64 {
    fn mk(x: u64) -> Self {
        x as f64
    }
}
impl Mk for () {
    fn mk(_x: u64) -> Self {}
}
impl<const N: usize> Mk for [u8; N] {
    fn mk(x: u64) -> Self {
        [x as u8; N]
    }
}

/// Fixed-size byte key hashed as one raw `write` of its bytes (no length prefix).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct FB<const N: usize>(pub [u8; N]);
impl<const N: usize> Hash for FB<N> {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
impl<const N: usize> Mk for FB<N> {
    fn mk(x: u64) -> Self {
        FB([x as u8; N])
    }
}

/// Plain machine words.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Mk for W<N> {
    fn mk(x: u64) -> Self {
        W([x; N])
    }
}

/// Three-state byte (valid 0..=2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum E3 {
    A,
    B,
    C,
}
impl Mk for E3 {
    fn mk(x: u64) -> Self {
        match x % 3 {
            0 => E3::A,
            1 => E3::B,
            _ => E3::C,
        }
    }
}
/// Two-state word (valid 0..=1, 8 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum T2 {
    A,
    B,
}
impl Mk for T2 {
    fn mk(x: u64) -> Self {
        if x & 1 == 0 { T2::A } else { T2::B }
    }
}

/// 32 bytes, 3-state byte at +8.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct V32n3 {
    pub a: u64,
    pub e: E3,
    pub b: [u64; 2],
}
impl Mk for V32n3 {
    fn mk(x: u64) -> Self {
        V32n3 { a: x, e: E3::mk(x), b: [x; 2] }
    }
}
/// 32 bytes, Option<bool> (default layout).
#[derive(Clone, Copy, Debug)]
pub struct V32n3r {
    pub a: u64,
    pub e: Option<bool>,
    pub b: [u64; 2],
}
impl Mk for V32n3r {
    fn mk(x: u64) -> Self {
        V32n3r { a: x, e: if x > 5 { Some(x & 1 == 0) } else { None }, b: [x; 2] }
    }
}
/// 32 bytes, two-state word at +0.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct V32q2 {
    pub t: T2,
    pub b: [u64; 3],
}
impl Mk for V32q2 {
    fn mk(x: u64) -> Self {
        V32q2 { t: T2::mk(x), b: [x; 3] }
    }
}
/// 32 bytes, two-variant data enum (word tag).
#[derive(Clone, Copy, Debug)]
pub enum V32e {
    A([u64; 3]),
    B([u64; 3]),
}
impl Mk for V32e {
    fn mk(x: u64) -> Self {
        if x & 1 == 0 { V32e::A([x; 3]) } else { V32e::B([x; 3]) }
    }
}
/// 64 bytes, bool at +0x3e.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct V64b {
    pub a: [u64; 7],
    pub c: [u8; 6],
    pub f: bool,
    pub d: u8,
}
impl Mk for V64b {
    fn mk(x: u64) -> Self {
        V64b { a: [x; 7], c: [x as u8; 6], f: x & 1 == 0, d: x as u8 }
    }
}

#[inline(never)]
pub fn ins_a<K: Hash + Eq, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> usize {
    let (i, o) = m.insert_full(k, v);
    drop(black_box(o));
    i
}
#[inline(never)]
pub fn ins_b<K: Hash + Eq, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> bool {
    m.insert(k, v).is_some()
}
#[inline(never)]
pub fn get_a<'a, K: Hash + Eq, V, S: BuildHasher>(m: &'a IndexMap<K, V, S>, k: &K) -> Option<&'a V> {
    m.get(k)
}
#[inline(never)]
pub fn idx_a<K: Hash + Eq, V, S: BuildHasher>(m: &IndexMap<K, V, S>, k: &K) -> Option<usize> {
    m.get_index_of(k)
}
#[inline(never)]
pub fn rem_a<K: Hash + Eq, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: &K) -> Option<(usize, K, V)> {
    m.swap_remove_full(k)
}
#[inline(never)]
pub fn ent_a<'a, K: Hash + Eq, V, S: BuildHasher>(m: &'a mut IndexMap<K, V, S>, k: K, v: V) -> &'a mut V {
    m.entry(k).or_insert(v)
}

#[inline(never)]
pub fn ex<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
        black_box(ins_b(&mut m, K::mk(i + 1), V::mk(i)));
    }
    black_box(get_a(&m, &K::mk(n)).is_some());
    black_box(idx_a(&m, &K::mk(n)));
    black_box(ent_a(&mut m, K::mk(n), V::mk(n)));
    black_box(rem_a(&mut m, &K::mk(n + 2)));
    drop(black_box(m));
}

/// Insert-only exerciser (IndexMap::insert_full reached from two out-of-line callers).
#[inline(never)]
pub fn exi<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
        black_box(ins_b(&mut m, K::mk(i + 1), V::mk(i)));
    }
    drop(black_box(m));
}

/// Callers implemented as trait methods on IndexMap: rustc places these instances in the
/// indexmap::map codegen unit (characteristic type IndexMap), next to IndexMap::insert_full.
pub trait MapOps<K, V> {
    fn t_ins_a(&mut self, k: K, v: V) -> usize;
    fn t_ins_b(&mut self, k: K, v: V) -> bool;
}
impl<K: Hash + Eq, V, S: BuildHasher> MapOps<K, V> for IndexMap<K, V, S> {
    #[inline(never)]
    fn t_ins_a(&mut self, k: K, v: V) -> usize {
        let (i, o) = self.insert_full(k, v);
        drop(black_box(o));
        i
    }
    #[inline(never)]
    fn t_ins_b(&mut self, k: K, v: V) -> bool {
        self.insert(k, v).is_some()
    }
}

/// Insert-only exerciser through the MapOps callers.
#[inline(never)]
pub fn exit<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(m.t_ins_a(K::mk(i), V::mk(i)));
        black_box(m.t_ins_b(K::mk(i + 1), V::mk(i)));
    }
    drop(black_box(m));
}

use std::num::{NonZeroU32, NonZeroU64};

/// Non-null word at +0, then N words.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct VZ<const N: usize> {
    pub p: NonZeroU64,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VZ<N> {
    fn mk(x: u64) -> Self {
        VZ { p: NonZeroU64::new(x | 1).unwrap(), w: [x; N] }
    }
}
/// Owned string at +0, then N words.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct VS<const N: usize> {
    pub s: String,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VS<N> {
    fn mk(x: u64) -> Self {
        VS { s: String::new(), w: [x; N] }
    }
}
/// Optional owned string at +0, then N words.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct VO<const N: usize> {
    pub s: Option<String>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VO<N> {
    fn mk(x: u64) -> Self {
        VO { s: if x > 3 { Some(String::new()) } else { None }, w: [x; N] }
    }
}
/// Word, non-zero u32 at +8, u32, then N words.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct VN<const N: usize> {
    pub a: u64,
    pub b: NonZeroU32,
    pub c: u32,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VN<N> {
    fn mk(x: u64) -> Self {
        VN { a: x, b: NonZeroU32::new(x as u32 | 1).unwrap(), c: x as u32, w: [x; N] }
    }
}
/// Two-state word at +0, then N words.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct VT<const N: usize> {
    pub t: T2,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VT<N> {
    fn mk(x: u64) -> Self {
        VT { t: T2::mk(x), w: [x; N] }
    }
}
impl Mk for String {
    fn mk(x: u64) -> Self {
        if x > 7 { String::new() } else { String::from("k") }
    }
}

/// Fixed bytes whose equality goes through slice comparison.
#[derive(Clone, Copy, Debug, Eq, PartialOrd, Ord)]
pub struct FS<const N: usize>(pub [u8; N]);
impl<const N: usize> PartialEq for FS<N> {
    fn eq(&self, o: &Self) -> bool {
        self.0[..] == o.0[..]
    }
}
impl<const N: usize> Hash for FS<N> {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
impl<const N: usize> Mk for FS<N> {
    fn mk(x: u64) -> Self {
        let mut b = [0u8; N];
        for (i, c) in b.iter_mut().enumerate() {
            *c = (x >> (i % 8)) as u8;
        }
        FS(b)
    }
}
impl<const N: usize> Mk for [u32; N] {
    fn mk(x: u64) -> Self {
        [x as u32; N]
    }
}
impl Mk for Vec<String> {
    fn mk(x: u64) -> Self {
        if x > 5 { Vec::new() } else { vec![String::mk(x)] }
    }
}
/// List of strings at +0, then N words.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct VV<const N: usize> {
    pub s: Vec<String>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VV<N> {
    fn mk(x: u64) -> Self {
        VV { s: Vec::mk(x), w: [x; N] }
    }
}
/// Optional list of strings at +0, then N words.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct VOV<const N: usize> {
    pub s: Option<Vec<String>>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VOV<N> {
    fn mk(x: u64) -> Self {
        VOV { s: if x > 2 { Some(Vec::mk(x)) } else { None }, w: [x; N] }
    }
}
/// Two-state word, boxed word, then N words.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct VTB<const N: usize> {
    pub t: T2,
    pub b: Box<u64>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VTB<N> {
    fn mk(x: u64) -> Self {
        VTB { t: T2::mk(x), b: Box::new(x), w: [x; N] }
    }
}

/// All-operations callers implemented as trait methods on IndexMap (indexmap::map CGU).
pub trait MapAll<K, V> {
    fn a_ins_a(&mut self, k: K, v: V) -> usize;
    fn a_ins_b(&mut self, k: K, v: V) -> bool;
    fn a_get(&self, k: &K) -> bool;
    fn a_rem(&mut self, k: &K) -> Option<(usize, K, V)>;
}
impl<K: Hash + Eq, V, S: BuildHasher> MapAll<K, V> for IndexMap<K, V, S> {
    #[inline(never)]
    fn a_ins_a(&mut self, k: K, v: V) -> usize {
        let (i, o) = self.insert_full(k, v);
        drop(black_box(o));
        i
    }
    #[inline(never)]
    fn a_ins_b(&mut self, k: K, v: V) -> bool {
        self.insert(k, v).is_some()
    }
    #[inline(never)]
    fn a_get(&self, k: &K) -> bool {
        self.get(k).is_some()
    }
    #[inline(never)]
    fn a_rem(&mut self, k: &K) -> Option<(usize, K, V)> {
        self.swap_remove_full(k)
    }
}
/// Exerciser through the MapAll callers.
#[inline(never)]
pub fn exa<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(m.a_ins_a(K::mk(i), V::mk(i)));
        black_box(m.a_ins_b(K::mk(i + 1), V::mk(i)));
    }
    black_box(m.a_get(&K::mk(n)));
    drop(black_box(m.a_rem(&K::mk(n + 2))));
    drop(black_box(m));
}

/// Boxed debug-printable item (drop goes through a vtable).
pub type BD = Box<dyn std::fmt::Debug>;
impl Mk for Vec<BD> {
    fn mk(x: u64) -> Self {
        if x > 5 { Vec::new() } else { vec![Box::new(x) as BD] }
    }
}
/// List of boxed items at +0, then N words.
#[derive(Debug)]
#[repr(C)]
pub struct VD<const N: usize> {
    pub s: Vec<BD>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VD<N> {
    fn mk(x: u64) -> Self {
        VD { s: Vec::mk(x), w: [x; N] }
    }
}
/// Optional list of boxed items at +0, then N words.
#[derive(Debug)]
#[repr(C)]
pub struct VOD<const N: usize> {
    pub s: Option<Vec<BD>>,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VOD<N> {
    fn mk(x: u64) -> Self {
        VOD { s: if x > 2 { Some(Vec::mk(x)) } else { None }, w: [x; N] }
    }
}

/// Insert + lookup callers as trait methods on IndexMap.
pub trait MapGet<K, V> {
    fn g_ins_a(&mut self, k: K, v: V) -> usize;
    fn g_ins_b(&mut self, k: K, v: V) -> bool;
    fn g_get(&self, k: &K) -> bool;
}
impl<K: Hash + Eq, V, S: BuildHasher> MapGet<K, V> for IndexMap<K, V, S> {
    #[inline(never)]
    fn g_ins_a(&mut self, k: K, v: V) -> usize {
        let (i, o) = self.insert_full(k, v);
        drop(black_box(o));
        i
    }
    #[inline(never)]
    fn g_ins_b(&mut self, k: K, v: V) -> bool {
        self.insert(k, v).is_some()
    }
    #[inline(never)]
    fn g_get(&self, k: &K) -> bool {
        self.get(k).is_some()
    }
}
/// Exerciser through the MapGet callers.
#[inline(never)]
pub fn exg<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(m.g_ins_a(K::mk(i), V::mk(i)));
        black_box(m.g_ins_b(K::mk(i + 1), V::mk(i)));
    }
    black_box(m.g_get(&K::mk(n)));
    drop(black_box(m));
}

/// All operations plus one re-ordering by a comparator that captures two references.
#[inline(never)]
pub fn exs<K: Hash + Eq + Ord + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    let lo = K::mk(n);
    let flip = n & 1 == 1;
    let (lo, flip) = (&lo, &flip);
    m.sort_by(|a, _, b, _| {
        let o = (a < lo).cmp(&(b < lo)).then(a.cmp(b));
        if *flip { o.reverse() } else { o }
    });
    black_box(get_a(&m, &K::mk(n)).is_some());
    black_box(idx_a(&m, &K::mk(n)));
    black_box(ent_a(&mut m, K::mk(n), V::mk(n)));
    black_box(rem_a(&mut m, &K::mk(n + 2)));
    drop(black_box(m));
}
/// Inserts plus one re-ordering by a comparator that captures one reference.
#[inline(never)]
pub fn exs1<K: Hash + Eq + Ord + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    let lo = K::mk(n);
    let lo = &lo;
    m.sort_by(|a, _, b, _| (a < lo).cmp(&(b < lo)).then(b.cmp(a)));
    black_box(idx_a(&m, &K::mk(n)));
    drop(black_box(m));
}

/// Insert, lookup and entry callers as trait methods on IndexMap.
pub trait MapEnt<K, V> {
    fn h_ins_a(&mut self, k: K, v: V) -> usize;
    fn h_ins_b(&mut self, k: K, v: V) -> bool;
    fn h_get(&self, k: &K) -> bool;
    fn h_ent(&mut self, k: K, v: V) -> usize;
    fn h_ent2(&mut self, k: K) -> usize;
}
impl<K: Hash + Eq, V, S: BuildHasher> MapEnt<K, V> for IndexMap<K, V, S> {
    #[inline(never)]
    fn h_ins_a(&mut self, k: K, v: V) -> usize {
        let (i, o) = self.insert_full(k, v);
        drop(black_box(o));
        i
    }
    #[inline(never)]
    fn h_ins_b(&mut self, k: K, v: V) -> bool {
        self.insert(k, v).is_some()
    }
    #[inline(never)]
    fn h_get(&self, k: &K) -> bool {
        self.get(k).is_some()
    }
    #[inline(never)]
    fn h_ent(&mut self, k: K, v: V) -> usize {
        let e = self.entry(k);
        let i = e.index();
        black_box(e.or_insert(v));
        i
    }
    #[inline(never)]
    fn h_ent2(&mut self, k: K) -> usize {
        self.entry(k).index()
    }
}
/// Exerciser through the MapEnt callers.
#[inline(never)]
pub fn exh<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(m.h_ins_a(K::mk(i), V::mk(i)));
        black_box(m.h_ins_b(K::mk(i + 1), V::mk(i)));
    }
    black_box(m.h_get(&K::mk(n)));
    black_box(m.h_ent(K::mk(n), V::mk(n)));
    black_box(m.h_ent2(K::mk(n + 1)));
    drop(black_box(m));
}
/// Core-level exerciser: inserts, entry, lookup, removal by key and by position.
#[inline(never)]
pub fn exc<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    black_box(ent_a(&mut m, K::mk(n), V::mk(n)));
    black_box(idx_a(&m, &K::mk(n)));
    drop(black_box(rem_a(&mut m, &K::mk(n + 2))));
    drop(black_box(m.swap_remove_index(black_box(1))));
    if let indexmap::map::Entry::Occupied(o) = m.entry(K::mk(n + 3)) {
        drop(black_box(o.swap_remove_entry()));
    }
    drop(black_box(m));
}

/// Two-state word, boxed debug item, then N words.
#[derive(Debug)]
#[repr(C)]
pub struct VTD<const N: usize> {
    pub t: T2,
    pub b: BD,
    pub w: [u64; N],
}
impl<const N: usize> Mk for VTD<N> {
    fn mk(x: u64) -> Self {
        VTD { t: T2::mk(x), b: Box::new(x), w: [x; N] }
    }
}

impl<const N: usize> Default for W<N> {
    fn default() -> Self {
        W([0; N])
    }
}
impl Default for V64b {
    fn default() -> Self {
        V64b { a: [0; 7], c: [0; 6], f: false, d: 0 }
    }
}
impl<const N: usize> Default for VT<N> {
    fn default() -> Self {
        VT { t: T2::A, w: [0; N] }
    }
}
impl<const N: usize> Default for VTD<N> {
    fn default() -> Self {
        VTD { t: T2::A, b: Box::new(0u64), w: [0; N] }
    }
}
impl<const N: usize> Default for VD<N> {
    fn default() -> Self {
        VD { s: Vec::new(), w: [0; N] }
    }
}
impl<const N: usize> Default for VOD<N> {
    fn default() -> Self {
        VOD { s: None, w: [0; N] }
    }
}
impl<const N: usize> Default for VV<N> {
    fn default() -> Self {
        VV { s: Vec::new(), w: [0; N] }
    }
}
impl<const N: usize> Default for VOV<N> {
    fn default() -> Self {
        VOV { s: None, w: [0; N] }
    }
}

/// Default-filling entry caller.
#[inline(never)]
pub fn od_a<'a, K: Hash + Eq, V: Default, S: BuildHasher>(m: &'a mut IndexMap<K, V, S>, k: K) -> &'a mut V {
    m.entry(k).or_default()
}
/// Exerciser: inserts, default-filling entry, removal by key and by position.
#[inline(never)]
pub fn exd<K: Hash + Eq + Mk, V: Mk + Default, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    black_box(od_a(&mut m, K::mk(n)));
    black_box(idx_a(&m, &K::mk(n)));
    drop(black_box(rem_a(&mut m, &K::mk(n + 2))));
    drop(black_box(m.swap_remove_index(black_box(1))));
    drop(black_box(m));
}

/// Exerciser: inserts and default-filling entry only.
#[inline(never)]
pub fn exe<K: Hash + Eq + Mk, V: Mk + Default, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    black_box(od_a(&mut m, K::mk(n)));
    drop(black_box(m));
}
/// Exerciser: inserts and value-filling entry only.
#[inline(never)]
pub fn exf<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(ins_a(&mut m, K::mk(i), V::mk(i)));
    }
    black_box(ent_a(&mut m, K::mk(n), V::mk(n)));
    drop(black_box(m));
}

/// Exerciser: inserts and lookup through MapGet trait callers, entry and index lookup through
/// free-function callers (outside the indexmap::map codegen unit).
#[inline(never)]
pub fn exj<K: Hash + Eq + Mk, V: Mk, S: BuildHasher + Default>(n: u64) {
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    for i in 0..n {
        black_box(m.g_ins_a(K::mk(i), V::mk(i)));
        black_box(m.g_ins_b(K::mk(i + 1), V::mk(i)));
    }
    black_box(m.g_get(&K::mk(n)));
    black_box(ent_a(&mut m, K::mk(n), V::mk(n)));
    black_box(idx_a(&m, &K::mk(n + 1)));
    drop(black_box(m));
}

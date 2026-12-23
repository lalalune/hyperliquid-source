macro_rules! bulk {
    ($($n:ident),*) => { $( pub fn $n(v: &mut Vec<String>, n: usize) -> String { for i in 0..n { v.push(format!("{i}:{}:{}", i * 5, stringify!($n))); } v.sort_unstable(); v.dedup(); v.join(",") } )* pub fn bulk_all(v: &mut Vec<String>) -> usize { 0 $( + $n(v, 3).len() )* } };
}
mod l1_map {
    bulk!(m1,m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12,m13,m14,m15,m16,m17,m18,m19,m20);
use std::collections::{BTreeMap, VecDeque};
pub enum Store<K, V> { Tree(BTreeMap<K, V>), Ring(VecDeque<(K, V)>) }
pub struct L1Map<K, V> { store: Store<K, V>, extra: [u64; 3] }

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn search(ring: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        ring.binary_search_by(|(a, _)| a.cmp(k))
    }
}
impl<K: Ord + Copy, V> L1Map<K, V> {
    pub fn get(&self, k: &K) -> Option<&V> {
        match &self.store {
            Store::Tree(t) => t.get(k),
            Store::Ring(r) => r.get(Self::search(r, k).ok()?).map(|(_, v)| v),
        }
    }
    pub fn get_v(&self, k: K) -> Option<&V> {
        match &self.store {
            Store::Tree(t) => t.get(&k),
            Store::Ring(r) => Self::search(r, &k).ok().and_then(|i| r.get(i)).map(|(_, v)| v),
        }
    }
}
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { L1Map { store: Store::Ring(VecDeque::new()), extra: [0; 3] } } }
}
use l1_map::L1Map;
mod registry {
    use super::L1Map;
    use std::sync::LazyLock;
    bulk!(r1,r2,r3,r4,r5,r6,r7,r8,r9,r10,r11,r12,r13,r14,r15,r16,r17,r18,r19,r20);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Addr(pub [u8; 20]);

#[derive(Default)]
pub(crate) struct Slot(pub [(u64, u64); 2]);

pub(crate) struct Reserve(pub [u64; 4]);

static EMPTY: LazyLock<L1Map<u64, Slot>> = LazyLock::new(L1Map::default);

#[repr(C)]
pub(crate) struct Registry {
    pub(crate) head: [u64; 11],
    pub(crate) reserves: std::collections::BTreeMap<u64, Reserve>,
    pub(crate) gap: [u64; 3],
    pub(crate) by_addr: L1Map<Addr, L1Map<u64, Slot>>,
}

impl Registry {
    /// 0x3699410: the backstop account [0xbb; 20] positions (shared empty map on a miss) valued by holdings.
    pub(crate) fn backstop(&self) -> Result<Vec<crate::hold::Holding>, u8> {
        let key = Addr([0xbb; 20]);
        let m = self.by_addr.get(&key).map_or(&*EMPTY, |v| v);
        crate::hold::holdings(m, &self.reserves)
    }
}
}
pub(crate) use registry::*;
mod hold {
    use super::*;
    bulk!(h1,h2,h3,h4,h5,h6,h7,h8,h9,h10,h11,h12,h13,h14,h15,h16,h17,h18,h19,h20);
    pub(crate) struct Holding { pub token: u64, pub borrowed: u64, pub supplied: u64 }
    /// Stand-in for 0x3693570 (positions in wei by token). no_mangle gives it the exported (GOT-called)
    /// symbol form that #115 uses for this call; its body is not compared.
    #[inline(never)]
    #[no_mangle]
    pub(crate) fn holdings(m: &L1Map<u64, Slot>, r: &std::collections::BTreeMap<u64, Reserve>) -> Result<Vec<Holding>, u8> {
        let n = m.get(&0).map_or(0, |s| s.0[0].1);
        match r.get(&n) { Some(x) => Ok(vec![Holding { token: n, borrowed: x.0[0], supplied: x.0[1] }]), None => Err(9) }
    }
}
use std::hint::black_box;
pub fn exercise(n: usize) {
    if n > 7 {
        black_box((l1_map::bulk_all as fn(&mut Vec<String>) -> usize, registry::bulk_all as fn(&mut Vec<String>) -> usize));
        black_box(Registry::backstop as fn(&Registry) -> Result<Vec<hold::Holding>, u8>);
    }
}

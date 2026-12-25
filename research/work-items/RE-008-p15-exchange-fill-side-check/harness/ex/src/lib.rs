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
    pub fn get(&self, k: &K) -> Option<&V> {
        match &self.store {
            Store::Tree(t) => t.get(k),
            Store::Ring(r) => r.get(Self::search(r, k).ok()?).map(|(_, v)| v),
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

static EMPTY: LazyLock<L1Map<u64, Slot>> = LazyLock::new(L1Map::default);

#[repr(C)]
pub(crate) struct Registry {
    pub(crate) head: [u64; 17],
    pub(crate) by_addr: L1Map<Addr, L1Map<u64, Slot>>,
}

impl Registry {
    /// True when the (address, key) side slot amount is zero or absent. Misses fall back
    /// to one shared empty map, forced even on a hit (eager map_or, as in 0x369a210).
    pub(crate) fn is_unset(&self, addr: &Addr, key: u64, side: bool) -> bool {
        let m = self.by_addr.get(addr).map_or(&*EMPTY, |v| v);
        m.get(&{ key }).map_or(true, |s| { let p = if side { &s.0[0] } else { &s.0[1] }; p.1 == 0 })
    }
}
}
pub(crate) use registry::*;
use std::hint::black_box;
pub fn exercise(n: usize) {
    if n > 7 {
        black_box((l1_map::bulk_all as fn(&mut Vec<String>) -> usize, registry::bulk_all as fn(&mut Vec<String>) -> usize));
        black_box(Registry::is_unset as fn(&Registry, &Addr, u64, bool) -> bool);
    }
}

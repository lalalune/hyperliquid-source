macro_rules! bulk {
    ($($n:ident),*) => { $( pub fn $n(v: &mut Vec<String>, n: usize) -> String { for i in 0..n { v.push(format!("{i}:{}:{}", i * 5, stringify!($n))); } v.sort_unstable(); v.dedup(); v.join(",") } )* pub fn bulk_all(v: &mut Vec<String>) -> usize { 0 $( + $n(v, 3).len() )* } };
}
mod l1_map {
    bulk!(m1,m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12,m13,m14,m15,m16,m17,m18,m19,m20);
pub struct L1Map<K, V> { inner: Vec<(K, V)>, extra: [u64; 3] }

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.extra[0] += 1;
        match self.inner.binary_search_by(|(a, _)| a.cmp(&k)) {
            Ok(i) => Some(std::mem::replace(&mut self.inner[i].1, v)),
            Err(i) => { self.inner.insert(i, (k, v)); None }
        }
    }
    #[inline(never)]
    pub fn entry(&mut self, k: K) -> Entry<'_, K, V> {
        self.extra[1] += 1;
        match self.inner.binary_search_by(|(a, _)| a.cmp(&k)) {
            Ok(i) => Entry::Occ(&mut self.inner, i),
            Err(i) => Entry::Vac(&mut self.inner, i, k),
        }
    }
}
pub enum Entry<'a, K, V> { Occ(&'a mut Vec<(K, V)>, usize), Vac(&'a mut Vec<(K, V)>, usize, K) }
impl<'a, K, V: Default> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        match self {
            Entry::Occ(m, i) => &mut m[i].1,
            Entry::Vac(m, i, k) => { m.insert(i, (k, V::default())); &mut m[i].1 }
        }
    }
}
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { L1Map { inner: Vec::new(), extra: [0; 3] } } }

}
use l1_map::L1Map;
mod registry {
    use super::L1Map;
    bulk!(r1,r2,r3,r4,r5,r6,r7,r8,r9,r10,r11,r12,r13,r14,r15,r16,r17,r18,r19,r20);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Addr(pub [u8; 20]);

#[derive(Clone, Copy)]
pub(crate) enum V176 { A([u64; 21]), B([u64; 20]) }

#[derive(Default)]
pub(crate) struct Slot(pub [(u64, u64); 2]);

#[repr(C)]
pub(crate) struct Fills { pub v: V176, pub vec: Vec<(Addr, u64)> }

#[repr(C)]
pub(crate) struct Registry {
    pub(crate) head: [u64; 11],
    pub(crate) by_id: L1Map<u64, V176>,
    pub(crate) by_addr: L1Map<Addr, L1Map<u64, Slot>>,
}

impl Registry {
    pub(crate) fn add_fills(&mut self, key: u64, side: bool, x: Fills) {
        let Fills { v, vec } = x;
        self.by_id.insert(key, v);
        for (addr, n) in vec {
            let s = self.by_addr.entry(addr).or_default().entry(key).or_default();
            let p = if side { &mut s.0[0] } else { &mut s.0[1] };
            p.1 = n;
        }
    }
}
}
pub(crate) use registry::*;
use std::hint::black_box;
pub fn exercise(n: usize) {
    if n > 7 {
        black_box((l1_map::bulk_all as fn(&mut Vec<String>) -> usize, registry::bulk_all as fn(&mut Vec<String>) -> usize));
        black_box(Registry::add_fills as fn(&mut Registry, u64, bool, Fills));
    }
}

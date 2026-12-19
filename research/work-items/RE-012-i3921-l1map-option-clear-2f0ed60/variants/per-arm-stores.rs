use std::collections::{BTreeMap, VecDeque};
pub mod base {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum IterMut<'a, K, V> {
        Small(std::collections::vec_deque::IterMut<'a, (K, V)>),
        Large(std::collections::btree_map::IterMut<'a, K, V>),
    }
    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
            match self {
                IterMut::Small(i) => i.next().map(|(k, v)| (&*k, v)),
                IterMut::Large(i) => i.next(),
            }
        }
    }
    impl<'a, K, V> IntoIterator for &'a mut L1Map<K, V> {
        type Item = (&'a K, &'a mut V);
        type IntoIter = IterMut<'a, K, V>;
        fn into_iter(self) -> IterMut<'a, K, V> { self.iter_mut() }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
            match self {
                L1Map::Small(d) => IterMut::Small(d.iter_mut()),
                L1Map::Large(t) => IterMut::Large(t.iter_mut()),
            }
        }
    }
}
use base::L1Map;
#[repr(C)]
pub struct V {
    pad: [u64; 2],
    flag: bool,
    a: f64,
    mid: [u64; 10],
    b: f64,
    tail: [u64; 1],
}
const _: () = assert!(std::mem::offset_of!(V, flag) == 16);
const _: () = assert!(std::mem::size_of::<(u64, V)>() == 0x88);
#[repr(C)]
pub struct Holder {
    pad: [u64; 2],
    map: L1Map<u64, V>,
}
fn key(x: f64) -> u64 {
    let b = x.to_bits() as i64;
    if b >= 0 { (b as u64) | (1 << 63) } else { !(b as u64) }
}
#[no_mangle]
pub fn clear_flags(h: &mut Holder) {
    for (_, v) in &mut h.map {
        if v.flag && key(v.a) == key(v.b) {
            v.flag = false;
        }
    }
}
#[no_mangle]
pub fn call(h: &mut Holder) -> u64 { clear_flags(h); 1 }

// SPDX-License-Identifier: MIT
// Layout model of node 115 0x2f0ed60: one pass over an L1Map<u64, V> (V = 128 bytes) that clears an
// Option<f64> at V+0x10 when its sortable key equals the f64 at V+0x70. Field names are stand-ins.
pub mod base {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub struct IterMut<'a, K, V> { inner: Inner<'a, K, V> }
    pub enum Inner<'a, K, V> {
        Small(std::collections::vec_deque::IterMut<'a, (K, V)>),
        Large(std::collections::btree_map::IterMut<'a, K, V>),
    }
    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
            match &mut self.inner {
                Inner::Small(i) => i.next().map(|(k, v)| (&*k, v)),
                Inner::Large(i) => i.next(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
            let inner = match self {
                L1Map::Small(d) => Inner::Small(d.iter_mut()),
                L1Map::Large(t) => Inner::Large(t.iter_mut()),
            };
            IterMut { inner }
        }
    }
}
use base::L1Map;
#[repr(C)]
pub struct V {
    pad: [u64; 2],
    x: Option<f64>,
    mid: [u64; 10],
    b: f64,
    tail: [u64; 1],
}
const _: () = assert!(std::mem::offset_of!(V, x) == 16);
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
    for (_, v) in h.map.iter_mut() {
        if let Some(a) = v.x {
            if key(a) == key(v.b) {
                v.x = None;
            }
        }
    }
}
#[no_mangle]
pub fn call(h: &mut Holder) -> u64 { clear_flags(h); 1 }

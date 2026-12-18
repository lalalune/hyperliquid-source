// SPDX-License-Identifier: MIT
//! Static #115 owner filter probe. Iterator and index layout
//! adapt RE-012-info-builder-keys-115/rows.rs. Opaque fields
//! indicate distances only. Conversion is an unresolved Rust call.
mod l1map {
    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;
pub type Key = [u8; 20];
pub type Map = L1Map<Key, u64>;
#[repr(C, align(16))]
pub struct Record {
    pad: [u8; 128],
    builders: Map,
    rest: [u8; 64],
}
#[derive(PartialEq, Eq)]
pub struct Owner(Key);
impl std::hash::Hash for Owner {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
type Index = indexmap::IndexMap<Owner, Record>;
#[repr(C)]
pub struct State {
    pad: [u8; 176],
    index: Index,
}
#[repr(C)]
pub struct Date([u32; 3]);
#[repr(C)]
pub struct Output(L1Map<u64, [f64; 3]>, [f64; 3], u64, Key, #[cfg(wide)] u64);
pub struct Context([u8; 1]);
extern "Rust" {
    fn convert(date: &Date, owner: &Owner, record: &Record, env: &Context) -> Option<Output>;
}
#[no_mangle]
pub fn project(m: &L1Map<Owner, Date>, state: &State, c: &Context) -> Vec<Output> {
    m.iter()
        .filter_map(|(k, v)| {
            let r = state.index.get(k)?;
            unsafe { convert(v, k, r, c) }
        })
        .collect()
}
const _: () = {
    assert!(size_of::<Output>() == if cfg!(wide) { 96 } else { 88 });
    assert!(size_of::<Option<Output>>() == size_of::<Output>());
    assert!(size_of::<Record>() == 224 && std::mem::offset_of!(State, index) == 176);
    assert!(std::mem::offset_of!((Owner, Date), 1) == 20);
    assert!(size_of::<(Owner, Date)>() == 32);
};

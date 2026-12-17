// SPDX-License-Identifier: MIT
// Local MIT L1Map model reused from RE-010-node115-named-map-eq-283c9b0/main.rs.
// New independently authored slice entry; original type names remain unknown.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Iter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

#[inline(never)]
fn next_large<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    entries.next()
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => next_large(e),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            L1Map::Small(e) => e.len(),
            L1Map::Large(e) => e.len(),
        }
    }

    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            entries: match self {
                L1Map::Small(e) => Entries::Small(e.iter()),
                L1Map::Large(e) => Entries::Large(e.iter()),
            },
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}


#[derive(PartialEq)]
pub struct Named {
    pub name: String,
    pub map: L1Map<u64, [u64; 5]>,
}
#[unsafe(no_mangle)]
pub fn named_map_slice_eq(a: &[Named], b: &[Named]) -> bool { a == b }
fn main() { black_box(named_map_slice_eq as *const ()); }
#[cfg(test)]
mod tests {
    use super::*;
    fn record(name: &str, count: usize, large: bool) -> Named {
        let entries = (0..count as u64).map(|k| (k, [k; 5]));
        Named { name: name.into(), map: if large {
            L1Map::Large(entries.collect())
        } else { L1Map::Small(entries.collect()) } }
    }
    #[test]
    fn layout_and_boundaries() {
        assert_eq!(std::mem::size_of::<Named>(), 56);
        assert_eq!(std::mem::offset_of!(Named, name), 0);
        assert_eq!(std::mem::offset_of!(Named, map), 24);
        let mut cases = 0;
        for n in [0, 1, 2, 7] {
            for entries in [0, 1, 2, 17] {
                for name in ["", "x", "abc", "é\0z"] {
                    for (la, lb) in [(false,false),(false,true),(true,false),(true,true)] {
                        let a: Vec<_> = (0..n).map(|_| record(name,entries,la)).collect();
                        let b: Vec<_> = (0..n).map(|_| record(name,entries,lb)).collect();
                        assert!(named_map_slice_eq(&a,&b)); cases+=1;
                        let mut longer: Vec<_> = (0..n).map(|_|record(name,entries,lb)).collect();
                        longer.push(record(name,entries,lb));
                        assert!(!named_map_slice_eq(&a,&longer));cases+=1;
                        for i in 0..n {
                            let mut bad: Vec<_> = (0..n).map(|_|record(name,entries,lb)).collect();
                            bad[i].name.push('!');
                            assert!(!named_map_slice_eq(&a,&bad));cases+=1;
                            if !name.is_empty() {
                                bad[i].name = "Z".repeat(name.len());
                                assert!(!named_map_slice_eq(&a,&bad));cases+=1;
                            }
                            bad[i] = record(name,entries+1,lb);
                            assert!(!named_map_slice_eq(&a,&bad));cases+=1;
                            if entries>0 {
                                bad[i]=record(name,entries,lb);
                                match &mut bad[i].map {
                                    L1Map::Small(m)=>m[entries-1].1[4]^=1,
                                    L1Map::Large(m)=>m.get_mut(&((entries-1) as u64)).unwrap()[4]^=1,
                                }
                                assert!(!named_map_slice_eq(&a,&bad));cases+=1;
                            }
                        }
                    }
                }
            }
        }
        println!("boundary and mutation cases: {cases}");
    }
}

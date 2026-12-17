#![forbid(unsafe_code)]
//! Clean-room reconstruction of `base/src/l1_map` `IterMut::next` and `Iter::next`
//! monomorphizations for Linux x86-64 node #115.

use std::collections::{btree_map, vec_deque};

macro_rules! define_l1map_iter_mut {
    ($name:ident, $k:ty, $v:ty) => {
        pub enum $name<'a> {
            Small(vec_deque::IterMut<'a, ($k, $v)>),
            Large(btree_map::IterMut<'a, $k, $v>),
        }

        impl<'a> Iterator for $name<'a> {
            type Item = (&'a $k, &'a mut $v);

            #[inline(never)]
            fn next(&mut self) -> Option<Self::Item> {
                match self {
                    Self::Small(d) => d.next().map(|(k, v)| (&*k, v)),
                    Self::Large(t) => t.next(),
                }
            }
        }
    };
}

macro_rules! define_l1map_iter_outlined {
    ($name:ident, $k:ty, $v:ty) => {
        pub enum $name<'a> {
            Small(vec_deque::Iter<'a, ($k, $v)>),
            Large(btree_map::Iter<'a, $k, $v>),
        }

        impl<'a> $name<'a> {
            #[inline(never)]
            fn next_large(t: &mut btree_map::Iter<'a, $k, $v>) -> Option<(&'a $k, &'a $v)> {
                t.next()
            }
        }

        impl<'a> Iterator for $name<'a> {
            type Item = (&'a $k, &'a $v);

            #[inline(never)]
            fn next(&mut self) -> Option<Self::Item> {
                match self {
                    Self::Small(d) => d.next().map(|(k, v)| (k, v)),
                    Self::Large(t) => Self::next_large(t),
                }
            }
        }
    };
}

// 20 concrete (K, V) layouts covering all 30 uncovered L1Map::IterMut::next FDEs in node #115.
define_l1map_iter_mut!(IterMutK0V40, (), [u64; 5]);
define_l1map_iter_mut!(IterMutK8V8, u64, u64);
define_l1map_iter_mut!(IterMutK8V24, u64, [u64; 3]);
define_l1map_iter_mut!(IterMutK8V32, u64, [u64; 4]);
define_l1map_iter_mut!(IterMutK8V64, u64, [u64; 8]);
define_l1map_iter_mut!(IterMutK8V72, u64, [u64; 9]);
define_l1map_iter_mut!(IterMutK8V128, u64, [u64; 16]);
define_l1map_iter_mut!(IterMutK8V160, u64, [u64; 20]);
define_l1map_iter_mut!(IterMutK8V168, u64, [u64; 21]);
define_l1map_iter_mut!(IterMutK8V176, u64, [u64; 22]);
define_l1map_iter_mut!(IterMutK12V24, [u32; 3], [u64; 3]);
define_l1map_iter_mut!(IterMutK16V56, [u64; 2], [u64; 7]);
define_l1map_iter_mut!(IterMutK20V8, [u8; 20], u64);
define_l1map_iter_mut!(IterMutK20V16, [u8; 20], [u64; 2]);
define_l1map_iter_mut!(IterMutK20V24, [u8; 20], [u64; 3]);
define_l1map_iter_mut!(IterMutK20V48, [u8; 20], [u64; 6]);
define_l1map_iter_mut!(IterMutK20V80, [u8; 20], [u64; 10]);
define_l1map_iter_mut!(IterMutK20V88, [u8; 20], [u64; 11]);
define_l1map_iter_mut!(IterMutK64V72, [u64; 8], [u64; 9]);
define_l1map_iter_mut!(IterMutK176V128, [u64; 22], [u64; 16]);

// 2 concrete (K, V) layouts covering the 2 uncovered L1Map::Iter::next FDEs (0x4504fe0, 0x4505030).
define_l1map_iter_outlined!(IterK20V8, [u8; 20], u64);
define_l1map_iter_outlined!(IterK1V24, u8, [u64; 3]);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::size_of;

    #[test]
    fn iterator_layouts_match_node115_strides() {
        assert_eq!(size_of::<IterMutK8V64<'_>>(), 72);
        assert_eq!(size_of::<(u64, [u64; 8])>(), 0x48);
        assert_eq!(size_of::<([u64; 22], [u64; 16])>(), 0x130);
        assert_eq!(size_of::<(u64, [u64; 21])>(), 0xb0);
        assert_eq!(size_of::<IterK20V8<'_>>(), 72);
        assert_eq!(size_of::<([u8; 20], u64)>(), 0x20);
        assert_eq!(size_of::<(u8, [u64; 3])>(), 0x20);
    }

    #[test]
    fn small_deque_wraparound_mutates_all_entries_once() {
        let mut dq: VecDeque<(u64, [u64; 4])> = VecDeque::with_capacity(8);
        for k in 0..8u64 {
            dq.push_back((k, [k, k + 1, k + 2, k + 3]));
        }
        for k in 8..11u64 {
            dq.pop_front();
            dq.push_back((k, [k, k + 1, k + 2, k + 3]));
        }
        assert!(!dq.as_slices().1.is_empty(), "expected wrapped ring slices");

        let mut seen = Vec::new();
        let mut it = IterMutK8V32::Small(dq.iter_mut());
        while let Some((&k, v)) = it.next() {
            seen.push(k);
            v[0] += 100;
        }
        assert!(it.next().is_none());
        assert_eq!(seen, (3..11).collect::<Vec<_>>());
        for (k, v) in dq {
            assert_eq!(v[0], k + 100);
        }
    }

    #[test]
    fn large_btree_traverses_multi_level_nodes_in_order() {
        let mut map: BTreeMap<[u8; 20], u64> = BTreeMap::new();
        for i in (0..256u64).rev() {
            let mut key = [0u8; 20];
            key[12..20].copy_from_slice(&i.to_be_bytes());
            map.insert(key, i * 3);
        }

        let mut it_mut = IterMutK20V8::Large(map.iter_mut());
        let mut count = 0u64;
        while let Some((k, v)) = it_mut.next() {
            let got = u64::from_be_bytes(k[12..20].try_into().unwrap());
            assert_eq!(got, count);
            assert_eq!(*v, count * 3);
            *v += 1;
            count += 1;
        }
        assert_eq!(count, 256);
        assert!(it_mut.next().is_none());

        let mut it_ro = IterK20V8::Large(map.iter());
        for i in 0..256u64 {
            let (k, v) = it_ro.next().unwrap();
            assert_eq!(u64::from_be_bytes(k[12..20].try_into().unwrap()), i);
            assert_eq!(*v, i * 3 + 1);
        }
        assert!(it_ro.next().is_none());
    }
}

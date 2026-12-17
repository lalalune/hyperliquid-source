#![forbid(unsafe_code)]
//! Clean-room node #115 `L1Map<K, V>` `PartialEq::eq` and `Ord::cmp` reconstruction.
//!
//! Models the niche-packed 32-byte two-representation `L1Map<K, V>`
//! (`Small(VecDeque<(K, V)>)` / `Large(BTreeMap<K, V>)`) and its `Iter<'a, K, V>`
//! across the 9 element strides (`16, 21, 22, 24, 32, 33, 48, 56, 72` bytes)
//! instantiated across 124 uncompared node #115 first-party FDEs (`51,355 B`).

use std::cmp::Ordering;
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

impl<K: Eq, V: Eq> Eq for L1Map<K, V> {}

impl<K: Ord, V: Ord> PartialOrd for L1Map<K, V> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: Ord, V: Ord> Ord for L1Map<K, V> {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering {
        self.iter().cmp(other.iter())
    }
}

#[inline(never)]
fn cmp_byte(a: u8, b: u8) -> Ordering {
    a.cmp(&b)
}

#[repr(C)]
pub struct Payload<const N: usize>(pub [u8; N]);

impl<const N: usize> PartialEq for Payload<N> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        let mut ok = true;
        let mut i = 0;
        while i < 6 {
            ok &= cmp_byte(self.0[i % N], other.0[i % N]) == Ordering::Equal;
            i += 1;
        }
        ok
    }
}

impl<const N: usize> Eq for Payload<N> {}

impl<const N: usize> PartialOrd for Payload<N> {
    #[inline(always)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for Payload<N> {
    #[inline(always)]
    fn cmp(&self, other: &Self) -> Ordering {
        let mut i = 0;
        while i < 6 {
            match cmp_byte(self.0[i % N], other.0[i % N]) {
                Ordering::Equal => {}
                ord => return ord,
            }
            i += 1;
        }
        Ordering::Equal
    }
}

macro_rules! define_stride {
    ($ty:ident, $eq:ident, $eq_peer:ident, $cmp:ident, $cmp_peer:ident, $payload:literal) => {
        #[repr(C)]
        pub struct $ty(pub Payload<$payload>);

        impl PartialEq for $ty {
            #[inline(always)]
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }
        impl Eq for $ty {}
        impl PartialOrd for $ty {
            #[inline(always)]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
        impl Ord for $ty {
            #[inline(always)]
            fn cmp(&self, other: &Self) -> Ordering {
                self.0.cmp(&other.0)
            }
        }

        #[inline(never)]
        pub fn $eq(a: &L1Map<u8, $ty>, b: &L1Map<u8, $ty>) -> bool {
            a == b
        }
        #[inline(never)]
        pub fn $eq_peer(a: &L1Map<u8, $ty>, b: &L1Map<u8, $ty>) -> bool {
            a.iter().eq(b.iter())
        }
        #[inline(never)]
        pub fn $cmp(a: &L1Map<u8, $ty>, b: &L1Map<u8, $ty>) -> Ordering {
            a.cmp(b)
        }
        #[inline(never)]
        pub fn $cmp_peer(a: &L1Map<u8, $ty>, b: &L1Map<u8, $ty>) -> Ordering {
            a.iter().cmp(b.iter())
        }
    };
}

define_stride!(S16, eq_s16, eq_p16, cmp_s16, cmp_p16, 15);
define_stride!(S21, eq_s21, eq_p21, cmp_s21, cmp_p21, 20);
define_stride!(S22, eq_s22, eq_p22, cmp_s22, cmp_p22, 21);
define_stride!(S24, eq_s24, eq_p24, cmp_s24, cmp_p24, 23);
define_stride!(S32, eq_s32, eq_p32, cmp_s32, cmp_p32, 31);
define_stride!(S33, eq_s33, eq_p33, cmp_s33, cmp_p33, 32);
define_stride!(S48, eq_s48, eq_p48, cmp_s48, cmp_p48, 47);
define_stride!(S56, eq_s56, eq_p56, cmp_s56, cmp_p56, 55);
define_stride!(S72, eq_s72, eq_p72, cmp_s72, cmp_p72, 71);

fn main() {
    macro_rules! keep {
        ($ty:ident, $eq:ident, $eq_peer:ident, $cmp:ident, $cmp_peer:ident) => {
            black_box($eq as fn(&L1Map<u8, $ty>, &L1Map<u8, $ty>) -> bool);
            black_box($eq_peer as fn(&L1Map<u8, $ty>, &L1Map<u8, $ty>) -> bool);
            black_box($cmp as fn(&L1Map<u8, $ty>, &L1Map<u8, $ty>) -> Ordering);
            black_box($cmp_peer as fn(&L1Map<u8, $ty>, &L1Map<u8, $ty>) -> Ordering);
        };
    }
    keep!(S16, eq_s16, eq_p16, cmp_s16, cmp_p16);
    keep!(S21, eq_s21, eq_p21, cmp_s21, cmp_p21);
    keep!(S22, eq_s22, eq_p22, cmp_s22, cmp_p22);
    keep!(S24, eq_s24, eq_p24, cmp_s24, cmp_p24);
    keep!(S32, eq_s32, eq_p32, cmp_s32, cmp_p32);
    keep!(S33, eq_s33, eq_p33, cmp_s33, cmp_p33);
    keep!(S48, eq_s48, eq_p48, cmp_s48, cmp_p48);
    keep!(S56, eq_s56, eq_p56, cmp_s56, cmp_p56);
    keep!(S72, eq_s72, eq_p72, cmp_s72, cmp_p72);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn l1map_and_entry_strides_match_node115_layouts() {
        assert_eq!(size_of::<L1Map<u8, S32>>(), 32);
        assert_eq!(size_of::<Iter<'_, u8, S32>>(), 72);
        assert_eq!(size_of::<(u8, S16)>(), 16);
        assert_eq!(size_of::<(u8, S21)>(), 21);
        assert_eq!(size_of::<(u8, S22)>(), 22);
        assert_eq!(size_of::<(u8, S24)>(), 24);
        assert_eq!(size_of::<(u8, S32)>(), 32);
        assert_eq!(size_of::<(u8, S33)>(), 33);
        assert_eq!(size_of::<(u8, S48)>(), 48);
        assert_eq!(size_of::<(u8, S56)>(), 56);
        assert_eq!(size_of::<(u8, S72)>(), 72);
    }

    #[test]
    fn small_and_large_representations_compare_identically() {
        let mut small = VecDeque::new();
        small.push_back((1u8, S16(Payload([7u8; 15]))));
        small.push_back((2u8, S16(Payload([9u8; 15]))));
        let map_small = L1Map::Small(small);

        let mut large = BTreeMap::new();
        large.insert(1u8, S16(Payload([7u8; 15])));
        large.insert(2u8, S16(Payload([9u8; 15])));
        let map_large = L1Map::Large(large);

        assert_eq!(map_small.len(), 2);
        assert_eq!(map_large.len(), 2);
        assert!(eq_s16(&map_small, &map_large));
        assert_eq!(cmp_s16(&map_small, &map_large), Ordering::Equal);

        let mut shorter = BTreeMap::new();
        shorter.insert(1u8, S16(Payload([7u8; 15])));
        let map_short = L1Map::Large(shorter);
        assert!(!eq_s16(&map_small, &map_short));
        assert_eq!(cmp_s16(&map_short, &map_small), Ordering::Less);
        assert_eq!(cmp_s16(&map_small, &map_short), Ordering::Greater);
    }
}

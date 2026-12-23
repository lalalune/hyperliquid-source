#![forbid(unsafe_code)]
//! Execution-state maximum over 64-byte rows (u64, L1Map with 32-byte entries, BTreeSet<[u8; 20]>).
//! Adapts the MIT RE-008-node115-consensus-high-execution-set-max harness (32-byte rows, kept as company)
//! and the MIT RE-001-i3914-l1-map-eq-and-cmp-wave2 std-only L1Map model.
//! 32-byte rows (company). The auxiliary set and map
//! instantiations adapt the MIT RE-002 sysroot residual harness rsc_b_h5
//! to reproduce the iterator comparison across two codegen units.
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
#[inline(never)]
pub fn eq_map<K: Ord + 'static, V: Ord + 'static>() {
    black_box(
        <btree_map::Iter<'static, K, V> as Iterator>::eq::<btree_map::Iter<'static, K, V>>
            as fn(btree_map::Iter<'static, K, V>, btree_map::Iter<'static, K, V>) -> bool,
    );
    black_box(<BTreeMap<K, V> as PartialEq>::eq as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> bool);
    black_box(
        <BTreeMap<K, V> as Ord>::cmp as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> core::cmp::Ordering,
    );
    black_box(
        <BTreeMap<K, V> as PartialOrd>::partial_cmp
            as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> Option<core::cmp::Ordering>,
    );
}
#[inline(never)]
pub fn eq_set<K: Ord + 'static>() {
    black_box(
        <btree_set::Iter<'static, K> as Iterator>::eq::<btree_set::Iter<'static, K>>
            as fn(btree_set::Iter<'static, K>, btree_set::Iter<'static, K>) -> bool,
    );
    black_box(<BTreeSet<K> as PartialEq>::eq as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(<BTreeSet<K> as Ord>::cmp as fn(&BTreeSet<K>, &BTreeSet<K>) -> core::cmp::Ordering);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(
        <btree_set::Union<'static, K> as Iterator>::next
            as fn(&mut btree_set::Union<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::Intersection<'static, K> as Iterator>::next
            as fn(&mut btree_set::Intersection<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::Difference<'static, K> as Iterator>::next
            as fn(&mut btree_set::Difference<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::SymmetricDifference<'static, K> as Iterator>::next
            as fn(&mut btree_set::SymmetricDifference<'static, K>) -> Option<&'static K>,
    );
}
#[inline(never)]
pub fn instantiate_collections() {
    eq_map::<u64, [u8; 20]>();
    eq_map::<[u8; 20], u64>();
    eq_set::<[u8; 20]>();
}
use std::cmp::Ordering;
pub type Set = BTreeSet<[u8; 20]>;
pub type Row = (u64, Set);
#[inline(never)]
pub fn compare_rows(_: &mut (), a: &&Row, b: &&Row) -> Ordering {
    a.cmp(b)
}
pub fn best(rows: &[Row]) -> Option<&Row> {
    rows.iter().max_by(|a, b| compare_rows(&mut (), a, b))
}

use l1map::{L1Map, Payload};
mod l1map {
//! Std-only L1Map model copied from RE-001-i3914-l1-map-eq-and-cmp-wave2 (MIT).
use std::cmp::Ordering;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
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


}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct S32(pub Payload<31>);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Row64(pub u64, pub L1Map<u8, S32>, pub Set);
pub fn rows64() -> [Row64; 2] {
    [Row64(0, L1Map::Small(Default::default()), Set::new()), Row64(1, L1Map::Large(Default::default()), Set::new())]
}
#[inline(never)]
pub fn compare_rows64(_: &mut (), a: &&Row64, b: &&Row64) -> Ordering {
    a.cmp(b)
}
pub fn best64(rows: &[Row64]) -> Option<&Row64> {
    rows.iter().max_by(|a, b| compare_rows64(&mut (), a, b))
}
#[inline(never)]
pub fn exercise64() {
    let r64: [Row64; 2] = black_box(rows64());
    black_box(best64(&r64));
    black_box(black_box(compare_rows64 as fn(&mut (), &&Row64, &&Row64) -> Ordering)(&mut (), &&r64[0], &&r64[1]));
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    instantiate_collections();
    let rows = black_box([(0, Set::new()), (1, Set::new())]);
    black_box(best(&rows));
    exercise64();
    black_box(black_box(compare_rows)(&mut (), &&rows[0], &&rows[1]));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(last: u8) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[19] = last;
        bytes
    }

    #[test]
    fn row_layout_matches_node115() {
        assert_eq!(std::mem::size_of::<Row64>(), 64);
        let row = Row64(7, L1Map::Small(Default::default()), Set::new());
        let base = &row as *const Row64 as usize;
        assert_eq!(&row.0 as *const u64 as usize - base, 0);
        assert_eq!(&row.1 as *const L1Map<u8, S32> as usize - base, 8);
        assert_eq!(&row.2 as *const Set as usize - base, 0x28);
    }

    #[test]
    fn word_then_map_then_set() {
        let small = |v: u8| L1Map::Small(std::collections::VecDeque::from([(v, S32(Payload([0; 31])))]));
        let a = Row64(1, small(9), Set::from([key(255)]));
        let b = Row64(2, small(0), Set::new());
        assert_eq!(compare_rows64(&mut (), &&a, &&b), Ordering::Less);
        let c = Row64(1, small(8), Set::from([key(255)]));
        assert_eq!(compare_rows64(&mut (), &&a, &&c), Ordering::Greater);
        let d = Row64(1, small(9), Set::from([key(1)]));
        assert_eq!(compare_rows64(&mut (), &&a, &&d), Ordering::Greater);
        let rows = [d, a, c];
        assert_eq!(best64(&rows).map(|r| r.2.iter().next().unwrap()[19]), Some(255));
        assert!(best64(&[]).is_none());
    }
}

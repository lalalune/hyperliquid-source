//! Clean-room node #115 `base/src/l1_map/entry.rs` reconstruction, wave 2 (Issue #3906).
//!
//! Two previously unregistered first-party FDEs, each matched outside relocation fields by a
//! single `rustc +1.95.0` object build (`codegen-units = 1`, `lto = off`, overflow checks on):
//! - `0x2423f70` (319 B): `Entry::or_default<K20, u64>`. The key is 20 bytes, 2-aligned and opens
//!   with a `repr(u16)` enum, so `VacantEntry` keeps a `u16` tag and `Entry::Occupied` takes its
//!   niche value 2.
//! - `0x3f189f0` (419 B): `Entry::or_insert_with<K16E2, V56, F>`. The closure calls an out-of-line
//!   56-byte constructor with the constant 3 and one captured reference. `mk` stands in for the
//!   node #115 callee at `0x36738e0`, BucketWindow::new (RE-001-node115-bucket-window-identity).
//!
//! The `*_oi` and `*_vi` callers keep the B-tree and `VecDeque` insertions out of line, as in the
//! target. Key and value carriers are inferred from target loads and stores; names are not claimed.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#![forbid(unsafe_code)]

use std::collections::{btree_map, VecDeque};

#[inline(never)]
pub fn sink<T>(t: T) {
    std::hint::black_box(t);
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(always)]
    fn into_mut_i(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }

    #[inline(always)]
    pub fn insert_i(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut_i()
    }
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(entry) => entry.into_mut_i(),
            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut_i(),
        }
    }

    #[inline(never)]
    pub fn or_default_vi(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(entry) => entry.into_mut_i(),
            Self::Vacant(entry) => entry.insert_i(V::default()),
        }
    }

    #[inline(never)]
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut_i(),
            Self::Vacant(entry) => entry.insert_entry(default).into_mut_i(),
        }
    }
}

#[repr(u16)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub enum E16 { A = 0, B = 1 }
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct K20(pub E16, pub [u16; 9]);
pub fn inst_od(e: Entry<'_, K20, u64>) { sink(e.or_default()); }
pub fn inst_oi(e: Entry<'_, K20, u64>, d: u64) { sink(e.or_insert(d)); }
pub fn inst_vi(e: VacantEntry<'_, K20, u64>, d: u64) { sink(e.insert_i(d)); }

impl<'a, K: Ord, V> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_insert_with<F: FnOnce() -> V>(self, f: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut_i(),
            Self::Vacant(entry) => entry.insert_entry(f()).into_mut_i(),
        }
    }
}
pub struct V56(pub [u64; 7]);
#[inline(never)]
pub fn mk(n: usize, p: &u64) -> V56 { V56([n as u64, *p, 0, 0, 0, 0, 0]) }
pub fn inst_w(e: Entry<'_, K16E2, V56>, p: &u64) { sink(e.or_insert_with(|| mk(3, p))); }
pub fn inst_w_oi(e: Entry<'_, K16E2, V56>, d: V56) { sink(e.or_insert(d)); }
pub fn inst_w_vi(e: VacantEntry<'_, K16E2, V56>, d: V56) { sink(e.insert_i(d)); }
#[repr(u8)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub enum E2U8 { A = 0, B = 1 }
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct K16E2(pub E2U8, pub [u8; 15]);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn k(b: u16) -> K20 {
        K20(E16::B, [b; 9])
    }

    fn large<K: Ord, V>(m: &mut BTreeMap<K, V>, key: K) -> Entry<K, V> {
        match m.entry(key) {
            btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
            btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
        }
    }

    #[test]
    fn small_or_default_inserts_zero_then_reuses_slot() {
        let mut d: VecDeque<(K20, u64)> = VecDeque::new();
        *Entry::Vacant(VacantEntry::Small { map: &mut d, idx: 0, key: k(1) }).or_default() += 5;
        assert_eq!(d[0], (k(1), 5));
        *Entry::Occupied(OccupiedEntry::Small { map: &mut d, idx: 0 }).or_default() += 1;
        assert_eq!(d[0].1, 6);
    }

    #[test]
    fn or_insert_with_runs_closure_only_when_vacant() {
        let mut m: BTreeMap<K16E2, V56> = BTreeMap::new();
        let key = K16E2(E2U8::A, [7; 15]);
        let seven = 7u64;
        assert_eq!(large(&mut m, key).or_insert_with(|| mk(3, &seven)).0[..2], [3, 7]);
        assert_eq!(large(&mut m, key).or_insert_with(|| unreachable!()).0[1], 7);
    }

    #[test]
    fn layouts_match_target_offsets() {
        assert_eq!(std::mem::size_of::<K20>(), 20);
        assert_eq!(std::mem::align_of::<K20>(), 2);
        assert_eq!(std::mem::size_of::<Entry<K20, u64>>(), 64);
        assert_eq!(std::mem::size_of::<(K16E2, V56)>(), 72);
    }
}

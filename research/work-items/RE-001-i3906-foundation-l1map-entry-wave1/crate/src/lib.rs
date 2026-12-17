//! Clean-room `#![forbid(unsafe_code)]` node #115 `base/src/l1_map/entry.rs` reconstruction
//! (1-crate `codegen-units = 1` monomorphizations, zero external dependencies).
//!
//! Covers 6 uncovered first-party `base/src/l1_map/entry.rs` FDEs (`2,735 B`):
//! - `0x3f18320` & `0x3f18f90` (`2 x 404 B`): `Entry::or_default<K16ReprU8, Vec<u64>>`
//! - `0x3f15c10` (`416 B`): `Entry::or_default<K16E2, V32Exact>`
//! - `0x3f18ca0` (`424 B`): `Entry::or_default<u64, V88>`
//! - `0x3f164a0` (`560 B`): `Entry::or_default<K64E6, V72>`
//! - `0x2424a20` (`527 B`): `Entry::or_insert<[u64; 4], V72UnwindDrop>`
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

// --- Layout-equivalent K/V carriers grounded in node #115 disassembly ---

#[repr(u8)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub enum E2U8 {
    A = 0,
    B = 1,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct K16ReprU8(pub u64, pub E2U8);

#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct K16E2(pub E2U8, pub [u8; 15]);

pub struct V32Exact {
    pub a: f64,
    pub b: Option<[u32; 2]>,
    pub c: Option<[u32; 2]>,
}
impl Default for V32Exact {
    fn default() -> Self {
        Self {
            a: 10.0,
            b: None,
            c: None,
        }
    }
}

#[repr(C)]
pub struct V88 {
    pub d1: VecDeque<u64>,
    pub d2: VecDeque<u64>,
    pub o: Option<u64>,
    pub x: u64,
}
impl Default for V88 {
    fn default() -> Self {
        Self {
            d1: VecDeque::new(),
            d2: VecDeque::new(),
            o: None,
            x: 0,
        }
    }
}

#[repr(u8)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub enum E6 {
    A,
    B,
    C,
    D,
    E,
    F,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct K64E6(pub [u64; 7], pub E6);

#[derive(Clone, Copy)]
pub enum E2_40 {
    Big([u64; 4]),
    Empty,
}
impl Default for E2_40 {
    fn default() -> Self {
        Self::Empty
    }
}

#[derive(Default)]
pub struct V72 {
    pub e: E2_40,
    pub d: VecDeque<u64>,
}

pub struct V72UnwindDrop(pub [u64; 9]);
impl Drop for V72UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
        if std::hint::black_box(false) {
            panic!();
        }
    }
}

// --- Monomorphization roots (multiple callsites keep VecDeque::insert / BTreeMap::insert_entry out-of-line) ---

pub fn inst_k16_od_vi(e: Entry<'_, K16ReprU8, Vec<u64>>) {
    sink(e.or_default_vi());
}
pub fn inst_k16_oi(e: Entry<'_, K16ReprU8, Vec<u64>>, d: Vec<u64>) {
    sink(e.or_insert(d));
}
pub fn inst_k16_vi(e: VacantEntry<'_, K16ReprU8, Vec<u64>>, d: Vec<u64>) {
    sink(e.insert_i(d));
}

pub fn inst_v32_od(e: Entry<'_, K16E2, V32Exact>) {
    sink(e.or_default());
}
pub fn inst_v32_oi(e: Entry<'_, K16E2, V32Exact>, d: V32Exact) {
    sink(e.or_insert(d));
}
pub fn inst_v32_vi(e: VacantEntry<'_, K16E2, V32Exact>, d: V32Exact) {
    sink(e.insert_i(d));
}

pub fn inst_v88_od(e: Entry<'_, u64, V88>) {
    sink(e.or_default());
}
pub fn inst_v88_oi(e: Entry<'_, u64, V88>, d: V88) {
    sink(e.or_insert(d));
}
pub fn inst_v88_vi(e: VacantEntry<'_, u64, V88>, d: V88) {
    sink(e.insert_i(d));
}

pub fn inst_v72_od(e: Entry<'_, K64E6, V72>) {
    sink(e.or_default());
}
pub fn inst_v72_oi(e: Entry<'_, K64E6, V72>, d: V72) {
    sink(e.or_insert(d));
}
pub fn inst_v72_vi(e: VacantEntry<'_, K64E6, V72>, d: V72) {
    sink(e.insert_i(d));
}

pub fn inst_oi_v72drop(e: Entry<'_, [u64; 4], V72UnwindDrop>, d: V72UnwindDrop) {
    sink(e.or_insert(d));
}
pub fn inst_vi_v72drop(e: VacantEntry<'_, [u64; 4], V72UnwindDrop>, d: V72UnwindDrop) {
    sink(e.insert_i(d));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn small_and_large_or_default_semantics() {
        // Small VecDeque vacant -> insert default -> returns &mut V
        let mut vd: VecDeque<(u64, V88)> = VecDeque::new();
        let entry = Entry::Vacant(VacantEntry::Small {
            map: &mut vd,
            idx: 0,
            key: 42,
        });
        let val = entry.or_default();
        assert_eq!(val.x, 0);
        assert_eq!(val.o, None);
        val.x = 7;
        assert_eq!(vd.len(), 1);
        assert_eq!(vd[0].1.x, 7);

        // Small VecDeque occupied -> returns existing &mut V
        let occ = Entry::Occupied(OccupiedEntry::Small {
            map: &mut vd,
            idx: 0,
        });
        assert_eq!(occ.or_default().x, 7);

        // Large BTreeMap vacant & occupied
        let mut bt: BTreeMap<K16E2, V32Exact> = BTreeMap::new();
        let k = K16E2(E2U8::A, [1u8; 15]);
        let e = match bt.entry(k) {
            btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
            btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
        };
        let v = e.or_default();
        assert_eq!(v.a, 10.0);
        assert_eq!(v.b, None);
        assert_eq!(v.c, None);
        v.b = Some([3, 4]);
        assert_eq!(bt.get(&k).unwrap().b, Some([3, 4]));
    }

    #[test]
    fn or_insert_drops_unused_default_on_occupied() {
        let mut vd: VecDeque<([u64; 4], V72UnwindDrop)> = VecDeque::new();
        let k = [1, 2, 3, 4];
        let e1 = Entry::Vacant(VacantEntry::Small {
            map: &mut vd,
            idx: 0,
            key: k,
        });
        let r1 = e1.or_insert(V72UnwindDrop([11; 9]));
        assert_eq!(r1.0[0], 11);

        let e2 = Entry::Occupied(OccupiedEntry::Small {
            map: &mut vd,
            idx: 0,
        });
        let r2 = e2.or_insert(V72UnwindDrop([99; 9]));
        assert_eq!(r2.0[0], 11);
    }

    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn occupied_oob_panics_with_target_message() {
        let mut vd: VecDeque<(u64, V88)> = VecDeque::new();
        let occ = Entry::Occupied(OccupiedEntry::Small {
            map: &mut vd,
            idx: 5,
        });
        let _ = occ.or_default();
    }
}

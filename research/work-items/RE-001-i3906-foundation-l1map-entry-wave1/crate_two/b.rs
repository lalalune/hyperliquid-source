//! Thin-LTO binary caller crate reproducing the 7 cross-CGU ZST-key
//! `base/src/l1_map/entry.rs` `Entry::or_default` FDEs (`2,252 B`):
//! - `0x2422a40` & `0x4da5820` (`2 x 294 B`): `Entry::or_default<(), V272>`
//! - `0x3f14dc0` (`346 B`): `Entry::or_default<(), VD2_8>`
//! - `0x3f16f70` (`346 B`): `Entry::or_default<(), VD2_4>`
//! - `0x3f17750` & `0x3f17f20` (`2 x 346 B`): `Entry::or_default<(), VD2_1>`
//! - `0x3f184c0` (`280 B`): `Entry::or_default<(), V40FlagFirst>`
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#![forbid(unsafe_code)]

use std::collections::{btree_map, VecDeque};
use l1map_entry_two_a::*;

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

macro_rules! mk_od {
    ($fn_name:ident, $modn:ident, $k:ty, $v:ty) => {
        #[inline(never)]
        pub fn $fn_name<'a>(e: Entry<'a, $k, $v>) -> &'a mut $v {
            match e {
                Entry::Occupied(entry) => entry.into_mut_i(),
                Entry::Vacant(entry) => {
                    let v = <$v>::default();
                    let occ = match entry {
                        VacantEntry::Small { map, idx, key } => {
                            $modn::vd(map, idx, (key, v));
                            OccupiedEntry::Small { map, idx }
                        }
                        VacantEntry::Large(be) => OccupiedEntry::Large($modn::bt(be, v)),
                    };
                    occ.into_mut_i()
                }
            }
        }
    };
}

mk_od!(od_vd2_8, h_vd2_8, (), VD2_8);
mk_od!(od_vd2_4, h_vd2_4, (), VD2_4);
mk_od!(od_vd2_1, h_vd2_1, (), VD2_1);
mk_od!(od_v40, h_v40, (), V40FlagFirst);
mk_od!(od_v272, h_v272, (), V272);

fn main() {
    std::hint::black_box((
        od_vd2_8 as fn(_) -> _,
        od_vd2_4 as fn(_) -> _,
        od_vd2_1 as fn(_) -> _,
        od_v40 as fn(_) -> _,
        od_v272 as fn(_) -> _,
    ));
}

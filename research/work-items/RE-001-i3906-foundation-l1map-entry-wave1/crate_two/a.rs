//! Helper crate for cross-CGU thin-LTO node #115 `base/src/l1_map/entry.rs` ZST-key
//! `Entry::or_default` monomorphizations (`#![forbid(unsafe_code)]`, zero external dependencies).
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#![forbid(unsafe_code)]

use std::collections::{btree_map, VecDeque};

#[derive(Default)]
pub struct VD2_8(pub VecDeque<u64>, pub VecDeque<u64>);

#[derive(Default)]
pub struct VD2_4(pub VecDeque<u32>, pub VecDeque<u32>);

#[derive(Default)]
pub struct VD2_1(pub VecDeque<u8>, pub VecDeque<u8>);

pub struct V40FlagFirst {
    pub flag: bool,
    pub d: VecDeque<u64>,
}
impl Default for V40FlagFirst {
    fn default() -> Self {
        Self {
            flag: true,
            d: VecDeque::new(),
        }
    }
}

macro_rules! def_enum_135 {
    ($name:ident, $pay:ty, $($v:ident),+) => {
        #[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy)]
        pub enum $name {
            First($pay),
            $($v,)+
        }
    };
}

def_enum_135!(
    E135_240,
    [u64; 29],
    V001, V002, V003, V004, V005, V006, V007, V008, V009, V010,
    V011, V012, V013, V014, V015, V016, V017, V018, V019, V020,
    V021, V022, V023, V024, V025, V026, V027, V028, V029, V030,
    V031, V032, V033, V034, V035, V036, V037, V038, V039, V040,
    V041, V042, V043, V044, V045, V046, V047, V048, V049, V050,
    V051, V052, V053, V054, V055, V056, V057, V058, V059, V060,
    V061, V062, V063, V064, V065, V066, V067, V068, V069, V070,
    V071, V072, V073, V074, V075, V076, V077, V078, V079, V080,
    V081, V082, V083, V084, V085, V086, V087, V088, V089, V090,
    V091, V092, V093, V094, V095, V096, V097, V098, V099, V100,
    V101, V102, V103, V104, V105, V106, V107, V108, V109, V110,
    V111, V112, V113, V114, V115, V116, V117, V118, V119, V120,
    V121, V122, V123, V124, V125, V126, V127, V128, V129, V130,
    V131, V132, V133, V134
);
impl Default for E135_240 {
    fn default() -> Self {
        Self::V134
    }
}

#[derive(Default)]
pub struct V272 {
    pub e: E135_240,
    pub d: VecDeque<u64>,
}

macro_rules! mk_helpers {
    ($modn:ident, $k:ty, $v:ty) => {
        pub mod $modn {
            use super::*;
            #[inline(never)]
            pub fn vd(v: &mut VecDeque<($k, $v)>, idx: usize, val: ($k, $v)) {
                v.insert(idx, val);
            }
            #[inline(never)]
            pub fn bt<'a>(
                e: btree_map::VacantEntry<'a, $k, $v>,
                val: $v,
            ) -> btree_map::OccupiedEntry<'a, $k, $v> {
                e.insert_entry(val)
            }
        }
    };
}

mk_helpers!(h_vd2_8, (), VD2_8);
mk_helpers!(h_vd2_4, (), VD2_4);
mk_helpers!(h_vd2_1, (), VD2_1);
mk_helpers!(h_v40, (), V40FlagFirst);
mk_helpers!(h_v272, (), V272);

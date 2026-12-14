//! Force the integrated methods into addressable FUNC sections for the 24 retained layouts.
//! These function pointers are build roots only.
#![allow(dead_code)]

#[path = "../RE-001-node115-foundation-l1-map-byte-matches/lib.rs"]
mod layouts;
use layouts::*;
use node115_base::l1_map::{Entry, OccupiedEntry};
use std::collections::btree_map;

macro_rules! inst {
    ($module:ident, $key:ty, $value:ty) => {
        pub mod $module {
            use super::*;

            type Occupied = OccupiedEntry<'static, $key, $value>;
            type Either = Entry<'static, $key, $value>;
            type Tree = btree_map::OccupiedEntry<'static, $key, $value>;

            pub static GET: fn(&Occupied) -> &$value = Occupied::get;
            pub static GET_MUT: fn(&mut Occupied) -> &mut $value = Occupied::get_mut;
            pub static REMOVE: fn(Occupied) -> ($key, $value) = Occupied::remove_entry;
            pub static TREE_REMOVE: fn(Tree) -> ($key, $value) = Tree::remove_entry;
            pub static DEFAULT: fn(Either) -> &'static mut $value = Either::or_default;
            pub static INSERT: fn(Either, $value) -> &'static mut $value = Either::or_insert;
        }
    };
}

inst!(i_k4_v8, K4, V8);
inst!(i_k4_vvec, K4, VVec);
inst!(i_k8_v8, K8, V8);
inst!(i_k8_v12, K8, V12);
inst!(i_k8_v24, K8, V24);
inst!(i_k8_v32, K8, V32);
inst!(i_k8_v48, K8, V48);
inst!(i_k8_v112, K8, V112);
inst!(i_k8_v160, K8, V160);
inst!(i_k8_vvec, K8, VVec);
inst!(i_k8_vdeque, K8, VDeque);
inst!(i_k8_vmap, K8, VMap);
inst!(i_k12_vvec, K12, VVec);
inst!(i_k16_v8, K16, V8);
inst!(i_k20_v8, K20, V8);
inst!(i_k20_v12, K20, V12);
inst!(i_k20_v32, K20, V32);
inst!(i_k20_vvec, K20, VVec);
inst!(i_k20_vdeque, K20, VDeque);
inst!(i_k20_vmap, K20, VMap);
inst!(i_k20_vl1map, K20, VL1Map);
inst!(i_k32_v32, K32, V32);
inst!(i_k32_v88, K32, V88);
inst!(i_k176_v128, K176, V128);

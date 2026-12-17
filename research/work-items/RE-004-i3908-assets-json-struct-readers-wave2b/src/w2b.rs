#![allow(dead_code, non_camel_case_types)]
use crate::stand_ins::Read;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrdUser(pub [u8; 20]);

#[inline(never)] fn km1<K: Ord, V>(p: *mut std::collections::btree_map::IntoIter<K, V>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)] fn km2<K: Ord, V>(p: *mut std::collections::btree_map::IntoIter<K, V>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)] fn ks1<K: Ord>(p: *mut std::collections::btree_set::IntoIter<K>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)] fn ks2<K: Ord>(p: *mut std::collections::btree_set::IntoIter<K>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)] fn kd_set<K: Ord>(p: *mut BTreeSet<K>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)] fn kd_map<K: Ord, V>(p: *mut std::collections::BTreeMap<K, V>) { unsafe { std::ptr::drop_in_place(p) } }

pub mod at_tgen {
    use super::*;
    #[derive(Deserialize)]
    pub struct TokenGenesis {
        pub user_balances: Read<small_map::SmallMap<OrdUser, u64>, 0x2d5e8a0>,
        pub existing_token_balances: Read<small_map::SmallMap<usize, u64>, 0x2d8bb30>,
        #[serde(default)]
        pub blacklist_users: Read<BTreeSet<OrdUser>, 0x1e33050>,
    }
}

pub fn all() {
    black_box([ks1::<OrdUser> as *const (), ks2::<OrdUser> as *const (), kd_set::<OrdUser> as *const ()]);
    black_box([km1::<OrdUser, u64> as *const (), km2::<OrdUser, u64> as *const (), kd_map::<OrdUser, u64> as *const ()]);
    black_box([km1::<usize, u64> as *const (), km2::<usize, u64> as *const (), kd_map::<usize, u64> as *const ()]);
    inner::all();
}
mod inner { use super::*; crate::capture::readers! { at_tgen::TokenGenesis; } }

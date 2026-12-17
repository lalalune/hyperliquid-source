//! Node #115 `assets` `TokenInfo` serde_json StrRead struct decoder (first & second).
#![allow(dead_code, non_camel_case_types)]
use crate::stand_ins::{Read, Time};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrdUser(pub [u8; 20]);

/// Keep `BTreeMap::IntoIter::deallocating_next_back` (938 B) out of line so `BTreeMap::drop`
/// stays 139 B and inlines at #115's exact hot drop sites while staying outlined at cold sites.
#[inline(never)]
fn ks1<K: Ord>(p: *mut std::collections::btree_set::IntoIter<K>) {
    unsafe { std::ptr::drop_in_place(p) }
}
#[inline(never)]
fn ks2<K: Ord>(p: *mut std::collections::btree_set::IntoIter<K>) {
    unsafe { std::ptr::drop_in_place(p) }
}
#[inline(never)]
fn kd_set<K: Ord>(p: *mut BTreeSet<K>) {
    unsafe { std::ptr::drop_in_place(p) }
}

pub struct TokenSpec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}

#[derive(Clone, Copy)]
pub struct EvmContract {
    pub address: [u8; 20],
    pub evm_extra_wei_decimals: i8,
}

pub struct Annotation {
    pub last_update_time: Time,
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}

impl<'de> Deserialize<'de> for Annotation {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let r = Read::<Annotation, 0x22a91d0>::deserialize(d)?;
        Ok(r.0)
    }
}

pub mod at_ti_keepann {
    use super::*;
    #[derive(Deserialize)]
    pub struct TokenInfo {
        pub deployer: Option<Read<[u8; 20], 0x22ab8a0>>,
        pub spec: Read<TokenSpec, 0x1ee5190>,
        pub spots: Read<Vec<usize>, 0x1e2dd40>,
        pub deploy_time: Time,
        pub deploy_gas_wei: Read<u64, 0x26fd6c0>,
        pub deploy_gas_token: Read<usize, 0x1d77620>,
        pub evm_contract: Option<Read<EvmContract, 0x22a3b80>>,
        pub full_name: Option<String>,
        pub seeded_usdc: Option<Read<u64, 0x22a90a0>>,
        pub non_circulating_users: Read<BTreeSet<OrdUser>, 0x1e33050>,
        pub deployer_trading_fee_share: Read<u64, 0x1d772e0>,
        pub frozen_users: Option<Read<BTreeSet<OrdUser>, 0x1e33050>>,
        #[serde(default)]
        pub annotation: Option<Annotation>,
    }

    /// Multiple same-CGU users of `drop_in_place::<Annotation>` (189 B) keep it out of line so
    /// `drop_in_place::<Option<Annotation>>` stays 16 B and inlines into `TokenInfo`, matching #115.
    #[derive(Deserialize)]
    pub struct KeepAnn {
        pub a1: Annotation,
        pub a2: Annotation,
        pub a3: Annotation,
        pub a4: Annotation,
        pub a5: Annotation,
        pub a6: Annotation,
    }
}

pub fn all() {
    black_box([
        ks1::<OrdUser> as *const (),
        ks2::<OrdUser> as *const (),
        kd_set::<OrdUser> as *const (),
    ]);
    inner::all();
}

mod inner {
    use super::*;
    crate::capture::readers! {
        at_ti_keepann::TokenInfo;
        at_ti_keepann::KeepAnn;
    }
}

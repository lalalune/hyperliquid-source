//! JSON readers of a few JSON-RPC parameter and state types. The type list only decides which readers share a unit.
#![allow(dead_code, unused_imports)]
#![forbid(unsafe_code)]
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{map::{AddressHashMap, B256HashMap, HashMap}, Address, B256, U256};
use alloy_rpc_types_eth::{state::AccountOverride, BlockOverrides, TransactionRequest};
use serde::de::DeserializeOwned;
use std::{collections::{BTreeMap, BTreeSet}, hint::black_box as bb};
#[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The reader used by the JSON-RPC parameters: a string slice with a sequence of values.
#[inline(never)] fn read<T: DeserializeOwned>(s: &str) -> usize {
    let mut d = serde_json::Deserializer::from_str(s);
    d.disable_recursion_limit();
    let a = bb(T::deserialize(&mut d)).is_ok() as usize;
    a + bb(serde_json::from_str::<T>(s)).is_ok() as usize
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Genesis { #[serde(default, deserialize_with = "alloy_serde::storage::deserialize_storage_map")] storage: Option<BTreeMap<B256, B256>>, n: u64 }

fn main() {
    let s = bb(std::env::args().nth(1).unwrap_or_default());
    let mut n = 0;
    n += read::<TransactionRequest>(&s);
    n += read::<Option<Vec<SignedAuthorization>>>(&s);
    n += read::<Option<BTreeMap<B256, B256>>>(&s);
    n += read::<BTreeSet<B256>>(&s);
    n += read::<Vec<BTreeSet<Address>>>(&s);
    n += read::<Option<Vec<f64>>>(&s);
    n += read::<Option<alloy_rpc_types_eth::Filter>>(&s);
    println!("{n}");
}

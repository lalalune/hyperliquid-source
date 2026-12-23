//! Further readers of addresses. They decide how rustc spreads the generic functions over the two codegen units of this crate,
//! and with that which of them are inlined. The set was found by a search and is not evidence for what the node reads.
use crate::Address;
use std::{collections::BTreeMap, hint::black_box};

#[inline(never)]
pub fn other() {
    black_box((|b: &str| serde_json::from_str::<Vec<Address>>(b).is_ok()) as fn(&str) -> bool);
    black_box((|b: &[u8]| rmp_serde::from_slice::<BTreeMap<u64, Address>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|b: &str| serde_json::from_str::<BTreeMap<u64, Address>>(b).is_ok()) as fn(&str) -> bool);
    black_box((|b: &[u8]| rmp_serde::from_slice::<(Address, u64)>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|b: &str| serde_json::from_str::<Option<Address>>(b).is_ok()) as fn(&str) -> bool);
}

//! Further readers and consuming loops. They decide how rustc spreads the generic functions over the two codegen units of this
//! crate, and with that which of them are inlined. The set was found by a search and is not evidence for what the node does.
use crate::{Address, ShortString};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[inline(never)]
pub fn other() {
    black_box((|b: &[u8]| rmp_serde::from_slice::<Vec<u8>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|b: &[u8]| rmp_serde::from_slice::<BTreeMap<ShortString, u64>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|m: BTreeMap<ShortString, Address>| m.into_iter().map(|x| (x.0, x.1)).last().is_some()) as fn(BTreeMap<ShortString, Address>) -> _);
    black_box((|b: &[u8]| rmp_serde::from_slice::<BTreeMap<u64, Address>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|b: &[u8]| rmp_serde::from_slice::<BTreeMap<u64, String>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|b: &[u8]| rmp_serde::from_slice::<BTreeSet<Address>>(b).is_ok()) as fn(&[u8]) -> bool);
    black_box((|m: BTreeMap<ShortString, String>| m.into_iter().map(|x| (x.0, x.1)).last().is_some()) as fn(BTreeMap<ShortString, String>) -> _);
    black_box((|b: &str| serde_json::from_str::<BTreeMap<u64, String>>(b).is_ok()) as fn(&str) -> bool);
}

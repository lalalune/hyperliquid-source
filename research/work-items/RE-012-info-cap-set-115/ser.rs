// SPDX-License-Identifier: MIT
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
#[no_mangle]
pub fn set(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &BTreeSet<Coin>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[cfg(plain)]
type Coin = String;
#[cfg(not(plain))]
#[derive(Serialize)]
pub struct Coin(String);
#[no_mangle]
pub fn display(s: &mut serde_json::Serializer<&mut Vec<u8>>, v: &u64) -> serde_json::Result<()> {
    s.collect_str(v)
}
const _: () = assert!(size_of::<Coin>() == 24);

//! A crate other than `l1` that deserializes `NonceSet` from MessagePack. The generic
//! `<NonceSet as Deserialize>::deserialize` is instantiated here, downstream of its definition,
//! as it is for the two node #115 copies `0x2923c30` and `0x5b07c50`.
#![forbid(unsafe_code)]
use l1sh_l1::nonce_set::NonceSet;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
pub struct Holder {
    pub by_user: BTreeMap<u64, NonceSet>,
    pub list: Vec<NonceSet>,
}

pub fn decode(bytes: &[u8]) -> Option<usize> {
    let holder: Holder = rmp_serde::from_slice(bytes).ok()?;
    Some(holder.by_user.len() + holder.list.iter().map(NonceSet::len).sum::<usize>())
}

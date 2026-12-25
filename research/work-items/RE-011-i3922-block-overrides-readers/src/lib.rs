//! JSON readers of the eth_call argument types.
use alloy_primitives::B256;
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use std::{collections::btree_map::IntoIter, hint::black_box};

#[inline(never)]
fn pop_hash(i: &mut IntoIter<u64, B256>) -> Option<(u64, B256)> {
    i.next()
}
#[inline(never)]
fn one<T>(text: &str) -> usize
where
    T: for<'a> serde::Deserialize<'a>,
{
    let mut d = serde_json::Deserializer::from_str(text);
    let value = T::deserialize(&mut d);
    black_box(&value);
    drop(value);
    d.end().is_ok() as usize
}
pub mod company;
pub fn read(text: &str) -> usize {
    black_box(company::all(&mut [text.len() as u64; 16]));
    black_box(pop_hash as fn(&mut IntoIter<u64, B256>) -> Option<(u64, B256)>);
    one::<Option<Box<BlockOverrides>>>(text) + one::<TransactionRequest>(text) + one::<Option<StateOverride>>(text)
}

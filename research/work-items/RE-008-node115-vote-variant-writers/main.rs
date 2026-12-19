use node115_alt_trading_action_serialize::types::{Address, Hash, Index, L1Map, Text};
use node115_alt_trading_action_serialize::vote_global::{PerpCoin, VoteGlobalAction};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T: Serialize>() {
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> Result<Vec<u8>, _>);
}
fn main() {
    retain::<VoteGlobalAction>();
    retain::<L1Map<Address, bool>>();
    retain::<L1Map<Text, Text>>();
    retain::<L1Map<Hash, bool>>();
    retain::<L1Map<Index, bool>>();
    retain::<L1Map<Text, Option<Text>>>();
    retain::<L1Map<PerpCoin, Option<Text>>>();
}

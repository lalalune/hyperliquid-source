use node115_alt_trading_action_serialize::vote_global::VoteGlobalAction;
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box((|x: &VoteGlobalAction| rmp_serde::to_vec_named(x)) as fn(&_) -> Result<Vec<u8>, Error>);
    black_box((|x: &VoteGlobalAction| { let mut s = Serializer::new(Vec::new()).with_struct_map(); x.serialize(&mut s)?; Ok(s.into_inner()) }) as fn(&_) -> Result<Vec<u8>, Error>);
    black_box((|x: &VoteGlobalAction| rmp_serde::to_vec(x)) as fn(&_) -> Result<Vec<u8>, Error>);
    black_box((|x: &VoteGlobalAction| serde_json::to_vec(x)) as fn(&_) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &VoteGlobalAction| serde_json::to_vec_pretty(x)) as fn(&_) -> serde_json::Result<Vec<u8>>);
    black_box((|v: &mut Vec<u64>, x: u64| v.push(x)) as fn(&mut Vec<u64>, u64));
}

use node115_alt_trading_action_serialize::vote_global::VoteGlobalAction;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn named(a: &VoteGlobalAction) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn owned(a: &VoteGlobalAction) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn main() {
    black_box(extra as fn(&_) -> _);
    black_box(extra_owned as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
}
use node115_alt_trading_action_serialize::vote_global::Amounts;
fn extra(a: &Amounts) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn extra_owned(a: &Amounts) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}

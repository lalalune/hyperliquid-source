use node115_alt_trading_action_serialize::{
    validator::{CValidator, NodeIp},
    vote_global::{Broadcaster, User},
};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}
#[derive(Serialize)]
pub enum VoteGlobalAction {
    A(User, bool),
    C(User, bool),
    D(User, bool),
    M(Broadcaster, bool),
    Z(CValidator, bool),
    #[serde(rename = "aa")]
    Aa(NodeIp, bool),
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

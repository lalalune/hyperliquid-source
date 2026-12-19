use node115_alt_trading_action_serialize::vote_global::{AssetWire, User};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
enum VoteGlobalAction {
    B(User, Option<AssetWire>),
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    VoteGlobalAction(VoteGlobalAction),
}

fn main() {
    black_box(serde_json::to_vec::<Action> as fn(&Action) -> _);
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
}

#[cfg(control)]
use node115_alt_trading_action_serialize::unvalidated::Unvalidated;
#[cfg(not(control))]
use node115_alt_trading_action_serialize::vote_global::AssetWire;
use node115_alt_trading_action_serialize::vote_global::User;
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
    #[cfg(not(control))]
    B(User, Option<AssetWire>),
    #[cfg(control)]
    B(User, Option<Unvalidated<u32>>),
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

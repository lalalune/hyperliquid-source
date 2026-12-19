#[cfg(control)]
use node115_alt_trading_action_serialize::unvalidated::Unvalidated;
#[cfg(not(control))]
use node115_alt_trading_action_serialize::vote_global::AssetWire;
use node115_alt_trading_action_serialize::vote_global::User;
use serde::Serialize;
#[cfg(control)]
type Word = Unvalidated<u32>;
#[cfg(not(control))]
type Word = AssetWire;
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
    // Additional users of the generic to keep its body out of line.
    Extra { a: Option<Word>, b: Info },
    B(User, Option<Word>),
}
fn main() {
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
#[derive(Serialize)]
pub struct Info {
    a: Option<Word>,
}

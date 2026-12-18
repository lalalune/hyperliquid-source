use node115_alt_trading_action_serialize::unvalidated::Unvalidated;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(control))]
type Word = std::num::NonZeroU64;
#[cfg(control)]
type Word = u32;
type Entry = Option<Unvalidated<Word>>;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}
#[derive(Serialize)]
pub enum VoteGlobalAction {
    N { s: Entry, j: Entry },
    Probe(Entry, Entry),
}
fn main() {
    #[cfg(json)]
    {
        black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    }
    #[cfg(rmp)]
    {
        black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    }
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

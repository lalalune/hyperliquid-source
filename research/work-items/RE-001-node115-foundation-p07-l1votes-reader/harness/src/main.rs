//! validatorL1Votes reader of node #115 (0x2666fe0): iterate the L1 vote map of the chain state,
//! map each (action, vote state) row to a reply row, collect, and sort the rows by expire time.
//! Types are layout-equivalent stand-ins (sizes and offsets read from #115); names are guesses.
mod l1_map;
mod reply;
include!("fill.rs");

use l1_map::L1Map;
pub use vstate::{Action, VoteOut, VoteState};

#[repr(C)]
pub struct Chain {
    _before: [u8; 0x4bc8],
    pub l1_votes: L1Map<Action, VoteState>,
}

#[inline(never)]
pub fn validator_votes(chain: &Chain) -> Vec<VoteOut> {
    let mut rows: Vec<VoteOut> = chain.l1_votes.iter().map(reply::row).collect();
    vstate::sort_rows(&mut rows);
    rows
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let chain = Box::new(Chain { _before: [0; 0x4bc8], l1_votes: L1Map::Small(Default::default()) });
    let a = validator_votes(std::hint::black_box(&chain));
    let read: fn(&Chain) -> Vec<VoteOut> = std::hint::black_box(validator_votes);
    let b = read(std::hint::black_box(&chain));
    std::hint::black_box((a, b, all(std::hint::black_box(3))));
}

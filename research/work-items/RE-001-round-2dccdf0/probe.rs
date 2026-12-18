#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeSet, VecDeque};
use vote_ordering::action::{Address, VoteGlobalAction as Vote};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum Members {
    Ring(VecDeque<Address>),
    Tree(BTreeSet<Address>),
}
struct Ballot {
    validators: L1Map<[u8; 32], ()>,
    members: Members,
}
struct Round {
    selected: Option<Vote>,
    ballots: L1Map<Vote, Ballot>,
}

const _: () = assert!(size_of::<Vote>() == 240 && size_of::<Round>() == 272);

fn main() {
    std::hint::black_box(L1Map::<(), Round>::remove as fn(&mut L1Map<(), Round>, &()) -> Option<Round>);
}

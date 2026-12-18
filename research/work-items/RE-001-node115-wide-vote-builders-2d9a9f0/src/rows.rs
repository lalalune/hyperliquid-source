#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod l1_map;
use action::VoteGlobalAction;
use alt_state_decode::{CValidator, L1Map, UniqueKeyState, Validator, ValueState};
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type State = UniqueKeyState<VoteGlobalAction, Validator, CValidator, ()>;
type Votes = ValueState<Validator, CValidator, ()>;
const _: () = assert!(size_of::<State>() == 272 && size_of::<(VoteGlobalAction, Votes)>() == 304);
pub fn tracker(rows: Vec<((), State)>) -> Option<L1Map<(), State>> {
    L1Map::from_unique_rows(rows)
}
type Action = action::ValidatorL1VoteAction;
type Tracker = alt_state_decode::EpochVote;
const _: () = assert!(size_of::<(Action, Tracker)>() == 304);
pub fn actions(rows: Vec<(Action, Tracker)>) -> Option<L1Map<Action, Tracker>> {
    L1Map::from_unique_rows(rows)
}
pub fn votes(rows: Vec<(VoteGlobalAction, Votes)>) -> Option<L1Map<VoteGlobalAction, Votes>> {
    L1Map::from_unique_rows(rows)
}

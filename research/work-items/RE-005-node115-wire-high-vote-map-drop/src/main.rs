//! Preserve both voter key types and the settlement cleanup used by the outcome arm.
use node115_alt_trading_action_deserialize::{
    outcome::{OutcomeDeployOperation, SettleOutcomeArgs},
    vote_global::{ValidatorL1VoteAction, VoteGlobalAction},
};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<ValidatorL1VoteAction>();
    retain::<OutcomeDeployOperation>();
    retain::<SettleOutcomeArgs>();
    retain::<BTreeMap<SettleOutcomeArgs, ()>>();
    retain::<VoteGlobalAction>();
}

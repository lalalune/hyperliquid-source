//! Votes that are not below a `type` tag are read without a buffer.
use alt_action_readers::{votes, Json, MessagePack};
use node115_alt_trading_action_deserialize::vote_global::VoteGlobalAction;
use serde::{de::IgnoredAny, Deserialize};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A user in another codegen unit keeps the arguments of the function that skips a value.
#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &'static mut MessagePack) -> Result<IgnoredAny, rmp_serde::decode::Error> {
    Deserialize::deserialize(d)
}

fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut MessagePack> as fn(_) -> _);
    black_box(T::deserialize::<&'static mut Json> as fn(_) -> _);
}

/// Vote quorum status of the state, read directly.
#[derive(Deserialize)]
pub enum QuorumStatus<V> {
    Q(V),
    N,
}

fn main() {
    votes();
    keep::<VoteGlobalAction>();
    keep::<QuorumStatus<VoteGlobalAction>>();
    black_box(keep_ignore as fn(_) -> _);
}

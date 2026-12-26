//! First readers of the votes, below the programs. Generic functions that are never inlined
//! are then shared with the programs, which call them through the GOT, as #115 does.
use node115_alt_trading_action_deserialize::vote_global::VoteGlobalAction;
use serde::Deserialize;
use std::hint::black_box;

pub type MessagePack = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
pub type Json = serde_json::Deserializer<serde_json::de::StrRead<'static>>;

pub fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut MessagePack> as fn(_) -> _);
    black_box(T::deserialize::<&'static mut Json> as fn(_) -> _);
}

/// Not inlined: otherwise rustc compiles the readers only in the program.
#[inline(never)]
pub fn votes() {
    keep::<VoteGlobalAction>();
}

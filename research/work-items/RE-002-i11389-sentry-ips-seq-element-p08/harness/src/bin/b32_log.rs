#![forbid(unsafe_code)]
use consensus_json_batch32::*;
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn pin_val<T: Serialize>() {
    black_box(<T as Serialize>::serialize::<serde_json::value::Serializer> as fn(&T, serde_json::value::Serializer) -> Result<serde_json::Value, _>);
}

fn main() {
    pin_val::<LogBlock>();
    pin_val::<RoundAdvanceReason>();
    pin_val::<LogEvent>();
    pin_val::<ConsensusEpochStakes>();
    pin_val::<ConsensusVotePayload>();
}

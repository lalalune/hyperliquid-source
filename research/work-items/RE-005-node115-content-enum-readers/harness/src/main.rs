//! Readers of the two enum payloads of `Action` from serde's buffered content, as node #115 has them:
//! `deserialize_enum` is inlined into the payload's own `deserialize`, which other units call.
//! Only the machine code is compared; nothing here is run.
use node115_alt_trading_action_deserialize::{deploy::SpotDeployAction, user::UserOutcomeAction};
use serde::{Deserialize, __private229::de::ContentDeserializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The function pointers stand for the callers in other units: the readers keep returning their result pointer.
fn keep<E: serde::de::Error>() {
    black_box(SpotDeployAction::deserialize::<ContentDeserializer<'static, E>> as fn(_) -> _);
    black_box(UserOutcomeAction::deserialize::<ContentDeserializer<'static, E>> as fn(_) -> _);
}

fn main() {
    keep::<rmp_serde::decode::Error>();
    keep::<serde_json::Error>();
}

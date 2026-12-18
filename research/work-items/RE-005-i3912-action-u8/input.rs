//! MessagePack slice input and its byte-sequence fallback, restricted to Action.
use node115_alt_trading_action_deserialize::Action;
use rmp_serde::decode::Error;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn message(input: &[u8]) -> Result<Action, Error> {
    rmp_serde::from_slice(input)
}

fn element(input: u8) -> Result<Action, Error> {
    serde::Deserialize::deserialize(serde::de::value::U8Deserializer::<Error>::new(input))
}

fn main() {
    black_box(message as fn(_) -> _);
    black_box(element as fn(_) -> _);
}

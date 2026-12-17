//! Request the buffered MessagePack visitor used by the wire payload.
#[cfg(feature = "choice")]
use node115_alt_trading_action_deserialize::types::GovChoice as Mode;
#[cfg(not(feature = "choice"))]
use node115_alt_trading_action_deserialize::vote_global::Hip3BackstopLiquidatorMode as Mode;
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn decode(input: Content<'_>) -> Result<Mode, rmp_serde::decode::Error> {
    Mode::deserialize(ContentDeserializer::new(input))
}

fn main() {
    std::hint::black_box(decode as fn(_) -> _);
}

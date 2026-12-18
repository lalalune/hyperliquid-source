use serde::{Deserialize, __private229::de::{Content, ContentDeserializer}};
use alt_state_decode::Unvalidated;
#[inline(never)]
pub fn parse<'a, E: serde::de::Error>(c: Content<'a>) -> Result<Vec<Unvalidated<u64>>, E> {
    Vec::deserialize(ContentDeserializer::<E>::new(c))
}
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
fn main() {
    std::hint::black_box(parse::<rmp_serde::decode::Error> as fn(_) -> _);
    std::hint::black_box(parse::<serde_json::Error> as fn(_) -> _);
}

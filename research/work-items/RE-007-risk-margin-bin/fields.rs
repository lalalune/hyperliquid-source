use rmp_serde::decode::Error;
use serde::{de::value::U8Deserializer, Deserialize};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn string(b: U8Deserializer<Error>) -> Result<String, Error> {
    String::deserialize(b)
}
#[inline(never)]
fn tiers(b: U8Deserializer<Error>) -> Result<Vec<[u64; 3]>, Error> {
    Vec::deserialize(b)
}
fn main() {
    std::hint::black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> Error,
    );
    std::hint::black_box((string as fn(_) -> _, tiers as fn(_) -> _));
}

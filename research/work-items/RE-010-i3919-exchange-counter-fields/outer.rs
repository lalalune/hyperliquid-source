#![forbid(unsafe_code)]
use locus::{AbstractionCounters, Stamp};
use serde::Serialize;

fn main() {
    type Sink = rmp_serde::Serializer<&'static mut Vec<u8>>;
    let writer: fn(
        &'static AbstractionCounters,
        &'static mut Sink,
    ) -> Result<(), rmp_serde::encode::Error> = locus::write;
    std::hint::black_box(writer);
    let other: fn(&'static Stamp, &'static mut Sink) -> Result<(), rmp_serde::encode::Error> =
        <Stamp as Serialize>::serialize;
    std::hint::black_box(other);
    let pair: fn(
        &locus::Pair,
        &mut rmp_serde::Serializer<&'static mut Vec<u8>>,
    ) -> Result<(), rmp_serde::encode::Error> = locus::pair;
    std::hint::black_box(pair);
    let mut data = Vec::<u8>::new();
    data.reserve(std::hint::black_box(128));
    std::hint::black_box(data);
}

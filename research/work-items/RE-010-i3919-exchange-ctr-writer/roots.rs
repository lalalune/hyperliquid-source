#![forbid(unsafe_code)]
use locus::{ExchangeCounters, Stamp};
use serde::Serialize;

fn main() {
    type Sink = rmp_serde::Serializer<&'static mut Vec<u8>>;
    let writer: fn(
        &'static ExchangeCounters,
        &'static mut Sink,
    ) -> Result<(), rmp_serde::encode::Error> = <ExchangeCounters as Serialize>::serialize;
    std::hint::black_box(writer);
    type Field = rmp_serde::encode::Compound<
        'static,
        &'static mut Vec<u8>,
        rmp_serde::config::DefaultConfig,
    >;
    let field: fn(Field, &ExchangeCounters) -> Result<(), rmp_serde::encode::Error> = locus::emit;
    std::hint::black_box(field);
    let ctr: fn(
        &'static locus::AbstractionCounters,
        &'static mut Sink,
    ) -> Result<(), rmp_serde::encode::Error> =
        <locus::AbstractionCounters as Serialize>::serialize;
    std::hint::black_box(ctr);
    let pair: fn(&locus::Pair, &mut Sink) -> Result<(), rmp_serde::encode::Error> = locus::pair;
    std::hint::black_box(pair);
    let other: fn(&'static Stamp, &'static mut Sink) -> Result<(), rmp_serde::encode::Error> =
        <Stamp as Serialize>::serialize;
    std::hint::black_box(other);
    let mut data = Vec::<u8>::new();
    data.reserve(std::hint::black_box(128));
    std::hint::black_box(data);
}

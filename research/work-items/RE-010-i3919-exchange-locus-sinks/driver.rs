#![forbid(unsafe_code)]
use locus::Stamp;
use serde::Serialize;

fn main() {
    type Sink = rmp_serde::Serializer<Vec<u8>>;
    let writer: fn(&'static Stamp, &'static mut Sink) -> Result<(), rmp_serde::encode::Error> =
        <Stamp as Serialize>::serialize;
    std::hint::black_box(writer);
    let mut data = Vec::<u8>::new();
    data.reserve(std::hint::black_box(128));
    std::hint::black_box(data);
}

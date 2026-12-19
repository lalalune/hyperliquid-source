#![forbid(unsafe_code)]
use locus::Stamp;
use serde::Serialize;
fn main() {
    type Sink = rmp_serde::Serializer<&'static mut Vec<u8>>;
    let writer: fn(&'static Stamp, &'static mut Sink) -> Result<(), rmp_serde::encode::Error> =
        <Stamp as Serialize>::serialize;
    std::hint::black_box(writer);
}

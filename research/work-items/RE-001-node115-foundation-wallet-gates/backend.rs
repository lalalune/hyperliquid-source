// Only the observed call boundary. The test consumer echoes synthetic input.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Output(pub [u64; 8], pub u8);

pub struct Sink(pub fn([u8; 32]) -> Output);

#[inline(never)]
pub fn consume(sink: &Sink, bytes: [u8; 32]) -> Output {
    (sink.0)(bytes)
}

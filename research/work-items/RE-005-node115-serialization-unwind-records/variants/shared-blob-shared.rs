// Appended to the byte and blob readers from RE-008's attachment probe.
pub struct Bytes(pub Arc<Vec<u8>>);

#[inline(never)]
pub fn shared(d: &mut D<'_>) -> Result<Bytes, DecodeError> {
    Ok(Bytes(inner(d)?))
}

#[inline]
fn inner(d: &mut D<'_>) -> Result<Arc<Vec<u8>>, DecodeError> {
    Ok(blob(d, byte)?.into())
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn tail_probe(a: Box<u64>) -> u64 {
    *std::hint::black_box(a) + 1
}
fn main() {
    std::hint::black_box(tail_probe as fn(Box<u64>) -> u64);
    std::hint::black_box((shared as *const (), blob as *const (), byte as *const ()));
}

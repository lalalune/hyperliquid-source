//! Layout-only probe of the constructor's opaque writer copy. No writer
//! methods are compared or used as a reconstruction of BLAKE3.
use std::io::{self, BufWriter, Write};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct OpaqueWriter(pub [u64; 239]);
impl Write for OpaqueWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> { panic!("layout probe only") }
    fn flush(&mut self) -> io::Result<()> { panic!("layout probe only") }
}
#[inline(never)]
pub fn buffer(capacity: usize, writer: OpaqueWriter) -> BufWriter<OpaqueWriter> {
    BufWriter::with_capacity(capacity, writer)
}
fn main() { std::hint::black_box(buffer as fn(usize, OpaqueWriter) -> BufWriter<OpaqueWriter>); }

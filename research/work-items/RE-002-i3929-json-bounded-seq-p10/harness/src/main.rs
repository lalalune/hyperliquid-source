//! serde_json 1.0.154 sequence writers into jsonrpsee-core 0.24.7 BoundedWriter.
use ruint::aliases::U128;
use serde::{Serialize, Serializer};
use std::hint::black_box;
use std::io;

/// Copy of jsonrpsee-core 0.24.7 src/server/helpers.rs BoundedWriter (MIT).
#[derive(Debug, Clone)]
pub struct BoundedWriter {
    max_len: usize,
    buf: Vec<u8>,
}
impl BoundedWriter {
    pub fn new(max_len: usize) -> Self {
        Self { max_len, buf: Vec::with_capacity(128) }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}
impl<'a> io::Write for &'a mut BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = self.buf.len() + buf.len();
        if self.max_len >= len {
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        } else {
            Err(io::Error::new(io::ErrorKind::OutOfMemory, "Memory capacity exceeded"))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Out-of-line element of N words; stands in for an element writer whose identity is not claimed.
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}

fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let mut out = BoundedWriter::new(black_box(1 << 20));
    let _ = black_box(serde_json::to_writer(&mut out, &v));
    black_box(out.into_bytes());
}
macro_rules! words { ($($n:literal)*) => { $(emit(Vec::<W<$n>>::new());)* } }

fn main() {
    words!(1 2 3 4 5 6 7 8 9 10 12 16 20 27 32 40 64 70 80);
    // Older alloy-serde u128_vec_vec_opt collects the rows into Vec<Vec<U128>> and serializes that;
    // it is the only U128 writer here, so the element writer is inlined as in the node.
    emit(Vec::<Vec<U128>>::new());
}

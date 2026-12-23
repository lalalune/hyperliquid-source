//! alloy-serde quantity::u128_vec_vec_opt::serialize (0.9.2 to 0.11.1, MIT/Apache-2.0) into a serde_json serializer
//! over the jsonrpsee-core 0.24.7 BoundedWriter. Compiled, never run.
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
impl io::Write for &mut BoundedWriter {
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

/// alloy-serde quantity::u128_vec_vec_opt (serialize only), as in alloy-serde 0.9.2 and 0.11.1 src/quantity.rs.
pub mod u128_vec_vec_opt {
    use super::U128;
    use serde::Serializer;

    /// Serializes u128 as hex string
    pub fn serialize<S: Serializer>(
        value: &Option<Vec<Vec<u128>>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(vec) => {
                let vec = vec
                    .iter()
                    .map(|v| v.iter().map(|val| U128::from(*val)).collect::<Vec<_>>())
                    .collect::<Vec<_>>();
                s.serialize_some(&vec)
            }
            None => s.serialize_none(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rewards {
    pub oldest_block: u64,
    #[serde(with = "u128_vec_vec_opt")]
    pub reward: Option<Vec<Vec<u128>>>,
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let mut out = BoundedWriter::new(black_box(1 << 20));
    let _ = black_box(serde_json::to_writer(&mut out, &v));
    black_box(out.into_bytes());
}

fn main() {
    emit(Rewards { oldest_block: 0, reward: None });
}

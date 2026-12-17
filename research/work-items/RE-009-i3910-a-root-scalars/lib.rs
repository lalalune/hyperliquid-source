#![forbid(unsafe_code)]
use node115_abci_blake3::Blake3Hasher;
use std::io::{Result, Write};

pub struct Sink(pub Blake3Hasher);

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

#[inline(never)]
pub fn stream(writer: &mut std::io::BufWriter<Sink>, bytes: &[u8]) -> Result<()> {
    writer.write_all(bytes)
}

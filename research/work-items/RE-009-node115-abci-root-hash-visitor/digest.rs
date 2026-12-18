#![forbid(unsafe_code)]
use node115_abci_blake3::Blake3Hasher;
use std::io::{self, BufWriter, Write};

#[derive(Default)]
pub struct Digest(Blake3Hasher);

impl Write for Digest {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub type Writer = BufWriter<Digest>;

pub fn absorb(out: &mut Writer, data: &[u8]) -> io::Result<()> {
    out.write_all(data)
}

impl Digest {
    pub fn finish(&self) -> [u8; 32] {
        self.0.finalize()
    }
}

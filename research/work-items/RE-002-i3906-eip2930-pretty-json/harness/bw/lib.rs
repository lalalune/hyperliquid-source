//! Copy of jsonrpsee-core 0.24.7 src/server/helpers.rs BoundedWriter (MIT), as its own crate.
use std::io;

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

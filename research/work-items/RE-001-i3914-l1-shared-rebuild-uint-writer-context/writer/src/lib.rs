use std::io::{self, Write};
#[repr(transparent)]
pub struct Writer(pub Vec<u8>);
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        self.0
            .try_reserve(b.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
}

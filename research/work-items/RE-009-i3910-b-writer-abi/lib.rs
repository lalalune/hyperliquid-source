use node115_abci_blake3::Blake3Hasher;
use std::io::{Result, Write};
pub struct Sink(pub Blake3Hasher);
impl Sink {
    #[inline(never)]
    #[cfg(not(feature = "return-self"))]
    pub fn update(&mut self, data: &[u8]) { self.0.update(data); }
    #[inline(never)]
    #[cfg(feature = "return-self")]
    pub fn update(&mut self, data: &[u8]) -> &mut Self { self.0.update(data); self }
}
impl Write for Sink {
    #[inline]
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<()> { Ok(()) }
}

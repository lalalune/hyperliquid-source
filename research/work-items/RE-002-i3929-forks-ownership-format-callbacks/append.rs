// SPDX-License-Identifier: MIT
// Append semantics reused from the independently authored chunk-writer packet.
use std::io::Write;
#[repr(C)]
pub struct Chunk { bytes: [u8; 18], spare: u8, used: u8 }
impl std::fmt::Write for Chunk {
    #[inline(never)]
    #[no_mangle]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        (&mut self.bytes[self.used as usize..18]).write_all(s.as_bytes()).expect("&mut [u8].write() cannot error");
        self.used += s.len() as u8;
        Ok(())
    }
    #[cfg(negative)]
    fn write_char(&mut self, c: char) -> std::fmt::Result {
        let mut bytes = [0; 4];
        self.write_str(c.to_ascii_lowercase().encode_utf8(&mut bytes))
    }
}

// SPDX-License-Identifier: MIT
// Independently authored from the observed bounded append operations.
use std::io::Write;
#[repr(C)]
pub struct Chunk { bytes: [u8; 18], spare: u8, used: u8 }
impl std::fmt::Write for Chunk {
    #[inline(never)]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        #[cfg(not(negative))]
        let capacity = 18;
        #[cfg(negative)]
        let capacity = 17;
        (&mut self.bytes[self.used as usize..capacity]).write_all(s.as_bytes()).expect("&mut [u8].write() cannot error");
        self.used += s.len() as u8;
        Ok(())
    }
}
fn main() { let f: fn(&mut Chunk, &str) -> std::fmt::Result = <Chunk as std::fmt::Write>::write_str; std::hint::black_box(f); }

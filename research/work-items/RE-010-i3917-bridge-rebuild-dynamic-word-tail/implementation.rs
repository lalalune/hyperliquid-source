//! Native word-buffer projection of #115 ELF VA 0x169de60..0x169df77.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

/// Append a length word and zero-padded byte words to an existing word buffer.
///
/// The captured helper writes the low 32 bits of the byte length, in big-endian
/// order at word offsets 28..32. This describes that helper, not a general ABI
/// length policy. Valid Rust slices, successful allocation and valid Vec state
/// are premises; native allocator and panic metadata identity are separate.
#[inline(never)]
pub fn append_dynamic_bytes(out: &mut Vec<[u8; 32]>, input: &[u8]) {
    out.push(dynamic_length_word(input.len()));
    let count = input.len().wrapping_add(31) / 32;
    let remainder = match input.len() % 32 {
        0 => 32,
        n => n,
    };
    for block in 0..count {
        let take = if block + 1 == count { remainder } else { 32 };
        let start = block * 32;
        let mut word = [0; 32];
        word[..take].copy_from_slice(&input[start..start + take]);
        out.push(word);
    }
}

/// The low-u32 length projection observed at 0x169de7a..0x169de7e.
/// Exposed separately so width boundaries can be tested without large buffers.
pub fn dynamic_length_word(byte_len: usize) -> [u8; 32] {
    let mut word = [0; 32];
    word[28..].copy_from_slice(&(byte_len as u32).to_be_bytes());
    word
}

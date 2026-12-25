//! Payload emission for the #115 request encoder (ELF VA 0x169df80).
extern crate alloc;
use alloc::vec::Vec;

/// Native leaf payloads in tag order. Integer bytes are least significant first.
#[derive(Debug, Clone, Copy)]
pub enum Leaf<'a> {
    Address([u8; 20]),
    Fixed(&'a [u8]),
    Bytes(&'a [u8]),
    Signed([u8; 32]),
    Unsigned([u8; 32]),
    Flag(u8),
    Text(&'a [u8]),
}

fn number(value: u32) -> [u8; 32] {
    let mut word = [0; 32];
    word[28..].copy_from_slice(&value.to_be_bytes());
    word
}

impl Leaf<'_> {
    /// Append a static value or dynamic tail. The containing head owns offsets.
    /// Assumes the length checks in normalization and sizing already passed.
    pub fn append(self, out: &mut Vec<[u8; 32]>) {
        match self {
            Self::Address(bytes) => {
                let mut word = [0; 32];
                word[12..].copy_from_slice(&bytes);
                out.push(word);
            }
            Self::Signed(mut bytes) | Self::Unsigned(mut bytes) => {
                bytes.reverse();
                out.push(bytes);
            }
            Self::Flag(byte) => out.push(number(byte.into())),
            Self::Fixed(bytes) | Self::Bytes(bytes) | Self::Text(bytes) => {
                if !matches!(self, Self::Fixed(_)) {
                    out.push(number(bytes.len() as u32));
                }
                for chunk in bytes.chunks(32) {
                    let mut word = [0; 32];
                    word[..chunk.len()].copy_from_slice(chunk);
                    out.push(word);
                }
            }
        }
    }
}

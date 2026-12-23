//! Successful metadata dispatch in the MessagePack writer at 0x2bc1e40.
use super::{Mode, Record};

/// Only the state and presence decisions are projected. No native pointers
/// or container contents are followed.
#[derive(Clone, Copy, Debug)]
pub enum Metadata {
    Main,
    Hip3 {
        state: Record,
        backstop: bool,
        ss: bool,
        df: bool,
    },
}

impl Metadata {
    /// Main needs only its first word. Hip3 needs bytes through the end
    /// of the supported state prefix. This is not a native stride check.
    pub fn from_native_prefix(bytes: &[u8]) -> Option<Self> {
        const MAIN: u64 = 1 << 63;
        let word = |offset| {
            Some(u64::from_le_bytes(
                bytes.get(offset..offset + 8)?.try_into().ok()?,
            ))
        };
        if word(0)? == MAIN {
            return Some(Self::Main);
        }
        Some(Self::Hip3 {
            state: Record::from_native_prefix(bytes.get(0xd0..)?)?,
            backstop: word(0x30)? != 0,
            ss: word(0x90)? != MAIN + 1,
            df: word(0x78)? != 0,
        })
    }

    /// External variant map, variant name and inner collection header.
    /// The caller must still supply the body in native writer order.
    pub fn header(&self, mode: Mode) -> [u8; 7] {
        let (name, count) = match self {
            Self::Main => (b"Main", 4),
            Self::Hip3 {
                backstop, ss, df, ..
            } => (
                b"Hip3",
                3 + u8::from(*backstop) + u8::from(*ss) + u8::from(*df),
            ),
        };
        let marker = match mode {
            Mode::Array => 0x90,
            Mode::Map => 0x80,
        };
        let mut out = [0x81, 0xa4, 0, 0, 0, 0, marker | count];
        out[2..6].copy_from_slice(name);
        out
    }
}

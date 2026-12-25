//! First-party functions of other crates that the collectors call. The bodies are stand-ins.
use std::hint::black_box;

/// 0x3c07600 (GOT slot 0x64e4ec8) classifies a token. The collectors discard its result.
#[inline(never)]
pub fn class_token(sets: &[u64; 4], token: u64) -> u8 {
    black_box(sets);
    black_box(token) as u8
}

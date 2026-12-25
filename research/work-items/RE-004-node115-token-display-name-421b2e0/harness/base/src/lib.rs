#![forbid(unsafe_code)]
//! Stand-in types and GOT callee boundary (0x3c087b0) for node #115 FDE 0x421b2e0.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OutcomeSide {
    First = 0,
    Second = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LookupErr {
    Two = 2,
    Four = 4,
}

#[repr(C)]
pub struct OutcomeTracker {
    pub _pad: [u64; 32],
}

impl OutcomeTracker {
    pub fn empty() -> Self {
        Self { _pad: [0; 32] }
    }
}

#[repr(C)]
pub struct TokenInfo {
    pub _head: [u8; 0x30],
    pub name: String,
    pub _tail: [u8; 0x158 - 0x48],
}

impl TokenInfo {
    pub fn with_name(name: impl Into<String>) -> Self {
        Self {
            _head: [0; 0x30],
            name: name.into(),
            _tail: [0; 0x158 - 0x48],
        }
    }
}

#[repr(C)]
pub struct SpotMeta {
    pub _head: [u8; 0x18],
    pub token_infos: Vec<TokenInfo>,
    pub _mid: [u8; 0x18],
    pub outcome_tracker: OutcomeTracker,
}

/// Exported GOT callee boundary for node #115 0x3c087b0 (GOT 0x64e5a60; body
/// matched separately in RE-007-i3916-risk-book-side-of-exact-3c087b0).
#[inline(never)]
pub fn outcome_of_token(
    tracker: &OutcomeTracker,
    token: usize,
) -> Result<Option<(u64, OutcomeSide)>, LookupErr> {
    std::hint::black_box((tracker, token));
    std::hint::black_box(Ok(None))
}

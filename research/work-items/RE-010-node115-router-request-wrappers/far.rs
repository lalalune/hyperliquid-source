//! Callees reached through GOT slots.
use crate::types::*;
unsafe extern "Rust" {
    pub fn gov_vote_inner(s: &mut u64, u: &Key, h: [u8; 32], v: u8, c: Clock) -> Check;
    pub fn link_finish(s: &mut u64, p: Pair) -> Check;
    pub fn finalized_inner(s: &mut u64, v: Finalized, u: &Key, b: &mut u64) -> Check;
    pub fn is_validator(s: &u64, mode: u8, u: Key) -> bool;
    pub fn csigner_inner(s: &mut u64, mode: u8, c: Clock, u: Key, v: &u8) -> Check;
}

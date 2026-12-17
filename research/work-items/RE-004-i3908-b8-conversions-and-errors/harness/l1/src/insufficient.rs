#![forbid(unsafe_code)]
//! Extend an error with a pair of amounts and the token name.

use std::hint::black_box;

use crate::err::L1Err;

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub pad48: [u8; 0x158 - 0x48], // +0x48
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 21],
    pub token_infos: Vec<TokenInfo>, // +0xa8
}

impl State {
    fn token_name(&self, token: usize) -> &str {
        if token == 0 {
            "USDC"
        } else {
            &self.token_infos.get(token).unwrap().name
        }
    }
}

pub struct Extend<'a> {
    pub a: &'a u64,
    pub b: &'a u64,
    pub state: &'a State,
    pub token: &'a usize,
}

/// Targets `0x2c01380` and `0x54eecb0` (494 B each).
#[inline(never)]
pub(crate) fn extend_2c01380(captured: &Extend<'_>, err: L1Err) -> L1Err {
    match err {
        L1Err::Pairs { mut pairs, .. } => {
            pairs.push((*captured.a, *captured.b));
            let name = captured.state.token_name(*captured.token);
            L1Err::Pairs { text: format!("{name} or HYPE"), pairs }
        }
        err => err,
    }
}

#[inline(never)]
pub fn extend_result(result: Result<(), L1Err>, captured: &Extend<'_>) -> Result<(), L1Err> {
    result.map_err(|err| extend_2c01380(captured, err))
}

#[inline(never)]
pub fn extend_direct(err: L1Err, captured: &Extend<'_>) -> L1Err {
    extend_2c01380(captured, err)
}

#[inline(never)]
pub fn anchor() {
    black_box(extend_result as fn(Result<(), L1Err>, &Extend<'_>) -> Result<(), L1Err>);
    black_box(extend_direct as fn(L1Err, &Extend<'_>) -> L1Err);
}

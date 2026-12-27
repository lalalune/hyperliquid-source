//! Stand-in state definitions for the 0x0811 lending position precompile.
//! Only the observed offsets and imported call signatures are modelled.
#![forbid(unsafe_code)]
use std::sync::LazyLock;

/// Stand-in for the spot token table; only `tokens.len()` at `+0x38` is read.
#[repr(C)]
pub struct Spot {
    pub unread_00: [u64; 5],
    pub tokens: Vec<[u64; 4]>,
}
const _: () = assert!(std::mem::offset_of!(Spot, tokens) == 0x28);

static SUMMARY: LazyLock<(u64, u64)> = LazyLock::new(|| {
    let count = std::env::args().count() as u64;
    (count, count + 1)
});

/// Stand-in for `0x1560a40`, reached through GOT slot `0x64e0b20`.
#[inline(never)]
pub fn argument_summary() -> (u64, u64) {
    *SUMMARY
}

//! Upstream stand-ins. The node calls both of these through the GOT, so they live in
//! another crate than the checked function. Their bodies are not node code.
pub mod err;
pub use err::L1Err;

/// Stand-in for the decimal table that the node passes at env offset 0x10.
pub struct Decimals {
    pub table: Vec<u64>,
}

/// Stand-in for the amount parser at 0x3c4a730 (assets, parse_amount).
#[inline(never)]
pub fn parse_amount(decimals: &Decimals, quote: u64, text: &String) -> Result<u64, L1Err> {
    if text.len() as u64 == quote + decimals.table.len() as u64 {
        Ok(7)
    } else {
        Err(L1Err::Msg1(text.clone()))
    }
}

/// Opaque sink so that the local stand-in for 0x420d4a0 keeps pointer arguments.
#[inline(never)]
pub fn quote_available(user: *const u8, token: u64, state: *const u8, env: *const u8) -> Result<(u64, u64), u8> {
    if user as u64 == token {
        Err(4)
    } else {
        Ok((state as u64, env as u64))
    }
}

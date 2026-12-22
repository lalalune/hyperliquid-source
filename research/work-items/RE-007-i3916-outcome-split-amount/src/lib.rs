//! Outcome split amount check, node 115 function 0x3c00bd0 (risk 3916).
use outcome_split_ext::{parse_amount, Decimals};

pub struct User(pub [u8; 20]);

/// Spot state stand-in. 0x420d4a0 reads its pair index map at offset 0x90;
/// only the pointer is passed here.
pub struct SpotState {
    pub pairs: Vec<u64>,
}

#[repr(C)]
pub struct Env {
    pub a: u64,
    pub b: u64,
    pub decimals: Decimals,
}

/// Stand-in for 0x420d4a0: the outcome quote token and the available
/// balance (minimum of two). It is a direct call in the node, so it is local
/// to this crate.
#[inline(never)]
fn quote_available(user: &User, token: u64, state: &SpotState, env: &Env) -> Result<(u64, u64), u8> {
    outcome_split_ext::quote_available(
        user as *const User as *const u8,
        token,
        state as *const SpotState as *const u8,
        env as *const Env as *const u8,
    )
}

impl SpotState {
    /// 0x3c00bd0. Err(8) when the quote lookup fails; Ok(None) without an
    /// amount; Err(1) when the amount does not parse or is not a multiple of
    /// 1000; Err(3) when the available balance is below amount / 1000.
    pub fn outcome_split_amount(
        &self,
        user: &User,
        token: u64,
        amount: Option<&String>,
        env: &Env,
    ) -> Result<Option<u64>, u8> {
        let (quote, available) = match quote_available(user, token, self, env) {
            Ok(v) => v,
            Err(_) => return Err(8),
        };
        let wei = amount
            .map(|a| parse_amount(&env.decimals, quote, a))
            .transpose()
            .map_err(|_| 1)?;
        if let Some(wei) = wei {
            if !wei.is_multiple_of(1000) {
                return Err(1);
            }
            if available < wei / 1000 {
                return Err(3);
            }
        }
        Ok(wei)
    }
}

// Build scaffolding, not node code: other users of the parser in this crate
// keep drop_in_place::<L1Err> out of line, as 0x3d08df0 is in the node.
pub fn keep_is_ok(d: &Decimals, s: &String) -> bool {
    parse_amount(d, 1, s).is_ok()
}
pub fn keep_unwrap_or(d: &Decimals, s: &String) -> u64 {
    parse_amount(d, 2, s).unwrap_or(3)
}
pub fn keep_ok(d: &Decimals, s: &String) -> Option<u64> {
    parse_amount(d, 4, s).ok()
}
pub fn keep_match(d: &Decimals, s: &String) -> u64 {
    match parse_amount(d, 5, s) {
        Ok(v) => v,
        Err(e) => {
            std::hint::black_box(&e);
            9
        }
    }
}

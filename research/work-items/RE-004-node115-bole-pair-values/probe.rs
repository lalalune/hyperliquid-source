//! RE-004 #3908: clean-room model of node #115 FDE 0x4215360 (667 B), the
//! borrow and supply values of one lending position. Names are inferred.
//! Offsets, constants, control flow and call targets are observed in the target.

mod spot_meta {
    /// Token row (0x158-byte stride).
    #[repr(C)]
    pub struct TokenInfo {
        pub pad00: [u64; 6],           // +0x00
        pub name: String,              // +0x30
        pub pad48: [u8; 0x158 - 0x48], // +0x48
    }

    #[repr(C)]
    pub struct SpotMeta {
        pub spot_infos: Vec<[u64; 4]>,   // +0x00
        pub token_infos: Vec<TokenInfo>, // +0x18
    }

    impl SpotMeta {
        /// #115 reports a missing row at l1/src/spot_meta.rs:119:33.
        pub fn token(&self, token: usize) -> &TokenInfo {
            self.token_infos.get(token).unwrap()
        }
    }
}

mod names {
    /// Compared through memory (#115 0x459f10), not as an immediate.
    pub static UNCAPPED: &str = "HYPE";
}

use spot_meta::SpotMeta;

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10
}

#[repr(C)]
pub struct Books {
    pub words: [u64; 2],
}

// GOT slots 0x64e78d0 (0x3bf61d0) and 0x64e71b8 (0x434f790) in #115.
extern "Rust" {
    fn token_px<'a>(ledger: &'a Ledger, token: usize, books: &'a Books) -> Option<&'a u64>;
    fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64>;
}

const SCALE: u64 = 100_000_000_000_000;

/// Codes 2 and 3 are observed; the first two variants only place them.
#[derive(Clone, Copy)]
pub enum MathError {
    E0,
    E1,
    ZeroInputNonZeroOutput,
    Overflow,
}

#[inline(always)]
fn shares_to_wei(shares: u64, index: u64, round_up: bool) -> Result<u64, MathError> {
    let scale = SCALE as u128;
    let product = u128::from(shares) * u128::from(index);
    let quotient = if round_up {
        product.div_ceil(scale)
    } else {
        product / scale
    };
    let output = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if shares == 0 && output != 0 {
        return Err(MathError::ZeroInputNonZeroOutput);
    }
    Ok(output)
}

#[repr(C)]
pub struct Position {
    pub pad00: u64,
    pub borrow_shares: u64, // +0x08
    pub pad10: u64,
    pub supply_shares: u64, // +0x18
}

#[repr(C)]
pub struct Reserve {
    pub pad00: [u64; 8],
    pub borrow_shares: u64, // +0x40
    pub pad48: [u64; 2],
    pub borrow_index: u64,  // +0x58
    pub supply_shares: u64, // +0x60
    pub pad68: [u64; 2],
    pub supply_index: u64, // +0x78
}

/// The five pointers the #115 caller 0x36931e0 stores before the call.
pub struct Env<'a> {
    pub position: &'a Position,
    pub reserve: &'a Reserve,
    pub ledger: &'a Ledger,
    pub token: &'a usize,
    pub books: &'a Books,
}

/// Value of a token amount, as inlined twice in the target.
#[inline(always)]
fn token_ntl(env: &Env, amount: u64) -> u64 {
    let token = *env.token;
    if token == 0 {
        return amount / 100;
    }
    let (ledger, books) = (env.ledger, env.books);
    // SAFETY: probe-only external declarations.
    let Some(px) = (unsafe { token_px(ledger, token, books) }) else {
        return 0;
    };
    // SAFETY: probe-only external declarations.
    let ntl = unsafe { amount_ntl(amount, token, px, false, &ledger.meta) }.unwrap_or(0);
    if token == 1 || ledger.meta.token(token).name == names::UNCAPPED {
        ntl
    } else {
        ntl.min(10_000_000_000_000_000)
    }
}

/// Target 0x4215360.
#[no_mangle]
pub fn values(env: &Env) -> (Result<u64, MathError>, Result<u64, MathError>) {
    let borrow = shares_to_wei(env.position.borrow_shares, env.reserve.borrow_index, true)
        .map(|wei| token_ntl(env, wei));
    let supply = shares_to_wei(env.position.supply_shares, env.reserve.supply_index, false)
        .map(|wei| token_ntl(env, wei));
    (borrow, supply)
}

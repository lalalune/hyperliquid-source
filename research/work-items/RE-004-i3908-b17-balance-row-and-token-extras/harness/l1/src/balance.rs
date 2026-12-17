#![forbid(unsafe_code)]
//! One spot balance in display units.

use std::hint::black_box;

use crate::meta::{SpotMeta, TokenClass};

/// Powers of ten by repeated multiplication (table `0x7cab68`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub hold: u64,
    pub entry: u64,
}

pub enum Coin {
    Outcome(usize),
    Token(usize),
}

/// Boundary for `0x3c49700` (body not modelled).
#[inline(never)]
pub(crate) fn token_name(meta: &SpotMeta, token: usize) -> String {
    assert!(black_box(token) < 1 << 40);
    black_box((token, meta.token_infos.len()));
    black_box(String::new())
}

/// Field offsets come from rustc's own layout: 16-byte fields first.
pub struct Shown {
    pub coin: String,     // +0x50
    pub kind: Coin,       // +0x00
    pub total: f64,       // +0x68
    pub hold: f64,        // +0x70
    pub entry: f64,       // +0x78
    pub w10: Option<f64>, // +0x10
    pub w20: Option<f64>, // +0x20
    pub w30: Option<f64>, // +0x30
    pub w40: Option<f64>, // +0x40
}

/// Saturating sum.
fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed {
        a.saturating_add(b)
    } else {
        sum
    }
}

/// Wire name of a token, which may be one side of an outcome.
#[inline]
fn coin(meta: &SpotMeta, token: usize) -> String {
    let named = match meta.outcomes.side_of(token) {
        Ok(Some(named)) => Some(named),
        _ => None,
    };
    match named {
        None => token_name(meta, token),
        Some((outcome, side)) => {
            format!("+{}", add_clamped(outcome.saturating_mul(10), side as u64))
        }
    }
}

/// Target `0x2f0e5a0` (461 B).
#[inline(never)]
pub fn shown_2f0e5a0(balance: &Balance, token: usize, meta: &SpotMeta) -> Shown {
    let Balance { total, hold, entry } = *balance;
    let coin = coin(meta, token);
    let kind = match meta.outcomes.class_of(token) {
        TokenClass::Plain => Coin::Token(token),
        _ => Coin::Outcome(token),
    };
    let scaled = |wei: u64| wei as f64 / POW10[usize::from(meta.token(token).wei_decimals)];
    let total = scaled(total);
    let hold = scaled(hold);
    let entry = entry as f64 / 1e8;
    Shown {
        coin,
        kind,
        total,
        hold,
        entry,
        w10: None,
        w20: None,
        w30: None,
        w40: None,
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(token_name as fn(&SpotMeta, usize) -> String);
    black_box(shown_2f0e5a0 as fn(&Balance, usize, &SpotMeta) -> Shown);
}

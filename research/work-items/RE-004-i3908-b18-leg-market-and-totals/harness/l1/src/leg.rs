#![forbid(unsafe_code)]
//! Signed amount of one spot pair in display units, with the token it is in.

use std::hint::black_box;

use crate::meta::{Outcomes, SpotMeta};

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

/// Boundary for `0x4217e60` (registered separately, body not modelled here).
#[inline(never)]
fn leg_rounded(amount: u64, token: usize, px: u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    assert!(black_box(token) < 1 << 40);
    black_box((amount, px, up, meta.token_infos.len()));
    black_box(None)
}

/// Boundary for `0x47172c0` (body not modelled).
#[inline(never)]
fn hash_token(k0: u64, k1: u64, token: usize) -> u64 {
    black_box((k0, k1));
    black_box(token as u64)
}

/// Boundary for `0x3ed2180` (body not modelled).
#[inline(never)]
fn probe(map: &Outcomes, hash: u64, token: &usize) -> Option<usize> {
    assert!(black_box(*token) < 1 << 40);
    black_box((map.entries.len(), hash));
    black_box(None)
}

impl Outcomes {
    #[inline]
    fn index_of(&self, token: &usize) -> Option<usize> {
        match self.entries.as_slice() {
            [] => None,
            [only] => (*token == only.token).then_some(0),
            _ => probe(self, hash_token(self.keys.0, self.keys.1, *token), token),
        }
    }

    #[inline]
    fn get(&self, token: &usize) -> Option<&u64> {
        let index = self.index_of(token)?;
        Some(&self.entries[index].value)
    }
}

impl SpotMeta {
    /// Whether the first token of a spot pair has an outcome entry.
    #[inline]
    fn outcome_spot(&self, spot: usize) -> bool {
        let base = self.spot(spot).tokens[0];
        self.outcomes.get(&base).is_some()
    }
}

#[repr(C)]
pub struct Shown {
    pub value: Option<f64>, // +0x00
    pub coin: String,       // +0x10
}

#[inline]
fn shown_wei(wei: u64, token: usize, meta: &SpotMeta) -> f64 {
    wei as f64 / POW10[usize::from(meta.token(token).wei_decimals)]
}

/// Target `0x3d1a320` (562 B).
#[inline(never)]
pub fn shown_leg_3d1a320(meta: &SpotMeta, amount: i64, side: bool, px: u64, spot: usize) -> Shown {
    let row = meta.spot(spot);
    let (value, token) = if meta.outcome_spot(spot) {
        let quote = row.tokens[1];
        (Some(amount as f64 / 1e8), quote)
    } else {
        let negative = amount < 0;
        let sign = if negative { -1.0 } else { 1.0 };
        let size = amount.unsigned_abs();
        if negative != side {
            let quote = row.tokens[1];
            (Some(sign * shown_wei(size, quote, meta)), quote)
        } else {
            let base = row.tokens[0];
            let value = if px == 0 {
                Some(0.0)
            } else {
                leg_rounded(size, base, px, false, meta).map(|wei| sign * shown_wei(wei, base, meta))
            };
            (value, base)
        }
    };
    Shown { value, coin: SpotMeta::token_name(token, meta) }
}

#[inline(never)]
pub fn anchor() {
    black_box(leg_rounded as fn(u64, usize, u64, bool, &SpotMeta) -> Option<u64>);
    black_box(shown_leg_3d1a320 as fn(&SpotMeta, i64, bool, u64, usize) -> Shown);
    black_box(probe as fn(&Outcomes, u64, &usize) -> Option<usize>);
    black_box(hash_token as fn(u64, u64, usize) -> u64);
}

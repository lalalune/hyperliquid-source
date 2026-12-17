//! RE-004 clean-room model of node 115 FDE 0x37bf640 (491 B), the out-of-line
//! `Map<slice::Iter<Row>, F>::fold` behind `rows.iter().map(..).collect::<Vec<(String, f64)>>()`.
//!
//! Observed in the target: 24-byte rows (asset at +0, signed amount at +8, +0x10 never read);
//! a 32-byte token record (String name at +0, decimals byte at +0x1d) in a Vec at meta+0;
//! dex id at meta+0x50 compared with asset / 10000; bounds check of asset % 10000 against the
//! token count; name clone (dangling 1 when empty); amount == 0 gives 0.0, otherwise
//! amount as f64 / table[decimals] from a private 256-entry f64 power-of-ten table; an
//! Option unwrap panic when the lookup failed and the amount is nonzero.
//! Inferred (names, field types): every identifier below. The Cell in Row is a stand-in for
//! whatever makes the real row type non-Freeze: without it rustc marks the closure argument
//! noalias and LLVM hoists the amount load above the allocation (501-byte body).
use std::hint::black_box;

const fn decimal_divisors<const N: usize>() -> [f64; N] {
    let mut d = [1.0; N];
    let mut i = 1;
    while i < N {
        d[i] = d[i - 1] * 10.0;
        i += 1;
    }
    d
}

const POW10: [f64; 256] = decimal_divisors();

#[repr(C)]
pub struct Token {
    pub name: String,
    pub pad: [u8; 5],
    pub wei_decimals: u8,
    pub pad2: [u8; 2],
}

#[repr(C)]
pub struct Meta {
    pub tokens: Vec<Token>,
    pub pad: [u64; 7],
    pub dex: u64,
}

#[repr(C)]
pub struct Row {
    pub asset: u64,
    pub amt: i64,
    pub extra: std::cell::Cell<u64>,
}

impl Meta {
    fn token(&self, asset: u64) -> Option<&Token> {
        if asset / 10000 != self.dex {
            return None;
        }
        self.tokens.get((asset % 10000) as usize)
    }
}

#[inline(never)]
pub fn names(meta: &Meta, rows: &[Row]) -> Vec<(String, f64)> {
    rows.iter()
        .map(|r| {
            let t = meta.token(r.asset);
            let name = t.map(|t| t.name.clone()).unwrap_or_default();
            let v = if r.amt == 0 { 0.0 } else { let d = POW10[t.unwrap().wei_decimals as usize]; r.amt as f64 / d };
            (name, v)
        })
        .collect()
}

pub fn anchor_tm(m: &Meta, v: &[Row]) {
    black_box(names(black_box(m), black_box(v)));
}

// SPDX-License-Identifier: MIT
//! RE-004 #3908, Linux x86-64 node #115: Vec::push of a 0x158-byte spot token record.
//! Only the size and the presence of drop glue are modeled; the field list is a stand-in.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

pub struct TokenInfo {
    pub name: String,
    pub spots: Vec<u64>,
    pub full_name: Option<String>,
    pub balances: Option<BTreeMap<u64, u64>>,
    pub pad: [u64; 30],
}

#[inline(never)]
pub fn push_token(v: &mut Vec<TokenInfo>, t: TokenInfo) {
    v.push(t);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(n: u64) -> TokenInfo {
        TokenInfo { name: n.to_string(), spots: vec![n], full_name: None, balances: None, pad: [n; 30] }
    }

    #[test]
    fn record_size_and_order() {
        assert_eq!(std::mem::size_of::<TokenInfo>(), 0x158);
        let mut v = Vec::new();
        for n in 0..5 {
            push_token(&mut v, token(n));
        }
        assert_eq!(v.iter().map(|t| t.spots[0]).collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
    }
}

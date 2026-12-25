//! Collectors over token amounts kept in an `L1Map` (a sorted `VecDeque` or a `BTreeMap`).
#[cfg(not(test))]
mod jem;
mod l1_map;

use callee::class_token;
use l1_map::L1Map;
use std::{collections::BTreeSet, hint::black_box};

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
pub struct TokenInfo {
    head: [u8; 0x49],
    wei_decimals: u8,
    tail: [u8; 0x158 - 0x4a],
}
const _: () = assert!(size_of::<TokenInfo>() == 0x158);

#[repr(C)]
pub struct SpotMeta {
    a: [u64; 3],
    tokens: Vec<TokenInfo>,
    b: [u64; 3],
    classes: [u64; 4],
}

impl SpotMeta {
    #[inline]
    fn token(&self, token: u64) -> &TokenInfo {
        self.tokens.get(token as usize).unwrap()
    }
    #[inline]
    fn to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POW10[self.token(token).wei_decimals as usize]
    }
    #[inline]
    fn human(&self, token: u64, wei: u64) -> f64 {
        class_token(&self.classes, token);
        self.to_f64(token, wei)
    }
}

/// 0x235e200: the amounts of the tokens in `set`, in units of the token.
#[inline(never)]
pub fn listed_amounts(amounts: &L1Map<u64, u64>, set: &BTreeSet<u64>, meta: &SpotMeta) -> Vec<(u64, f64)> {
    amounts.iter().filter(|(token, _)| set.contains(token)).map(|(token, wei)| (*token, meta.human(*token, *wei))).collect()
}

pub fn keep() -> usize {
    black_box(listed_amounts as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(decimals: &[u8]) -> SpotMeta {
        let token = |&wei_decimals| TokenInfo { head: [0; 0x49], wei_decimals, tail: [0; 0x158 - 0x4a] };
        SpotMeta { a: [0; 3], tokens: decimals.iter().map(token).collect(), b: [0; 3], classes: [0; 4] }
    }

    #[test]
    fn listed_amounts_keep_order_and_scale() {
        let meta = meta(&[0, 2, 8]);
        let set = BTreeSet::from([0, 2, 9]);
        let mut amounts = L1Map::new();
        assert_eq!(listed_amounts(&amounts, &set, &meta), []);
        for (token, wei) in [(2, 150_000_000), (1, 7), (0, 3)] {
            amounts.insert(token, wei);
        }
        assert_eq!(listed_amounts(&amounts, &set, &meta), [(0, 3.0), (2, 1.5)]);
    }

    #[test]
    fn listed_amounts_of_a_tree() {
        let meta = meta(&[1; 100]);
        let set: BTreeSet<u64> = (0..100).step_by(3).collect();
        let mut amounts = L1Map::new();
        (0..100).for_each(|token| drop(amounts.insert(token, token * 10)));
        assert!(amounts.is_large());
        assert_eq!(listed_amounts(&amounts, &set, &meta), (0..100).step_by(3).map(|t| (t, t as f64)).collect::<Vec<_>>());
    }

    #[test]
    #[should_panic]
    fn listed_amounts_need_a_token_row() {
        let mut amounts = L1Map::new();
        amounts.insert(5, 1);
        listed_amounts(&amounts, &BTreeSet::from([5]), &meta(&[1]));
    }
}

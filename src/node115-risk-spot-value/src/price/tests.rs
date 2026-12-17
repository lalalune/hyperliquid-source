// SPDX-License-Identifier: MIT
use super::*;
use crate::{SmallMap, SpotUserState, TokenBalance, TokenInfo, Wei};
use std::mem::{offset_of, size_of};

#[derive(Default)]
struct Trace {
    prices: Vec<usize>,
    combined: Vec<(u64, u64, usize)>,
    values: Vec<(u64, usize, u64, bool)>,
}

impl PriceOps for Trace {
    fn price(&mut self, _: &SpotClearinghouse, market: usize) -> u64 {
        self.prices.push(market);
        market as u64
    }
    fn combine(&mut self, q: u64, b: u64, m: usize, _: &SpotClearinghouse) -> u64 {
        self.combined.push((q, b, m));
        17
    }
    fn value(&mut self, _: &SpotClearinghouse, a: u64, t: usize, px: u64, f: bool) -> Option<u64> {
        self.values.push((a, t, px, f));
        a.checked_mul(px)
    }
}

fn fixture() -> SpotClearinghouse {
    SpotClearinghouse {
        head: [0; 16],
        markets: [0, 2, 3, 0, 0].map(|quote| [0, quote, 0, 0]).into(),
        tokens: [vec![], vec![1, 2], vec![2, 0], vec![4]]
            .map(|markets| TokenInfo {
                head: [0; 6],
                name: String::new(),
                before_markets: [0; 8],
                markets,
                tail: [0; 0x158 - 0x68],
            })
            .into(),
        gap: [0; 24],
        first: Default::default(),
        second: Default::default(),
        unknown: [0; 72],
        records: Default::default(),
        mid: [0; 0x370 - 0x178],
        user_states: Default::default(),
    }
}

#[test]
fn layout() {
    type Sc = SpotClearinghouse;
    assert_eq!(offset_of!(Sc, markets), 0x10);
    assert_eq!(offset_of!(Sc, tokens), 0x28);
    assert_eq!(offset_of!(Sc, first), 0x58);
    assert_eq!(offset_of!(Sc, second), 0xa0);
    assert_eq!(offset_of!(Sc, records), 0x130);
    assert_eq!(offset_of!(Sc, user_states), 0x370);
    assert_eq!(size_of::<TokenInfo>(), 0x158);
    assert_eq!(offset_of!(TokenInfo, markets), 0x50);
    assert_eq!(size_of::<Market>(), 32);
}

#[test]
fn direct_wins_and_stops_before_bad_index() {
    let mut sc = fixture();
    sc.tokens[1].markets.extend([3, 4, 99]);
    let mut trace = Trace::default();
    assert_eq!(sc.token_px(1, &mut trace), std::num::NonZeroU64::new(3));
    assert_eq!(trace.prices, [3]);
    assert!(trace.combined.is_empty());
    assert_eq!(sc.token_px(2, &mut trace), None);
    assert_eq!(trace.prices, [3, 0]);
}

#[test]
fn only_first_fallback_no_recursion() {
    let mut sc = fixture();
    let mut trace = Trace::default();
    sc.tokens[2].markets = vec![2];
    assert_eq!(sc.token_px(1, &mut trace), None);
    sc.tokens[1].markets.clear();
    assert_eq!(sc.token_px(1, &mut trace), None);
    sc.tokens.clear();
    assert_eq!(sc.token_px(0, &mut trace), None);
    assert!(trace.prices.is_empty());
}

#[test]
fn zero_quote_still_combines_and_reaches_fold() {
    let mut sc = fixture();
    let mut trace = Trace::default();
    let mut state = SpotUserState::default();
    state.balances = SmallMap::Small(
        [0, 1, 2]
            .map(|t| {
                (
                    t,
                    TokenBalance {
                        total_wei: Wei(199),
                        ..Default::default()
                    },
                )
            })
            .into(),
    );
    sc.user_states.insert([7; 20], state);
    assert_eq!(sc.spot_value(&[7; 20], &mut trace), 1 + 199 * 17);
    assert_eq!(trace.prices, [0, 1, 0]);
    assert_eq!(trace.combined, [(0, 1, 1)]);
    assert_eq!(trace.values, [(199, 1, 17, false)]);
}

#[test]
fn matching_chain_suppresses_before_token_bounds() {
    let mut sc = fixture();
    let mut trace = Trace::default();
    for t in [3, 99] {
        sc.first.insert(t, 8);
        assert_eq!(sc.token_px(3, &mut trace), std::num::NonZeroU64::new(4));
        sc.second.insert(8, 9);
        sc.records.insert(
            9,
            Record {
                prefix: [0; 4],
                link: 9,
                suffix: [0; 8],
            },
        );
        assert_eq!(sc.token_px(3, &mut trace), std::num::NonZeroU64::new(4));
        sc.records.get_mut(&9).unwrap().link = 8;
        assert_eq!(sc.token_px(t, &mut trace), None);
        sc.records.clear();
    }
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_quote_market() {
    let mut sc = fixture();
    sc.tokens[2].markets = vec![5];
    sc.token_px(1, &mut Trace::default());
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_quote_token() {
    let mut sc = fixture();
    sc.markets[1][1] = 4;
    sc.token_px(1, &mut Trace::default());
}

#[test]
fn missing_conversion_and_cap_in_tree_fold() {
    let mut sc = fixture();
    let mut trace = Trace::default();
    let mut state = SpotUserState::default();
    state.balances = SmallMap::Large(
        [(1, u64::MAX), (3, 2_500_000_000_000_001)]
            .map(|(t, amount)| {
                (
                    t,
                    TokenBalance {
                        total_wei: Wei(amount),
                        ..Default::default()
                    },
                )
            })
            .into(),
    );
    sc.user_states.insert([7; 20], state);
    assert_eq!(sc.spot_value(&[7; 20], &mut trace), 10_000_000_000_000_000);
    sc.tokens[3].name = "HYPE".into();
    assert_eq!(sc.spot_value(&[7; 20], &mut trace), 10_000_000_000_000_004);
    assert_eq!(trace.values.len(), 4);
}

//! Logical table projection for the spot arm of #115 0x46aac00.
use std::collections::{BTreeMap, BTreeSet};

const OUTCOME_BASE: u64 = 100_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Bounds {
    Token,
    Market,
}

/// A miss is an ordinary 0x195. Invalid table references take cold exits.
pub trait Lookup {
    fn resolve(self, key: u64) -> Result<Option<u64>, Bounds>;
}

impl<F: FnOnce(u64) -> Option<u64>> Lookup for F {
    fn resolve(self, key: u64) -> Result<Option<u64>, Bounds> {
        Ok(self(key))
    }
}

pub struct SpotRegistry<'a> {
    /// First qword of each 32-byte market.
    pub first_tokens: &'a [u64],
    /// Token rows (stride 0x158), vector at +0x58/+0x60.
    pub token_markets: &'a [&'a [u64]],
    /// Outcome ID to the token indices at +0x18 and +0x38.
    pub outcomes: &'a BTreeMap<u64, [u64; 2]>,
    pub token_outcomes: &'a BTreeMap<u64, u64>,
    /// The ordered set tested first by 0x3c07600.
    pub excluded: &'a BTreeSet<u64>,
}

impl SpotRegistry<'_> {
    /// #115 0x3c07600. The set takes precedence over a live outcome.
    pub(super) fn token_class(&self, token: u64) -> u8 {
        if self.excluded.contains(&token) {
            return 1;
        }
        match self.token_outcomes.get(&token) {
            None => 0,
            Some(id) => 1 + u8::from(self.outcomes.contains_key(id)),
        }
    }

    /// 0x3c087b0 returns a side below two only for matching pairs.
    /// Other tags leave the market index as the comparison key.
    fn reverse(&self, market: u64, token: u64) -> u64 {
        let Some(&id) = self.token_outcomes.get(&token) else {
            return market;
        };
        let Some(pair) = self.outcomes.get(&id) else {
            return market;
        };
        let Some(side) = pair.iter().position(|&t| t == token) else {
            return market;
        };
        id.saturating_mul(10)
            .saturating_add(side as u64)
            .saturating_add(OUTCOME_BASE)
    }
}

impl Lookup for &SpotRegistry<'_> {
    fn resolve(self, key: u64) -> Result<Option<u64>, Bounds> {
        if key < OUTCOME_BASE {
            let Some(&token) = self.first_tokens.get(key as usize) else {
                return Ok(None);
            };
            // 0x46aa5b9 accepts only zero from 0x3c07600. Even a
            // dangling token-to-outcome association returns nonzero.
            if self.token_class(token) != 0 {
                return Ok(None);
            }
            return Ok(Some(key));
        }

        let encoded = key - OUTCOME_BASE;
        let Some(&token) = self
            .outcomes
            .get(&(encoded / 10))
            .and_then(|pair| pair.get((encoded % 10) as usize))
        else {
            return Ok(None);
        };
        let &[market] = *self
            .token_markets
            .get(token as usize)
            .ok_or(Bounds::Token)?
        else {
            return Ok(None);
        };
        let &first = self
            .first_tokens
            .get(market as usize)
            .ok_or(Bounds::Market)?;
        Ok((self.reverse(market, first) == key).then_some(market))
    }
}

#[test]
fn reverse_prefers_first_side_and_saturates() {
    let registry = SpotRegistry {
        first_tokens: &[],
        token_markets: &[],
        outcomes: &[(9, [7, 7]), (u64::MAX, [8, 9])].into(),
        token_outcomes: &[(7, 9), (8, u64::MAX)].into(),
        excluded: &BTreeSet::new(),
    };
    assert_eq!(registry.reverse(0, 7), 100_000_090);
    assert_eq!(registry.reverse(0, 8), u64::MAX);
    assert_eq!(registry.reverse(42, 6), 42);
}

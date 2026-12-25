//! `cumLedger` of `webData2` and `webData3`: what each user moved in and out.
//!
//! #115 keeps it in cents at +0x10 of the user row. `0x2a8a8e0` is the only
//! writer in the layout of signed actions, and each call truncates its own
//! amount to cents. The writers and what each one adds:
//! `research/work-items/RE-015-i3921-cum-ledger-writers-115`. The counter
//! itself is [`Claims::values`], where `claimRewards` already adds.

use std::collections::BTreeSet;

use action_dispatch::rewards::account_value;
use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;

use crate::block_actions::{Claims, ReplayLedger};
use crate::ledgers::{put, take};

/// One call of `0x2a8a8e0`, or the cents of a handler that adds them up itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Move {
    /// 6 decimals.
    Usd(Address, i64),
    Cents(Address, i64),
    Spot { user: Address, token: usize, wei: u64, debit: bool },
}

pub(crate) type Moves = Vec<Move>;

/// For whom the counter is right.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct Coverage {
    /// Every move since the first block was counted. A file from before the
    /// counter was kept does not say what it left out.
    pub kept: bool,
    /// Users with a move of a token in a spot pair. `0x3bf61d0` prices it from
    /// the books, and the price is not known here.
    pub unpriced: BTreeSet<Address>,
    /// Moves of 0 cents were recorded too since the first block, so a user with neither a counter nor a
    /// charged action has no row.
    pub rows: bool,
}

impl Coverage {
    pub fn genesis() -> Self {
        Self { kept: true, unpriced: BTreeSet::new(), rows: true }
    }

    /// Cents, or `None` if a move may be missing. A user without a row has 0.
    pub fn cents(&self, claims: &Claims, user: &Address) -> Option<i64> {
        let known = self.kept && !self.unpriced.contains(user);
        known.then(|| claims.values.get(user).copied().unwrap_or(0))
    }

    /// `in_pair` tells if a token is the base of a spot pair.
    pub fn apply(
        &mut self,
        claims: &mut Claims,
        spot: &SpotClearinghouse,
        in_pair: impl Fn(usize) -> bool,
        moves: Moves,
    ) {
        for made in moves {
            let (user, cents) = match made {
                Move::Usd(user, amount) => (user, amount / 10_000),
                Move::Cents(user, cents) => (user, cents),
                Move::Spot { user, token, wei, debit } => {
                    let price = match claims.prices.valuation.get(&token) {
                        Some(&price) => price,
                        None if token == 0 => 0,
                        None => {
                            if in_pair(token) {
                                self.unpriced.insert(user);
                            }
                            add(claims, user, 0);
                            continue;
                        }
                    };
                    let decimals = |t: usize| (spot.tokens[t].sz_decimals, spot.tokens[t].wei_decimals);
                    let value = account_value(token, &spot.tokens[token].name, wei, price, decimals);
                    (user, if debit { -value } else { value } / 10_000)
                }
            };
            add(claims, user, cents);
        }
    }

    /// If #115 has a row for `user` in its table. `None` if that is not known. A move adds a row, also one
    /// of 0 cents, and so does the first admitted action of a user. The other calls that insert one:
    /// `research/work-items/RE-012-i11361-user-table-role`.
    pub fn has_row(&self, claims: &Claims, replay: &ReplayLedger, user: &Address) -> Option<bool> {
        let row = claims.values.contains_key(user) || replay.has_usage(user);
        (row || self.rows).then_some(row)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.kept, self.unpriced.iter().copied().collect::<Vec<_>>()));
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (kept, unpriced) = take::<(bool, Vec<Address>)>(input)?;
        Ok(Self { kept, unpriced: unpriced.into_iter().collect(), rows: false })
    }
}

/// `0x2a8a8e0` finds or inserts the row before it adds, so 0 leaves a row too.
fn add(claims: &mut Claims, user: Address, cents: i64) {
    let counter = claims.values.entry(user).or_default();
    *counter = counter.saturating_add(cents);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::spot_clearinghouse::SpotTokenSpec;

    const USER: Address = [1; 20];

    fn spot() -> SpotClearinghouse {
        let token = |name: &str| SpotTokenSpec { name: name.into(), sz_decimals: 0, wei_decimals: 8 };
        SpotClearinghouse { tokens: vec![token("USDC"), token("PURR"), token("ABC")], ..Default::default() }
    }

    /// `0x2a8a910`: each amount is truncated toward zero before it is added.
    #[test]
    fn each_move_is_truncated_to_cents_on_its_own() {
        let (mut claims, mut coverage) = (Claims::default(), Coverage::genesis());
        let moves = vec![Move::Usd(USER, 19_999), Move::Usd(USER, 19_999), Move::Usd(USER, -9_999)];
        coverage.apply(&mut claims, &spot(), |_| false, moves);
        assert_eq!(coverage.cents(&claims, &USER), Some(2));
        coverage.apply(&mut claims, &spot(), |_| false, vec![Move::Cents(USER, i64::MAX)]);
        assert_eq!(coverage.cents(&claims, &USER), Some(i64::MAX));
        assert_eq!(coverage.cents(&claims, &[2; 20]), Some(0));
    }

    #[test]
    fn a_token_counts_only_with_a_known_price() {
        let (mut claims, mut coverage) = (Claims::default(), Coverage::genesis());
        let sent = |token, wei| vec![Move::Spot { user: USER, token, wei, debit: true }];
        // USDC has 8 decimals: 1.23999999 is 123 cents.
        coverage.apply(&mut claims, &spot(), |_| true, sent(0, 123_999_999));
        assert_eq!(coverage.cents(&claims, &USER), Some(-123));
        // Without a pair #115 finds no price, and the value is 0.
        coverage.apply(&mut claims, &spot(), |_| false, sent(2, u64::MAX));
        assert_eq!(coverage.cents(&claims, &USER), Some(-123));
        coverage.apply(&mut claims, &spot(), |token| token == 2, sent(2, 1));
        assert_eq!(coverage.cents(&claims, &USER), None);
    }

    /// The accruals in the observations of `RE-012-i11361-user-table-role`.
    #[test]
    fn a_move_of_nothing_leaves_a_row() {
        let (mut claims, mut coverage) = (Claims::default(), Coverage::genesis());
        let replay = ReplayLedger::default();
        let unknown = |token| Move::Spot { user: [token as u8 + 4; 20], token, wei: 1, debit: false };
        let moves = vec![Move::Usd(USER, 9_999), Move::Cents([2; 20], 0), unknown(1), unknown(2)];
        assert_eq!(coverage.has_row(&claims, &replay, &USER), Some(false));
        coverage.apply(&mut claims, &spot(), |token| token == 2, moves);
        for user in [1, 2, 5, 6] {
            assert_eq!(coverage.has_row(&claims, &replay, &[user; 20]), Some(true), "{user}");
            assert_eq!(claims.values[&[user; 20]], 0);
        }
        assert_eq!(coverage.has_row(&claims, &replay, &[3; 20]), Some(false));
        // An old file does not say which rows it left out.
        let old = Coverage::default();
        assert_eq!(old.has_row(&claims, &replay, &USER), Some(true));
        assert_eq!(old.has_row(&claims, &replay, &[3; 20]), None);
    }

    #[test]
    fn a_file_without_the_mark_gives_no_value() {
        assert_eq!(Coverage::default().cents(&Claims::default(), &USER), None);
        let coverage = Coverage { kept: true, unpriced: [USER].into(), rows: false };
        assert_eq!(Coverage::decode(&mut &coverage.encode()[..]), Ok(coverage));
    }
}

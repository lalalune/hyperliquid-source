//! Registration of a spot pair, as #115's `0x2c53850` does it. Evidence:
//! `research/work-items/RE-004-i3908-spot-pair-registration`.
//!
//! Its callers are spotDeploy's `registerSpot` guard `0x2c56940` ([`SpotPairs::register_spot`]) and
//! the `enableQuoteToken` arm `0x2c52d30`, which gives the token at exchange `+0x88` a pair in the
//! new quote token ([`SpotPairs::list_native_pair`]). hl-node's blocks do not decode `spotDeploy`,
//! so they do not reach this yet.

use std::collections::BTreeMap;

use action_dispatch::gossip_bid::Slot;
use action_dispatch::selection::DispatchError;
use action_dispatch::set_referrer::Moment;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use dex_registry::registry::RegistrationContext;
use l1_shared::decimal_scaler::{Decimal96, ScalerMode, scale_decimal_to_u64};

use crate::quote_tokens::{
    QuoteRow, QuoteTokenState, ReserveAccumulator, TAG_PX_NOT_DECIMAL, copy_reserve, native_pair,
};
use crate::register_asset_fee::{RegistrationCharge, RegistrationFeeEvent, pay_registration_fee};

type Address = [u8; 20];

/// `0x2c53a0c`: the base token has no pair yet and is not the sender's to list.
pub const TAG_NOT_DEPLOYER: u16 = 0xef;
/// `0x2c4e326`: there is no pair deploy auction (exchange `+0x3a80` is 2).
pub const TAG_NO_AUCTION: u16 = 0x190;
/// `0x2c4e3c4` and `0x2c54085`: the sender's balance does not cover the auction's price.
pub const TAG_UNAFFORDABLE: u16 = 0x18f;
/// `0x2c53e43`: the starting price is not a nonzero `u64` in the pair's units.
pub const TAG_BAD_PRICE: u16 = 0x152;
/// `0x3c484fe`: a pair is refused once there are more pairs than this.
pub const MAX_PAIRS: usize = 99_998;
/// `0x7bbfe3` and `0x60e695`
pub const USDC_BASE: &str = "cannot use USDC as base token";
/// `0x7bc000`
pub const NOT_QUOTE_TOKEN: &str = "token is not quote token";
/// `0x7bc018`
pub const UNEXPECTED_FIRST: &str = "unexpected first spot asset";
/// `0x7bc033`
pub const DUPLICATE: &str = "duplicate spot asset";
/// `0x7bc047`
pub const SAME_TOKEN: &str = "cannot use same base and quote token";
/// `0x7bc06b`
pub const TOO_MANY: &str = "too many spots";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairRefusal {
    /// `0xfa` with the token index that is past the token rows (`0x2c56a31`, `0x2c56a54`).
    NoToken(usize),
    /// `0xee` with one of the texts above.
    Text(&'static str),
    Tag(u16),
}

/// A pair record (32 bytes, SpotMeta `+0x00`): base `+0`, quote `+8`, the time it was registered `+0x10`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotPair {
    pub base: usize,
    pub quote: usize,
    pub registered: Moment,
}

/// What the registration reads of a token row besides its decimals and name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairToken {
    /// row `+0x50`: the pairs in which the token is the base
    pub listed: Vec<usize>,
    /// row `+0x142`/`+0x143`
    pub deployer: Option<Address>,
    /// row `+0x118`
    pub deployer_trading_fee_share: u64,
}

/// A new book (`0x23e6390`): empty sides, the pair at `+0x110` and the starting price at `+0x108`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairBook {
    pub spot: usize,
    pub px: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotPairs {
    pub pairs: Vec<SpotPair>,
    /// One per token of the spot ledger.
    pub tokens: Vec<PairToken>,
    /// exchange `+0x3ad8`
    pub books: Vec<PairBook>,
    /// exchange `+0x3a80`: the auction for a pair whose base token already has one. The slot has
    /// the layout of the gossip bids' (`0x3be5790` quotes both); `ip` is not part of it.
    pub deploy_auction: Option<Slot>,
}

/// A successful registration.
#[derive(Clone, Debug, PartialEq)]
pub struct Registered {
    pub spot: usize,
    /// The ledger event of a paid registration.
    pub fee: Option<RegistrationFeeEvent>,
}

/// Who registers: `validator` is `0x36c8430`'s answer, whether the sender signs for a validator
/// of the active epoch.
#[derive(Clone, Copy, Debug)]
pub struct Registrant {
    pub sender: Address,
    pub validator: bool,
}

impl SpotPairs {
    /// spotDeploy's `registerSpot` guard `0x2c56940`: the indices, then the registration at price
    /// 1. `Err` is a #115 panic.
    pub fn register_spot(
        &mut self,
        spot: &mut SpotClearinghouse,
        quote_tokens: &QuoteTokenState,
        by: Registrant,
        (base, quote): (usize, usize),
        now: Moment,
    ) -> Result<Result<Registered, PairRefusal>, String> {
        if base >= self.tokens.len() {
            return Ok(Err(PairRefusal::NoToken(base)));
        }
        if base == 0 {
            return Ok(Err(PairRefusal::Text(USDC_BASE)));
        }
        if quote >= self.tokens.len() {
            return Ok(Err(PairRefusal::NoToken(quote)));
        }
        let one = Decimal96 { negative: false, scale: 0, mantissa: 1 };
        self.register(spot, quote_tokens, by, (base, quote), one, now)
    }

    /// `0x2c53850`. A base token without a pair is free to list, for its deployer only; the zero
    /// address and a validator stand for "no deployer". A base token that has a pair can get
    /// another from any sender, who pays the auction's price; the zero address does not pay.
    ///
    /// A price that is refused takes the pair back (`0x2c53e05`), but a payment that fails does
    /// not: the pair and its book stay (`0x2c54085`). That needs an auction in a token past the
    /// token rows at price zero, since the balance was checked before.
    pub fn register(
        &mut self,
        spot: &mut SpotClearinghouse,
        quote_tokens: &QuoteTokenState,
        by: Registrant,
        (base, quote): (usize, usize),
        px: Decimal96,
        now: Moment,
    ) -> Result<Result<Registered, PairRefusal>, String> {
        let past_rows = || "token past the token rows (l1/src/spot_meta.rs:119:33)".to_string();
        let row = self.tokens.get(base).ok_or_else(past_rows)?;
        let nobody = by.sender == [0; 20];
        let charge = if row.listed.is_empty() {
            if row.deployer != (!by.validator && !nobody).then_some(by.sender) {
                return Ok(Err(PairRefusal::Tag(TAG_NOT_DEPLOYER)));
            }
            None
        } else if nobody {
            None
        } else {
            match self.quote_deploy(spot, by.sender, now)? {
                Ok(charge) => Some(charge),
                Err(tag) => return Ok(Err(PairRefusal::Tag(tag))),
            }
        };
        let index = match self.add_pair(spot, quote_tokens, (base, quote), now)? {
            Ok(index) => index,
            Err(text) => return Ok(Err(PairRefusal::Text(text))),
        };
        // 0x2c53b2a: the quote's wei decimals less the base's size decimals
        let (base_row, quote_row) = (&spot.tokens[base], spot.tokens.get(quote).ok_or_else(past_rows)?);
        let digits = quote_row
            .wei_decimals
            .checked_sub(base_row.sz_decimals)
            .ok_or("sz decimals above the quote's wei decimals (l1/src/spot_meta.rs:1055:9)")?;
        let units = scale_decimal_to_u64(px, ScalerMode::Tolerant, digits).map_or(0, |scaled| scaled.value);
        if units == 0 {
            self.pairs.pop();
            self.tokens[base].listed.pop();
            return Ok(Err(PairRefusal::Tag(TAG_BAD_PRICE)));
        }
        self.books.push(PairBook { spot: index, px: units });
        let fee = match charge {
            None => None,
            Some(charge) => {
                let mut context = RegistrationContext { tag: 0, price: 0, token: charge.token as u64 };
                match pay_registration_fee(spot, by.sender, charge, Some(&mut context)) {
                    Err(tag) => return Ok(Err(PairRefusal::Tag(tag))),
                    Ok(event) => {
                        // 0x2c53ec8: the auction is closed at the price paid
                        if let Some(auction) = &mut self.deploy_auction {
                            auction.paid = Some(context.price);
                        }
                        Some(event)
                    }
                }
            }
        };
        Ok(Ok(Registered { spot: index, fee }))
    }

    /// `0x2c4e2c0` for a payer that is not the zero address, with neither of its flags set and no
    /// limit on the price, as `0x2c53850` calls it.
    fn quote_deploy(
        &self,
        spot: &SpotClearinghouse,
        payer: Address,
        now: Moment,
    ) -> Result<Result<RegistrationCharge, u16>, String> {
        let Some(auction) = &self.deploy_auction else {
            return Ok(Err(TAG_NO_AUCTION));
        };
        let price = match auction.quote(Some(now)) {
            Ok(price) => price,
            Err(DispatchError::Rejected(tag)) => return Ok(Err(tag)),
            Err(other) => return Err(format!("the pair deploy auction: {other:?}")),
        };
        if !spot.spot_hold_fits_total(&payer, auction.token, price) {
            return Ok(Err(TAG_UNAFFORDABLE));
        }
        Ok(Ok(RegistrationCharge { price, token: auction.token, reserve: false }))
    }

    /// `0x3c484f0`: append the pair and list it for its base token.
    fn add_pair(
        &mut self,
        spot: &SpotClearinghouse,
        quote_tokens: &QuoteTokenState,
        (base, quote): (usize, usize),
        now: Moment,
    ) -> Result<Result<usize, &'static str>, String> {
        if self.pairs.len() > MAX_PAIRS {
            return Ok(Err(TOO_MANY));
        }
        if base == quote {
            return Ok(Err(SAME_TOKEN));
        }
        if base == 0 {
            return Ok(Err(USDC_BASE));
        }
        // 0x3c4866b: enabled, not merely present
        if quote_tokens.status.get(&quote).is_none_or(|&status| status == 1) {
            return Ok(Err(NOT_QUOTE_TOKEN));
        }
        let (Some(row), Some(spec)) = (self.tokens.get_mut(base), spot.tokens.get(base)) else {
            return Err("token past the token rows (l1/src/spot_meta.rs:125:37)".into());
        };
        if self.pairs.is_empty() {
            if base != 1 || spec.name != "PURR" {
                return Ok(Err(UNEXPECTED_FIRST));
            }
        } else if self.pairs.iter().any(|p| (p.base, p.quote) == (base, quote) || (p.quote, p.base) == (base, quote)) {
            return Ok(Err(DUPLICATE));
        }
        let index = self.pairs.len();
        self.pairs.push(SpotPair { base, quote, registered: now });
        row.listed.push(index);
        Ok(Ok(index))
    }

    /// `0x2c5315d`..`0x2c53543`, what the `enableQuoteToken` arm does once `quote` is enabled:
    /// unless `native` (exchange `+0x88`) has a pair in it, register one at the price of native's
    /// USDC pair, with the zero address as the sender; then seed the pair's reserve accumulator.
    /// `price` is the spot price of a pair (slot `0x64e4e90`). `Err` is a #115 panic.
    #[allow(clippy::too_many_arguments)]
    pub fn list_native_pair(
        &mut self,
        spot: &mut SpotClearinghouse,
        quote_tokens: &QuoteTokenState,
        native: usize,
        quote: usize,
        reserves: &mut BTreeMap<u64, ReserveAccumulator>,
        now: Moment,
        price: impl FnMut(usize) -> u64,
    ) -> Result<Result<Option<Registered>, PairRefusal>, String> {
        let bases: Vec<usize> = self.pairs.iter().map(|p| p.base).collect();
        let request = native_pair(native, quote, &self.rows(spot), &bases, &self.quotes(), price)?;
        let mut registered = None;
        if let Some(request) = request {
            let Some(px) = request.px else {
                return Ok(Err(PairRefusal::Tag(TAG_PX_NOT_DECIMAL)));
            };
            let px = u8::try_from(px.scale)
                .ok()
                .and_then(|scale| Decimal96::new(px.negative, scale, px.coefficient))
                .ok_or("a price outside the decimal range")?;
            let by = Registrant { sender: [0; 20], validator: false };
            match self.register(spot, quote_tokens, by, (native, quote), px, now)? {
                Ok(done) => registered = Some(done),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        copy_reserve(native, quote, &self.rows(spot), &self.quotes(), reserves)?;
        Ok(Ok(registered))
    }

    fn rows(&self, spot: &SpotClearinghouse) -> Vec<QuoteRow<'_>> {
        self.tokens
            .iter()
            .zip(&spot.tokens)
            .map(|(row, spec)| QuoteRow {
                sz_decimals: spec.sz_decimals,
                wei_decimals: spec.wei_decimals,
                linked_spots: &row.listed,
                deployer_trading_fee_share: row.deployer_trading_fee_share,
            })
            .collect()
    }

    fn quotes(&self) -> Vec<usize> {
        self.pairs.iter().map(|p| p.quote).collect()
    }
}

#[cfg(test)]
#[path = "spot_pairs/tests.rs"]
pub(crate) mod tests;

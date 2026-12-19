//! Settlement of one perp fill side's fee quote into the per-user token ledger of node #115.
//!
//! The fee pass `0x44859a0` writes the quote `0x3c15ba0` to `rsp+0x2a0` (`0x4485d51`,
//! `0x4485d69`) and copies its 0x88 bytes to the fill side at `+0x30` (`0x4486320..0x4486334`).
//! The volume writer `0x44896f0` then reads that record back:
//!
//! - word `+0x00` 2 skips both credits (`0x4489b34`); otherwise the extra credit `0x3c1a3f0` adds
//!   the scaled notional to word `V` of the user's cell (`0x4489b71`);
//! - the distributor record takes the flag 1 only for word `+0x00` = 1 (`0x4489b76`), with the
//!   referral amount `+0x08` and referrer `+0x10`; the builder list `+0x28` (capacity, or
//!   `i64::MIN` for none), its amount `+0x40` and address `+0x48`; debit `+0x60`, rebate `+0x68`
//!   and the trial surcharge `+0x70` (`0x4489cc2`, `0x4489d37`);
//! - `0x46a6860` multiplies the words by 100 (checked: an overflow panics) and the distributor
//!   `0x3c1ae50` adds the scaled trial surcharge to word `T` (`0x3c1af42..0x3c1af52`) and, for a
//!   referred fill, `(debit - rebate) - trial` to `F`, the referral to `r` and to the referrer's
//!   `U`; builder shares and the builder go through `0x3c1a250` (`U` and the second map at
//!   fee state `+0x138`).
//!
//! So word `T` of the fill's collateral token accumulates 100 times the surcharge a user in a fee
//! trial pays over the active rate, and [`crate::token_settlement::apply_batch`] later returns it
//! to `U` (tag 1) or moves it to `token_fees_collected` (tag 0).
//! `RE-004-i3913-perp-fill-trial-ledger` runs `0x44896f0` from entry to return with these
//! functions as target code; [`settle_perp_fill`] reproduces every interpreted case.
//!
//! [`FeeUsers::claim_rewards`] is the claim writer `0x3c17fc0` on the same ledger: it moves `U`
//! into `C` once `U` reaches the token's [`claim_floor`]. `RE-004-i3913-reward-claim-emulation`
//! runs that writer as target code; the method reproduces all six words of every case.

use std::collections::BTreeMap;

use node115_assets::qtys::{OverflowKind, OverflowSink};

use crate::credit::{
    FeeDistributionRecord, FeeScaleError, SECONDARY_SPLIT_DENOM, SECONDARY_SPLIT_MAX_FRAC,
    SecondarySplitRow, float_to_u64_node115,
};
use crate::reward_claim::{Claims, Prices};
use crate::token_settlement::{Address, UserEntry};
use crate::token_state::UserTokenState;

/// Word `+0x00` of a side whose fill carries no fee record (`0x4489b34`).
pub const NO_FEE_RECORD: u64 = 2;

/// Word `+0x00` that marks a referral (`0x4489b76`).
pub const REFERRED: u64 = 1;

/// The 0x88-byte quote record at fill side `+0x30`, as `0x44896f0` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillQuoteRecord {
    /// `+0x00`: 1 referral present, 2 no fee record, anything else no referral.
    pub tag: u64,
    /// `+0x08`, read only for tag 1.
    pub referral_amount: u64,
    /// `+0x10`, read only for tag 1.
    pub referrer: Address,
    /// `+0x28..+0x5c`: share rows, amount `+0x40`, builder `+0x48`; `None` for `i64::MIN`.
    pub builder: Option<(Vec<SecondarySplitRow>, u64, Address)>,
    /// `+0x60`.
    pub debit: u64,
    /// `+0x68`.
    pub rebate: u64,
    /// `+0x70`: the trial surcharge.
    pub trial: u64,
}

impl FillQuoteRecord {
    /// The distributor record `0x44896f0` builds at `rsp+0x90`, before scaling; `None` for tag 2.
    pub fn distribution_record(&self) -> Option<FeeDistributionRecord> {
        if self.tag == NO_FEE_RECORD {
            return None;
        }
        Some(FeeDistributionRecord {
            primary: (self.tag == REFERRED).then_some((self.referrer, self.referral_amount)),
            secondary: self.builder.clone(),
            gross: self.debit,
            rebate: self.rebate,
            protocol: self.trial,
        })
    }
}

/// The user index of the fee state and its second map (`+0x138`, `collected_builder_fees`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeeUsers {
    /// User values in index order. A missing user is appended with an empty value; the vacant
    /// path of the user map is not interpreted.
    pub users: Vec<(Address, UserEntry)>,
    /// `(user, token)` -> amount added by `0x3c1a250`.
    pub collected_builder_fees: BTreeMap<(Address, u64), u64>,
}

impl FeeUsers {
    /// The ledger cell of `user` for `token` (`0x4717c50`/`0x4718060`, then `0x3cd7aa0`).
    pub fn cell(&mut self, user: Address, token: u64) -> &mut UserTokenState {
        let at = match self.users.iter().position(|(address, _)| *address == user) {
            Some(at) => at,
            None => {
                self.users.push((user, UserEntry::default()));
                self.users.len() - 1
            }
        };
        self.users[at].1.tokens.entry(token)
    }

    /// `0x3c1a250`: nothing for 0, else `U` and the second map.
    pub fn credit(&mut self, user: Address, token: u64, amount: u64, sink: &mut impl OverflowSink) {
        if amount == 0 {
            return;
        }
        let cell = self.cell(user, token);
        cell.u = add(cell.u, amount, sink);
        let second = self
            .collected_builder_fees
            .entry((user, token))
            .or_insert(0);
        *second = add(*second, amount, sink);
    }

    /// `0x3c1ae50` on a record already scaled by `0x46a6860`.
    pub fn distribute(
        &mut self,
        user: Address,
        token: u64,
        record: &FeeDistributionRecord,
        sink: &mut impl OverflowSink,
    ) {
        let cell = self.cell(user, token);
        cell.t = add(cell.t, record.protocol, sink);
        if let Some((referrer, amount)) = record.primary {
            let net = sub(record.gross, record.rebate, sink);
            let net = sub(net, record.protocol, sink);
            cell.f = add(cell.f, net, sink);
            cell.r = add(cell.r, amount, sink);
            let other = self.cell(referrer, token);
            other.u = add(other.u, amount, sink);
        }
        if let Some((rows, total, builder)) = &record.secondary
            && *total != 0
        {
            let mut remaining = *total;
            for row in rows {
                let fraction = row.numerator as f64 / SECONDARY_SPLIT_DENOM;
                // The numerator is a u64, so the fraction is never NaN.
                if fraction > SECONDARY_SPLIT_MAX_FRAC {
                    continue;
                }
                let paid = float_to_u64_node115(fraction * *total as f64);
                if paid > remaining {
                    continue;
                }
                self.credit(row.recipient, token, paid, sink);
                remaining -= paid;
            }
            self.credit(*builder, token, remaining, sink);
        }
    }
}

fn add(left: u64, right: u64, sink: &mut impl OverflowSink) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedAdd);
        u64::MAX
    })
}

fn sub(left: u64, right: u64, sink: &mut impl OverflowSink) -> u64 {
    left.checked_sub(right).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedSub);
        0
    })
}

/// `0x44896f0..0x4489dbd` for one side: the extra credit, the checked scaling and the
/// distribution. Returns `Ok(false)` for a side without a fee record. A scaling overflow is a
/// panic in the target; here it returns the error after the extra credit, which the target has
/// already applied when it panics.
pub fn settle_perp_fill(
    fees: &mut FeeUsers,
    user: Address,
    token: u64,
    quote: &FillQuoteRecord,
    extra_credit: u64,
    sink: &mut impl OverflowSink,
) -> Result<bool, FeeScaleError> {
    let Some(record) = quote.distribution_record() else {
        return Ok(false);
    };
    let cell = fees.cell(user, token);
    cell.v = add(cell.v, extra_credit, sink);
    let scaled = record.scale_x100()?;
    fees.distribute(user, token, &scaled, sink);
    Ok(true)
}

/// The numerator of the claim floor (`0x3c1811e` `movl $100000000,%edi`).
pub const CLAIM_UNIT: u64 = 100_000_000;

/// The claim writer `0x3c17fc0` panicked: a token past the list, a negative exponent or a power
/// of ten above `u64` (`0x3c49360`, `0x4217e60`). Rows written before stay written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimFault;

/// The smallest claimable `U` of `token`, `floor(1e8 * 10^(w_k - d_k) / 10^(w_0 - d_k))` with
/// `d`/`w` the token bytes `+0x48`/`+0x49` (`0x3c49360` gives the divisor, `0x4217e60` the
/// quotient); `None` when it does not fit `u64`.
pub fn claim_floor(prices: &Prices, token: u64) -> Result<Option<u64>, ClaimFault> {
    let meta = |index: u64| {
        usize::try_from(index)
            .ok()
            .and_then(|index| prices.0.get(index))
            .ok_or(ClaimFault)
    };
    let power = |width: u8, decimals: u8| {
        width
            .checked_sub(decimals)
            .and_then(|exponent| 10u64.checked_pow(exponent.into()))
            .ok_or(ClaimFault)
    };
    let (first, own) = (meta(0)?, meta(token)?);
    let divisor = power(first.width, own.decimals)?;
    let numerator = u128::from(CLAIM_UNIT) * u128::from(power(own.width, own.decimals)?);
    Ok(u64::try_from(numerator / u128::from(divisor)).ok())
}

impl FeeUsers {
    /// `0x3c17fc0` on user field `"T"`: every row whose `U` is at least its claim floor moves `U`
    /// into `C` (saturating, one report) and is returned as `(token, U)`. A missing user gives
    /// `Empty` without an insertion; nonzero `U` left below the floor gives `Dust`.
    pub fn claim_rewards(
        &mut self,
        user: Address,
        prices: &Prices,
        sink: &mut impl OverflowSink,
    ) -> Result<Claims, ClaimFault> {
        let Some((_, entry)) = self.users.iter_mut().find(|(address, _)| *address == user) else {
            return Ok(Claims::Empty);
        };
        let (mut paid, mut pending) = (Vec::new(), false);
        for (token, cell) in entry.tokens.iter_mut() {
            if cell.u == 0 {
                continue;
            }
            pending = true;
            if let Some(floor) = claim_floor(prices, token)?
                && cell.u >= floor
            {
                let amount = std::mem::take(&mut cell.u);
                cell.c = add(cell.c, amount, sink);
                paid.push((token, amount));
            }
        }
        Ok(if !paid.is_empty() {
            Claims::Paid(paid)
        } else if pending {
            Claims::Dust
        } else {
            Claims::Empty
        })
    }
}

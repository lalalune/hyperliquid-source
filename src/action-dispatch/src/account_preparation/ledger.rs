//! DEX legs issued by account preparation and direct USD class transfers.
//! Only modes 0 (spot source) and 1 (DEX source) reach this boundary.
use super::{AccountState, Address, Admission, Book, Dex, Direction, Risk};
use crate::{
    rewards::{scale, RewardLedger},
    selection::DispatchError::{self, InvalidReference, MissingDexRoot, Quantity, Rejected},
};
use node115_quantity_source::{mode_four, quantity, Context};
use std::collections::{BTreeMap, BTreeSet};

/// Live state beyond the root DEX. Its root counterpart is shared with
/// vaults, request weights and sub-account transfers in AccountState.
#[derive(Debug)]
pub struct NamedDex {
    pub ledger: Context,
    pub aggregate: i64,
    pub price: f64,
}

/// Class-four BLP operations can mutate the same spot balances between
/// DEX legs. An absent BLP table needs no adapter.
pub trait Blp {
    fn tokens(&self) -> &BTreeMap<usize, u64>;
    fn balances(&self, user: Address, token: usize) -> Option<[u64; 2]>;
    fn adjust(&mut self, accounts: &mut AccountState, user: Address, token: usize, mode: u8);
}

#[derive(Default)]
pub struct Ledgers<'a> {
    pub dexes: Vec<Dex>,
    pub other: BTreeMap<usize, NamedDex>,
    /// Present exactly when +0x378 is not the signed minimum.
    pub caps: BTreeMap<usize, i64>,
    /// +0x128 membership on each DEX. Neither leg changes the position count.
    pub touched: BTreeMap<usize, BTreeSet<Address>>,
    pub blp: Option<&'a mut dyn Blp>,
}

// 0x2a83384. An explicit zero disables the entry calculation. Absent
// prices for nonzero tokens use token zero's width and this token's size.
fn entry_price(spot: &RewardLedger, token: usize) -> Result<u64, DispatchError> {
    if token == 0 {
        return Ok(0);
    }
    if let Some(&price) = spot.entry_prices.get(&token) {
        return Ok(price);
    }
    let tokens = &spot.spot.tokens;
    let spec = tokens.get(token).ok_or(InvalidReference(0x38))?;
    tokens[0]
        .wei_decimals
        .checked_sub(spec.sz_decimals)
        .and_then(|d| 10u64.checked_pow(d.into()))
        .ok_or(InvalidReference(0x49))
}

// 0x3bfa910. Invalid conversion metadata can fault after the total and
// hold have changed. Only validate it if the native path calls 0x434f660.
fn spot_delta(
    spot: &mut RewardLedger,
    user: Address,
    token: usize,
    debit: bool,
    wei: u64,
    price: u64,
) -> Result<(), DispatchError> {
    let row = spot
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(token)
        .or_default();
    if !debit {
        spot.credited_tokens.entry(user).or_default().insert(token);
    }
    let mut fault = None;
    row.apply_delta(token, debit, wei, price != 0, |amount| {
        let Some(spec) = spot.spot.tokens.get(token) else {
            fault = Some(InvalidReference(0x38));
            return None;
        };
        if spec.wei_per_lot().is_err() {
            fault = Some(InvalidReference(0x49));
            return None;
        }
        scale::entry(amount, token, price, |_| {
            (spec.sz_decimals, spec.wei_decimals)
        })
    })
    .map_err(|_| InvalidReference(0x3f0))?;
    fault.map_or(Ok(()), Err)
}

impl Book for Ledgers<'_> {
    fn dexes(&self) -> &[Dex] {
        &self.dexes
    }

    fn dex_ledger<'b>(
        &'b mut self,
        accounts: &'b mut AccountState,
        dex: usize,
    ) -> Option<(&'b mut Context, &'b mut i64)> {
        if dex == 0 {
            Some((
                accounts.weight_ledger.as_mut()?,
                &mut accounts.vaults.aggregate,
            ))
        } else {
            let other = self.other.get_mut(&dex)?;
            Some((&mut other.ledger, &mut other.aggregate))
        }
    }

    fn capacity(&self, accounts: &AccountState, dex: usize) -> Option<(i64, i64)> {
        let cap = *self.caps.get(&dex)?;
        let used = if dex == 0 {
            accounts.vaults.aggregate
        } else {
            self.other.get(&dex)?.aggregate
        };
        Some((cap, used))
    }

    fn risk(
        &self,
        accounts: &AccountState,
        user: Address,
        dex: usize,
    ) -> Result<Risk, DispatchError> {
        let ledger = if dex == 0 {
            accounts.weight_ledger.as_ref().ok_or(MissingDexRoot)?
        } else {
            &self.other.get(&dex).ok_or(InvalidReference(0x7c8))?.ledger
        };
        let summary = mode_four(ledger, user).map_err(Quantity)?;
        Ok(Risk {
            value: summary.value,
            required: summary.required,
            baseline: ledger.reserves.get(&user).copied().unwrap_or_default() as i64,
            has_positions: ledger
                .accounts
                .get(&user)
                .is_some_and(|row| !row.positions.is_empty()),
        })
    }

    fn blp_tokens(&self) -> &BTreeMap<usize, u64> {
        static EMPTY: BTreeMap<usize, u64> = BTreeMap::new();
        self.blp.as_deref().map_or(&EMPTY, Blp::tokens)
    }

    fn blp_balances(&self, user: Address, token: usize) -> Option<[u64; 2]> {
        self.blp.as_deref()?.balances(user, token)
    }

    fn adjust_blp(&mut self, accounts: &mut AccountState, user: Address, token: usize, mode: u8) {
        if let Some(blp) = &mut self.blp {
            blp.adjust(accounts, user, token, mode);
        }
    }

    fn transfer(
        &mut self,
        gate: &mut Admission<'_>,
        user: Address,
        dex: usize,
        direction: Direction,
        amount: u64,
    ) -> Result<(), DispatchError> {
        let token = self.dexes.get(dex).ok_or(InvalidReference(0x7c8))?.token;
        // 0x2a830a3. Direct class transfers can reach a vault. The same
        // +0xb7 byte controls borrow/lend supply and withdrawal.
        if let Some(vault) = gate.accounts.vaults.rows.get(&user) {
            if token != 0 || !vault.borrow_lend_enabled {
                return Err(Rejected(0x15));
            }
        } else if gate.overrides.resolve(&user).is_some() {
            // A key-only view proves membership but lacks the permission byte.
            return Err(if token != 0 {
                Rejected(0x15)
            } else {
                InvalidReference(0xb7)
            });
        }
        let units = i64::try_from(amount).map_err(|_| InvalidReference(0x28))?;
        let wei = amount.checked_mul(100).ok_or(Rejected(0x106))?;
        let accounts = &mut *gate.accounts;
        let (ledger, aggregate, price) = if dex == 0 {
            (
                accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?,
                &mut accounts.vaults.aggregate,
                accounts.vaults.price,
            )
        } else {
            let other = self.other.get_mut(&dex).ok_or(InvalidReference(0x7c8))?;
            (&mut other.ledger, &mut other.aggregate, Some(other.price))
        };
        let spot = &mut accounts.rewards;
        // The two guards at 0x2a83171 and 0x2a831a6 precede the zero exit.
        match direction {
            Direction::ToSpot => {
                if quantity(ledger, user).map_err(Quantity)? < amount {
                    return Err(Rejected(0x34));
                }
            }
            Direction::FromSpot => {
                let row = spot
                    .spot
                    .user_states
                    .get(&user)
                    .and_then(|rows| rows.get(&token));
                let (total, hold) = row.map_or((0, 0), |row| (row.total, row.hold));
                if hold.checked_add(wei).is_none_or(|n| n > total) {
                    return Err(Rejected(0x106));
                }
            }
        }
        if amount == 0 {
            return Ok(());
        }
        let price = price.ok_or(InvalidReference(0x4e0))?;
        let product = vaults::finite_clamp_i64(units as f64 * price);
        // 0x2a8329c reaches the checked negation fault before either
        // clamp. Nonfinite products have already become zero.
        if product == i64::MIN {
            return Err(InvalidReference(0x4e0));
        }
        let value = product.clamp(0, i64::MAX / 100) / 10_000;
        let entry = entry_price(spot, token)?;
        let to_spot = direction == Direction::ToSpot;
        if !to_spot {
            // 0x3bf4b00 validates the token count before reserving the
            // hold. A false return jumps to success without any later writes.
            if token >= spot.spot.tokens.len() {
                return Ok(());
            }
            let balance = spot
                .spot
                .user_states
                .get_mut(&user)
                .and_then(|rows| rows.get_mut(&token))
                .ok_or(InvalidReference(0x3f0))?;
            balance.hold += wei;
            spot_delta(spot, user, token, true, wei, entry)?;
        }
        // 0x447db40 and 0x4472ea0 write +0x48 before +0x4a8. The second
        // availability read on withdrawal has identical inputs to the first.
        let delta = if to_spot { -units } else { units };
        self.touched.entry(dex).or_default().insert(user);
        if dex != 0 {
            accounts.vaults.other_dex_users.insert(user);
        }
        let row = ledger.accounts.entry(user).or_default();
        row.base = row.base.saturating_add(delta);
        *aggregate = aggregate.saturating_add(delta);
        if to_spot {
            spot_delta(spot, user, token, false, wei, entry)?;
        }
        // 0x2a83750 and 0x2a83a75 touch only the secondary word.
        gate.state.users.entry(user).or_insert(None);
        let secondary = gate.state.secondary_value.entry(user).or_default();
        *secondary = secondary.saturating_add(if to_spot { -value } else { value });
        Ok(())
    }
}

#[cfg(test)]
mod tests;

//! `spotSend`: a token moves from one spot balance to another.
//!
//! The admission is that of the reconstructed #115 dispatcher (`0x2c09980`,
//! `0x245b750`, `0x2c00460`). The steps of `0x2bfd360` follow below. Evidence:
//! `research/work-items/RE-010-i3929-spot-send`.

use std::collections::BTreeMap;

use action_wire::Address;
use clearinghouse::spot_clearinghouse::{HYPERLIQUIDITY_ADDRESS, SpotClearinghouse, SpotTokenSpec};
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::checks::SpotState;
use exchange::action_dispatch::selection::{ActionView, DispatchError, HandlerArgs, SelectorState};
use exchange::action_dispatch::transfers::Transfer;
use exchange::orchestrator::PerpDexClearinghouse;
use exchange::token_scaling::{TokenDecimals, scale_div_rounded, scaled_mul_div, scaled_percent_div};

use crate::spot_deployment::SpotMarketInputs;
use crate::cum_ledger::{Move, Moves};
use crate::l1_to_evm::{self, Route, ToEvm};
use crate::usd::{self, NATIVE_SYSTEM, TAG_SEND_TO_SELF, TAG_SYSTEM_ADDRESS};
use crate::sub_accounts::SubAccounts;
use crate::user_vaults::Vaults;

/// The tag words of router arms 29 and 33.
const SPOT_SEND: u64 = 0x86 + 29;
const SUB_ACCOUNT_SPOT_TRANSFER: u64 = 0x86 + 33;
const TAG_BLOCKED_DESTINATION: u16 = 0x1c;
const TAG_SPECIAL_DESTINATION: u16 = 0x171;
/// `0x2bfd8a7`: the sender or the receiver is in the freeze set of the token.
const TAG_FROZEN: u16 = 0x16e;
pub(crate) const TAG_BALANCE: u16 = 0x106;
const TAG_NOT_OWNED: u16 = 0xe9;
/// `0x2bfc4e0`: no token can pay the fee for a new account (`0x2bfc8b8`).
pub(crate) const TAG_FEE_UNPAID: u16 = 0x105;
/// `0x2bfc4e0`: the fee in units of a token, or with the amount, overflows (`0x2bfccf4`, `0x2bfcdcc`).
pub(crate) const TAG_FEE_OVERFLOW: u16 = 0x154;

/// `quote_token_to_status` (+0x2e8 of the spot metadata, +0x378 of the exchange): the tokens
/// that can pay the fee for a new account have status 0. The block actions pass it when the
/// state gives it (`Ledgers::quote_tokens`), else `None`. RE-004-i3908-spot-send-fee-paid,
/// RE-004-i3908-quote-token-status.
pub(crate) type QuoteTokens = BTreeMap<usize, u8>;

/// The native token, the tokens that pay fees and the state of the spot market. `None` is a
/// state that hl-node does not know.
pub(crate) type Tokens<'a> = (Option<usize>, Option<&'a QuoteTokens>, Option<&'a SpotMarketInputs>);

/// Index of each token by its identifier, as at +0x268 of the spot metadata.
pub(crate) type TokenIds = BTreeMap<[u8; 16], usize>;

/// The fields of a `spotSend`. #115 uses the time only in what it reports.
#[derive(Debug)]
pub(crate) struct Send {
    pub destination: String,
    pub token: String,
    pub amount: String,
    pub time: u64,
}

/// `0x3c07600`: an outcome token by itself or by its link to an outcome.
fn is_outcome(market: Option<&SpotMarketInputs>, token: usize) -> bool {
    market.is_some_and(|m| m.outcome_fixed.contains(&token) || m.outcome_links.contains_key(&token))
}

/// `0x46dbba0`. `None` is a text that names no token.
fn token_index(
    text: &str,
    spot: &SpotClearinghouse,
    ids: &TokenIds,
    market: Option<&SpotMarketInputs>,
) -> Result<Option<usize>, String> {
    let index = match text.split_once(':') {
        // A second colon is not a digit. #115 wants exactly two parts.
        Some((name, id)) => {
            let Some(id) = token_id(id) else {
                return Ok(None);
            };
            match ids.get(&id) {
                // #115 unwraps the row before it compares the name (`0x46dbcd3`,
                // `l1/src/spot_meta.rs:119:33`). RE-004-i3908-spot-send-token-row.
                Some(&index) if index >= spot.tokens.len() => {
                    return Err(format!("no token {index}"));
                }
                // `0x46dbccd` leaves out the outcome tokens.
                Some(&index) if spot.tokens[index].name == name && !is_outcome(market, index) => index,
                // #115 knows the identifier of each token.
                None if ids.len() < spot.tokens.len() => {
                    return Err("a token without an identifier".into());
                }
                _ => return Ok(None),
            }
        }
        None if text == "USDC" => 0,
        None if text == "PURR" => 1,
        None => {
            // `0x3c06c10`: the outcome, then its side. Which token that is, is not stored.
            let number = text.strip_prefix("outcomeToken").and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n));
            let outcome = number.filter(|n| n % 10 < 2).map(|n| (n / 10) as usize);
            if outcome.is_some_and(|k| market.is_some_and(|m| m.outcome_links.values().any(|&link| link == k))) {
                return Err("the side tokens of an outcome are not stored".into());
            }
            return Ok(None);
        }
    };
    // #115 panics for `PURR` without a second token.
    if index < spot.tokens.len() { Ok(Some(index)) } else { Err(format!("no token {index}")) }
}

/// `0x5bb84d0` reads 16 bytes after an optional `0x`, and `0x5c4dab0` skips this
/// white space anywhere between the digits.
fn token_id(text: &str) -> Option<[u8; 16]> {
    let digits = text.strip_prefix("0x").unwrap_or(text).chars();
    let digits: Option<Vec<u8>> = digits
        .filter(|c| !matches!(c, '\t' | '\n' | '\r' | ' '))
        .map(|c| c.to_digit(16).map(|digit| digit as u8))
        .collect();
    let digits: [u8; 32] = digits?.try_into().ok()?;
    Some(std::array::from_fn(|i| digits[2 * i] << 4 | digits[2 * i + 1]))
}

/// What the shared checks of the dispatcher read: the switch, the token of `text`, and the
/// freeze sets.
fn selected(
    text: &str,
    spot: &SpotClearinghouse,
    ids: &TokenIds,
    market: Option<&SpotMarketInputs>,
) -> Result<(SelectorState, SpotState), String> {
    // The switch comes before the name.
    let sends_disabled = market.is_some_and(|m| m.switched_off);
    let named = if sends_disabled { None } else { token_index(text, spot, ids, market)? };
    let selector = SelectorState {
        sends_disabled,
        token_names: named.map(|index| (text.as_bytes().to_vec(), index)).into_iter().collect(),
        ..Default::default()
    };
    let set = |token: usize| market.and_then(|m| m.frozen.get(&token)).cloned();
    let frozen = (0..spot.tokens.len().max(1)).map(set).collect();
    Ok((selector, SpotState { frozen, ..Default::default() }))
}

/// The outer error refuses the block, and the inner one is a #115 tag. `Ok(Ok(true))` is a
/// send whose sender paid the fee for a new account, which clears the sender's mark.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send(
    fees: PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    moves: &mut Moves,
    ids: &TokenIds,
    (native_token, quote, market): Tokens<'_>,
    (user, unpaid): (Address, bool),
    request: &Send,
    route: &mut Route<'_>,
) -> Result<Result<bool, u16>, String> {
    let strings = [(8, &request.destination), (0x20, &request.token), (0x38, &request.amount)];
    let mut bytes = [0; 0x78];
    bytes[..8].copy_from_slice(&SPOT_SEND.to_le_bytes());
    for (at, text) in strings {
        bytes[at + 0x10..at + 0x18].copy_from_slice(&(text.len() as u64).to_le_bytes());
    }
    bytes[0x70..].copy_from_slice(&request.time.to_le_bytes());
    let strings = strings.map(|(at, text)| (at, text.as_bytes()));
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };
    let (selector, frozen) = selected(&request.token, spot, ids, market)?;
    let decimals = spot.tokens.iter().map(|token| token.wei_decimals).enumerate().collect();
    let accounts = &mut AccountState::default();
    let plan = usd::admitted_naming(accounts, action, (user, user), &selector, 0, (decimals, frozen), |_, call, _| {
        match call.arguments {
            HandlerArgs::Transfer(Transfer::Spot { destination, token, amount, .. }) => {
                Ok((destination, token, amount))
            }
            _ => Err(DispatchError::InvalidRows),
        }
    });
    let (to, token, amount) = match usd::tagged(plan)? {
        Ok(plan) => plan,
        Err(tag) => return Ok(Err(tag)),
    };
    settle(fees, spot, moves, (native_token, quote, market), (user, unpaid), to, token, amount, route)
}

/// The fields of a `subAccountSpotTransfer`.
#[derive(Debug, PartialEq)]
pub(crate) struct SubAccountSend {
    pub account: Address,
    pub is_deposit: bool,
    pub token: String,
    pub amount: String,
}

/// Move a token between the spot balances of `user` and its sub-account, as
/// `0x2c032c0` does. Its admission is that of the dispatcher crate, and then
/// `0x2c00460` hands the two accounts, in the order of the direction, to the
/// body of `spotSend` without a time. `unpaid` is the mark of the sender. The
/// errors are as for [`send`].
pub(crate) fn sub_account_send(
    fees: PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    moves: &mut Moves,
    (ids, sub_accounts): (&TokenIds, &SubAccounts),
    (native_token, quote, market): Tokens<'_>,
    unpaid: impl Fn(&Address) -> bool,
    user: Address,
    request: &SubAccountSend,
    route: &mut Route<'_>,
) -> Result<Result<bool, u16>, String> {
    let strings = [(8, &request.token), (0x20, &request.amount)];
    let mut bytes = [0; 0x50];
    bytes[..8].copy_from_slice(&SUB_ACCOUNT_SPOT_TRANSFER.to_le_bytes());
    for (at, text) in strings {
        bytes[at + 0x10..at + 0x18].copy_from_slice(&(text.len() as u64).to_le_bytes());
    }
    bytes[0x38..0x4c].copy_from_slice(&request.account);
    bytes[0x4c] = request.is_deposit.into();
    let strings = strings.map(|(at, text)| (at, text.as_bytes()));
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };
    let (selector, frozen) = selected(&request.token, spot, ids, market)?;
    let decimals = spot.tokens.iter().map(|token| token.wei_decimals).enumerate().collect();
    let accounts = &mut AccountState { sub_accounts: sub_accounts.lend(&[user]), ..Default::default() };
    let plan = usd::admitted_naming(accounts, action, (user, request.account), &selector, 0, (decimals, frozen), |_, call, _| {
        match call.arguments {
            HandlerArgs::Transfer(Transfer::SubAccountSpot { from, to, token, amount }) => Ok((from, to, token, amount)),
            _ => Err(DispatchError::InvalidRows),
        }
    });
    // `0x2c0347b`, if the table at +0x3ca0 does not give `user` for the account.
    let plan = plan.map_err(|error| match error {
        DispatchError::InvalidSubAccountTransfer { .. } => DispatchError::Rejected(TAG_NOT_OWNED),
        other => other,
    });
    let (from, to, token, amount) = match usd::tagged(plan)? {
        Ok(plan) => plan,
        Err(tag) => return Ok(Err(tag)),
    };
    settle(fees, spot, moves, (native_token, quote, market), (from, unpaid(&from)), to, token, amount, route)
}

fn system_address(native_token: Option<usize>, token: usize) -> Address {
    if native_token == Some(token) { NATIVE_SYSTEM } else { usd::prefixed(0x20, token as u64) }
}

/// The checks of `0x2bfd360`, from `user` to `to`. True if `to` is the system address of the token.
fn check(
    spot: &SpotClearinghouse,
    vaults: &Vaults,
    (native_token, _, market): Tokens<'_>,
    signed: bool,
    (user, to): (Address, Address),
    token: usize,
    amount: u64,
) -> Result<Result<bool, u16>, String> {
    if to == user {
        return Ok(Err(TAG_SEND_TO_SELF));
    }
    // A vault is looked up at `0x2bfd632`.
    if to == HYPERLIQUIDITY_ADDRESS || vaults.get(&to).is_some() {
        return Ok(Err(TAG_BLOCKED_DESTINATION));
    }
    // `0x2bfd82c`, then `0x421a740`, only for sends that a user signs.
    if signed && (is_outcome(market, token) || usd::exempt(&to)) {
        return Ok(Err(TAG_SPECIAL_DESTINATION));
    }
    // `0x2bfd6fe` and `0x3c49440`. The dispatcher has only asked for the sender of a `spotSend`.
    let frozen = market.and_then(|m| m.frozen.get(&token));
    if frozen.is_some_and(|users| users.contains(&user) || users.contains(&to)) {
        return Ok(Err(TAG_FROZEN));
    }
    if to == system_address(native_token, token) {
        return Ok(Ok(true));
    }
    if to == NATIVE_SYSTEM || usd::is_token_system(&to) {
        return Ok(Err(TAG_SYSTEM_ADDRESS));
    }
    Ok(if spot.spot_hold_fits_total(&user, token, amount) { Ok(false) } else { Err(TAG_BALANCE) })
}

/// `0x2bfd360` as `0x2c21ec0` calls it: from the system address of a new outcome token to a holder
/// of the fallback. A holder has a spot account, so there is no fee, and the counter of
/// `0x2a8a8e0` does not move. RE-010-node115-outcome-registration-ledger.
pub(crate) fn to_holder(
    spot: &mut SpotClearinghouse,
    vaults: &Vaults,
    tokens: Tokens<'_>,
    price: Option<u64>,
    (from, to): (Address, Address),
    token: usize,
    amount: u64,
) -> Result<Result<(), u16>, String> {
    match check(spot, vaults, tokens, false, (from, to), token, amount)? {
        Ok(false) => {}
        Ok(true) => return Err("a transfer to the EVM is not implemented".into()),
        Err(tag) => return Ok(Err(tag)),
    }
    let row = |t: &SpotTokenSpec| TokenDecimals { sz_decimals: t.sz_decimals, wei_decimals: t.wei_decimals };
    let decimals: Vec<_> = spot.tokens.iter().map(row).collect();
    // `0x3bfa910` leaves both entry values as they are if the price is zero, which also stands for none.
    let price = price.filter(|&price| price != 0);
    for (user, debit) in [(from, true), (to, false)] {
        let balance = spot.user_states.entry(user).or_default().entry(token).or_default();
        if debit {
            balance.hold += amount;
        }
        let entry = |wei| scaled_mul_div(wei, token, price?, &decimals).ok().flatten();
        balance.apply_delta(token, debit, amount, price.is_some(), entry).map_err(|e| format!("{e:?}"))?;
    }
    Ok(Ok(()))
}

/// `0x2bfd360`, from `user` to `to`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn settle(
    fees: PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    moves: &mut Moves,
    (native_token, quote, market): Tokens<'_>,
    (user, unpaid): (Address, bool),
    to: Address,
    token: usize,
    amount: u64,
    route: &mut Route<'_>,
) -> Result<Result<bool, u16>, String> {
    let system = system_address(native_token, token);
    match check(spot, fees.vaults, (native_token, quote, market), true, (user, to), token, amount)? {
        Ok(false) => {}
        Ok(true) => {
            let request = ToEvm { user, unpaid, payer: None, system, token, amount, data: None };
            return l1_to_evm::transfer(fees, spot, moves, (native_token, quote), route, request);
        }
        Err(tag) => return Ok(Err(tag)),
    }
    let fee = usd::activation_fee(fees.house, spot, (user, unpaid), to);
    let mut counted = None;
    if let Some(state) = route.state.as_deref() {
        counted = match state.count(route.mainnet, (user, to, system), (token, amount)) {
            Ok(counted) => counted,
            Err(tag) => return Ok(Err(tag)),
        };
        // `0x2bfaffb`: the contract of token 0 makes accounts for free, but they are marked unpaid.
        if fee != 0 && !unpaid && state.contracts.get(&0).is_some_and(|contract| contract.address == user) {
            return Err("a new account from the contract of USDC is not implemented".into());
        }
    }
    if fee != 0 {
        // `0x2bfc4e0` looks for a token that can pay it among those of
        // `quote_token_to_status` (RE-010-i11358-spot-send-fee).
        let Some(quote) = quote else {
            return Err("the fee for a new account is not implemented".into());
        };
        match pay_fee(fees, spot, quote, (user, user), (token, amount), fee)? {
            // `0x2bfc14d`
            Ok((token, wei)) => moves.push(Move::Spot { user, token, wei, debit: true }),
            Err(tag) => return Ok(Err(tag)),
        }
    }
    if let Some(state) = route.state.as_deref_mut() {
        state.remaining.extend(counted);
    }
    // As for staking, there is no price.
    move_amount(spot, moves, (user, to), (token, amount), None)?;
    Ok(Ok(fee != 0))
}

/// `0x3bf4b00` puts the amount on hold and `0x3bfa910` takes it from both. It
/// makes the rows it does not find, also for an amount of 0.
pub(crate) fn move_amount(
    spot: &mut SpotClearinghouse,
    moves: &mut Moves,
    (user, to): (Address, Address),
    (token, amount): (usize, u64),
    price: Option<u64>,
) -> Result<(), String> {
    let decimals = decimals(spot);
    let entry = |wei| price.and_then(|price| scaled_mul_div(wei, token, price, &decimals).ok().flatten());
    let mut change = |user, debit| {
        let balance = spot.user_states.entry(user).or_default().entry(token).or_default();
        if debit {
            balance.hold += amount;
        }
        balance.apply_delta(token, debit, amount, price.is_some(), entry).map_err(|e| format!("{e:?}"))
    };
    change(user, true)?;
    change(to, false)?;
    // `0x2bfe649` and `0x2c01e64`.
    moves.extend([(user, true), (to, false)].map(|(user, debit)| Move::Spot { user, token, wei: amount, debit }));
    Ok(())
}

fn decimals(spot: &SpotClearinghouse) -> Vec<TokenDecimals> {
    let row = |t: &SpotTokenSpec| TokenDecimals { sz_decimals: t.sz_decimals, wei_decimals: t.wei_decimals };
    spot.tokens.iter().map(row).collect()
}

/// `0x3c49360`: the price of a quote token, one dollar. `spot_meta.rs:119:33` past the rows, an
/// overflow panic when the sz decimals exceed the wei decimals of USDC.
pub(crate) fn quote_price(spot: &SpotClearinghouse, token: usize) -> Result<u64, String> {
    let row = spot.tokens.get(token).ok_or_else(|| format!("#115 panics: no token {token}"))?;
    spot.tokens[0]
        .wei_decimals
        .checked_sub(row.sz_decimals)
        .and_then(|d| 10u64.checked_pow(d.into()))
        .ok_or_else(|| format!("#115 panics: sz decimals of token {token} above those of USDC"))
}

/// `0x4217e60`, rounded down: how much of `token` is worth `usdc`. `None` is an overflow.
pub(crate) fn units_for(spot: &SpotClearinghouse, token: usize, usdc: u64, price: u64) -> Result<Option<u64>, String> {
    let row = &spot.tokens[token];
    let row = TokenDecimals { sz_decimals: row.sz_decimals, wei_decimals: row.wei_decimals };
    let scale = row.checked_scale().ok_or_else(|| format!("#115 panics: decimals of token {token}"))?;
    let price = std::num::NonZeroU64::new(price).ok_or("a zero price")?;
    Ok(scale_div_rounded(usdc, scale, price, false))
}

/// `0x434f790`, rounded down: what `units` of `token` are worth, in 10^-6 USD.
pub(crate) fn worth(spot: &SpotClearinghouse, token: usize, units: u64, price: u64) -> Result<Option<u64>, String> {
    scaled_percent_div(units, token, price, false, &decimals(spot)).map_err(|e| format!("#115 panics: {e:?}"))
}

/// Kind 1 of `0x2bfbe20`: `units` of a token go on hold (`0x3bf4b00`), are debited (`0x3bfa910`; a
/// token other than USDC gets an entry_ntl through `0x434f660` with the price of a quote token) and
/// are added to `token_fees_collected` (`0x2dbaf90`, saturating).
pub(crate) fn take_fee(spot: &mut SpotClearinghouse, user: Address, token: usize, units: u64) -> Result<(), String> {
    let price = quote_price(spot, token)?;
    let decimals = decimals(spot);
    let balance = spot.user_states.entry(user).or_default().entry(token).or_default();
    balance.hold += units;
    let entry = |wei| scaled_mul_div(wei, token, price, &decimals).ok().flatten();
    balance.apply_delta(token, true, units, token != 0, entry).map_err(|e| format!("{e:?}"))?;
    let collected = spot.token_fees_collected.entry(token).or_default();
    *collected = collected.saturating_add(units);
    Ok(())
}

/// The main (unnamed) DEX and its signed total net deposit, +0x4a8.
/// Named DEXes have +0x378 present and do not participate in the fee scan.
pub(crate) struct PerpFees<'a> {
    pub house: &'a mut PerpDexClearinghouse,
    pub vaults: &'a Vaults,
    pub aggregate: &'a mut i64,
}

impl<'a> PerpFees<'a> {
    pub fn new(venue: &'a mut crate::trades::Venue, vaults: &'a Vaults) -> Result<Self, String> {
        let house = crate::trades::main_dex(&mut venue.ex)?;
        Ok(Self { house, vaults, aggregate: &mut venue.live.vaults().aggregate })
    }
}

/// `0x2bfc4e0` tries only the sent token if its status is 0, otherwise all
/// status-0 tokens in order. As in node115_assets::spot_fee, try each
/// token's spot balance and then its eligible DEX before the next token.
/// Build the position and reserve view only if the scan reaches that DEX.
/// `0x2a82ea0` credits spot for kind 2, then `0x2bfbe20` charges the
/// original units for either kind. RE-010-i11358-spot-perp-fee.
pub(crate) fn pay_fee(
    fees: PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    quote: &QuoteTokens,
    (sender, payer): (Address, Address),
    (token, amount): (usize, u64),
    fee: u64,
) -> Result<Result<(usize, u64), u16>, String> {
    let tried: Vec<usize> = if quote.get(&token) == Some(&0) {
        vec![token]
    } else {
        quote.iter().filter(|&(_, &status)| status == 0).map(|(&t, _)| t).collect()
    };
    for t in tried {
        let price = quote_price(spot, t)?;
        if fee > node115_assets::MAX_ACTIVATION_FEE_USDC_NTL {
            return Ok(Err(TAG_FEE_OVERFLOW));
        }
        let Some(units) = units_for(spot, t, fee * 100, price)? else {
            return Ok(Err(TAG_FEE_OVERFLOW));
        };
        let need = if t == token { units.checked_add(amount) } else { Some(units) };
        let Some(need) = need else {
            return Ok(Err(TAG_FEE_OVERFLOW));
        };
        if !spot.spot_hold_fits_total(&payer, t, need) {
            if fees.house.quote_token.0 != t as u64 {
                continue;
            }
            // 0x2bfcb25 divides the entire fee, excluding principal.
            let debit = units.div_ceil(100);
            let ledger = usd::perp_side(fees.house, &[payer])?;
            let available = node115_quantity_source::quantity(&ledger, payer).map_err(|e| format!("{e:?}"))?;
            if available < debit {
                continue;
            }
            // 0x2bfff48 selects for the payer, but 0x2bff869 moves the
            // sender's funds. The transfer can therefore reject with 0x34.
            let ledger = if sender == payer { ledger } else { usd::perp_side(fees.house, &[sender])? };
            if let Err(tag) = usd::fund_spot_fee(fees, spot, ledger, sender, t, debit)? {
                return Ok(Err(tag));
            }
            // 0x3bf4b00 creates the payer's row even on a failed hold.
            // A completed class transfer survives this ordinary rejection.
            spot.user_states.entry(payer).or_default().entry(t).or_default();
            if !spot.spot_hold_fits_total(&payer, t, units) {
                return Ok(Err(TAG_FEE_UNPAID));
            }
        }
        take_fee(spot, payer, t, units)?;
        return Ok(Ok((t, units)));
    }
    Ok(Err(TAG_FEE_UNPAID))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cum_ledger::Coverage;
    use clearinghouse::spot_clearinghouse::SpotBalance;

    const USER: Address = [1; 20];
    const KNOWN: Address = [2; 20];
    const ABC: &str = "ABC:0x000102030405060708090a0b0c0d0e0f";

    /// USDC, then ABC with five decimals as the native token. `USER` has 10 USDC,
    /// of which 1 is on hold, and `KNOWN` has an account without a balance.
    struct State {
        house: PerpDexClearinghouse,
        spot: SpotClearinghouse,
        ids: TokenIds,
        vaults: Vaults,
        market: Option<SpotMarketInputs>,
    }

    impl State {
        fn new() -> Self {
            let token = |name: &str, wei_decimals| SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals };
            let mut spot = SpotClearinghouse { tokens: vec![token("USDC", 8), token("ABC", 5)], ..Default::default() };
            let balance = SpotBalance { total: 1_000_000_000, hold: 100_000_000, entry_ntl: 0 };
            spot.user_states.entry(USER).or_default().insert(0, balance);
            let mut house = PerpDexClearinghouse::default();
            house.funding.accounts.entry(KNOWN).or_default();
            let id = std::array::from_fn(|i| i as u8);
            Self { house, spot, ids: [([0xff; 16], 0), (id, 1)].into(), vaults: Vaults::default(), market: None }
        }

        fn text(&mut self, to: &str, token: &str, amount: &str) -> Result<Result<(), u16>, String> {
            let request = Send { destination: to.into(), token: token.into(), amount: amount.into(), time: 0 };
            let fees = PerpFees { house: &mut self.house, vaults: &self.vaults, aggregate: &mut 0 };
            send(fees, &mut self.spot, &mut Vec::new(), &self.ids, (Some(1), None, self.market.as_ref()), (USER, false), &request, &mut Route::default())
                .map(|r| r.map(drop))
        }

        fn send(&mut self, to: Address, token: &str, amount: &str) -> Result<Result<(), u16>, String> {
            self.text(&crate::engine::format_hex_20(&to), token, amount)
        }

        fn row(&self, user: Address, token: usize) -> Option<(u64, u64)> {
            let balance = self.spot.user_states.get(&user)?.get(&token)?;
            Some((balance.total, balance.hold))
        }
    }

    #[test]
    fn a_frozen_sender_is_refused_before_the_receiver_is_read() {
        let mut s = State::new();
        s.spot.user_states.entry(USER).or_default().insert(1, SpotBalance { total: 1_000_000, hold: 0, entry_ntl: 0 });
        assert_eq!([USER, HYPERLIQUIDITY_ADDRESS].map(|to| s.send(to, ABC, "1")), [Ok(Err(0xed)), Ok(Err(0x1c))]);
        s.market.get_or_insert_default().frozen.insert(1, [USER].into());
        // `0x2c202b0` has the sender, and `0x2bfd360` the rest.
        assert_eq!([USER, HYPERLIQUIDITY_ADDRESS].map(|to| s.send(to, ABC, "1")), [Ok(Err(0x16e)), Ok(Err(0x16e))]);
        assert_eq!(s.send(KNOWN, "USDC", "1"), Ok(Ok(())));
        s.market.get_or_insert_default().switched_off = true;
        assert_eq!(s.send(KNOWN, "x", "x"), Ok(Err(0x108)));
        assert_eq!(s.send(KNOWN, &"x".repeat(101), "x"), Ok(Err(0x158)));
    }

    #[test]
    fn the_checks_come_in_the_order_of_node_115() {
        let mut s = State::new();
        let long = "1".repeat(101);
        assert_eq!(s.text(&long, &long, &long), Ok(Err(0x158)));
        assert_eq!(s.text(&long, "x", "x"), Ok(Err(0x107)));
        assert_eq!(s.text(&long, "USDC", "x"), Ok(Err(0x158)));
        assert_eq!(s.text("x", "USDC", &long), Ok(Err(0xbb)));
        assert_eq!(s.send(USER, "USDC", &long), Ok(Err(0x158)));
        assert_eq!(s.send(USER, "USDC", "x"), Ok(Err(0xb0)));
        assert_eq!(s.send(USER, "USDC", "99"), Ok(Err(0xed)));
        assert_eq!(s.send([0xff; 20], "USDC", "99"), Ok(Err(0x1c)));
        // Nobody can take a token out of a vault.
        s.vaults.insert([3; 20], KNOWN, "", false);
        assert_eq!(s.send([3; 20], "USDC", "99"), Ok(Err(0x1c)));
        s.vaults = Vaults::default();
        for prefix in [0x30, 0x31, 0x32] {
            assert_eq!(s.send(usd::prefixed(prefix, 5), "USDC", "99"), Ok(Err(0x171)));
        }
        // The address of this token leads to the EVM, and those of others nowhere.
        let evm = Err("a transfer to the EVM is not implemented".to_owned());
        assert_eq!(s.send(usd::prefixed(0x20, 0), "USDC", "1"), evm);
        assert_eq!(s.send(NATIVE_SYSTEM, ABC, "1"), evm);
        assert_eq!(s.send(NATIVE_SYSTEM, "USDC", "99"), Ok(Err(0x15f)));
        assert_eq!(s.send(usd::prefixed(0x20, 0), ABC, "99"), Ok(Err(0x15f)));
        assert_eq!(s.send(usd::prefixed(0x20, 1), ABC, "99"), Ok(Err(0x15f)));
        // The balance comes before the fee.
        assert_eq!(s.send([3; 20], "USDC", "9.00000001"), Ok(Err(0x106)));
        assert!(s.send([3; 20], "USDC", "9").unwrap_err().contains("fee for a new account"));
        assert_eq!(s.row(USER, 0), Some((1_000_000_000, 100_000_000)));
        assert_eq!((s.spot.user_states.len(), s.row([3; 20], 0)), (1, None));
    }

    #[test]
    fn a_send_leaves_what_is_on_hold() {
        let mut s = State::new();
        assert_eq!(s.send(KNOWN, "USDC", "9.00000001"), Ok(Err(0x106)));
        assert_eq!(s.send(KNOWN, "USDC", "9"), Ok(Ok(())));
        assert_eq!(s.row(USER, 0), Some((100_000_000, 100_000_000)));
        assert_eq!(s.row(KNOWN, 0), Some((900_000_000, 0)));
        assert_eq!(s.send(KNOWN, "USDC", "0.00000001"), Ok(Err(0x106)));
        // Nothing can be sent, and that makes the rows.
        assert_eq!(s.send(KNOWN, ABC, "0"), Ok(Ok(())));
        assert_eq!((s.row(USER, 1), s.row(KNOWN, 1)), (Some((0, 0)), Some((0, 0))));
        // The amount has the decimals of the token.
        s.spot.user_states.entry(USER).or_default().insert(1, SpotBalance { total: 250_000, hold: 0, entry_ntl: 0 });
        assert_eq!(s.send(KNOWN, ABC, "2.5"), Ok(Ok(())));
        assert_eq!((s.row(USER, 1), s.row(KNOWN, 1)), (Some((0, 0)), Some((250_000, 0))));
    }

    #[test]
    fn a_token_is_named_with_its_identifier() {
        let mut s = State::new();
        let index = |s: &State, text: &str| token_index(text, &s.spot, &s.ids, None);
        for (text, want) in [
            ("USDC", Some(0)),
            ("PURR", Some(1)),
            (ABC, Some(1)),
            ("ABC:000102030405060708090A0B0C0D0E0F", Some(1)),
            ("ABC:0x 0001020\t30405060708090a0b0c0d0e0f\r\n", Some(1)),
            ("ABC", None),
            ("usdc", None),
            ("", None),
            ("outcomeToken0", None),
            ("ABD:0x000102030405060708090a0b0c0d0e0f", None),
            ("ABC:0x000102030405060708090a0b0c0d0e0e", None),
            ("ABC:0x000102030405060708090a0b0c0d0e0", None),
            ("ABC:0x000102030405060708090a0b0c0d0e0f00", None),
            ("ABC:0X000102030405060708090a0b0c0d0e0f", None),
            (":ABC:0x000102030405060708090a0b0c0d0e0f", None),
            ("ABC:0x000102030405060708090a0b0c0d0e0f:", None),
        ] {
            assert_eq!(index(&s, text), Ok(want), "{text:?}");
        }
        // An identifier that is not stored could be that of any such token.
        s.ids.remove(&[0xff; 16]);
        assert_eq!(index(&s, ABC), Ok(Some(1)));
        assert!(index(&s, "ABC:0x000102030405060708090a0b0c0d0e0e").is_err());
        s.spot.tokens.pop();
        assert!(index(&s, "PURR").is_err());
    }

    /// Vectors emulated from #115 bytes: research/work-items/RE-004-i3908-spot-send-token-row.
    const PACKET_FIXTURES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-token-row/fixtures.tsv");
    const PACKET_LOOKUP: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-token-row/lookup.tsv");
    const PACKET_HELPER: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-token-row/helper.tsv");

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn utf8(text: &str) -> String {
        String::from_utf8(unhex(text)).unwrap()
    }

    /// The token rows, identifiers and outcome tokens of one emulated configuration.
    /// hl-node does not store which side of its outcome a token is. The emulated state
    /// has outcome 7 without a link to it, so here the links are of tokens without a row.
    fn packet_state(config: &str) -> State {
        let mut s = State::new();
        s.spot.tokens.clear();
        s.ids.clear();
        for line in PACKET_FIXTURES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            if f[1] != config {
                continue;
            }
            match f[0] {
                "row" => s.spot.tokens.push(SpotTokenSpec {
                    name: utf8(f[2]),
                    sz_decimals: 0,
                    wei_decimals: f[3].parse().unwrap(),
                }),
                "id" => {
                    s.ids.insert(unhex(f[2]).try_into().unwrap(), f[3].parse().unwrap());
                }
                "excluded" => {
                    s.market.get_or_insert_default().outcome_fixed.insert(f[3].parse().unwrap());
                }
                "outcome" => {
                    let sides = f[3].split(',').map(|side| (1_000 + side.parse::<usize>().unwrap(), f[2].parse::<usize>().unwrap()));
                    s.market.get_or_insert_default().outcome_links.extend(sides);
                }
                _ => panic!("{line}"),
            }
        }
        s
    }

    #[test]
    fn token_names_resolve_as_0x46dbba0_and_0x2c00460() {
        let (mut compared, mut differing) = (0, Vec::new());
        for line in PACKET_LOOKUP.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let config = f[0];
            let s = packet_state(config);
            let name = utf8(f[1]);
            let got = token_index(&name, &s.spot, &s.ids, s.market.as_ref());
            // A hit beyond the rows panics in 0x2c00460 at 0x2c00513 (spot_meta.rs:119:33).
            let want = match f[2].split_once(':') {
                Some(("hit", i)) if i.parse::<usize>().unwrap() < s.spot.tokens.len() => {
                    Ok(Some(i.parse().unwrap()))
                }
                Some(("hit", _)) | Some(("panic", _)) => Err(()),
                None if f[2] == "miss" => Ok(None),
                _ => panic!("{line}"),
            };
            if got.map_err(|_| ()) == want {
                compared += 1;
            } else if f[0] == "full" {
                assert!(token_index(&name, &s.spot, &s.ids, s.market.as_ref()).is_err(), "{name}");
                differing.push(name);
            } else {
                panic!("{config} {name:?}: #115 {}, hl-node {:?}", f[2], token_index(&name, &s.spot, &s.ids, s.market.as_ref()));
            }
        }
        assert_eq!(compared, 262);
        // `full` adds the excluded index 9 (0x3c07600) and outcome 7. hl-node refuses the
        // block for the names of its sides. These two names are the whole difference.
        differing.sort();
        assert_eq!(differing, ["outcomeToken70", "outcomeToken71"]);
    }

    /// 0x2c00460 parses the amount before its row bound (0x2c00513), but in spotSend the
    /// dispatcher has already taken the same row: after the lookup at 0x2c09c78, the token
    /// key of the first admission pass reaches `cmp rdx, [r14+0xb8]` at 0x2c20572 and the
    /// same unwrap (0x2c2068d, spot_meta.rs:119:33). A hit beyond the rows therefore
    /// panics whatever the amount.
    fn dispatcher_panics(config: &str, name_hex: &str, rows: usize) -> bool {
        PACKET_LOOKUP.lines().any(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            f[0] == config
                && f[1] == name_hex
                && f[2].strip_prefix("hit:").is_some_and(|i| i.parse::<usize>().unwrap() >= rows)
        })
    }

    #[test]
    fn spot_send_amounts_reach_the_body_as_in_0x2c00460() {
        let (mut compared, mut earlier, mut sides) = (0, 0, 0);
        for line in PACKET_HELPER.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            // The body is a stand-in.
            if f[4] != "ok0" {
                continue;
            }
            let mut s = packet_state(f[0]);
            if f[1] != "0" {
                s.market.get_or_insert_default().switched_off = true;
            }
            let full = SpotBalance { total: u64::MAX, hold: 0, entry_ntl: 0 };
            let rows = s.spot.user_states.entry(USER).or_default();
            rows.clear();
            for token in 0..s.spot.tokens.len() {
                rows.insert(token, full);
            }
            let (name, amount) = (utf8(f[2]), utf8(f[3]));
            let got = s.send(KNOWN, &name, &amount);
            let context = format!("{} {name:?} {amount:?}: #115 {}", f[0], f[5]);
            if f[1] == "0" && dispatcher_panics(f[0], f[2], s.spot.tokens.len()) {
                assert!(got.is_err(), "{context}: the dispatcher panics first, hl-node {got:?}");
                compared += 1;
                earlier += usize::from(!f[5].starts_with("panic"));
                continue;
            }
            if matches!(&got, Err(reason) if reason.contains("side tokens")) {
                assert!(["outcomeToken70", "outcomeToken71"].contains(&name.as_str()), "{context}");
                sides += 1;
                continue;
            }
            compared += 1;
            match f[5].split(':').collect::<Vec<_>>()[..] {
                ["ok", token, units] => {
                    assert_eq!(got, Ok(Ok(())), "{context}");
                    let units: u64 = units.parse().unwrap();
                    assert_eq!(s.row(KNOWN, token.parse().unwrap()), Some((units, 0)), "{context}");
                }
                ["err", tag] => {
                    let tag = u16::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap();
                    assert_eq!(got, Ok(Err(tag)), "{context}");
                }
                ["panic", ..] => assert!(got.is_err(), "{context}: hl-node {got:?}"),
                _ => panic!("{line}"),
            }
        }
        // In 9 rows (`PURR` in `one`, `USDC`/`PURR` in `none`, with an amount 0x43099f0
        // refuses) the helper alone would answer 0xb0.
        // The 38 rows that name a side of outcome 7 refuse the block.
        assert_eq!((compared, earlier, sides), (1_938, 9, 38));
    }

    /// Vectors emulated from #115 bytes: research/work-items/RE-004-i3908-spot-send-body-checks.
    const BODY_STATES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-body-checks/states.tsv");
    const BODY_CASES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-body-checks/cases.tsv");

    fn address(text: &str) -> Address {
        unhex(text).try_into().unwrap()
    }

    /// One state of the body packet over the `plain` tokens: the spot users and their
    /// rows (the IndexMap at +0x3f0), the marks of +0x968, the vaults and the native token.
    fn body_state(line: &str) -> (State, BTreeMap<Address, u8>, Option<usize>) {
        let f: Vec<&str> = line.split('\t').collect();
        let mut s = packet_state("plain");
        s.spot.user_states.clear();
        s.house = PerpDexClearinghouse::default();
        for user in f[1].split(';').filter(|_| f[1] != "-") {
            let (who, rows) = user.split_once('=').unwrap();
            let states = s.spot.user_states.entry(address(who)).or_default();
            for row in rows.split(',').filter(|row| !row.is_empty()) {
                let v: Vec<u64> = row.split(':').map(|x| x.parse().unwrap()).collect();
                // The settle packet adds the third value (entry_ntl); the body packet has none.
                let entry_ntl = v.get(3).copied().unwrap_or(0);
                states.insert(v[0] as usize, SpotBalance { total: v[1], hold: v[2], entry_ntl });
            }
        }
        let marks = f[2].split(',').filter(|_| f[2] != "-");
        let marks = marks.map(|m| m.split_once('=').unwrap()).map(|(a, m)| (address(a), m.parse().unwrap()));
        for vault in f[3].split(',').filter(|_| f[3] != "-") {
            s.vaults.insert(address(vault), KNOWN, "", false);
        }
        // `STATES` of the packet's emulate.py. The column names what the first comparison left out.
        let user = |n: u8| -> Address { std::array::from_fn(|i| if n == 0 { i as u8 + 1 } else { n }) };
        let mut market = SpotMarketInputs::default();
        match f[0] {
            "frozen_sender" => drop(market.frozen.insert(2, [user(0)].into())),
            "frozen_dest" => drop(market.frozen.insert(2, [user(0xb2), user(0x0c)].into())),
            "excluded" => drop(market.outcome_fixed.insert(2)),
            "excluded_usdc" => drop(market.outcome_fixed.insert(0)),
            "outcome_link" => drop(market.outcome_links.insert(2, 7)),
            "outcome_link_usdc" => drop(market.outcome_links.insert(0, 7)),
            "outcome_link_purr" => drop(market.outcome_links.insert(1, 7)),
            "switch_off" => market.switched_off = true,
            _ => {}
        }
        s.market = Some(market);
        (s, marks.collect(), (f[4] != "-").then(|| f[4].parse().unwrap()))
    }

    /// Whether hl-node stores what the state sets: not the contract of token 0 and not the
    /// limit of the USDC path to the EVM.
    fn is_stored(state: &str) -> bool {
        !state.starts_with("row0_") && !state.starts_with("evm_limit")
    }

    /// 0x2bfd360 run from #115 bytes through 0x2c00460 until its balance check passed
    /// (0x2bfdc01) or it returned a tag. States with fields hl-node does not store are
    /// counted, not compared.
    #[test]
    fn spot_send_body_checks_follow_0x2bfd360() {
        let states: BTreeMap<&str, &str> =
            BODY_STATES.lines().skip(1).map(|line| (line.split('\t').next().unwrap(), line)).collect();
        let mut counts = BTreeMap::<&str, usize>::new();
        for line in BODY_CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let state = states[f[0]];
            if !is_stored(state) {
                *counts.entry("not stored").or_default() += 1;
                continue;
            }
            let (mut s, marks, native) = body_state(state);
            let (sender, to) = (address(f[1]), address(f[4]));
            let unpaid = marks.get(&sender) == Some(&1);
            let (token, amount) = (utf8(f[2]), utf8(f[3]));
            let context = format!("{} {} {token:?} {amount:?} -> {}: #115 {}", f[0], f[1], f[4], f[5]);
            let fee = usd::activation_fee(&s.house, &s.spot, (sender, unpaid), to);
            let request = Send { destination: crate::engine::format_hex_20(&to), token, amount, time: 0 };
            let row = |s: &State, user, token| s.row(user, token).unwrap_or((0, 0));
            let before = s.spot.user_states.clone();
            let fees = PerpFees { house: &mut s.house, vaults: &s.vaults, aggregate: &mut 0 };
            let got = send(fees, &mut s.spot, &mut Vec::new(), &s.ids, (native, None, s.market.as_ref()), (sender, unpaid), &request, &mut Route::default())
                .map(|r| r.map(drop));
            let to_evm = matches!(&got, Err(e) if e.contains("to the EVM"));
            let value = |field: &str| field.split_once('=').unwrap().1.parse::<u64>().unwrap();
            let kind = match f[5].split(':').collect::<Vec<_>>()[..] {
                ["tag", tag] => {
                    let tag = u16::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap();
                    if to_evm && (tag == 0x106 || tag == 0x27) {
                        // hl-node refuses a transfer to the EVM before the balance check;
                        // 0x27 is the USDC limit of that path.
                        "EVM refused first"
                    } else {
                        assert_eq!(got, Ok(Err(tag)), "{context}");
                        "tag"
                    }
                }
                ["pass", _, _, "evm"] => {
                    assert!(to_evm, "{context}: hl-node {got:?}");
                    "EVM refused"
                }
                ["pass", token, units, fee_115, _, path] => {
                    // 0x2bfad60 against usd::activation_fee.
                    assert_eq!(fee, value(fee_115), "{context}");
                    if path == "path=2" {
                        // The sender is the token's own system address: another #115 path.
                        "fee of a system sender"
                    } else if fee == 0 {
                        assert_eq!(got, Ok(Ok(())), "{context}");
                        let (token, units) = (value(token) as usize, value(units));
                        let old = |user: Address| {
                            before.get(&user).and_then(|rows| rows.get(&token)).map_or((0, 0), |b| (b.total, b.hold))
                        };
                        let (total, hold) = old(sender);
                        assert_eq!(row(&s, sender, token), (total - units, hold), "{context}");
                        assert_eq!(row(&s, to, token), (old(to).0 + units, old(to).1), "{context}");
                        "passed"
                    } else {
                        assert!(matches!(&got, Err(e) if e.contains("fee for a new account")), "{context}: {got:?}");
                        "fee"
                    }
                }
                ["panic", ..] => {
                    assert!(got.is_err(), "{context}: hl-node {got:?}");
                    "panic"
                }
                _ => panic!("{line}"),
            };
            *counts.entry(kind).or_default() += 1;
        }
        let want = [
            ("EVM refused", 19),
            ("EVM refused first", 55),
            ("fee", 282),
            ("fee of a system sender", 2),
            ("not stored", 210),
            ("passed", 70),
            ("tag", 1_016),
        ];
        assert_eq!(counts, want.into_iter().collect(), "1,654 rows, 1,444 compared");
    }
    /// Vectors emulated from #115 bytes: research/work-items/RE-004-i3908-spot-send-settle.
    const SETTLE_STATES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-settle/states.tsv");
    const SETTLE_CASES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-settle/cases.tsv");

    /// A balance row as the settle packet prints it: `total:hold:entry_ntl`, `-` for no row of
    /// the token, `absent` for no spot user.
    fn settle_row(s: &State, user: Address, token: usize) -> String {
        match s.spot.user_states.get(&user) {
            None => "absent".into(),
            Some(rows) => rows.get(&token).map_or("-".into(), |b| format!("{}:{}:{}", b.total, b.hold, b.entry_ntl)),
        }
    }

    /// Every row of the body packet that passed the balance check, now run by #115 from
    /// 0x2bfdc01 to the return of 0x2bfd360: the fee payment 0x2bfc4e0, the hold 0x3bf4b00,
    /// the debit 0x3bfa910 and the credit 0x2c01920. The balance rows #115 leaves for the
    /// sender and the receiver are compared with those hl-node leaves.
    #[test]
    fn spot_send_settles_as_0x2bfd360() {
        let states: BTreeMap<&str, &str> =
            SETTLE_STATES.lines().skip(1).map(|line| (line.split('\t').next().unwrap(), line)).collect();
        let mut counts = BTreeMap::<&str, usize>::new();
        for line in SETTLE_CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let state = states[f[0]];
            if !is_stored(state) {
                *counts.entry("not stored").or_default() += 1;
                continue;
            }
            let (mut s, marks, native) = body_state(state);
            let (sender, to) = (address(f[1]), address(f[4]));
            let unpaid = marks.get(&sender) == Some(&1);
            let (token, amount) = (utf8(f[2]), utf8(f[3]));
            let context = format!("{} {} {token:?} {amount:?} -> {}: #115 {}", f[0], f[1], f[4], f[5..].join(" "));
            let request = Send { destination: crate::engine::format_hex_20(&to), token, amount, time: 0 };
            let passed: BTreeMap<&str, u64> =
                f[6].split(':').map(|kv| kv.split_once('=').unwrap()).map(|(k, v)| (k, v.parse().unwrap())).collect();
            let token = passed["token"] as usize;
            let before = (settle_row(&s, sender, token), settle_row(&s, to, token));
            let fees = PerpFees { house: &mut s.house, vaults: &s.vaults, aggregate: &mut 0 };
            let got = send(fees, &mut s.spot, &mut Vec::new(), &s.ids, (native, None, s.market.as_ref()), (sender, unpaid), &request, &mut Route::default())
                .map(|r| r.map(drop));
            let after = (settle_row(&s, sender, token), settle_row(&s, to, token));
            let kind = match (f[5], passed["fee"], passed["mode"]) {
                ("tag:0x1a2", 0, 0) => {
                    assert_eq!(got, Ok(Ok(())), "{context}");
                    assert_eq!((after.0.as_str(), after.1.as_str()), (f[7], f[8]), "{context}");
                    "settled"
                }
                ("tag:0x105", fee, 0) if fee != 0 => {
                    // 0x2bfc4e0 finds no token to pay with in an empty quote_token_to_status
                    // and refuses; #115 leaves both rows as they were.
                    assert_eq!((before.0.as_str(), before.1.as_str()), (f[7], f[8]), "{context}");
                    assert!(matches!(&got, Err(e) if e.contains("fee for a new account")), "{context}: {got:?}");
                    "fee refused 0x105"
                }
                ("tag:0x15f", 0, 1) => {
                    // To the token's system address: 0x15f at 0x2bfe3dd while +0x42ad is 0.
                    assert!(matches!(&got, Err(e) if e.contains("to the EVM")), "{context}: {got:?}");
                    assert_eq!((before.0.as_str(), before.1.as_str()), (f[7], f[8]), "{context}");
                    "EVM refused"
                }
                ("tag:0x1a2", 0, 2) => {
                    // The sender is the token's own system address (path 2, 0x2bfdb44).
                    assert_eq!(got, Ok(Ok(())), "{context}");
                    assert_eq!((after.0.as_str(), after.1.as_str()), (f[7], f[8]), "{context}");
                    "system sender settled"
                }
                ("tag:0x1a2", _, 2) => {
                    // Path 2 with a fee: #115 returns 0x1a2 without paying it and without
                    // making the receiver's account; hl-node refuses the block.
                    assert_eq!(f[8], "absent", "{context}");
                    assert!(matches!(&got, Err(e) if e.contains("fee for a new account")), "{context}: {got:?}");
                    "system sender with a fee"
                }
                _ => panic!("{line}"),
            };
            *counts.entry(kind).or_default() += 1;
        }
        let want = [
            ("EVM refused", 23),
            ("fee refused 0x105", 326),
            ("not stored", 86),
            ("settled", 90),
            ("system sender settled", 1),
            ("system sender with a fee", 1),
        ];
        assert_eq!(counts, want.into_iter().collect(), "527 rows, 441 compared");
    }

    /// Vectors emulated from #115 bytes: research/work-items/RE-004-i3908-spot-send-fee-paid.
    const FEE_STATES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-fee-paid/states.tsv");
    const FEE_CASES: &str =
        include_str!("../../../research/work-items/RE-004-i3908-spot-send-fee-paid/cases.tsv");

    /// Every balance row of a user as the fee packet prints it.
    fn fee_rows(s: &State, user: Address) -> String {
        match s.spot.user_states.get(&user) {
            None => "absent".into(),
            Some(rows) if rows.is_empty() => "-".into(),
            Some(rows) => rows
                .iter()
                .map(|(t, b)| format!("{t}={}:{}:{}", b.total, b.hold, b.entry_ntl))
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    fn pairs(text: &str) -> BTreeMap<usize, u64> {
        text.split(',')
            .filter(|_| text != "-")
            .map(|kv| kv.split_once('=').unwrap())
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
            .collect()
    }

    /// A spotSend to a new account whose fee is paid from a quote token, run by #115 through
    /// 0x2bfc4e0 and 0x2bfbe20 with quote_token_to_status, the sz decimals and
    /// token_fees_collected set. hl-node's pay_fee must leave the same balance rows and
    /// token_fees_collected, answer the same tag, panic where #115 panics and clear the
    /// sender's mark when #115 does.
    #[test]
    fn spot_send_fee_is_paid_as_0x2bfc4e0_and_0x2bfbe20() {
        let states: BTreeMap<&str, Vec<&str>> =
            FEE_STATES.lines().skip(1).map(|line| (line.split('\t').next().unwrap(), line.split('\t').collect())).collect();
        let sender: Address = std::array::from_fn(|i| i as u8 + 1);
        let mut counts = BTreeMap::<&str, usize>::new();
        let mut counted = 0;
        for line in FEE_CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let st = &states[f[0]];
            let mut s = packet_state("plain");
            s.spot.user_states.clear();
            s.house = PerpDexClearinghouse::default();
            for (token, sz) in s.spot.tokens.iter_mut().zip(st[7].split(',')) {
                token.sz_decimals = sz.parse().unwrap();
            }
            for user in st[1].split(';').filter(|_| st[1] != "-") {
                let (who, rows) = user.split_once('=').unwrap();
                let states = s.spot.user_states.entry(address(who)).or_default();
                for row in rows.split(',').filter(|row| !row.is_empty()) {
                    let v: Vec<u64> = row.split(':').map(|x| x.parse().unwrap()).collect();
                    states.insert(v[0] as usize, SpotBalance { total: v[1], hold: v[2], entry_ntl: 0 });
                }
            }
            let marks: BTreeMap<Address, u8> = st[2]
                .split(',')
                .filter(|_| st[2] != "-")
                .map(|m| m.split_once('=').unwrap())
                .map(|(a, m)| (address(a), m.parse().unwrap()))
                .collect();
            let quote: QuoteTokens = pairs(st[3]).into_iter().map(|(t, v)| (t, v as u8)).collect();
            s.spot.token_fees_collected = pairs(st[5]);
            let to = address(f[3]);
            let unpaid = marks.get(&sender) == Some(&1);
            let (token, amount) = (utf8(f[1]), utf8(f[2]));
            let context = format!("{} {token:?} {amount:?} -> {}: #115 {}", f[0], f[3], f[4..].join(" "));
            let request = Send { destination: crate::engine::format_hex_20(&to), token, amount, time: 0 };
            let before = (fee_rows(&s, sender), fee_rows(&s, to), s.spot.token_fees_collected.clone());
            let mut moves = Vec::new();
            let fees = PerpFees { house: &mut s.house, vaults: &s.vaults, aggregate: &mut 0 };
            let got = send(fees, &mut s.spot, &mut moves, &s.ids, (None, Some(&quote), None), (sender, unpaid), &request, &mut Route::default());
            let after = (fee_rows(&s, sender), fee_rows(&s, to), s.spot.token_fees_collected.clone());
            let kind = match f[4] {
                "tag:0x1a2" => {
                    let fee = f[5].split(':').find_map(|kv| kv.strip_prefix("fee=")).unwrap() != "0";
                    assert_eq!(got, Ok(Ok(fee)), "{context}");
                    assert_eq!((after.0.as_str(), after.1.as_str(), &after.2), (f[8], f[9], &pairs(f[12])), "{context}");
                    // 0x2bfc27f clears the sender's mark (record +0x3e) once the fee is paid.
                    let mark = if fee { 0 } else { marks.get(&sender).copied().unwrap_or(0) };
                    if let Some((_, m)) = f[10].split_once('/') {
                        assert_eq!(m.parse::<u8>().unwrap(), mark, "{context}");
                    }
                    if fee { "fee paid" } else { "no fee" }
                }
                "tag:0x105" => {
                    assert_eq!(got, Ok(Err(TAG_FEE_UNPAID)), "{context}");
                    assert_eq!((before.0.as_str(), before.1.as_str(), &before.2), (f[8], f[9], &pairs(f[12])), "{context}");
                    assert_eq!(after, before, "{context}");
                    "no token pays 0x105"
                }
                "tag:0x106" => {
                    assert_eq!(got, Ok(Err(TAG_BALANCE)), "{context}");
                    "balance 0x106"
                }
                panic if panic.starts_with("panic:") => {
                    assert!(got.is_err(), "{context}: {got:?}");
                    "panic"
                }
                _ => panic!("{line}"),
            };
            if f[4].starts_with("tag:") {
                // Record +0x10, to which 0x2a8a8e0 adds. The packet has no spot pair.
                let (mut claims, mut coverage) = (Default::default(), Coverage::genesis());
                coverage.apply(&mut claims, &s.spot, |_| false, moves);
                let cents = |field: &str| field.split_once('/').map_or(0, |(cents, _)| cents.parse().unwrap());
                let got = [sender, to].map(|user| coverage.cents(&claims, &user));
                assert_eq!(got, [Some(cents(f[10])), Some(cents(f[11]))], "{context}");
                counted += usize::from(cents(f[10]) != 0);
            }
            *counts.entry(kind).or_default() += 1;
        }
        let want = [("balance 0x106", 66), ("fee paid", 223), ("no fee", 159), ("no token pays 0x105", 104), ("panic", 18)];
        assert_eq!(counts, want.into_iter().collect(), "570 rows");
        assert_eq!(counted, 228, "rows that change cumLedger");
    }

    #[test]
    fn spot_send_uses_the_main_dex_before_a_later_quote() {
        use clearinghouse::leverage_aggregate::User;

        let cases = include_str!("../../../research/work-items/RE-010-i11358-spot-perp-fee/cases.tsv");
        let sender = std::array::from_fn(|i| i as u8 + 1);
        let to = [9; 20];
        let quote = [(0, 0), (2, 0)].into();
        let mut counts = [0; 3];
        for line in cases.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let mut s = packet_state("plain");
            s.house = PerpDexClearinghouse::default();
            s.house.funding.accounts.entry(sender).or_default().cross_balance = f[3].parse().unwrap();
            let orders = User { assets: Default::default(), aggregate: f[4].parse().unwrap() };
            s.house.margin.leverage_index.insert(sender, orders);
            if f[5] != "-1" {
                s.vaults.insert(sender, KNOWN, "", false);
                s.vaults.set_borrow_lend_for_test(&sender, f[5] == "1");
            }
            s.spot.tokens[0].sz_decimals = 8;
            s.spot.user_states.clear();
            let balances = s.spot.user_states.entry(sender).or_default();
            balances.insert(0, SpotBalance { total: f[2].parse().unwrap(), hold: 0, entry_ntl: 0 });
            balances.insert(2, SpotBalance { total: 150, hold: 50, entry_ntl: 0 });
            s.spot.token_fees_collected.insert(0, 7);
            let request = Send {
                destination: crate::engine::format_hex_20(&to), token: f[0].into(), amount: f[1].into(), time: 0,
            };
            let mut net = 9_000_000;
            let mut moves = Vec::new();
            let fees = PerpFees { house: &mut s.house, vaults: &s.vaults, aggregate: &mut net };
            let unpaid = f[6] == "1";
            let got = send(fees, &mut s.spot, &mut moves, &s.ids, (None, Some(&quote), None),
                           (sender, unpaid), &request, &mut Route::default());
            let (index, want) = match f[7] {
                "tag:0x1a2" => (0, Ok(true)),
                "tag:0x105" => (1, Err(0x105)),
                "tag:0x15" => (2, Err(0x15)),
                _ => panic!("{line}"),
            };
            counts[index] += 1;
            assert_eq!(got, Ok(want), "{line}");
            assert_eq!(s.house.funding.accounts[&sender].cross_balance.to_string(), f[8], "{line}");
            assert_eq!(net.to_string(), f[9], "{line}");
            assert_eq!(fee_rows(&s, sender), f[10], "{line}");
            assert_eq!(fee_rows(&s, to), f[11], "{line}");
            assert_eq!(s.spot.token_fees_collected, pairs(f[14]), "{line}");
            if want.is_err() {
                assert!(moves.is_empty(), "{line}");
            }
            let (mut claims, mut coverage) = (Default::default(), Coverage::genesis());
            coverage.apply(&mut claims, &s.spot, |_| false, moves);
            let cents = |who| coverage.cents(&claims, &who).unwrap();
            let mark = u8::from(unpaid && got != Ok(Ok(true)));
            assert_eq!(format!("{}/{mark}", cents(sender)), f[12], "{line}");
            assert_eq!(cents(to), f[13].split_once('/').map_or(0, |(v, _)| v.parse().unwrap()), "{line}");
        }
        assert_eq!(counts, [42, 32, 6]);
    }
}

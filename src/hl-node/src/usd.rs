//! Moves of USDC that start from a perpetual balance or end in one.
//!
//! `usdClassTransfer` runs the parser, checks and settlement of the
//! reconstructed #115 dispatcher (`0x23989e0`, `0x2a82ea0`). `usdSend` runs its
//! admission there, and then the steps of `0x2bfb080` below. This module lends
//! both the state of the accounts and takes the result back.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::account_preparation::{Book, Dex, Direction, Ledgers};
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::aliases::{AliasTable, Overrides};
use exchange::action_dispatch::checks::{DexState, SpotState, TradingState};
use exchange::action_dispatch::selection::{
    ActionView, Admission, DispatchError, HandlerArgs, HandlerCall, HandlerContext, HandlerResult,
    SelectorState,
};
use exchange::action_dispatch::transfers::{Transfer, parse_address};
use exchange::orchestrator::PerpDexClearinghouse;
use l1_shared::decimal_scaler::scale_usdc_w1;
use node115_assets::PerpAsset;
use node115_quantity_source::{Account, Context, Position, quantity};

use crate::cum_ledger::{Move, Moves};
use crate::sub_accounts::SubAccounts;

/// The tag words of router arms 40, 51 and 59.
const USD_SEND: u64 = 0x86 + 40;
const CLASS_TRANSFER: u64 = 0x86 + 51;
const SYSTEM_CLASS_TRANSFER: u64 = 0x86 + 59;

/// The account named in the amount is not a sub-account of the signer.
const TAG_NOT_A_SUB_ACCOUNT: u16 = 0xeb;
const TAG_TIME_OVERFLOW: u16 = 0xca;
const TAG_TIME_NOT_LATER: u16 = 0x5d;
const TAG_NOTHING_TO_SEND: u16 = 0x32;
pub(crate) const TAG_SEND_TO_SELF: u16 = 0xed;
pub(crate) const TAG_SYSTEM_ADDRESS: u16 = 0x15f;
const TAG_LESS_THAN_FEE: u16 = 0x5e;
const TAG_NOT_WITHDRAWABLE: u16 = 0x34;

/// What `0x2bfad60` charges for the first USDC of an account, in 10^-6 USD.
const ACTIVATION_FEE: u64 = 1_000_000;
/// The system address of the native token.
pub(crate) const NATIVE_SYSTEM: Address = [0x22; 20];

/// Move between the spot and the perpetual balance of one account, which is the
/// signer or a sub-account that the amount names. The outer error refuses the
/// block, and the inner one is a #115 tag.
pub(crate) fn class_transfer(
    house: &mut PerpDexClearinghouse,
    spot: &mut SpotClearinghouse,
    sub_accounts: &SubAccounts,
    user: Address,
    amount: &str,
    to_perp: bool,
) -> Result<Result<(), u16>, String> {
    let mut bytes = [0; 0x50];
    bytes[..8].copy_from_slice(&CLASS_TRANSFER.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&(amount.len() as u64).to_le_bytes());
    bytes[0x48] = to_perp.into();
    let strings = [(8, amount.as_bytes())];
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };

    let mut who = vec![user];
    who.extend(sub_accounts.addresses_of(&user));
    let mut accounts = AccountState {
        weight_ledger: Some(perp_side(house, &who)?),
        sub_accounts: sub_accounts.lend(&who),
        ..Default::default()
    };
    // The price only scales a per-user counter that is not stored here.
    accounts.vaults.price = Some(0.0);
    accounts.rewards.spot = std::mem::take(spot);

    let selector = SelectorState::default();
    let result = admitted(&mut accounts, action, user, &selector, 0, BTreeMap::new(), |gate, call, context| {
        // The main DEX settles in token 0.
        let mut book = Ledgers { dexes: vec![Dex { index: 0, token: 0 }], ..Default::default() };
        gate.resume_account(call, context, &mut book, |_, _, _| Err::<(), _>(DispatchError::InvalidRows))
    });

    *spot = accounts.rewards.spot;
    put_back(house, accounts.weight_ledger);
    tagged(result.map(drop))
}

/// Move between the spot and the perpetual USDC balance of `user` through
/// `#115` router arm 59 (`SystemUsdClassTransfer`, `0xc1`, `0x2c139b0`).
/// `ntl` is in `10^-6` USD units.
pub(crate) fn system_class_transfer(
    house: &mut PerpDexClearinghouse,
    spot: &mut SpotClearinghouse,
    sub_accounts: &SubAccounts,
    user: Address,
    ntl: u64,
    to_perp: bool,
) -> Result<Result<(), u16>, String> {
    let mut bytes = [0u8; 0x18];
    bytes[..8].copy_from_slice(&SYSTEM_CLASS_TRANSFER.to_le_bytes());
    bytes[8..16].copy_from_slice(&ntl.to_le_bytes());
    bytes[0x10] = u8::from(to_perp);
    let action = ActionView::inline(&bytes);

    let mut who = vec![user];
    who.extend(sub_accounts.addresses_of(&user));
    let mut accounts = AccountState {
        weight_ledger: Some(perp_side(house, &who)?),
        sub_accounts: sub_accounts.lend(&who),
        ..Default::default()
    };
    accounts.vaults.price = Some(0.0);
    accounts.rewards.spot = std::mem::take(spot);

    let selector = SelectorState::default();
    let result = admitted(&mut accounts, action, user, &selector, 0, BTreeMap::new(), |gate, call, context| {
        let mut book = Ledgers { dexes: vec![Dex { index: 0, token: 0 }], ..Default::default() };
        gate.resume_account(call, context, &mut book, |_, _, _| Err::<(), _>(DispatchError::InvalidRows))
    });

    *spot = accounts.rewards.spot;
    put_back(house, accounts.weight_ledger);
    match result {
        Err(DispatchError::Overflow(_)) => Ok(Err(crate::block_actions::TAG_STAKING_LIMIT)),
        other => tagged(other.map(drop)),
    }
}

/// Take the balances that a handler has left in what [`perp_side`] gave it.
pub(crate) fn put_back(house: &mut PerpDexClearinghouse, ledger: Option<Context>) {
    for (user, account) in ledger.into_iter().flat_map(|ledger| ledger.accounts) {
        house.funding.accounts.entry(user).or_default().cross_balance = account.base;
    }
}

/// The perpetual balances and the positions of `users`, and what `0x446bdd0`
/// takes off them: the margin of resting orders, at +0x48 of the user in the
/// table at +0xa8.
pub(crate) fn perp_side(house: &PerpDexClearinghouse, users: &[Address]) -> Result<Context, String> {
    let mut accounts = BTreeMap::new();
    for &user in users {
        let Some(account) = house.funding.accounts.get(&user) else {
            continue;
        };
        let mut positions = Vec::new();
        for (&key, position) in account.positions.iter().filter(|(_, p)| p.size != 0) {
            let terms = house.margin.terms.get(&(user, PerpAsset(key)));
            let divisor = terms.ok_or("a position without a leverage")?.leverage;
            positions.push(Position { key, tag: position.margin_mode.into(), divisor, size: position.size });
        }
        accounts.insert(user, Account { base: account.cross_balance, positions });
    }
    let reserve = |&user| Some((user, house.margin.leverage_index.get(&user)?.aggregate));
    Ok(Context {
        accounts,
        reserves: users.iter().filter_map(reserve).collect(),
        oracles: house.oracle_prices.clone(),
        cap: house.margin.max_cross_leverage,
    })
}

pub(crate) fn tagged<T>(result: Result<T, DispatchError>) -> Result<Result<T, u16>, String> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(DispatchError::Rejected(tag)) => Ok(Err(tag)),
        Err(DispatchError::SubAccountNotRegistered { .. }) => Ok(Err(TAG_NOT_A_SUB_ACCOUNT)),
        Err(error) => Err(format!("{error:?}")),
    }
}

/// Run the checks of the dispatcher, then `then` on what it hands over. Only
/// `spotSend` looks at the decimals of the tokens, and only `updateLeverage` at
/// the number of markets.
pub(crate) fn admitted<'a, R>(
    accounts: &mut AccountState,
    action: ActionView<'a>,
    user: Address,
    selector: &SelectorState,
    market_count: usize,
    token_decimals: BTreeMap<usize, u8>,
    then: impl FnOnce(&mut Admission<'_>, HandlerCall<'a>, &HandlerContext) -> Result<R, DispatchError>,
) -> Result<R, DispatchError> {
    // No token has a freeze set. `usdSend` looks at the first one.
    let spot = SpotState { frozen: vec![None; token_decimals.len().max(1)], ..Default::default() };
    admitted_naming(accounts, action, (user, user), selector, market_count, (token_decimals, spot), then)
}

/// As [`admitted`], for an action of `user` that names the account `named`. `spot` has a row for each token.
pub(crate) fn admitted_naming<'a, R>(
    accounts: &mut AccountState,
    action: ActionView<'a>,
    (user, named): (Address, Address),
    selector: &SelectorState,
    market_count: usize,
    (token_decimals, spot): (BTreeMap<usize, u8>, SpotState),
    then: impl FnOnce(&mut Admission<'_>, HandlerCall<'a>, &HandlerContext) -> Result<R, DispatchError>,
) -> Result<R, DispatchError> {
    // Accounts have no class here, so each one passes the checks of it.
    let children = accounts.sub_accounts.children.values().flatten().map(|row| row.address);
    let context = HandlerContext {
        transfer_classes: children.chain([user, named]).map(|account| (account, 0)).collect(),
        token_decimals,
        ..Default::default()
    };
    let state = TradingState {
        users: [(user, None)].into(),
        dexes: vec![DexState { market_count, ..Default::default() }],
        spot,
        ..Default::default()
    };
    handled(accounts, state, action, user, selector, &context, |gate, result| match result {
        HandlerResult::Forwarded(call) => then(gate, call, &context),
        _ => Err(DispatchError::InvalidRows),
    })
}

/// Run an action in the dispatcher, then `then` on its result.
pub(crate) fn handled<'a, R>(
    accounts: &mut AccountState,
    mut state: TradingState,
    action: ActionView<'a>,
    user: Address,
    selector: &SelectorState,
    context: &HandlerContext,
    then: impl FnOnce(&mut Admission<'_>, HandlerResult<HandlerCall<'a>>) -> Result<R, DispatchError>,
) -> Result<R, DispatchError> {
    with_gate(accounts, &mut state, selector, |gate| {
        let no_lookup = |address, _: &[u8]| Err(DispatchError::InvalidReference(address as usize));
        let result = gate.handle(action, user, context, no_lookup, |call| call)?;
        then(gate, result)
    })
}

fn with_gate<R>(
    accounts: &mut AccountState,
    state: &mut TradingState,
    selector: &SelectorState,
    run: impl FnOnce(&mut Admission<'_>) -> R,
) -> R {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
        restricted: &BTreeSet::new(),
        selector,
        state,
        accounts,
    };
    run(&mut gate)
}

/// A kind-2 fee calls the class-transfer leg directly (0x2bfdf48 and
/// 0x2bff869). There is no second action admission or cumLedger movement.
pub(crate) fn fund_spot_fee(
    fees: crate::spot_send::PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    ledger: Context,
    user: Address,
    token: usize,
    debit: u64,
) -> Result<Result<(), u16>, String> {
    let mut accounts = AccountState { weight_ledger: Some(ledger), ..Default::default() };
    if let Some(vault) = fees.vaults.get(&user) {
        // Only membership and +0xb7 are read by 0x2a830a3.
        accounts.vaults.rows.entry(user).or_default().borrow_lend_enabled = vault.borrow_lend_enabled;
    }
    accounts.vaults.aggregate = *fees.aggregate;
    // As in class_transfer, only the secondary counter uses this price.
    accounts.vaults.price = Some(0.0);
    accounts.rewards.spot = std::mem::take(spot);
    let mut book = Ledgers { dexes: vec![Dex { index: 0, token }], ..Default::default() };
    let result = with_gate(&mut accounts, &mut TradingState::default(), &SelectorState::default(), |gate| {
        book.transfer(gate, user, 0, Direction::ToSpot, debit)
    });
    *spot = accounts.rewards.spot;
    *fees.aggregate = accounts.vaults.aggregate;
    put_back(fees.house, accounts.weight_ledger);
    tagged(result)
}

/// The fields of a `usdSend`.
#[derive(Debug)]
pub(crate) struct Send {
    pub destination: String,
    pub amount: String,
    pub time: u64,
}

/// Send from one perpetual balance to another (`0x2457b20`, `0x2bfb080`). The
/// errors are as above. `unpaid` is the mark in `activation_fee`. Returns the
/// fee, which is debited here and which the caller has to share out.
pub(crate) fn send(
    house: &mut PerpDexClearinghouse,
    spot: &SpotClearinghouse,
    last_sends: &mut BTreeMap<Address, u64>,
    moves: &mut Moves,
    native_token: Option<usize>,
    (user, unpaid): (Address, bool),
    request: &Send,
) -> Result<Result<u64, u16>, String> {
    let mut bytes = [0; 0x78];
    bytes[..8].copy_from_slice(&USD_SEND.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&(request.destination.len() as u64).to_le_bytes());
    bytes[0x30..0x38].copy_from_slice(&(request.amount.len() as u64).to_le_bytes());
    bytes[0x58..0x60].copy_from_slice(&request.time.to_le_bytes());
    let strings = [(8, request.destination.as_bytes()), (0x20, request.amount.as_bytes())];
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };
    let (accounts, selector) = (&mut AccountState::default(), SelectorState::default());
    let plan = admitted(accounts, action, user, &selector, 0, BTreeMap::new(), |_, call, _| {
        let HandlerArgs::Transfer(Transfer::Usd { destination, amount, time }) = call.arguments else {
            return Err(DispatchError::InvalidRows);
        };
        let refuse = |tag| Err(DispatchError::Rejected(tag));
        // Each time has to be later than the last, unlike the nonces of actions.
        let Some(at) = time.checked_mul(1_000) else {
            return refuse(TAG_TIME_OVERFLOW);
        };
        if at <= last_sends.get(&user).copied().unwrap_or(0) {
            return refuse(TAG_TIME_NOT_LATER);
        }
        let units = scale_usdc_w1(HandlerContext::decimal(amount)?).map_err(DispatchError::Rejected)?;
        if units == 0 {
            return refuse(TAG_NOTHING_TO_SEND);
        }
        let to = parse_address(&destination)?;
        if to == user {
            return refuse(TAG_SEND_TO_SELF);
        }
        if to == NATIVE_SYSTEM || native_token != Some(0) && to == prefixed(0x20, 0) {
            return refuse(TAG_SYSTEM_ADDRESS);
        }
        Ok((at, units, to))
    });
    let (at, units, to) = match tagged(plan)? {
        Ok(plan) => plan,
        Err(tag) => return Ok(Err(tag)),
    };

    let fee = activation_fee(house, spot, (user, unpaid), to);
    // `0x4482740`, with both comparisons before any change.
    if units <= fee {
        return Ok(Err(TAG_LESS_THAN_FEE));
    }
    if withdrawable(house, user)? < units {
        return Ok(Err(TAG_NOT_WITHDRAWABLE));
    }
    let delta = i64::try_from(units).map_err(|_| "amount out of range")?;
    let funding = &mut house.funding.accounts;
    let from = &mut funding.entry(user).or_default().cross_balance;
    *from = from.saturating_sub(delta);
    let balance = &mut funding.entry(to).or_default().cross_balance;
    *balance = balance.saturating_add(delta - fee as i64);
    last_sends.insert(user, at);
    // `0x2bfb753` and `0x2bfb774`.
    moves.extend([Move::Usd(user, -delta), Move::Usd(to, delta - fee as i64)]);
    Ok(Ok(fee))
}

/// `0x446bdd0`, what can leave the perpetual balance of `user`.
pub(crate) fn withdrawable(house: &PerpDexClearinghouse, user: Address) -> Result<u64, String> {
    quantity(&perp_side(house, &[user])?, user).map_err(|e| format!("{e:?}"))
}

/// `0x2bfad60`. An account is new if it has no row in the perpetual or the spot
/// table. A sender with the mark of `L1Validators::unpaid` pays for a send to
/// anyone. One input of #115 is not stored here: the contract linked to the
/// first token, whose sends are free and mark the accounts they make.
pub(crate) fn activation_fee(
    house: &PerpDexClearinghouse,
    spot: &SpotClearinghouse,
    (from, unpaid): (Address, bool),
    to: Address,
) -> u64 {
    let known = house.funding.accounts.contains_key(&to) || spot.user_states.contains_key(&to);
    let free = exempt(&to) || !unpaid && (known || is_token_system(&to)) || exempt(&from);
    if free { 0 } else { ACTIVATION_FEE }
}

/// Family 0 of `0x4200d90`, with the system addresses of tokens.
pub(crate) fn is_token_system(address: &Address) -> bool {
    in_range(address, 0x20, 99_999)
}

/// Families 1, 2 and 3 of `0x4200d90`.
pub(crate) fn exempt(address: &Address) -> bool {
    [(0x30, 1_000_000), (0x31, 1_000_000), (0x32, 99_999)]
        .iter()
        .any(|&(prefix, end)| in_range(address, prefix, end))
}

fn in_range(address: &Address, prefix: u8, end: u64) -> bool {
    (prefixed(prefix, 0)..prefixed(prefix, end)).contains(address)
}

pub(crate) fn prefixed(prefix: u8, index: u64) -> Address {
    let mut address = [0; 20];
    address[0] = prefix;
    address[12..].copy_from_slice(&index.to_be_bytes());
    address
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::leverage_aggregate::User;

    const USER: Address = [1; 20];
    const KNOWN: Address = [2; 20];
    const NEW: Address = [3; 20];

    /// 5 USD for `USER`, of which orders hold 1, and an account for `KNOWN`.
    struct State {
        house: PerpDexClearinghouse,
        spot: SpotClearinghouse,
        last: BTreeMap<Address, u64>,
        native: Option<usize>,
    }

    impl State {
        fn new() -> Self {
            let mut house = PerpDexClearinghouse::default();
            house.funding.accounts.entry(USER).or_default().cross_balance = 5_000_000;
            house.funding.accounts.entry(KNOWN).or_default();
            let orders = User { assets: Default::default(), aggregate: 1_000_000 };
            house.margin.leverage_index.insert(USER, orders);
            Self { house, spot: SpotClearinghouse::default(), last: BTreeMap::new(), native: Some(1) }
        }

        fn send(&mut self, from: Address, to: Address, amount: &str, time: u64) -> Result<Result<u64, u16>, String> {
            self.send_text(from, &crate::engine::format_hex_20(&to), amount, time)
        }

        fn send_text(&mut self, from: Address, to: &str, amount: &str, time: u64) -> Result<Result<u64, u16>, String> {
            let request = Send { destination: to.into(), amount: amount.into(), time };
            send(&mut self.house, &self.spot, &mut self.last, &mut Vec::new(), self.native, (from, false), &request)
        }

        fn balance(&self, user: Address) -> Option<i64> {
            self.house.funding.accounts.get(&user).map(|account| account.cross_balance)
        }
    }

    #[test]
    fn each_send_is_later_than_the_last() {
        let mut s = State::new();
        assert_eq!(s.send(USER, KNOWN, "1", 0), Ok(Err(0x5d)));
        assert_eq!(s.send(USER, KNOWN, "1", 10), Ok(Ok(0)));
        assert_eq!(s.send(USER, KNOWN, "1", 10), Ok(Err(0x5d)));
        assert_eq!(s.send(USER, KNOWN, "1", 9), Ok(Err(0x5d)));
        // A refused send does not count, and neither does one to the account.
        assert_eq!(s.send(USER, USER, "1", 50), Ok(Err(0xed)));
        assert_eq!(s.send(KNOWN, USER, "0.5", 1), Ok(Ok(0)));
        assert_eq!(s.send(USER, KNOWN, "1", 11), Ok(Ok(0)));
        assert_eq!((s.balance(USER), s.balance(KNOWN)), (Some(3_500_000), Some(1_500_000)));
        assert_eq!(s.last, [(USER, 11_000), (KNOWN, 1_000)].into());
        let end = u64::MAX / 1_000;
        assert_eq!(s.send(USER, KNOWN, "1", end + 1), Ok(Err(0xca)));
        assert_eq!(s.send(USER, KNOWN, "1", end), Ok(Ok(0)));
    }

    #[test]
    fn the_checks_come_in_the_order_of_node_115() {
        let mut s = State::new();
        let long = "1".repeat(101);
        assert_eq!(s.send_text(USER, &long, &long, u64::MAX), Ok(Err(0x158)));
        assert_eq!(s.send_text(USER, "x", &long, u64::MAX), Ok(Err(0x158)));
        assert_eq!(s.send_text(USER, "x", "x", u64::MAX), Ok(Err(0xca)));
        assert_eq!(s.send_text(USER, "x", "x", 0), Ok(Err(0x5d)));
        assert_eq!(s.send_text(USER, "x", "x", 1), Ok(Err(0xb0)));
        assert_eq!(s.send_text(USER, "x", "0.0000005", 1), Ok(Err(0x32)));
        assert_eq!(s.send_text(USER, "x", "9", 1), Ok(Err(0xbb)));
        assert_eq!(s.send(USER, USER, "9", 1), Ok(Err(0xed)));
        assert_eq!(s.send(USER, NATIVE_SYSTEM, "9", 1), Ok(Err(0x15f)));
        assert_eq!(s.send(USER, prefixed(0x20, 0), "9", 1), Ok(Err(0x15f)));
        assert_eq!(s.send(USER, KNOWN, "4.000001", 1), Ok(Err(0x34)));
        assert_eq!(s.send(USER, KNOWN, "4", 1), Ok(Ok(0)));
        assert_eq!((s.balance(USER), s.balance(KNOWN)), (Some(1_000_000), Some(4_000_000)));
    }

    #[test]
    fn only_new_accounts_have_a_fee() {
        let fee_of = |from, to| activation_fee(&State::new().house, &SpotClearinghouse::default(), from, to);
        let fee = |from, to| fee_of((from, false), to);
        assert_eq!((fee(USER, NEW), fee(USER, KNOWN)), (1_000_000, 0));
        let ends = [(0x20, 99_999), (0x30, 1_000_000), (0x31, 1_000_000), (0x32, 99_999)];
        for (prefix, end) in ends {
            assert_eq!(fee(USER, prefixed(prefix, 0)), 0);
            assert_eq!(fee(USER, prefixed(prefix, end - 1)), 0);
            assert_eq!(fee(USER, prefixed(prefix, end)), 1_000_000);
            // The first range is free to send to, but not from.
            let want = if prefix == 0x20 { 1_000_000 } else { 0 };
            assert_eq!(fee(prefixed(prefix, 0), NEW), want);
        }

        // An account made by a deposit pays for its first send to anyone.
        let first = |from, to| fee_of((from, true), to);
        assert_eq!((first(USER, KNOWN), first(USER, prefixed(0x20, 0))), (1_000_000, 1_000_000));
        assert_eq!((first(USER, prefixed(0x30, 0)), first(prefixed(0x30, 0), KNOWN)), (0, 0));

        let mut s = State::new();
        assert_eq!(s.send(USER, NEW, "1", 1), Ok(Err(0x5e)));
        assert_eq!(s.send(USER, NEW, "4.000001", 1), Ok(Err(0x34)));
        assert_eq!((s.balance(USER), s.balance(NEW), s.last.len()), (Some(5_000_000), None, 0));
        // The receiver gets what the fee leaves.
        let mut paid = State::new();
        assert_eq!(paid.send(USER, NEW, "1.000001", 1), Ok(Ok(1_000_000)));
        assert_eq!((paid.balance(USER), paid.balance(NEW)), (Some(3_999_999), Some(1)));
        // A spot row is enough to be known.
        s.spot.user_states.entry(NEW).or_default();
        assert_eq!(s.send(USER, NEW, "1", 1), Ok(Ok(0)));
        assert_eq!(s.balance(NEW), Some(1_000_000));
        // If the native token is the first, it has the other system address.
        s.native = Some(0);
        assert_eq!(s.send(USER, NATIVE_SYSTEM, "1", 2), Ok(Err(0x15f)));
        assert_eq!(s.send(USER, prefixed(0x20, 0), "1", 2), Ok(Ok(0)));
    }
}

//! `usdClassTransfer`, which moves USDC between the spot and perpetual balance.
//!
//! Parsing, checks and balance changes are those of the reconstructed #115
//! dispatcher (`0x23989e0`, `0x2a82ea0`). This module lends it the state of one
//! account and takes the result back.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::account_preparation::{Dex, Ledgers};
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::aliases::{AliasTable, Overrides};
use exchange::action_dispatch::checks::{DexState, TradingState};
use exchange::action_dispatch::selection::{
    ActionView, Admission, DispatchError, HandlerContext, HandlerResult, SelectorState,
};
use exchange::orchestrator::PerpDexClearinghouse;
use node115_quantity_source::{Account, Context};

/// The tag word of router arm 51.
const TAG: u64 = 0x86 + 51;
/// The account named in the amount is not a sub-account of the signer.
const TAG_NOT_A_SUB_ACCOUNT: u16 = 0xeb;

/// The outer error refuses the block, and the inner one is a #115 tag. The
/// account must have no position.
pub(crate) fn run(
    house: &mut PerpDexClearinghouse,
    spot: &mut SpotClearinghouse,
    user: Address,
    amount: &str,
    to_perp: bool,
) -> Result<Result<(), u16>, String> {
    let mut bytes = [0; 0x50];
    bytes[..8].copy_from_slice(&TAG.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&(amount.len() as u64).to_le_bytes());
    bytes[0x48] = to_perp.into();
    let strings = [(8, amount.as_bytes())];
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };

    // `0x446bdd0` takes the margin of resting orders, at +0x48 of the user in
    // the table at +0xa8, off what can leave the perpetual balance.
    let funding = &mut house.funding.accounts;
    let base = funding.get(&user).map(|a| Account { base: a.cross_balance, positions: vec![] });
    let reserve = house.margin.leverage_index.get(&user).map(|state| state.aggregate);
    let mut accounts = AccountState {
        weight_ledger: Some(Context {
            accounts: base.map(|account| (user, account)).into_iter().collect(),
            reserves: reserve.map(|held| (user, held)).into_iter().collect(),
            // Only positions read these two.
            oracles: Vec::new(),
            cap: 1,
        }),
        ..Default::default()
    };
    // The price only scales a per-user counter that is not stored here.
    accounts.vaults.price = Some(0.0);
    accounts.rewards.spot = std::mem::take(spot);

    let result = dispatch(&mut accounts, action, user);

    *spot = accounts.rewards.spot;
    let moved = accounts.weight_ledger.and_then(|mut ledger| ledger.accounts.remove(&user));
    if let Some(account) = moved {
        funding.entry(user).or_default().cross_balance = account.base;
    }
    match result {
        Ok(_) => Ok(Ok(())),
        Err(DispatchError::Rejected(tag)) => Ok(Err(tag)),
        Err(DispatchError::SubAccountNotRegistered { .. }) => Ok(Err(TAG_NOT_A_SUB_ACCOUNT)),
        Err(error) => Err(format!("{error:?}")),
    }
}

fn dispatch(
    accounts: &mut AccountState,
    action: ActionView<'_>,
    user: Address,
) -> Result<HandlerResult<()>, DispatchError> {
    // Accounts have no class here, so each one passes the checks of it.
    let context = HandlerContext { transfer_classes: [(user, 0)].into(), ..Default::default() };
    let mut state = TradingState {
        users: [(user, None)].into(),
        dexes: vec![DexState::default()],
        ..Default::default()
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state,
        accounts,
    };
    let no_lookup = |address, _: &[u8]| Err(DispatchError::InvalidReference(address as usize));
    let HandlerResult::Forwarded(call) = gate.handle(action, user, &context, no_lookup, |call| call)?
    else {
        return Err(DispatchError::InvalidRows);
    };
    // The main DEX settles in token 0.
    let mut book = Ledgers { dexes: vec![Dex { index: 0, token: 0 }], ..Default::default() };
    gate.resume_account(call, &context, &mut book, |_, _, _| Err(DispatchError::InvalidRows))
}

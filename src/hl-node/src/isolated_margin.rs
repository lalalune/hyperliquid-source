//! `updateIsolatedMargin`: move USDC between the cross balance of an account
//! and one of its isolated positions.
//!
//! The dispatcher checks are those of `action_dispatch`. The gate (`0x447d1d0`)
//! and its writer (`0x4202460`) are in `update`.

use action_wire::Address;
use clearinghouse::leverage_aggregate;
use clearinghouse::margin_user_state::MarginRequirement;
use dex_registry::registry::Pdi;
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::selection::{ActionView, DispatchError, HandlerArgs, SelectorState};
use exchange::orchestrator::Exchange;
use node115_assets::PerpAsset;
use std::collections::BTreeMap;

use crate::leverage::{self, Choice, MAX_WITHOUT_TIERS, TAG_NO_MARKET};
use crate::usd;

/// The tag word of router arm 37.
const UPDATE_ISOLATED_MARGIN: u64 = 0x86 + 37;

const TAG_AMOUNT_LIMIT: u16 = 0x154;
const TAG_NO_ACCOUNT: u16 = 0x4b;
const TAG_NOTHING_TO_MOVE: u16 = 0x4c;
const TAG_NO_POSITION: u16 = 0x4d;
const TAG_NOT_AVAILABLE: u16 = 0x4e;
const TAG_MARGIN_NEEDED: u16 = 0x4f;
const TAG_CROSS_POSITION: u16 = 0x50;
const TAG_ADD_OVERFLOW: u16 = 0xc3;
const TAG_SUB_OVERFLOW: u16 = 0xc4;
/// The most that a position starts with (`0x420adb0`).
const MAX_DEFAULT_LEVERAGE: u8 = 20;

/// The fields of an `updateIsolatedMargin` that #115 uses. It ignores `isBuy`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub asset: u32,
    /// In 10^-6 USD. Less than 0 takes it out of the position.
    pub ntli: i64,
}

/// The outer error refuses the block, and the inner one is a #115 tag.
pub(crate) fn update(ex: &mut Exchange, user: Address, request: Request) -> Result<Result<(), u16>, String> {
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?.clearinghouse;
    let mut bytes = [0; 0x18];
    bytes[..8].copy_from_slice(&UPDATE_ISOLATED_MARGIN.to_le_bytes());
    bytes[8..0x10].copy_from_slice(&request.ntli.to_le_bytes());
    bytes[0x10..0x14].copy_from_slice(&request.asset.to_le_bytes());
    let action = ActionView::inline(&bytes);
    let (accounts, selector) = (&mut AccountState::default(), SelectorState::default());
    let markets = house.perp_meta.universe.len();
    let moved = usd::admitted(accounts, action, user, &selector, markets, BTreeMap::new(), |_, call, _| {
        match call.arguments {
            HandlerArgs::UpdateIsolatedMargin { perp, ntli } => Ok((perp, ntli)),
            _ => Err(DispatchError::InvalidRows),
        }
    });
    let (market, ntli) = match moved {
        Err(DispatchError::AssetOutOfRange(_)) => return Ok(Err(TAG_NO_MARKET)),
        Err(DispatchError::Overflow(_)) => return Ok(Err(TAG_AMOUNT_LIMIT)),
        other => match usd::tagged(other)? {
            Ok(moved) => moved,
            Err(tag) => return Ok(Err(tag)),
        },
    };

    if !house.funding.accounts.contains_key(&user) {
        return Ok(Err(TAG_NO_ACCOUNT));
    }
    if ntli == 0 {
        return Ok(Err(TAG_NOTHING_TO_MOVE));
    }
    // Markets here have no mark for isolated margin only, which is `0x51` for
    // an amount below 0.
    let free = usd::withdrawable(house, user)?;
    if u64::try_from(ntli).is_ok_and(|amount| amount > free) {
        return Ok(Err(TAG_NOT_AVAILABLE));
    }

    let asset = PerpAsset(market as u64);
    let account = house.funding.accounts.get(&user).expect("checked above");
    let Some(position) = account.positions.get(&asset.0) else {
        // The writer makes a position of size 0 before it looks at the size.
        let margin_table = *house.margin.table_ids.get(market).ok_or("a market without a margin table")?;
        let tiers = house.margin.trade_tiers.get(&margin_table).ok_or("a margin table is not stored")?;
        let largest = tiers.first().map_or(MAX_WITHOUT_TIERS, |tier| tier.margin.max_leverage);
        let leverage = largest.min(MAX_DEFAULT_LEVERAGE).into();
        let (position, terms) = Choice { is_cross: true, leverage, margin_table }.position();
        house.funding.accounts.entry(user).or_default().positions.insert(asset.0, position);
        house.margin.terms.insert((user, asset), terms);
        leverage_aggregate::update(&mut house.margin.leverage_index, &user, asset.0, leverage)
            .map_err(|e| format!("{e:?}"))?;
        return Ok(Err(TAG_NO_POSITION));
    };
    if position.size == 0 {
        return Ok(Err(TAG_NO_POSITION));
    }
    if position.margin_mode == 0 {
        return Ok(Err(TAG_CROSS_POSITION));
    }
    // #115 tries the move on a copy of the account too.
    let mut after = account.clone();
    let balance = &mut after.positions.get_mut(&asset.0).expect("found above").isolated_balance;
    let Some(sum) = balance.checked_add(ntli) else {
        return Ok(Err(TAG_ADD_OVERFLOW));
    };
    *balance = sum;
    let Some(rest) = after.cross_balance.checked_sub(ntli) else {
        return Ok(Err(TAG_SUB_OVERFLOW));
    };
    after.cross_balance = rest;
    if ntli < 0 {
        let terms = *house.margin.terms.get(&(user, asset)).ok_or("a position without a leverage")?;
        let left = leverage::available(house, &after, user, asset, terms, MarginRequirement::InitialCapped)?;
        if left < 0 {
            return Ok(Err(TAG_MARGIN_NEEDED));
        }
    }
    house.funding.accounts.insert(user, after);
    Ok(Ok(()))
}

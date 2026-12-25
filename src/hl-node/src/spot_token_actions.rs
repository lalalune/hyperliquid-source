//! Signed spotDeploy arms 2, 3, 6 to 8 and 10 to 13 of #115's `0x2948700`: `userGenesis`, `genesis`,
//! `requestEvmContract`, `setFullName`, `setTokenAnnotation`, `setDeployerLabel` and the three freeze actions. [`DeployGate`] has their rules, compared row by row
//! with the target; this module lends it the ledgers of a signed block.
//! Evidence: `research/work-items/RE-004-i3908-spot-token-actions-block` and
//! `RE-004-i3908-spot-token-records`.
//!
//! Not kept here: the ledger event of each genesis balance, and the tokens each user was ever
//! credited with (exchange `+0x610`), which no credit in hl-node records.

use std::collections::BTreeMap;

use action_wire::Address;
use action_wire::user::nested::{NestedAction, SpotDeploy};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::orchestrator::Exchange;
use node115_assets::Px;
use node115_assets::qtys::NoopOverflowSink;
use node115_orderbook::{Book, BookKind, Books};

use crate::block_actions::native_token;
use crate::perp_deploy::{Block, network};
use crate::quote_tokens::QuoteTokenState;
use crate::spot_deploy::{Cancels, DeployGate, Genesis, TokenSwitches};
use crate::spot_deployment::{SpotMarketInputs, book, deploy_tag, selected};
use crate::spot_orders::{self, FIRST_SPOT_ASSET};
use crate::spot_pairs::Registrant;
use crate::spot_token_deployment::SpotTokenInputs;

/// `r9d` at `0x2c5518d`: the reason of the cancels that `freezeUser` starts.
const FREEZE_CANCEL_CODE: u8 = 16;
/// `r9d` at `0x23e87e8`: the same for `disableQuoteToken`.
const DISABLE_CANCEL_CODE: u8 = 12;

/// The bytes of one of the nine actions, which `decode` has read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request(Vec<u8>);

fn read(bytes: &[u8]) -> Option<(SpotDeploy<'_>, usize)> {
    use SpotDeploy::*;
    let NestedAction::SpotDeploy(action) = NestedAction::decode(bytes)? else {
        return None;
    };
    let token = match &action {
        UserGenesis { token, .. }
        | Genesis { token, .. }
        | RequestEvmContract { token, .. }
        | SetFullName { token, .. }
        | SetTokenAnnotation { token, .. }
        | EnableFreezePrivilege { token }
        | FreezeUser { token, .. }
        | RevokeFreezePrivilege { token } => (*token).try_into().ok()?,
        SetDeployerLabel { .. } => 0, // it names no token, and `admit` asks for none
        _ => return None,
    };
    Some((action, token))
}

impl Request {
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        read(bytes).map(|_| Self(bytes.to_vec()))
    }
}

/// The ledgers that these actions change or read, besides those of [`Block`].
pub(crate) struct Accounts<'a> {
    pub spot: &'a mut SpotClearinghouse,
    pub quotes: Option<&'a QuoteTokenState>,
    pub books: &'a mut Books<u32>,
    /// Whether an address is a vault (exchange `+0xa18`).
    pub is_vault: &'a dyn Fn(&Address) -> bool,
    /// Whether there is any TWAP. It does not name its market here.
    pub has_twaps: bool,
}

/// The names besides the deployer labels that a new label may not repeat (`0x446a8e0`).
pub(crate) struct Names<'a> {
    pub used: &'a dyn Fn(&str) -> bool,
    /// Some of them are labels whose deployer is not known.
    pub unowned_labels: bool,
}

/// The inner error is a #115 tag. The outer one refuses the block. The caller has to [`cancel`]
/// what this returns.
pub(crate) fn apply(
    Request(bytes): Request,
    signer: Address,
    block: &Block<'_>,
    (accounts, names): (Accounts<'_>, Names<'_>),
    market: Option<&mut SpotMarketInputs>,
    tokens: Option<&mut SpotTokenInputs>,
    class: (u8, bool, bool),
) -> Result<Result<Option<Cancels>, u16>, String> {
    let (action, token) = read(&bytes).ok_or("not an action of a token")?;
    let market = market.ok_or("spotDeploy market inputs are not known")?;
    let Accounts { spot, quotes, books, is_vault, has_twaps } = accounts;
    market.check_rows(spot)?;
    let by = Registrant { sender: signer, validator: selected(block.validators)?.is_active_validator(&signer).is_ok() };
    let gate: DeployGate = market.gate(signer, class, [token, token]);
    if let Err(refusal) = gate.admit(&market.pairs, by, &action)? {
        return Ok(Err(deploy_tag(refusal)));
    }
    let native = native_token(spot);
    let state = Genesis { spot, native, delegations: block.delegations, chain: network(block.chain) as u8 };
    match action {
        SpotDeploy::Genesis { .. } => {
            // A live book keeps the price at +0x108 itself, once it has one.
            let mut live = Vec::new();
            for &pair in &market.pairs.tokens[token].listed {
                if let Some(px) = book(books, pair)?.and_then(|live| live.last_trade_px()) {
                    live.push((pair, std::mem::replace(&mut market.pairs.books[pair].px, px.0)));
                }
            }
            let paid = gate.genesis(&mut market.pairs, state, &mut BTreeMap::new(), by, &action)?;
            for (pair, registered) in live {
                let px = &mut market.pairs.books[pair].px;
                if paid.is_ok() {
                    books.get_mut(&(10_000 + pair as u32)).expect("read above").set_last_trade_px(Px(*px));
                } else {
                    *px = registered;
                }
            }
            Ok(paid.map(|_| None).map_err(deploy_tag))
        }
        SpotDeploy::UserGenesis { .. } => {
            let owned = |user: &Address| is_vault(user) || block.sub_accounts.owner(user).is_some();
            Ok(gate.user_genesis(&market.pairs, state, owned, by, &action)?.map(|()| None).map_err(deploy_tag))
        }
        SpotDeploy::RequestEvmContract { .. }
        | SpotDeploy::SetTokenAnnotation { .. }
        | SpotDeploy::SetDeployerLabel { .. } => {
            let records = market.records.as_mut().ok_or("spotDeploy token records are not known")?;
            let at = (network(block.chain) as u8, block.now);
            let result = gate.store_record(&market.pairs, records, at, names.used, by, &action)?;
            if names.unowned_labels && result.is_ok() && matches!(action, SpotDeploy::SetDeployerLabel { .. }) {
                return Err("a deployer label without its deployer".into());
            }
            Ok(result.map(|()| None).map_err(deploy_tag))
        }
        _ => {
            if quotes.is_none() && matches!(action, SpotDeploy::EnableFreezePrivilege { .. }) {
                return Err("quote_token_to_status is not known".into());
            }
            let (mut unnamed, no_quotes) = (None, QuoteTokenState::default());
            let full_name = match action {
                SpotDeploy::SetFullName { .. } => {
                    let row = tokens.and_then(|inputs| inputs.registrations.get_mut(&token));
                    &mut row.ok_or("spotDeploy needs the registration of the token")?.full_name
                }
                _ => &mut unnamed,
            };
            let mut frozen = market.frozen.remove(&token);
            let state = TokenSwitches {
                full_name,
                frozen: &mut frozen,
                quote_tokens: quotes.unwrap_or(&no_quotes),
                max_supplies: &spot.token_to_max_supply,
            };
            let result = gate.switch_token(&market.pairs, state, by, &action)?;
            market.frozen.extend(frozen.map(|users| (token, users)));
            // No trigger order is lost here: a spot market takes none (`0x104`).
            if has_twaps && matches!(result, Ok(Some(_))) {
                return Err("freezeUser cannot tell the market of a TWAP".into());
            }
            Ok(result.map_err(deploy_tag))
        }
    }
}

/// Cancel the orders of a user that `freezeUser` has just frozen, pair by pair (`0x2c55120`).
pub(crate) fn cancel(
    ex: &mut Exchange,
    books: &mut Books<u32>,
    accounts: (&mut SpotClearinghouse, Option<&SpotMarketInputs>),
    Cancels { user, pairs }: Cancels,
    time_ms: u64,
) -> Result<(), String> {
    sweep(ex, books, accounts, &pairs, (Some(user), FREEZE_CANCEL_CODE), time_ms)
}

/// Cancel everyone's orders in the pairs of a quote token that was just disabled (`0x2c53754`).
pub(crate) fn cancel_all(
    ex: &mut Exchange,
    books: &mut Books<u32>,
    accounts: (&mut SpotClearinghouse, Option<&SpotMarketInputs>),
    pairs: &[usize],
    time_ms: u64,
) -> Result<(), String> {
    sweep(ex, books, accounts, pairs, (None, DISABLE_CANCEL_CODE), time_ms)?;
    for &pair in pairs {
        let Some(live) = books.get_mut(&(FIRST_SPOT_ASSET + pair as u32)) else { continue };
        if live.total_open_orders() != 0 || !live.cloid_entries().is_empty() {
            return Err("a spot book names an order that it does not have".into());
        }
        // 0x23e87d9 selects removal of even an empty user entry at
        // 0x23e3ac8. A live book keeps its last price and settings.
        let mut cleared = Book::from_open_orders(BookKind::Spot, live.last_trade_px(), [], &mut NoopOverflowSink)
            .expect("no orders to insert");
        cleared.set_open_interest_cap(live.open_interest_cap(), live.open_interest());
        *live = cleared;
    }
    Ok(())
}

fn sweep(
    ex: &mut Exchange,
    books: &mut Books<u32>,
    (spot, market): (&mut SpotClearinghouse, Option<&SpotMarketInputs>),
    listed: &[usize],
    (only, code): (Option<Address>, u8),
    time_ms: u64,
) -> Result<(), String> {
    let pairs = &market.ok_or("spotDeploy market inputs are not known")?.pairs.pairs;
    for asset in listed.iter().map(|&pair| FIRST_SPOT_ASSET + pair as u32) {
        let orders = books.get(&asset).map(|book| book.open_orders()).unwrap_or_default().into_iter();
        let owned = orders.filter(|order| only.is_none_or(|user| order.user == user));
        for (oid, user) in owned.map(|order| (order.oid, order.user)).collect::<Vec<_>>() {
            // The cancel of a parent has already taken its children.
            if books.get(&asset).is_some_and(|book| book.get_order(oid).is_some()) {
                spot_orders::cancel(ex, books, (&mut *spot, pairs), &user, asset, (oid, code), time_ms)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both forms of the 192 records that #115 decodes: RE-005-node115-spot-deploy.
    #[test]
    fn nine_arms_are_read_in_both_forms() {
        let wire = include_str!("../../../research/work-items/RE-005-node115-spot-deploy/actions.tsv");
        let mut count = [0; 16];
        for line in wire.lines().skip(1) {
            let fields: Vec<_> = line.split('\t').collect();
            let arm: usize = fields[0].parse().unwrap();
            for hex in &fields[2..4] {
                let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
                let mut bytes: Vec<u8> = (0..hex.len()).step_by(2).map(byte).collect();
                let request = Request::decode(&bytes);
                assert_eq!(request.is_some(), matches!(arm, 2 | 3 | 6..=8 | 10..=13), "arm {arm}");
                // Every action has one reader in the block path.
                let others = crate::spot_deployment::Request::decode(&bytes).is_some()
                    || crate::spot_token_deployment::Request::decode(&bytes).is_some();
                assert!(!(others && request.is_some()));
                count[arm] += usize::from(request.is_some());
                bytes.push(0);
                assert_eq!(Request::decode(&bytes), None);
            }
        }
        assert_eq!(count, [0, 0, 24, 24, 0, 0, 24, 24, 24, 0, 24, 24, 24, 24, 0, 0]);
    }
}

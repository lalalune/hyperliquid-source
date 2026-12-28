//! Vaults that users lead: `createVault`, `vaultTransfer`, `vaultModify` and
//! `vaultDistribute`.
//!
//! The handlers (`0x2c3d6a0`, `0x2c3f5e0`, `0x2bde430`, `0x2bddac0`) are those of
//! the reconstructed #115 dispatcher. This module lends them the state of the
//! accounts, takes the result back and stores the vaults. Evidence:
//! `research/work-items/RE-010-i11358-vaults`.
//!
//! The leader trades for a vault through `vaultAddress` (`vault_address.rs`). A
//! withdrawal may then cancel its orders and close a part of its positions
//! (`RE-010-i3925-vaults-trading-whole-calls` and, for isolated positions,
//! `RE-010-i3925-vaults-isolated-whole-calls`). The children of a cancelled order
//! go with it (`RE-010-i3925-vaults-linked-whole-calls`), including stored
//! trigger children. A surviving trigger peer loses its link.
//! The equity queries walk the direct children of a parent (RE-010-i3925-vaults-parent-equity).

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::checks::{DexState, SpotState, TradingState};
use exchange::action_dispatch::selection::{
    ActionView, DispatchError, HandlerArgs, HandlerContext, HandlerResult, SelectorState,
};
use exchange::action_dispatch::set_referrer::Moment;
use exchange::action_dispatch::vault::{self, CloseOrder, Equity, FeeRoutes, RestingOrder, Vault, WithdrawalBook};
use exchange::funding_settlement_user::Position;
use exchange::orchestrator::PerpDexClearinghouse;
use exchange::perp_pretrade::PerpPretrade;
use exchange::placement::PlacementRequest;
use exchange::trading::{PreparedOrder, PreparedType};
use global_constants::ChainName;
use l1_shared::chain_ext::ChainKind;
use node115_assets::qtys::NoopOverflowSink;
use node115_assets::{PerpAsset, Px, Side};
use node115_orderbook::Book;
use node115_orderbook::trigger::TriggerBook;
use node115_orderbook::slab::OrderRecord;
use node115_quantity_source::Context;
use vaults::address::{CreateVaultRequest, caller_address};
use vaults::deposit::DepositorRecord;

use crate::cum_ledger::{Move, Moves};
use crate::ledgers::{put, take};
use crate::perp_ledger::{self, PerpLedger};
use crate::sub_accounts::moment;
use crate::trades::{Venue, main_dex};
use crate::usd;

mod equities;
#[cfg(test)]
pub(crate) mod trading_tests;

/// The tag words of router arms 7, 42, 43 and 44.
const CREATE: u64 = 0x86 + 7;
const DISTRIBUTE: u64 = 0x86 + 42;
const MODIFY: u64 = 0x86 + 43;
const TRANSFER: u64 = 0x86 + 44;

const TAG_DUPLICATE: u16 = 0;
const TAG_UNKNOWN: u16 = 7;
const TAG_AMOUNT: u16 = 0x154;

#[derive(Debug, Default)]
pub struct Vaults {
    pub(crate) rows: BTreeMap<Address, Vault>,
    /// Time of the last `vaultTransfer` of anyone, at +0x42a0.
    last_transfer: Option<Moment>,
}

/// A leadingVaults row at 0x2ed8b10, in wire order.
#[derive(serde::Serialize)]
pub(crate) struct LeadingVault<'a> {
    address: String,
    name: &'a str,
}

/// What the actions change. An error of one is a #115 tag.
#[derive(Debug, PartialEq)]
pub(crate) enum Request {
    Create { name: String, description: String, initial_usd: u64, nonce: u64, max_usdc_fee: Option<u64> },
    Distribute { vault: Address, usd: u64 },
    /// `None` leaves a flag as it is.
    Modify { vault: Address, allow_deposits: Option<bool>, always_close_on_withdraw: Option<bool> },
    Transfer { vault: Address, is_deposit: bool, usd: u64 },
}

/// Positions at their mark prices with the balances of the isolated ones, and
/// the USDC of the spot account, which `0x44a9430` adds to the cash.
fn equities(house: &PerpDexClearinghouse, held: &BTreeMap<Address, u64>) -> BTreeMap<Address, Equity> {
    let value = |(&asset, position): (&u64, &Position)| {
        let mark = house.oracle_prices.get(asset as usize).copied().unwrap_or(0);
        position.size.saturating_mul(mark).saturating_add(position.isolated_balance)
    };
    let equity = |(&user, &held): (&Address, &u64)| {
        let positions = house.funding.accounts.get(&user).map(|account| account.positions.iter().map(value));
        let positions = positions.map_or(0, |values| values.fold(0, i64::saturating_add));
        (user, Equity { positions, held, extra: None })
    };
    held.iter().map(equity).collect()
}

/// The books of the main DEX during a withdrawal from `vault`.
struct VaultBook<'a> {
    venue: &'a mut Venue,
    triggers: &'a mut TriggerBook,
    perps: &'a PerpLedger,
    /// What the accounts hold of token 0.
    held: BTreeMap<Address, u64>,
    vault: Address,
    time_ms: u64,
    /// The accounts of the ledger that the handler has.
    who: &'a [Address],
    decimals: Vec<u8>,
    /// Why the block is refused.
    stop: Option<String>,
}

/// #115 0x23cdb30 descends through the children, including stored triggers.
/// The checkpoint keeps the child IDs on the resting parent and peer IDs on
/// triggers. Check both ends before releasing any margin. A peer outside
/// the subtree survives without the link (RE-010-i3925-vaults-trigger-peer).
/// The parent belongs to this market. Its stored children use the same
/// book's client-ID tracker (RE-010-i3925-vaults-trigger-client).
fn stored_children(book: &Book, triggers: &TriggerBook, user: &Address, oid: u64) -> Option<BTreeSet<u64>> {
    let (mut pending, mut seen) = (vec![oid], BTreeSet::new());
    let mut stored = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            return None;
        }
        if let Some(order) = book.get_order(id) {
            if &order.user != user || triggers.get(id).is_some() {
                return None;
            }
            for link in order.parent_oid.iter().chain(&order.peer_oid) {
                if &book.get_order(*link)?.user != user {
                    return None;
                }
            }
            pending.extend(&order.child_oids);
        } else {
            let trigger = triggers.get(id)?;
            if &trigger.user != user {
                return None;
            }
            stored.insert(id);
        }
    }
    for &id in &stored {
        if let Some(peer) = triggers.get(id)?.peer_oid {
            let other = triggers.get(peer)?;
            if peer == id || book.get_order(peer).is_some() || &other.user != user || other.peer_oid != Some(id) {
                return None;
            }
        }
    }
    Some(stored)
}

impl VaultBook<'_> {
    fn reload(&mut self, ledger: &mut Context) -> Result<(), String> {
        *ledger = usd::perp_side(main_dex(&mut self.venue.ex)?, self.who)?;
        Ok(())
    }

    fn try_cancel(&mut self, order: RestingOrder, ledger: &mut Context) -> Result<u8, String> {
        let asset = PerpAsset(order.asset);
        let Some(book) = self.venue.ex.perp_books.get(&asset).filter(|b| b.get_order(order.id).is_some()) else {
            return Ok(0); // It went with its parent.
        };
        let stored = stored_children(book, self.triggers, &self.vault, order.id)
            .ok_or("cancelling an order of a vault with these links is not implemented")?;
        let cancelled = self.venue.ex.cancel_perp_order(asset, &self.vault, order.id, &mut NoopOverflowSink, |_| {});
        let cancelled = cancelled.map_err(|error| format!("an order of a vault: {error:?}"))?;
        // The exchange releases resting orders. Stored children hold no
        // margin and each contributes one to the same open-order count.
        if cancelled.is_some() {
            for &id in &stored {
                let child = self.triggers.cancel(&self.vault, id).ok_or("missing trigger child")?;
                if let Some(cloid) = child.cloid {
                    // A later order can own this ID. Removing the newer
                    // mapping never reinstates the older one.
                    let book = self.venue.ex.perp_books.get_mut(&asset).ok_or("missing vault order book")?;
                    book.untrack_cloid(self.vault, cloid, id);
                }
                if let Some(peer) = child.peer_oid.filter(|oid| !stored.contains(oid)) {
                    let mut survivor = self.triggers.get(peer).ok_or("missing trigger peer")?.clone();
                    survivor.peer_oid = None;
                    self.triggers.insert(survivor);
                }
                let count = self.venue.ex.open_orders.counts.entry(self.vault).or_default();
                *count = count.saturating_sub(1);
            }
        }
        self.reload(ledger)?;
        Ok(if cancelled.is_some() { 2 } else { 0 })
    }

    /// `0x23ebea0` gets an immediate-or-cancel order.
    fn try_insert(&mut self, order: &CloseOrder, ledger: &mut Context) -> Result<(), String> {
        let context = self.perps.order_context(self.vault, self.time_ms)?;
        let inputs = PerpPretrade { context: &context, priority_alo: false, risk_flag: false };
        let order = PreparedOrder {
            lots: order.size,
            order_type: PreparedType::Limit(1),
            price: order.limit,
            asset: PerpAsset(order.asset),
            side: if order.side == 0 { Side::Bid } else { Side::Ask },
            reduce_only: false,
            client_id: None,
        };
        let request = PlacementRequest { index: 0, user: self.vault, order: &order, builder: None, bid: 0 };
        let Venue { ex, live, .. } = &mut *self.venue;
        let next_id = ex.next_order_id;
        if let Err(error) = perp_ledger::execute(ex, live, &request, inputs)? {
            // Without a tag, state is missing.
            if error.status().is_none() {
                return Err(format!("{error:?}"));
            }
            // A refused close leaves the withdrawal as it is. The ID of a refused
            // order comes from its entry (`0x23eaa98`), which is not used here.
            if ex.next_order_id > next_id {
                ex.next_order_id -= 1;
            }
        }
        self.reload(ledger)
    }
}

impl WithdrawalBook for VaultBook<'_> {
    /// By market and then by ID, also if a later order has a lower slot.
    fn orders(&self, user: Address) -> Vec<RestingOrder> {
        let books = &self.venue.ex.perp_books;
        let row = |(asset, order): (&PerpAsset, &OrderRecord)| RestingOrder {
            price: order.limit_px.0,
            asset: asset.0,
            size: order.sz.0,
            id: order.oid,
            sell: order.side == Side::Ask,
        };
        let open = books.open_orders_for_user(&user).into_iter();
        // `0x22bb4d1` leaves reduce-only orders out. They hold no margin.
        open.filter(|(_, order)| !order.reduce_only).map(row).collect()
    }

    fn cancel(&mut self, _: Address, order: RestingOrder, _: u8, ledger: &mut Context) -> u8 {
        if self.stop.is_some() {
            return 0;
        }
        self.try_cancel(order, ledger).unwrap_or_else(|reason| {
            self.stop = Some(reason);
            0
        })
    }

    fn finish_cancellations(&mut self, _: &mut Context) {}

    fn market(&self, asset: u64) -> ((u64, u64), &[u8]) {
        let (bid, ask) = self.venue.ex.perp_books.bbo(&PerpAsset(asset));
        let price = |price: Option<Px>| price.map_or(0, |price| price.0);
        ((price(bid), price(ask)), &self.decimals)
    }

    fn insert(&mut self, order: CloseOrder, ledger: &mut Context, equity: &mut BTreeMap<Address, Equity>) {
        if self.stop.is_none() {
            self.stop = self.try_insert(&order, ledger).err();
            match main_dex(&mut self.venue.ex) {
                Ok(house) => *equity = equities(house, &self.held),
                Err(reason) => self.stop = Some(reason),
            }
        }
    }
}

impl Vaults {
    pub fn get(&self, address: &Address) -> Option<&Vault> {
        self.rows.get(address)
    }

    /// 0x23703e0 collects the table key and name in key order. A closed
    /// vault still has the vault role but is omitted here.
    pub(crate) fn leading(&self, leader: &Address) -> Vec<LeadingVault<'_>> {
        self.rows
            .iter()
            .filter(|(_, vault)| vault.leader == *leader && !vault.closed)
            .map(|(key, vault)| LeadingVault {
                address: crate::engine::format_hex_20(key),
                name: &vault.name,
            })
            .collect()
    }

    /// Run an action of `user`. The outer error refuses the block. The answer is
    /// the address of a new vault.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run(
        &mut self,
        venue: &mut Venue,
        triggers: &mut TriggerBook,
        perps: &PerpLedger,
        spot: &mut SpotClearinghouse,
        moves: &mut Moves,
        chain: ChainName,
        user: Address,
        now_ms: u64,
        request: &Request,
    ) -> Result<Result<Option<Address>, u16>, String> {
        let mut bytes = [0; 0x58];
        let mut word = |at: usize, value: u64| bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        let mut strings = Vec::new();
        let vault = match request {
            Request::Create { name, description, initial_usd, nonce, max_usdc_fee } => {
                word(0, CREATE);
                word(8, max_usdc_fee.is_some().into());
                word(0x10, max_usdc_fee.unwrap_or(0));
                word(0x28, name.len() as u64);
                word(0x40, description.len() as u64);
                word(0x48, *initial_usd);
                word(0x50, *nonce);
                strings.extend([(0x18, name.as_bytes()), (0x30, description.as_bytes())]);
                let request = CreateVaultRequest {
                    name: name.clone(),
                    description: description.clone(),
                    initial_usd: *initial_usd,
                    nonce: *nonce,
                    max_usdc_fee: *max_usdc_fee,
                };
                // The handler refuses a request without an address.
                caller_address(&user, &request).unwrap_or(user)
            }
            Request::Distribute { vault, usd } => {
                word(0, DISTRIBUTE);
                word(8, *usd);
                bytes[0x10..0x24].copy_from_slice(vault);
                *vault
            }
            Request::Modify { vault, allow_deposits, always_close_on_withdraw } => {
                word(0, MODIFY);
                // An `Option<bool>` is one byte, and 2 is `None`.
                let flag = |flag: &Option<bool>| flag.map_or(2, u8::from);
                bytes[8..10].copy_from_slice(&[flag(allow_deposits), flag(always_close_on_withdraw)]);
                bytes[0xa..0x1e].copy_from_slice(vault);
                *vault
            }
            Request::Transfer { vault, is_deposit, usd } => {
                word(0, TRANSFER);
                word(8, *usd);
                bytes[0x10..0x24].copy_from_slice(vault);
                bytes[0x24] = (*is_deposit).into();
                *vault
            }
        };
        let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };

        // Everyone whose balance a handler may change.
        let mut who = BTreeSet::from([user, vault]);
        if let Some(row) = self.rows.get(&vault) {
            who.insert(row.leader);
            who.insert(row.address);
            who.extend(row.children.iter().copied());
            who.extend(row.entries.keys());
        }
        if let Some(routes) = &venue.live.vaults().fee_routes {
            who.extend(routes.rates.iter().map(|row| row.0));
            who.insert(routes.remainder);
        }
        let who: Vec<_> = who.into_iter().collect();

        let now = moment(now_ms).ok_or("block time out of range")?;
        let state = TradingState {
            users: [(user, None)].into(),
            dexes: vec![DexState { market_count: perps.markets.len(), ..Default::default() }],
            spot: SpotState { frozen: vec![None], ..Default::default() },
            ..Default::default()
        };
        let held = who.iter().map(|&user| (user, spot.user_balance(&user, 0).total)).collect();
        let house = main_dex(&mut venue.ex)?;
        let (money, equity_inputs) = (usd::perp_side(house, &who)?, equities(house, &held));
        let mut accounts = AccountState { weight_ledger: Some(money), ..Default::default() };
        accounts.rewards.spot = std::mem::take(spot);
        accounts.vaults = std::mem::take(venue.live.vaults());
        // The fills of a close pay fees while the handler has the state of vaults.
        let sums = (accounts.vaults.aggregate, accounts.vaults.fee_value);
        *venue.live.vaults() = vault::State {
            price: accounts.vaults.price,
            fee_routes: accounts.vaults.fee_routes.as_ref().map(|routes| FeeRoutes {
                rates: routes.rates.clone(),
                remainder: routes.remainder,
            }),
            aggregate: sums.0,
            fee_value: sums.1,
            ..Default::default()
        };
        accounts.vaults.equity_inputs = equity_inputs;
        accounts.vaults.rows = std::mem::take(&mut self.rows);
        accounts.vaults.last_transfer = self.last_transfer;
        let context = HandlerContext {
            // Accounts have no class here.
            transfer_classes: [(user, 0)].into(),
            now: Some(now),
            mode_b9a: mode(chain),
            ..Default::default()
        };
        let selector = SelectorState::default();
        let mut book = VaultBook {
            venue,
            triggers,
            perps,
            held,
            vault,
            time_ms: now_ms,
            who: &who,
            decimals: perps.markets.iter().map(|market| market.sz_decimals).collect(),
            stop: None,
        };
        let result = usd::handled(&mut accounts, state, action, user, &selector, &context, |gate, result| {
            let created = match result {
                HandlerResult::VaultCreated(address) => Ok(Some(address)),
                HandlerResult::Success => Ok(None),
                HandlerResult::Forwarded(call) => match call.arguments {
                    HandlerArgs::VaultWithdrawal(pending) => {
                        gate.finish_vault_withdrawal(pending, &mut book).map(|()| None)
                    }
                    _ => Err(DispatchError::InvalidRows),
                },
                _ => Err(DispatchError::InvalidRows),
            }?;
            // `0x2c3e27a`, `0x2c3e5a1` and `0x2c405f5`.
            moves.extend(gate.state.user_value.iter().map(|(&who, &cents)| Move::Cents(who, cents)));
            Ok(created)
        });

        let VaultBook { venue, stop, .. } = book;
        *spot = accounts.rewards.spot;
        self.rows = std::mem::take(&mut accounts.vaults.rows);
        self.last_transfer = accounts.vaults.last_transfer;
        accounts.vaults.equity_inputs.clear();
        let filled = venue.live.vaults();
        accounts.vaults.aggregate = accounts.vaults.aggregate.saturating_add(filled.aggregate.saturating_sub(sums.0));
        accounts.vaults.fee_value = accounts.vaults.fee_value.saturating_add(filled.fee_value.saturating_sub(sums.1));
        *venue.live.vaults() = accounts.vaults;
        usd::put_back(main_dex(&mut venue.ex)?, accounts.weight_ledger);
        if let Some(reason) = stop {
            return Err(reason);
        }
        usd::tagged(result.map_err(|error| match error {
            DispatchError::DuplicateVault(_) => DispatchError::Rejected(TAG_DUPLICATE),
            DispatchError::UnknownVault(_) => DispatchError::Rejected(TAG_UNKNOWN),
            DispatchError::Overflow(_) => DispatchError::Rejected(TAG_AMOUNT),
            other => other,
        }))
    }
}

/// The byte at +0xb9a.
fn mode(chain: ChainName) -> u8 {
    (match chain {
        ChainName::Local => ChainKind::Local,
        ChainName::Sandbox => ChainKind::Sandbox,
        ChainName::Testnet => ChainKind::Testnet,
        ChainName::Mainnet => ChainKind::Mainnet,
    }) as u8
}

type Time = (i32, (u32, u32));
/// Weight, what was deposited, the net of it, and two times.
type Entry = (u64, (u64, (i64, ([u8; 12], [u8; 12]))));
/// Closed, allows deposits, closes positions on a withdrawal.
type Flags = (bool, (bool, bool));
type Row = ((Address, (String, String)), ((Option<Time>, (u64, u32)), (Flags, Vec<(Address, Entry)>)));

fn parts(at: Moment) -> Time {
    let (days, seconds, nanos) = at.parts();
    (days, (seconds, nanos))
}

fn at((days, (seconds, nanos)): Time) -> Result<Moment, String> {
    Moment::new(days, seconds, nanos).ok_or_else(|| "a time of a vault is out of range".into())
}

impl Vaults {
    /// The original local row implied a normal vault with its key as the
    /// stored address. Preserve those bytes and append only exceptions at
    /// the end of the ledger, after the existing sections.
    pub(crate) fn encode_relationships(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let rows: Vec<_> = self.rows.iter().filter_map(|(&key, row)| {
            if key == row.address && row.mode == 0 && row.children.is_empty() && !row.borrow_lend_enabled {
                return None;
            }
            let children: Vec<_> = row.children.iter().copied().collect();
            Some((key, (row.address, (row.mode, (children, row.borrow_lend_enabled)))))
        }).collect();
        put(&mut out, rows);
        out
    }

    pub(crate) fn decode_relationships(&mut self, input: &mut &[u8]) -> Result<(), String> {
        type Relationship = (Address, (Address, (u32, (Vec<Address>, bool))));
        for (key, (address, (mode, (children, lending)))) in take::<Vec<Relationship>>(input)? {
            if mode > 2 || (mode != 2 && !children.is_empty()) {
                return Err("invalid vault relationship".into());
            }
            let row = self.rows.get_mut(&key).ok_or("relationship without a vault")?;
            row.address = address;
            row.mode = mode;
            row.children = children.into_iter().collect();
            row.borrow_lend_enabled = lending;
        }
        // The ledger re-encodes to reject repeated and unsorted keys.
        Ok(())
    }

    /// Only zeros if there is nothing to store.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let entry = |row: &DepositorRecord| {
            (row.weight.to_bits(), (row.deposited_u64, (row.net_i64, (row.mid, row.timestamp_aux))))
        };
        let row = |row: &Vault| -> Row {
            let flags = (row.closed, (row.allow_deposits, row.always_close_on_withdraw));
            let entries = row.entries.iter().map(|(user, row)| (*user, entry(row))).collect();
            let terms = (row.created.map(parts), (row.commission.to_bits(), row.lockup_seconds));
            ((row.leader, (row.name.clone(), row.description.clone())), (terms, (flags, entries)))
        };
        let rows: Vec<(Address, Row)> = self.rows.iter().map(|(key, value)| (*key, row(value))).collect();
        let mut out = Vec::new();
        put(&mut out, (rows, self.last_transfer.map(parts)));
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (rows, last): (Vec<(Address, Row)>, Option<Time>) = take(input)?;
        let mut out = Self { last_transfer: last.map(at).transpose()?, ..Default::default() };
        for (address, ((leader, (name, description)), (terms, (flags, entries)))) in rows {
            let (created, (commission, lockup_seconds)) = terms;
            let (closed, (allow_deposits, always_close_on_withdraw)) = flags;
            let entry = |(user, (weight, (deposited_u64, (net_i64, (mid, timestamp_aux)))))| {
                (user, DepositorRecord { weight: f64::from_bits(weight), deposited_u64, net_i64, mid, timestamp_aux })
            };
            let row = Vault {
                address,
                leader,
                name,
                description,
                created: created.map(at).transpose()?,
                commission: f64::from_bits(commission),
                lockup_seconds,
                entries: entries.into_iter().map(entry).collect(),
                closed,
                allow_deposits,
                always_close_on_withdraw,
                ..Default::default()
            };
            out.rows.insert(address, row);
        }
        Ok(out)
    }
}

/// Weights are floats, so the comparison is that of the stored form.
impl PartialEq for Vaults {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode() && self.encode_relationships() == other.encode_relationships()
    }
}

/// The address that a `createVault` of `user` gives.
#[cfg(test)]
pub(crate) fn new_address(user: Address, request: &Request) -> Address {
    let Request::Create { name, description, initial_usd, nonce, max_usdc_fee } = request else {
        panic!("not a creation");
    };
    let (name, description) = (name.clone(), description.clone());
    let (initial_usd, nonce, max_usdc_fee) = (*initial_usd, *nonce, *max_usdc_fee);
    caller_address(&user, &CreateVaultRequest { name, description, initial_usd, nonce, max_usdc_fee }).unwrap()
}

#[cfg(test)]
impl Vaults {
    pub(crate) fn sample() -> Self {
        let mut out = Self::default();
        out.insert([155; 20], [156; 20], "name", false);
        out.insert([157; 20], [158; 20], "", true);
        let row = out.rows.get_mut(&[155; 20]).unwrap();
        row.description = "description".into();
        row.created = moment(150);
        row.commission = 0.25;
        row.lockup_seconds = 20;
        row.always_close_on_withdraw = true;
        let record = |n: u8| DepositorRecord {
            weight: 1.0 / f64::from(n),
            deposited_u64: n.into(),
            net_i64: -i64::from(n),
            mid: [n; 12],
            timestamp_aux: [n + 1; 12],
        };
        row.entries = [([159; 20], record(3)), ([156; 20], record(5))].into();
        out.set_last_transfer(160);
        out
    }

    pub(crate) fn insert_row(&mut self, vault: Vault) {
        self.rows.insert(vault.address, vault);
    }

    pub(crate) fn insert(&mut self, address: Address, leader: Address, name: &str, closed: bool) {
        let row = Vault { address, leader, name: name.into(), closed, allow_deposits: true, ..Default::default() };
        self.rows.insert(address, row);
    }

    /// Another leader, which has no part of the vault.
    pub(crate) fn lead(&mut self, vault: Address, leader: Address) {
        self.rows.get_mut(&vault).unwrap().leader = leader;
    }

    pub(crate) fn set_last_transfer(&mut self, ms: u64) {
        self.last_transfer = moment(ms);
    }

    pub(crate) fn last_transfer_is(&self, ms: u64) -> bool {
        self.last_transfer == moment(ms)
    }

    pub(crate) fn set_mode_for_test(&mut self, vault: &Address, mode: u32) {
        self.rows.get_mut(vault).unwrap().mode = mode;
    }

    pub(crate) fn set_borrow_lend_for_test(&mut self, vault: &Address, enabled: bool) {
        self.rows.get_mut(vault).unwrap().borrow_lend_enabled = enabled;
    }

    pub(crate) fn clear_created_for_test(&mut self, vault: &Address) {
        self.rows.get_mut(vault).unwrap().created = None;
    }

    pub(crate) fn set_created_for_test(&mut self, vault: &Address, created: Option<Moment>) {
        self.rows.get_mut(vault).unwrap().created = created;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trades::Live;
    use clearinghouse::spot_clearinghouse::SpotBalance;
    use exchange::dex_registry::schema::DexMetadata;
    use exchange::orchestrator::Exchange;

    #[test]
    fn out_of_range_block_time_preserves_vaults_and_spot_state() {
        let mut vaults = Vaults::sample();
        let before_vaults = vaults.encode();

        let mut spot = SpotClearinghouse::default();
        spot.user_states.entry([156; 20]).or_default().insert(
            0,
            SpotBalance {
                total: 123_456,
                hold: 1_000,
                entry_ntl: 0,
            },
        );
        let before_states = spot.user_states.clone();

        let mut venue = Venue {
            ex: Exchange::new(),
            live: Live::default(),
            prices: Default::default(),
            opening: Default::default(),
            hlp_cancel: None,
        };
        venue
            .ex
            .dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                PerpDexClearinghouse::default(),
            )
            .unwrap();

        let err = vaults
            .run(
                &mut venue,
                &mut TriggerBook::new(),
                &PerpLedger::default(),
                &mut spot,
                &mut Vec::new(),
                ChainName::Testnet,
                [156; 20],
                u64::MAX,
                &Request::Modify {
                    vault: [155; 20],
                    allow_deposits: Some(false),
                    always_close_on_withdraw: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, "block time out of range");
        assert_eq!(
            vaults.encode(),
            before_vaults,
            "vault rows must stay intact when block time is out of range"
        );
        assert_eq!(
            spot.user_states, before_states,
            "spot balances must stay intact when block time is out of range"
        );
    }
}

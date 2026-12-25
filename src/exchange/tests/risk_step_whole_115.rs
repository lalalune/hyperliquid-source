//! The whole risk step of a DEX, `0x2bf2ed0`, interpreted from node #115's bytes, against
//! `Exchange::risk_step`. The lines come from
//! `research/work-items/RE-007-node115-i3916-risk-step-whole`: name | inputs | what the target did.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use clearinghouse::auto_deleverage::{AdlFault, AdlTrade};
use clearinghouse::backstop_takeover::{TakeoverError, TakeoverRecord};
use clearinghouse::leverage_aggregate::{Row, RowMap, User};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::oracle_close::ClearinghouseFault;
use clearinghouse::Address;
use dex_registry::disabled_record::{Date, Time, Timestamp};
use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::registry::Pdi;
use dex_registry::schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard};
use exchange::action_dispatch::{accounts::AccountState, vault::FeeRoutes};
use exchange::dex_risk::{load, RiskHost, RiskReply, Site, StepStop};
use exchange::funding_settlement::FundingAccount;
use exchange::house_sale::{HouseParams, HouseSale};
use exchange::l1_vote_apply::FeeScale;
use exchange::liquidation_step::{LiquidationCounts, Outcomes};
use exchange::margin_acceptance::PositionTerms;
use exchange::market_liquidation::{AccountCheck, LiquidationOrder, MarketStop};
use exchange::orchestrator::{Exchange, PerpDexClearinghouse};
use exchange::perp_stored_scan::PerpStoredScan;
use exchange::perp_trade_limits::TradeTier;
use exchange::risk_step::{sides, RiskStop};
use exchange::takeover_step::{dex_address, liquidation_update, TakeoverFill, TakeoverStop};
use exchange::trading::OrderError;
use node115_assets::{PerpAsset, PerpAssetMeta, Token};
use node115_funding_settlement_user::Position;
use risk_case_115::{asset_or_none, location, push, push_state, read_case, refusal, Case, Words};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-node115-i3916-risk-step-whole/vectors.txt");

/// The time of the step. Which one it is does not matter.
const NOW: i128 = 1 << 60;

/// One order that a scan finds.
struct Triggered {
    user: Address,
    oid: u64,
    /// 0: executed without a fill, 1: with one, above: not executed.
    kind: u8,
    /// What the fill adds to the position.
    change: i64,
    /// The activation switches the exchange's DEX abstraction off.
    clears: bool,
}

/// What the interpreted cases put in place of the callees, with the list of the calls.
struct Host {
    log: String,
    /// Events since the last drain.
    events: usize,
    fresh: Vec<i64>,
    decimals: Vec<u8>,
    modes: BTreeMap<Address, u8>,
    checks: BTreeMap<Address, AccountCheck>,
    /// Cash that the check brings to the cross account.
    paid: BTreeMap<Address, i64>,
    reserves: Vec<u64>,
    /// Hundredths of each order that are filled, in turn. -1 is an error.
    fills: Vec<i64>,
    orders: usize,
    /// By asset: the middle of the book and the orders.
    triggers: BTreeMap<u64, (u64, Vec<Triggered>)>,
}

impl Host {
    fn log(&mut self, words: impl Display) {
        push(&mut self.log, words);
    }

    /// The cases' stand-in for a transfer: cash for the cross account, if there is one.
    fn pay(&mut self, at: &mut Site<'_>, user: &Address, amount: i64) {
        if let Some(account) = at.row().unwrap().funding.accounts.get_mut(user) {
            account.cross_balance += amount;
        }
    }
}

impl RiskHost for Host {
    /// The number of fills, and the first one's user and change of the position.
    type Fills = (usize, Address, i64);

    fn refresh(&mut self, at: &mut Site<'_>, quiet: bool) {
        let main = at.dex == Pdi::MAIN;
        self.log(if main && !quiet {
            "prices status refresh"
        } else {
            "prices refresh"
        });
        at.row().unwrap().oracle_prices = self.fresh.clone();
    }

    fn deleveraged(&mut self, _: &mut Site<'_>, asset: u64, short: bool, trade: &AdlTrade) {
        let [buyer, seller] = sides(trade, short).map(|side| side as u32);
        let flags = buyer | seller << 16 | u32::from(short) * 0x100_0100;
        self.log(format_args!(
            "fill {} {asset} {} {flags}",
            trade.id,
            u8::from(short)
        ));
        self.events += 1;
    }

    fn cancel(&mut self, _: &mut Site<'_>, asset: u64, user: &Address) {
        self.log(format_args!("cancel {asset} {}", user[0]));
        self.events += 1;
    }

    fn drain(&mut self, _: &mut Site<'_>) {
        let events = std::mem::take(&mut self.events);
        self.log(format_args!("drain {events}"));
    }

    fn sample(&mut self, _: &mut Site<'_>) {
        self.log("history samples");
    }

    fn scan(
        &mut self,
        at: &mut Site<'_>,
        asset: PerpAsset,
    ) -> Result<Option<PerpStoredScan>, OrderError> {
        self.log(format_args!("scan-book {}", asset.0));
        let price = at.row().unwrap().oracle_prices[asset.local_index() as usize] as u64;
        Ok(self
            .triggers
            .get(&asset.0)
            .map(|(mid, orders)| PerpStoredScan {
                mid: *mid,
                price,
                asset,
                selected: orders.iter().map(|order| (order.user, order.oid)).collect(),
            }))
    }

    fn activate(
        &mut self,
        at: &mut Site<'_>,
        scan: &PerpStoredScan,
        user: &Address,
        oid: u64,
    ) -> Option<Self::Fills> {
        self.log(format_args!(
            "activate {} {} {oid} drain 1",
            scan.asset.0, user[0]
        ));
        let (mid, orders) = &self.triggers[&scan.asset.0];
        assert_eq!(*mid, scan.mid);
        let order = orders
            .iter()
            .find(|order| (order.user, order.oid) == (*user, oid))
            .expect("an order of the scan");
        if order.clears {
            at.exchange.global_settings.dex_abstraction_enabled = false;
        }
        (order.kind < 2).then_some((order.kind.into(), *user, order.change))
    }

    fn settle(&mut self, at: &mut Site<'_>, asset: PerpAsset, (count, user, change): Self::Fills) {
        self.log(format_args!("settle {} {count}", asset.0));
        self.events += count;
        let row = at.row().unwrap();
        let mark = row.oracle_prices[asset.local_index() as usize];
        let Some(account) = row.funding.accounts.get_mut(&user).filter(|_| count > 0) else {
            return;
        };
        let Some(position) = account.positions.get_mut(&asset.0) else {
            return;
        };
        position.size += change;
        let money = if position.margin_mode != 0 {
            &mut position.isolated_balance
        } else {
            &mut account.cross_balance
        };
        *money -= change * mark;
    }

    fn gather(&mut self, at: &mut Site<'_>, user: &Address, token: u64, four: bool) {
        self.log(format_args!(
            "gather {} {token} {}",
            user[0],
            u8::from(four)
        ));
        self.pay(at, user, 1000);
    }

    fn release(&mut self, at: &mut Site<'_>, user: &Address, token: u64) {
        self.log(format_args!("release {} {token}", user[0]));
        self.pay(at, user, -400);
    }

    fn transfer(
        &mut self,
        at: &mut Site<'_>,
        user: &Address,
        token: u64,
        from: Option<u64>,
        to: Option<u64>,
    ) {
        self.log(format_args!(
            "transfer {} {token} {} {}",
            user[0],
            asset_or_none(from),
            asset_or_none(to)
        ));
        let amount = if to == Some(at.dex.0 as u64) {
            700
        } else {
            -300
        };
        self.pay(at, user, amount);
    }

    fn twaps(&mut self, _: &mut Site<'_>) {
        self.log("twaps");
    }

    fn class(&self, user: &Address) -> u8 {
        self.modes.get(user).copied().unwrap_or(0)
    }

    fn has_reserve(&self, token: u64) -> bool {
        self.reserves.contains(&token)
    }

    fn check(&mut self, at: &mut Site<'_>, user: &Address, with_borrow_lend: bool) -> AccountCheck {
        self.log(format_args!(
            "check {} {}",
            user[0],
            u8::from(with_borrow_lend)
        ));
        if let Some(paid) = self.paid.get(user) {
            at.row()
                .unwrap()
                .funding
                .accounts
                .get_mut(user)
                .expect("an account")
                .cross_balance += paid;
        }
        self.checks
            .get(user)
            .cloned()
            .unwrap_or(AccountCheck::Healthy)
    }

    fn place(&mut self, at: &mut Site<'_>, o: LiquidationOrder) {
        let share = self.fills[self.orders % self.fills.len()];
        self.orders += 1;
        self.log(format_args!("close {} {} {}", o.user[0], o.asset, o.szi));
        self.log(format_args!(
            "order {} {} {} {} drain 1",
            o.user[0],
            o.asset,
            u8::from(o.sells()),
            o.size()
        ));
        if share < 0 {
            return;
        }
        let filled = (i128::from(o.size()) * i128::from(share) / 100) as i64;
        let change = if o.sells() {
            filled.wrapping_neg()
        } else {
            filled
        };
        let row = at.row().unwrap();
        let mark = row.oracle_prices[(o.asset % 10_000) as usize];
        let account = row.funding.accounts.get_mut(&o.user).expect("an account");
        let position = account.positions.get_mut(&o.asset).expect("a position");
        position.size = position.size.wrapping_add(change);
        let money = if position.margin_mode != 0 {
            &mut position.isolated_balance
        } else {
            &mut account.cross_balance
        };
        *money = money.wrapping_sub(change.wrapping_mul(mark));
    }

    fn taken_over(&mut self, _: &mut Site<'_>, record: &TakeoverRecord) {
        let decimals = self.decimals.clone();
        let u = liquidation_update(record, |asset| decimals[(asset % 10_000) as usize]);
        self.log(format_args!(
            "ledger {} {}",
            record.user[0], u.leverage_type
        ));
        self.log(format_args!(
            "{} {} {}",
            u.liquidated_ntl.to_bits(),
            u.account_value.to_bits(),
            u.positions.len()
        ));
        for (asset, size) in &u.positions {
            self.log(format_args!("2 A{} {}", asset % 10_000, size.to_bits()));
        }
    }

    fn taken(&mut self, _: &mut Site<'_>, f: &TakeoverFill) {
        let side = if f.isolated { 2u32 } else { 1 };
        let flags = side | side << 16 | u32::from(f.short) * 0x100_0100;
        self.log(format_args!(
            "taken {} {} {} {} {}",
            f.number, f.buyer[0], f.buyer_szi, f.seller[0], f.seller_szi
        ));
        self.log(format_args!(
            "{} {} {} {} {} {flags}",
            f.px,
            f.asset,
            f.size,
            f.ntl,
            u8::from(f.short)
        ));
        self.events += 1;
    }

    fn sell(&mut self, _: &mut Site<'_>, user: &Address, sale: &HouseSale) {
        self.log(format_args!(
            "sale {} {} {}",
            user[0],
            sale.asset,
            u8::from(sale.sells)
        ));
        self.log(format_args!("{} {} 2 1", sale.px, sale.size));
    }
}

fn outcomes([planned, healthy, recovered, confirmed, remained]: [u64; 5]) -> Outcomes {
    Outcomes {
        planned,
        healthy,
        recovered,
        confirmed,
        remained,
    }
}

fn push_outcomes(out: &mut String, o: &Outcomes) {
    push(
        out,
        format_args!(
            "{} {} {} {} {}",
            o.planned, o.healthy, o.recovered, o.confirmed, o.remained
        ),
    );
}

fn push_users<'a>(out: &mut String, name: &str, users: impl ExactSizeIterator<Item = &'a Address>) {
    push(out, format_args!("{name} {}", users.len()));
    users.for_each(|user| push(out, user[0]));
}

/// The exchange's row for the clearinghouse of a case, field by field and without `dex_risk::store`.
fn row_of(case: &Case, before: &[i64], decimals: &[u8]) -> PerpDexClearinghouse {
    let ch = &case.ch;
    let first = ch.dex_id * 10_000;
    let mut row = PerpDexClearinghouse {
        oracle_prices: before.to_vec(),
        ..Default::default()
    };
    for ((meta, &sz_decimals), asset) in ch.asset_metas.iter().zip(decimals).zip(first..) {
        row.perp_meta.universe.push(PerpAssetMeta {
            name: format!("A{}", asset - first),
            sz_decimals,
            max_leverage: 0,
        });
        row.margin.table_ids.push(meta.margin_table_id);
        if meta.only_isolated {
            row.risk.only_isolated.insert(PerpAsset(asset));
        }
    }
    for (&id, table) in &ch.margin_tables.custom {
        let tier = |t: &clearinghouse::oracle_close::TradeTierRow| TradeTier {
            margin: MarginTier {
                lower_bound: t.lower_bound,
                max_leverage: t.max_leverage,
                maintenance_deduction: t.maintenance_deduction,
            },
            cap: t.cap,
        };
        row.margin
            .trade_tiers
            .insert(id, table.tiers.iter().map(tier).collect());
    }
    row.margin.max_cross_leverage = ch.max_cross_leverage;
    for (&user, account) in &ch.accounts {
        let mut own = FundingAccount {
            cross_balance: account.cross_balance,
            ..Default::default()
        };
        for (&asset, p) in &account.positions {
            let key = (user, PerpAsset(asset));
            row.margin.terms.insert(
                key,
                PositionTerms {
                    leverage: p.leverage,
                    table_id: p.margin_table_id,
                },
            );
            row.risk.entry_ntl.insert(key, p.entry_ntl);
            own.positions.insert(
                asset,
                Position {
                    margin_mode: u8::from(p.is_isolated),
                    isolated_balance: p.raw_usd,
                    size: p.szi,
                    funding_accumulators: [p.funding_a, p.funding_b, p.funding_c],
                },
            );
        }
        row.funding.accounts.insert(user, own);
    }
    // Rows from the last to the first, in both stores.
    for (&user, orders) in ch.open_orders.iter().rev() {
        let mut assets = RowMap::new();
        for (&asset, r) in orders.assets.iter().rev() {
            assets.insert(
                asset,
                Row {
                    price: r.mark_px,
                    side_values: r.side_values,
                    side_quantities: r.side_quantities,
                    size: r.size,
                    leverage: r.leverage,
                },
            );
        }
        let index = if user[0] % 2 == 0 {
            &mut row.margin.leverage_index
        } else {
            &mut row.funding.leverage_users
        };
        index.insert(
            user,
            User {
                assets,
                aggregate: orders.aggregate,
            },
        );
    }
    row.funding.absolute_sizes = ch.absolute_sizes.clone();
    row.funding.active_users = Some(ch.active_users.clone());
    row.funding.touched = ch.touched_users.clone();
    row.risk.adl_shortfall_remaining = case.adl_shortfall_remaining;
    row
}

/// The keys of the resting orders as they lie.
fn order_rows(row: &PerpDexClearinghouse) -> Vec<(Address, Vec<u64>)> {
    let users = row
        .margin
        .leverage_index
        .iter()
        .chain(row.funding.leverage_users.iter());
    users
        .map(|(&user, orders)| (user, orders.assets.keys().copied().collect()))
        .collect()
}

fn hip3(name: String, deployer: Address, fee_recipient: Option<Address>) -> DexMetadata {
    let ts = Timestamp {
        date: Date::new(2025, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: std::num::NonZeroU64::MIN,
            max_n_users_with_positions: 0,
        },
        schema: Box::new(Hip3Schema {
            full_name: name.clone(),
            name,
            deployer,
            oracle_updater: None,
            fee_recipient,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: true,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

fn panic_of(stop: &StepStop) -> String {
    let at = match stop {
        StepStop::Adl(RiskStop::FeeValue) => "library/core/src/num/mod.rs:418:5",
        StepStop::Adl(RiskStop::Adl(AdlFault::NoCounterparty)) => {
            "l1/src/clearinghouse/clearinghouse.rs:1832:56"
        }
        StepStop::Adl(RiskStop::Adl(AdlFault::Notional)) => {
            "l1/src/clearinghouse/clearinghouse.rs:1903:96"
        }
        StepStop::Adl(RiskStop::Adl(AdlFault::State(
            ClearinghouseFault::PositionApplyRejected,
        ))) => "l1/src/clearinghouse/clearinghouse.rs:1537:109",
        StepStop::Adl(RiskStop::Adl(AdlFault::State(fault)))
        | StepStop::Market(MarketStop::State(fault)) => location(fault),
        StepStop::Backstop(TakeoverStop::Notional) => "l1/src/exchange/impl_trading.rs:903:14",
        StepStop::Backstop(TakeoverStop::Refused(error)) => return refusal(error),
        other => panic!("no target counterpart in the vectors: {other:?}"),
    };
    format!("panic {at}")
}

fn status(error: &TakeoverError) -> u16 {
    match error {
        TakeoverError::NotBelowBackstopMargin { .. } => 0x21,
        TakeoverError::LiquidatorIsolated { .. } => 0x22,
        TakeoverError::LiquidatorUnderwater => 0x23,
        TakeoverError::Fault(_) => unreachable!("it ends the step"),
    }
}

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    // The lines have one byte an address, and the DEX's own address starts with 0x40.
    let own = dex_address(case.ch.dex_id);
    let address = |user: Address| {
        if user == [0x40; 20] && own != [0x40; 20] {
            own
        } else {
            user
        }
    };
    case.ch.accounts = std::mem::take(&mut case.ch.accounts)
        .into_iter()
        .map(|(user, a)| (address(user), a))
        .collect();
    case.ch.open_orders = std::mem::take(&mut case.ch.open_orders)
        .into_iter()
        .map(|(user, o)| (address(user), o))
        .collect();
    for users in [&mut case.ch.active_users, &mut case.ch.touched_users] {
        *users = std::mem::take(users).into_iter().map(address).collect();
    }
    let dex = Pdi(case.ch.dex_id as usize);

    // The part of `risk_step_115.rs`.
    let adl_enabled = w.next::<u8>() != 0;
    let before = w.list(Words::next::<i64>);
    let allowed_liquidators: BTreeSet<_> = w.list(Words::user).into_iter().map(address).collect();
    w.list(Words::user);
    let routes = FeeRoutes {
        rates: w.list(|w| (address(w.user()), f64::from_bits(w.next()))),
        remainder: address(w.user()),
    };
    let (fee_price, fee_value) = (f64::from_bits(w.next()), w.next::<i64>());
    let deployer = address(w.user());
    let recipient = u8::try_from(w.next::<i128>())
        .ok()
        .map(|byte| address([byte; 20]));
    let (next_trade, deleveraged) = (w.next::<u64>(), w.next::<u64>());
    let scan_all = w.next::<u8>() != 0;
    let since: i128 = w.next();
    // The part of `market_liquidation_115.rs`, of which the first two lists are not needed again.
    w.list(Words::user);
    w.list(Words::user);
    let quote_token = w.next();
    let reserves = w.list(Words::next::<u64>);
    let cooldown = u64::try_from(w.next::<i128>()).ok().map(f64::from_bits);
    let testnet = w.next::<u8>() != 0;
    let unchecked = [w.next::<u8>() & 1 != 0, w.next::<u8>() & 1 != 0];
    let modes = w
        .list(|w| (address(w.user()), w.next()))
        .into_iter()
        .collect();
    let checks = w.list(|w| {
        let (user, kind, refused) = (address(w.user()), w.next::<u8>(), w.next::<u8>() != 0);
        let count = w.next::<i64>();
        let tokens = (count >= 0).then(|| (0..count).map(|_| w.next()).collect());
        let check = match kind {
            0 => AccountCheck::Healthy,
            1 => AccountCheck::Recovered,
            _ => AccountCheck::AtRisk { tokens, refused },
        };
        (user, check)
    });
    let paid = w
        .list(|w| (address(w.user()), w.next()))
        .into_iter()
        .collect();
    let refused = w.list(Words::user).into_iter().map(address).collect();
    let counts = outcomes([w.next(), w.next(), w.next(), w.next(), w.next()]);
    let last: BTreeMap<_, i128> = w
        .list(|w| (address(w.user()), NOW - w.next::<i128>()))
        .into_iter()
        .collect();
    let fills = w.list(Words::next);
    // What only the whole step reads.
    let since_any: i128 = w.next();
    let quiet = w.next::<u8>() != 0;
    let mode = w.next();
    let half_life = u64::try_from(w.next::<i128>()).ok().map(f64::from_bits);
    let max_slippage = f64::from_bits(w.next());
    let scales = w.next::<u8>() != 0;
    let decimals: Vec<u8> = case.ch.asset_metas.iter().map(|_| w.next()).collect();
    let abstraction = w.next::<u8>() != 0;
    let accepted: u64 = w.next();
    let triggers = w.list(|w| {
        let (asset, mid) = (dex.0 as u64 * 10_000 + w.next::<u64>(), w.next());
        let orders = w.list(|w| Triggered {
            user: address(w.user()),
            oid: w.next(),
            kind: w.next(),
            change: w.next(),
            clears: w.next::<u8>() != 0,
        });
        (asset, (mid, orders))
    });
    assert!(w.0.next().is_none(), "words left over");

    let mut row = row_of(&case, &before, &decimals);
    if scan_all {
        row.risk.active = row.funding.active_users.take().unwrap();
    }
    row.quote_token = Token(quote_token);
    row.fee_scales =
        scales.then(|| BTreeMap::from([(PerpAsset(dex.0 as u64 * 10_000), FeeScale::default())]));
    row.hip3_fee_price = (dex != Pdi::MAIN).then_some(fee_price);
    (row.risk.adl_enabled, row.risk.updated, row.risk.stepped) =
        (adl_enabled, NOW - since, NOW - since_any);
    row.risk.last_partial = last.clone();
    let rows_before = order_rows(&row);

    let mut ex = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    };
    ex.dex_registry
        .register_main(main, Default::default())
        .unwrap();
    for n in 1..=dex.0 {
        ex.dex_registry
            .register_hip3(
                hip3(format!("d{n}"), deployer, recipient),
                Default::default(),
            )
            .unwrap();
    }
    ex.dex_registry.get_mut(dex).unwrap().clearinghouse = row;
    ex.next_order_id = next_trade;
    ex.global_settings.allowed_liquidators = allowed_liquidators;
    ex.risk.next_ledger_id = case.next_id;
    ex.risk.deleveraged = deleveraged;
    ex.risk.partial_liquidation_cooldown = cooldown;
    ex.risk.testnet = testnet;
    // The two switches are in the order of the target's bytes, +0x7b8 for mode 4 first.
    ex.risk.unchecked = [unchecked[1], unchecked[0]];
    ex.risk.borrow_lend = true;
    ex.risk.liquidations = LiquidationCounts {
        perps: counts,
        ..Default::default()
    };
    ex.risk.house = HouseParams {
        mode,
        half_life,
        max_slippage,
    };
    let mut accounts = AccountState {
        added_restrictions: refused,
        ..Default::default()
    };
    accounts.vaults.fee_routes = (dex == Pdi::MAIN).then_some(routes);
    accounts.vaults.price = (dex == Pdi::MAIN).then_some(fee_price);
    accounts.vaults.fee_value = fee_value;
    accounts.windows.accepted = accepted;
    ex.global_settings.dex_abstraction_enabled = abstraction;

    let mut host = Host {
        log: String::new(),
        events: 0,
        fresh: case.ch.oracle_rows.iter().map(|row| row.mark_px).collect(),
        decimals,
        modes,
        checks: checks.into_iter().collect(),
        paid,
        reserves,
        fills,
        orders: 0,
        triggers: triggers.into_iter().collect(),
    };
    let result = ex.risk_step(&mut accounts, dex, NOW, quiet, &mut host);
    let row = &ex.dex_registry.get(dex).unwrap().clearinghouse;
    let report = match result {
        Ok(RiskReply::TooRecent) => {
            assert_eq!(
                (row.risk.updated, row.risk.stepped),
                (NOW - since, NOW - since_any)
            );
            assert!(host.log.is_empty());
            return "early".into();
        }
        Ok(RiskReply::Done(report)) => report,
        Err(stop) => return panic_of(&stop),
    };
    assert_eq!(
        (row.risk.updated, row.risk.stepped),
        (if quiet { NOW - since } else { NOW }, NOW)
    );
    assert_eq!(
        order_rows(row),
        rows_before,
        "the resting orders keep their places"
    );

    let mut out = host.log;
    push_users(&mut out, "scanned", report.scanned.iter());
    push_users(&mut out, "candidates", report.candidates.iter());
    let attempts = report.attempts.unwrap_or_default();
    push(&mut out, format_args!("attempts {}", attempts.len()));
    for a in &attempts {
        let status = a.result.as_ref().map_or_else(status, |_| 0x1a2);
        push(
            &mut out,
            format_args!("{} {} {status}", a.user[0], asset_or_none(a.isolated)),
        );
    }
    push(
        &mut out,
        format_args!("collected {}", report.collected.len()),
    );
    report
        .collected
        .iter()
        .for_each(|left| push(&mut out, left));
    push(&mut out, format_args!("payments {}", report.payments.len()));
    report
        .payments
        .iter()
        .for_each(|(user, amount)| push(&mut out, format_args!("{} {amount}", user[0])));
    push(
        &mut out,
        format_args!(
            "fee-value {} liquidations {}",
            accounts.vaults.fee_value, ex.risk.deleveraged
        ),
    );
    push(&mut out, format_args!("next-trade {}", ex.next_order_id));
    let changed: Vec<_> = row
        .risk
        .last_partial
        .iter()
        .filter(|(user, at)| last.get(*user) != Some(at))
        .map(|(user, _)| user)
        .collect();
    push_users(&mut out, "partly", changed.into_iter());
    push(&mut out, "counts");
    push_outcomes(&mut out, &ex.risk.liquidations.perps);
    push(
        &mut out,
        format_args!("by-account {}", ex.risk.liquidations_by_account.len()),
    );
    for (user, counts) in &ex.risk.liquidations_by_account {
        push(&mut out, user[0]);
        push_outcomes(&mut out, &counts.perps);
    }
    push(
        &mut out,
        format_args!("enabled {}", u8::from(ex.risk.borrow_lend)),
    );
    push_users(&mut out, "refused", accounts.added_restrictions.iter());
    push(
        &mut out,
        format_args!(
            "accepted {} {}",
            accounts.windows.accepted,
            accounts.windows.users.len()
        ),
    );
    for (user, own) in &accounts.windows.users {
        push(&mut out, format_args!("{} {}", user[0], own.accepted));
    }
    push(&mut out, "ok 0");
    case.ch = load(row, dex, dex == Pdi::MAIN).unwrap();
    (case.next_id, case.adl_shortfall_remaining) =
        (ex.risk.next_ledger_id, row.risk.adl_shortfall_remaining);
    push_state(&mut out, &case, !report.diags.is_empty());
    out
}

#[test]
fn every_interpreted_step_is_reproduced() {
    let mut differing = Vec::new();
    for line in VECTORS.lines() {
        let [name, input, expected] = line.split('|').collect::<Vec<_>>()[..] else {
            panic!("three parts: {line}")
        };
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert!(count > 400, "{count}");
    let shown: Vec<_> = differing.iter().take(6).map(String::as_str).collect();
    assert!(
        differing.is_empty(),
        "{} of {count} differ:\n{}",
        differing.len(),
        shown.join("\n")
    );
}

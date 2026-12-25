//! Node #115's risk step for one DEX, `0x2bf2ed0` (23,556 B) with its copies `0x54cfa90` and `0x54d57b0`,
//! run on the exchange's own state: [`deleverage_step`], the triggered orders (`crate::risk_triggers`),
//! [`market_liquidations`], [`named_dex_backstop`] and [`house_sales`] in the target's order.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-risk-step-whole`, which interprets the target's bytes
//! from the first instruction to the return. Names are inferred.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::accounts::AccountState;
use clearinghouse::auto_deleverage::AdlTrade;
use clearinghouse::backstop_takeover::TakeoverRecord;
use clearinghouse::margin_user_state::HIP3_PERP_ASSET_STRIDE;
use clearinghouse::oracle_close::{
    OpenOrderAssetRow, OpenOrderUserLedger, OraclePriceRow, PerpAssetMeta, PerpClearinghouseState,
    PerpPosition, PerpUserAccount, TradeMarginTable, TradeTierRow,
};
use dex_registry::registry::Pdi;
use dex_registry::schema::DexMetadata;
use node115_assets::PerpAsset;
use node115_funding_settlement_user::Position;

use crate::funding_settlement::FundingAccount;
use crate::house_sale::{house_sales, HouseParams, HouseSale, SaleStop};
use crate::liquidation_step::LiquidationCounts;
use crate::margin_acceptance::PositionTerms;
use crate::market_liquidation::{
    market_liquidations, AccountCheck, AccountMode, LiquidationOrder, MarketHost, MarketInput,
    MarketState, MarketStop,
};
use crate::orchestrator::{Exchange, PerpDexClearinghouse};
use crate::perp_distribution::PerpFeeRecipients;
use crate::perp_stored_scan::PerpStoredScan;
use crate::risk_step::{
    deleverage_step, updated_too_recently, DeleverageStep, RiskCounters, RiskInput, RiskStop,
};
use crate::risk_triggers::trigger_orders;
use crate::takeover_step::{
    named_dex_backstop, BackstopAttempt, BackstopWords, TakeoverFill, TakeoverStop,
};
use crate::trading::OrderError;
use crate::Address;

/// What the step needs of a clearinghouse row and nothing else in the row holds.
#[derive(Clone, Debug, Default)]
pub struct DexRisk {
    /// `+0x508`
    pub adl_enabled: bool,
    /// `+0x4b8`
    pub adl_shortfall_remaining: u64,
    /// `+0x4fc`: the last step that was not quiet, in nanoseconds since 1970.
    pub updated: i128,
    /// `+0x4f0`: the last step.
    pub stepped: i128,
    /// The set at `+0x110` while every account is scanned. The ledger's `active_users` is `None` then and cannot
    /// hold it. Only the step keeps it up to date.
    pub active: BTreeSet<Address>,
    /// Assets whose metadata only allow isolated margin.
    pub only_isolated: BTreeSet<PerpAsset>,
    /// `+0x30` of each position: the notional at entry, which ranks the counterparties of auto-deleveraging.
    /// Every position needs one.
    pub entry_ntl: BTreeMap<(Address, PerpAsset), u64>,
    /// `+0x68` of each account: when a position of it was last closed in part.
    pub last_partial: BTreeMap<Address, i128>,
}

/// The same for the exchange. The set at `+0xb78` is `AccountState::added_restrictions`.
#[derive(Clone, Debug, Default)]
pub struct ExchangeRisk {
    /// `+0x40`
    pub next_ledger_id: u64,
    /// `+0xb70`: steps in which something was deleveraged.
    pub deleveraged: u64,
    /// `+0x37e0`, in seconds.
    pub partial_liquidation_cooldown: Option<f64>,
    /// `+0xb9a` is 2.
    pub testnet: bool,
    /// Bit 0 of `+0x7b9` and `+0x7b8`: accounts of class 3 and 4 are treated like all others.
    pub unchecked: [bool; 2],
    /// `+0x7bc`
    pub borrow_lend: bool,
    /// `+0xa78`
    pub liquidations: LiquidationCounts,
    /// `+0x9b0`
    pub liquidations_by_account: BTreeMap<Address, LiquidationCounts>,
    /// `+0x3830`
    pub house: HouseParams,
}

/// The row lacks something that the target's row always has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowFault {
    UnknownDex(Pdi),
    MarginTable(PerpAsset),
    Terms(Address, PerpAsset),
    Entry(Address, PerpAsset),
    FeeRecipients,
    FeePrice,
}

/// The state that the parts of the step work on.
///
/// The price of a row at `+0x00` is taken over if the row has it; the one at `+0x40` is not held and no part of
/// the step reads either. The fee counters are neither read nor changed by the step and stay at 0 here.
pub fn load(
    row: &PerpDexClearinghouse,
    dex: Pdi,
    main: bool,
) -> Result<PerpClearinghouseState, RowFault> {
    let first = dex.0 as u64 * HIP3_PERP_ASSET_STRIDE as u64;
    let asset_metas = (0..row.perp_meta.universe.len())
        .map(|local| {
            let asset = PerpAsset(first + local as u64);
            let margin_table_id = *row
                .margin
                .table_ids
                .get(local)
                .ok_or(RowFault::MarginTable(asset))?;
            Ok(PerpAssetMeta {
                margin_table_id,
                only_isolated: row.risk.only_isolated.contains(&asset),
            })
        })
        .collect::<Result<_, _>>()?;
    let oracle_rows = row
        .oracle_prices
        .iter()
        .zip(first..)
        .map(|(&mark, asset)| {
            let mut prices = OraclePriceRow::with_mark(mark);
            if let Some(&price) = row.order_caps.reference_prices.get(&PerpAsset(asset)) {
                prices.spot_px = price as i64;
            }
            prices
        })
        .collect();
    let mut ch = PerpClearinghouseState {
        dex_id: dex.0 as u64,
        is_main_dex: main,
        hip3_fee_scales: row.fee_scales.as_ref().map(|scales| {
            scales
                .iter()
                .map(|(asset, scale)| (asset.0, (scale.value, scale.mode)))
                .collect()
        }),
        max_cross_leverage: row.margin.max_cross_leverage,
        asset_metas,
        oracle_rows,
        absolute_sizes: row.funding.absolute_sizes.clone(),
        recent_oi: row
            .order_caps
            .recent_oi
            .iter()
            .map(|(asset, &oi)| (asset.0, oi))
            .collect(),
        active_users: row
            .funding
            .active_users
            .as_ref()
            .unwrap_or(&row.risk.active)
            .clone(),
        touched_users: row.funding.touched.clone(),
        ..Default::default()
    };
    ch.margin_tables.custom = row
        .margin
        .trade_tiers
        .iter()
        .map(|(&id, tiers)| {
            let tiers = tiers
                .iter()
                .map(|tier| TradeTierRow {
                    lower_bound: tier.margin.lower_bound,
                    cap: tier.cap,
                    maintenance_deduction: tier.margin.maintenance_deduction,
                    max_leverage: tier.margin.max_leverage,
                })
                .collect();
            (id, TradeMarginTable { tiers })
        })
        .collect();
    for (&user, account) in &row.funding.accounts {
        let mut positions = BTreeMap::new();
        for (&asset, p) in &account.positions {
            let key = (user, PerpAsset(asset));
            let terms = row
                .margin
                .terms
                .get(&key)
                .ok_or(RowFault::Terms(user, key.1))?;
            let entry_ntl = *row
                .risk
                .entry_ntl
                .get(&key)
                .ok_or(RowFault::Entry(user, key.1))?;
            let [funding_a, funding_b, funding_c] = p.funding_accumulators;
            positions.insert(
                asset,
                PerpPosition {
                    is_isolated: p.margin_mode != 0,
                    leverage: terms.leverage,
                    raw_usd: p.isolated_balance,
                    szi: p.size,
                    funding_a,
                    funding_b,
                    funding_c,
                    entry_ntl,
                    margin_table_id: terms.table_id,
                },
            );
        }
        ch.accounts.insert(
            user,
            PerpUserAccount {
                cross_balance: account.cross_balance,
                positions,
            },
        );
    }
    // A user's resting orders lie in one of the two stores, the margin state's first.
    for index in [&row.funding.leverage_users, &row.margin.leverage_index] {
        for (&user, orders) in index.iter() {
            let assets = orders
                .assets
                .iter()
                .map(|(&asset, r)| {
                    (
                        asset,
                        OpenOrderAssetRow {
                            mark_px: r.price,
                            side_values: r.side_values,
                            side_quantities: r.side_quantities,
                            size: r.size,
                            leverage: r.leverage,
                        },
                    )
                })
                .collect();
            ch.open_orders.insert(
                user,
                OpenOrderUserLedger {
                    assets,
                    aggregate: orders.aggregate,
                },
            );
        }
    }
    Ok(ch)
}

/// Write back what the parts of the step change. Prices and metadata are not among it.
pub fn store(row: &mut PerpDexClearinghouse, ch: &PerpClearinghouseState) {
    for (&user, account) in &row.funding.accounts {
        let kept = ch.accounts.get(&user);
        for &asset in account.positions.keys() {
            if !kept.is_some_and(|account| account.positions.contains_key(&asset)) {
                let key = (user, PerpAsset(asset));
                row.margin.terms.remove(&key);
                row.risk.entry_ntl.remove(&key);
                row.funding.zero_leverage.remove(&(user, asset));
            }
        }
    }
    row.funding.accounts.clear();
    for (&user, account) in &ch.accounts {
        let mut positions = BTreeMap::new();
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
            if p.leverage == 0 {
                row.funding.zero_leverage.insert((user, asset));
            } else {
                row.funding.zero_leverage.remove(&(user, asset));
            }
            positions.insert(
                asset,
                Position {
                    margin_mode: u8::from(p.is_isolated),
                    isolated_balance: p.raw_usd,
                    size: p.szi,
                    funding_accumulators: [p.funding_a, p.funding_b, p.funding_c],
                },
            );
        }
        row.funding.accounts.insert(
            user,
            FundingAccount {
                cross_balance: account.cross_balance,
                positions,
            },
        );
    }
    // The step never adds or removes a row of resting orders, so the rows keep their order.
    for (user, orders) in &ch.open_orders {
        let index = if row.margin.leverage_index.contains_key(user) {
            &mut row.margin.leverage_index
        } else {
            &mut row.funding.leverage_users
        };
        let Some(own) = index.get_mut(user) else {
            continue;
        };
        own.aggregate = orders.aggregate;
        for (asset, changed) in &orders.assets {
            if let Some(r) = own.assets.get_mut(asset) {
                (r.size, r.leverage) = (changed.size, changed.leverage);
            }
        }
    }
    row.funding.absolute_sizes = ch.absolute_sizes.clone();
    row.funding.touched = ch.touched_users.clone();
    *row.funding
        .active_users
        .as_mut()
        .unwrap_or(&mut row.risk.active) = ch.active_users.clone();
    row.order_caps.recent_oi = ch
        .recent_oi
        .iter()
        .map(|(&asset, &oi)| (PerpAsset(asset), oi))
        .collect();
}

/// What a callee of the step may use. The exchange is up to date in every call.
pub struct Site<'a> {
    pub exchange: &'a mut Exchange,
    pub accounts: &'a mut AccountState,
    pub dex: Pdi,
    /// Exchange `+0x60`, in nanoseconds since 1970.
    pub now: i128,
}

impl Site<'_> {
    pub fn row(&mut self) -> Result<&mut PerpDexClearinghouse, RowFault> {
        let slot = self
            .exchange
            .dex_registry
            .get_mut(self.dex)
            .map_err(|_| RowFault::UnknownDex(self.dex))?;
        Ok(&mut slot.clearinghouse)
    }

    fn load(&mut self) -> Result<PerpClearinghouseState, RowFault> {
        let dex = self.dex;
        load(self.row()?, dex, dex == Pdi::MAIN)
    }

    /// Write `ch` back, let `call` use the exchange, and read `ch` again.
    fn during<T>(
        &mut self,
        ch: &mut PerpClearinghouseState,
        call: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, RowFault> {
        store(self.row()?, ch);
        let result = call(self);
        *ch = self.load()?;
        Ok(result)
    }
}

/// The callees of the step that are not part of it.
pub trait RiskHost {
    /// What an executed activation leaves to settle.
    type Fills;

    /// `0x447ab80` and `0x274f9d0`: new prices for every asset. On the main DEX, unless the step is quiet,
    /// `0x2ceb900` runs between them.
    fn refresh(&mut self, at: &mut Site<'_>, quiet: bool);
    /// `0x276d4d0` for a trade of auto-deleveraging. `short` is the side that was closed.
    fn deleveraged(&mut self, at: &mut Site<'_>, asset: u64, short: bool, trade: &AdlTrade);
    /// `0x23e33b0`: cancel every order of `user` in `asset`, with reason 13.
    fn cancel(&mut self, at: &mut Site<'_>, asset: u64, user: &Address);
    /// `0x2419810`: settle the events of the calls since the last time.
    fn drain(&mut self, at: &mut Site<'_>);
    /// `0x38b7320` and `0x447f950`: record the middles of the books.
    fn sample(&mut self, at: &mut Site<'_>);
    /// `0x23fdb60`, of which `0x591c1e0` is the copy: the stored orders of one book that the new marks trigger.
    fn scan(
        &mut self,
        at: &mut Site<'_>,
        asset: PerpAsset,
    ) -> Result<Option<PerpStoredScan>, OrderError> {
        at.exchange.scan_perp_stored(asset)
    }
    /// `0x23e0ef0` and the drain after it. `Some` if the order was executed, also without a fill. During the
    /// call exchange `+0x58` is one higher.
    fn activate(
        &mut self,
        at: &mut Site<'_>,
        scan: &PerpStoredScan,
        user: &Address,
        oid: u64,
    ) -> Option<Self::Fills>;
    /// `0x276d4d0` for the fills of one activation. It is also called without any.
    fn settle(&mut self, at: &mut Site<'_>, asset: PerpAsset, fills: Self::Fills);
    /// `0x2a88af0`: bring the user's `token` to the DEX. `four` is its last argument.
    fn gather(&mut self, at: &mut Site<'_>, user: &Address, token: u64, four: bool);
    /// `0x2a88380`: take back what is left of it for an account of class 4.
    fn release(&mut self, at: &mut Site<'_>, user: &Address, token: u64);
    /// `0x2a83ef0` between two DEXes or the spot account (`None`), without an amount. Its error is dropped.
    fn transfer(
        &mut self,
        at: &mut Site<'_>,
        user: &Address,
        token: u64,
        from: Option<u64>,
        to: Option<u64>,
    );
    /// `0x2d331a0`
    fn twaps(&mut self, at: &mut Site<'_>);
    /// The byte `+0x3c` of the user's row at exchange `+0x970`, 0 without one.
    fn class(&self, user: &Address) -> u8;
    /// Whether `token` has a borrow-lend reserve (exchange `+0x6c8`).
    fn has_reserve(&self, token: u64) -> bool;
    /// `0x2c38bc0`
    fn check(&mut self, at: &mut Site<'_>, user: &Address, with_borrow_lend: bool) -> AccountCheck;
    /// `0x23e3f40`, `0x276d4d0` if it makes no error, and the drain after them.
    fn place(&mut self, at: &mut Site<'_>, order: LiquidationOrder);
    /// `0x4201850`: the ledger update of an account that is taken over.
    fn taken_over(&mut self, at: &mut Site<'_>, record: &TakeoverRecord);
    /// `0x276d4d0` for a position that is taken over.
    fn taken(&mut self, at: &mut Site<'_>, fill: &TakeoverFill);
    /// `0x2c3c2b0`. The reply is dropped.
    fn sell(&mut self, at: &mut Site<'_>, user: &Address, sale: &HouseSale);
}

#[derive(Clone, Debug, PartialEq)]
pub enum RiskReply {
    /// Status `0x7c`. Nothing was changed.
    TooRecent,
    Done(Box<RiskReport>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RiskReport {
    pub scanned: BTreeSet<Address>,
    /// What each deleveraged account had left, and the payments made from it.
    pub collected: Vec<i64>,
    pub payments: Vec<(Address, i64)>,
    /// The accounts below maintenance margin after auto-deleveraging.
    pub candidates: BTreeSet<Address>,
    /// `None` if no backstop ran.
    pub attempts: Option<Vec<BackstopAttempt>>,
    pub sales: Vec<HouseSale>,
    pub diags: Vec<&'static str>,
}

/// The target panics, but for the first two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepStop {
    Row(RowFault),
    Scan(OrderError),
    Adl(RiskStop),
    Market(MarketStop),
    Backstop(TakeoverStop),
    Sale(SaleStop),
}

macro_rules! stops {
    ($($from:ty => $to:ident),*) => {$(
        impl From<$from> for StepStop {
            fn from(stop: $from) -> Self {
                Self::$to(stop)
            }
        }
    )*};
}
stops!(RowFault => Row, RiskStop => Adl, MarketStop => Market, TakeoverStop => Backstop, SaleStop => Sale);

/// The market liquidations' view of the exchange.
struct Market<'a, 'b, H> {
    at: &'a mut Site<'b>,
    host: &'a mut H,
    fault: Option<RowFault>,
}

impl<H: RiskHost> Market<'_, '_, H> {
    fn call<T>(
        &mut self,
        ch: &mut PerpClearinghouseState,
        state: &mut MarketState<'_>,
        call: impl FnOnce(&mut H, &mut Site<'_>) -> T,
    ) -> Option<T> {
        if self.fault.is_some() {
            return None;
        }
        self.swap(state);
        let result = self.at.during(ch, |at| call(self.host, at));
        self.swap(state);
        result.map_err(|fault| self.fault = Some(fault)).ok()
    }

    /// The exchange has its words during a call, and the step has them between two calls.
    fn swap(&mut self, state: &mut MarketState<'_>) {
        use std::mem::swap;
        let risk = &mut self.at.exchange.risk;
        swap(state.borrow_lend, &mut risk.borrow_lend);
        swap(state.total, &mut risk.liquidations);
        swap(state.by_account, &mut risk.liquidations_by_account);
        swap(state.refused, &mut self.at.accounts.added_restrictions);
        if let Ok(row) = self.at.row() {
            swap(state.last_partial, &mut row.risk.last_partial);
        }
    }
}

impl<H: RiskHost> MarketHost for Market<'_, '_, H> {
    fn mode(&self, user: &Address) -> AccountMode {
        match self.host.class(user) {
            3 => AccountMode::Three,
            4 => AccountMode::Four,
            _ => AccountMode::Other,
        }
    }

    fn check(
        &mut self,
        ch: &mut PerpClearinghouseState,
        state: &mut MarketState<'_>,
        user: &Address,
        with_borrow_lend: bool,
    ) -> AccountCheck {
        self.call(ch, state, |host, at| host.check(at, user, with_borrow_lend))
            .unwrap_or(AccountCheck::Healthy)
    }

    fn place(
        &mut self,
        ch: &mut PerpClearinghouseState,
        state: &mut MarketState<'_>,
        order: LiquidationOrder,
    ) {
        self.call(ch, state, |host, at| host.place(at, order));
    }
}

/// `0x2bf32f8..0x2bf3388`: chrono's difference as seconds, never below 0.
fn seconds(nanos: i128) -> f64 {
    const SECOND: i128 = 1_000_000_000;
    ((nanos % SECOND) as f64 / 1e9 + (nanos / SECOND) as f64).max(0.0)
}

impl Exchange {
    /// `0x2bf2ed0` for `dex` at the time `now`. A `quiet` step leaves the time of the last update as it is.
    ///
    /// The parts work on a copy of the row that is written back before each call of `host` and read again after
    /// it. After a stop the target's process is gone, so what is left in the exchange then has no counterpart.
    pub fn risk_step(
        &mut self,
        accounts: &mut AccountState,
        dex: Pdi,
        now: i128,
        quiet: bool,
        host: &mut impl RiskHost,
    ) -> Result<RiskReply, StepStop> {
        let main = dex == Pdi::MAIN;
        let at = &mut Site {
            exchange: self,
            accounts,
            dex,
            now,
        };
        let row = at.row()?;
        if updated_too_recently(main, now - row.risk.updated) {
            return Ok(RiskReply::TooRecent);
        }
        let elapsed = seconds(now - row.risk.stepped);
        if !quiet {
            row.risk.updated = now;
        }
        row.risk.stepped = now;

        // 0x2bf33a5: the marks before the update are the prices of the trades.
        let before = at.load()?.oracle_rows;
        host.refresh(at, quiet);
        let mut ch = at.load()?;
        let fresh = std::mem::replace(&mut ch.oracle_rows, before);
        let mut diags = Vec::new();
        let step = deleverage(at, &mut ch, fresh, &mut diags)?;
        store(at.row()?, &ch);
        for (&(asset, short), trades) in &step.outcome.trades {
            for trade in trades {
                host.deleveraged(at, asset, short, trade);
            }
        }
        host.drain(at);
        for (&asset, users) in &step.outcome.closed {
            for user in users {
                host.cancel(at, asset, user);
            }
            host.drain(at);
        }

        let row = at.row()?;
        // 0x2bf401b
        if main || row.fee_scales.is_none() {
            host.sample(at);
        }
        trigger_orders(at, host)?;
        host.twaps(at);
        host.drain(at);

        let mut ch = at.load()?;
        let candidates = market(at, &mut ch, &step.left, host, &mut diags)?;
        let attempts = backstop(at, &mut ch, &candidates, host, &mut diags)?;
        store(at.row()?, &ch);

        let house = at.exchange.risk.house;
        let row = at.row()?;
        let sales = house_sales(&ch, &house, elapsed, |asset| {
            let local = (asset % HIP3_PERP_ASSET_STRIDE as u64) as usize;
            row.perp_meta
                .universe
                .get(local)
                .map(|meta| meta.sz_decimals)
        })?;
        for sale in &sales {
            host.sell(at, &crate::takeover_step::dex_address(dex.0 as u64), sale);
        }
        let DeleverageStep {
            scanned,
            collected,
            payments,
            ..
        } = step;
        Ok(RiskReply::Done(Box::new(RiskReport {
            scanned,
            collected,
            payments,
            candidates,
            attempts,
            sales,
            diags,
        })))
    }
}

/// [`deleverage_step`] with the exchange's words.
fn deleverage(
    at: &mut Site<'_>,
    ch: &mut PerpClearinghouseState,
    fresh: Vec<OraclePriceRow>,
    diags: &mut Vec<&'static str>,
) -> Result<DeleverageStep, StepStop> {
    let exchange = &mut *at.exchange;
    let slot = exchange
        .dex_registry
        .get(at.dex)
        .map_err(|_| RowFault::UnknownDex(at.dex))?;
    let row = &slot.clearinghouse;
    let vaults = &mut at.accounts.vaults;
    let (recipients, fee_price) = match &slot.metadata {
        DexMetadata::Main { .. } => (
            PerpFeeRecipients::Main(vaults.fee_routes.as_ref().ok_or(RowFault::FeeRecipients)?),
            vaults.price,
        ),
        DexMetadata::Hip3 { schema, .. } => (
            PerpFeeRecipients::Named(schema.fee_recipient.unwrap_or(schema.deployer)),
            row.hip3_fee_price,
        ),
    };
    let input = RiskInput {
        allowed_liquidators: &exchange.global_settings.allowed_liquidators,
        scan_all: row.funding.active_users.is_none(),
        adl_enabled: row.risk.adl_enabled,
        adl_shortfall_remaining: row.risk.adl_shortfall_remaining,
        recipients,
        fee_price: fee_price.ok_or(RowFault::FeePrice)?,
    };
    let counters = RiskCounters {
        next_trade: &mut exchange.next_order_id,
        fee_value: &mut vaults.fee_value,
        deleveraged: &mut exchange.risk.deleveraged,
    };
    Ok(deleverage_step(
        ch,
        input,
        counters,
        |ch| ch.oracle_rows = fresh,
        diags,
    )?)
}

/// [`market_liquidations`] with the exchange's words.
fn market(
    at: &mut Site<'_>,
    ch: &mut PerpClearinghouseState,
    left: &BTreeSet<Address>,
    host: &mut impl RiskHost,
    diags: &mut Vec<&'static str>,
) -> Result<BTreeSet<Address>, StepStop> {
    let quote_token = at.row()?.quote_token.0;
    let allowed_liquidators = at.exchange.global_settings.allowed_liquidators.clone();
    let risk = &at.exchange.risk;
    let input = MarketInput {
        accounts: left,
        allowed_liquidators: &allowed_liquidators,
        cooldown: risk.partial_liquidation_cooldown,
        testnet: risk.testnet,
        unchecked: risk.unchecked,
        quote_token,
        quote_reserve: host.has_reserve(quote_token),
        now: at.now,
    };
    let state = &mut MarketState {
        last_partial: &mut BTreeMap::new(),
        borrow_lend: &mut false,
        refused: &mut BTreeSet::new(),
        total: &mut LiquidationCounts::default(),
        by_account: &mut BTreeMap::new(),
    };
    let mut market = Market {
        at,
        host,
        fault: None,
    };
    market.swap(state);
    let candidates = market_liquidations(ch, &input, state, &mut market, diags);
    market.swap(state);
    match market.fault {
        Some(fault) => Err(fault.into()),
        None => Ok(candidates?),
    }
}

/// [`named_dex_backstop`] with the exchange's words. What `0x2c300a0` does with a takeover happens before the
/// next account is looked at.
fn backstop(
    at: &mut Site<'_>,
    ch: &mut PerpClearinghouseState,
    candidates: &BTreeSet<Address>,
    host: &mut impl RiskHost,
    diags: &mut Vec<&'static str>,
) -> Result<Option<Vec<BackstopAttempt>>, StepStop> {
    let mode = at.exchange.risk.house.mode;
    let mut words = words(at)?;
    named_dex_backstop(
        ch,
        mode,
        candidates,
        &mut words,
        diags,
        |ch, words, attempt| {
            (at.exchange.next_order_id, at.exchange.risk.next_ledger_id) =
                (words.next_trade, words.next_id);
            at.row()?.risk.adl_shortfall_remaining = words.adl_shortfall_remaining;
            if let Ok(step) = &attempt.result {
                at.during(ch, |at| {
                    for record in &step.records {
                        host.taken_over(at, record);
                    }
                    for &asset in &step.cancelled {
                        host.cancel(at, asset, &attempt.user);
                        host.drain(at);
                    }
                    for fill in &step.fills {
                        host.taken(at, fill);
                        host.drain(at);
                    }
                })?;
            }
            *words = self::words(at)?;
            Ok(())
        },
    )
}

fn words(at: &mut Site<'_>) -> Result<BackstopWords, RowFault> {
    Ok(BackstopWords {
        next_trade: at.exchange.next_order_id,
        next_id: at.exchange.risk.next_ledger_id,
        adl_shortfall_remaining: at.row()?.risk.adl_shortfall_remaining,
    })
}

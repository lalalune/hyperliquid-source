//! Order sequences replayed through the whole perpetual engine.
//!
//! The vectors hold the replies, book records and state that the node #115
//! machine code left after each call of 0x58fc770 (insertion with matching)
//! or 0x58e0280 (cancellation), starting from an empty book. They come from
//! `research/work-items/RE-006-node115-whole-match-call/verify.py`. Here the
//! Rust engine runs the same operations and has to print the same lines.
use exchange::{
    action_wire::user::orders::{Builder, BuilderShare},
    action_dispatch::{
        accounts::AccountState,
        reference_oracle::MarkAverage,
        schedule_cancel::{collect_due, Entry, Moment, Tracker},
        vault::FeeRoutes,
    },
    assets::{NoopOverflowSink, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz},
    begin_block::{
        cancel_aggressive_orders_at_oi_cap, Bucket, OiCapDex, OiCapHost, OI_CAP_CANCEL_CODE,
    },
    clearinghouse::{leverage_aggregate, margin_user_state::MarginTier, oracle_write::PriceSlot},
    clock::ExchangeTime,
    dex_registry::{registry, schema::DexMetadata},
    funding_settlement_user::Position as FundedPosition,
    margin_acceptance::PositionTerms,
    fees::PRIVILEGED_OPEN_ORDER_ADDRESSES,
    funding_premium::{self, premium, Level, Market, Slot},
    funding_rate,
    funding_settlement_user::Timestamp,
    halt_market::HaltedMarket,
    orchestrator::{Exchange, PerpDexClearinghouse},
    orderbook::{
        level_change_record::Record, matching::L2Level, tif_name_codec::Tif,
        relations::OrderRelations, InsertOrderRequest, OrderDescription, OrderRecord,
    },
    perp_activation::PerpActivation,
    perp_batch::CancelledPerpOrder,
    perp_fill_margin::PerpFill,
    perp_fill_positions::AppliedPerpFill,
    perp_links::{PerpChildStatus, PerpClosings, PerpStoredClosing},
    perp_match_entry::MatchBands,
    perp_modify::{ModifyTarget, PerpModifyError},
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_prices::moment,
    perp_remainder::{PerpDisposition, PerpExecution, PerpExecutionContext},
    perp_removal::PerpRemoval,
    perp_status::PerpOrderStatus,
    perp_stored_status::{PerpStoredStatus, PerpTriggerRule, Retracement},
    perp_trailing::TrailingRequest,
    perp_trigger_cleanup::PerpStoredRemoval,
    perp_trade_limits::TradeTier,
    placement::PlacementRequest,
    set_global::{GlobalPrices, SetGlobal},
    trading::{OrderContext, OrderError, OrderRisk, PreparedOrder, PreparedType},
    Address,
};
use std::{collections::BTreeMap, fmt::Write};

const VECTORS: &str = include_str!("data/whole_call_115.tsv");
/// Whole calls of `modify` (0x555d440) from
/// `research/work-items/RE-006-i3915-modify-whole-call/verify.py`.
const MODIFY_VECTORS: &str = include_str!("data/modify_call_115.tsv");
/// `modify` and cancel with trigger orders, from
/// `research/work-items/RE-006-i3915-trigger-modify/verify.py`.
const TRIGGER_VECTORS: &str = include_str!("data/modify_trigger_115.tsv");
/// Activation of stored orders (0x58f1c20), a copy of
/// `research/work-items/RE-006-i3915-trigger-activation/vectors.tsv`.
const ACTIVATION_VECTORS: &str = include_str!("data/activate_trigger_115.tsv");
/// The second field of each Ok activation result (+0x18..+0x38), decoded by
/// `research/work-items/RE-006-i3915-activation-cancel-map/verify.py`: an
/// L1Map ring {cap, ptr, head, len} of (owner, Vec<oid>), one row per
/// `reply activate ok` line of `ACTIVATION_VECTORS`, keyed by scenario and
/// operation index.
const ACTIVATION_CANCEL_MAP: &str = include_str!("data/activate_cancel_map_115.tsv");

/// Trailing-stop placement (0x5569000) and activation (the trailing arm of
/// 0x58f1c20), a copy of
/// `research/work-items/RE-006-i3915-trailing-activation/vectors.tsv`. Its Ok
/// activations already carry the decoded per-owner map.
const TRAILING_VECTORS: &str = include_str!("data/trailing_115.tsv");
/// The stored-order scan 0x591c1e0 with `mark`, `scan` and `sweep`, a copy of
/// `research/work-items/RE-006-i3915-trailing-scan/vectors.tsv`. A `sweep`
/// prints the scan, then each activation it makes as its own `>` operation.
const SCAN_VECTORS: &str = include_str!("data/scan_115.tsv");
/// `modify` naming a stored trailing order, a copy of
/// `research/work-items/RE-006-i3915-trailing-modify/vectors.tsv`.
const TRAILING_MODIFY_VECTORS: &str = include_str!("data/modify_trailing_115.tsv");
/// Orders with a builder fee (0x58fc770, 0x555d440, 0x58e0280, 0x58f1c20), a
/// copy of `research/work-items/RE-006-i3915-builder-orders/vectors.tsv`.
const BUILDER_VECTORS: &str = include_str!("data/builder_orders_115.tsv");
/// Activations around the $10 minimum (0x5902858 in the engine), a copy of
/// `research/work-items/RE-006-i3915-activation-minimum/vectors.tsv`.
const MINIMUM_VECTORS: &str = include_str!("data/activation_minimum_115.tsv");
/// Orders on an isolated position, with a cross position in a second market, a
/// copy of `research/work-items/RE-006-i3915-isolated-orders/vectors.tsv`.
const ISOLATED_VECTORS: &str = include_str!("data/isolated_orders_115.tsv");
/// Whole runs of begin_block 0x54a9c70 with positions and orders, from
/// `research/work-items/RE-008-i3919-begin-block-active-run/verify.py`.
const BEGIN_VECTORS: &str = include_str!("data/begin_block_active_115.tsv");
/// Trades with linked orders, from
/// `research/work-items/RE-010-i3919-linked-trades/verify.py`.
const LINK_VECTORS: &str = include_str!("data/linked_trades_115.tsv");
/// Whole price updates 0x54cfa90, from RE-010-i3919-perp-price-update.
const PRICE_VECTORS: &str = include_str!("data/perp_prices_115.tsv");
/// Whole actions setGlobal 0x54358a0, from RE-010-i3919-set-global.
const GLOBAL_VECTORS: &str = include_str!("data/set_global_115.tsv");
/// The same with linked orders, from RE-010-i3919-linked-price-update.
const LINKED_PRICE_VECTORS: &str = include_str!("data/linked_prices_115.tsv");
/// Orders with a parent, a peer or children, a copy of
/// `research/work-items/RE-006-i3915-linked-orders/vectors.tsv`.
const LINKED_VECTORS: &str = include_str!("data/linked_orders_115.tsv");
/// Whole runs of the halt 0x54c9c70, from
/// `research/work-items/RE-010-node115-halt-market-positions/verify.py`.
const HALT_VECTORS: &str = include_str!("data/halt_market_115.tsv");
const ASSET: PerpAsset = PerpAsset(0);
/// The second market of `ISOLATED_VECTORS`. No order names it.
const OTHER: PerpAsset = PerpAsset(1);
const EPOCH_DAY: u32 = 0xf6401a;

fn user(name: &str) -> Address {
    match name {
        "P" => PRIVILEGED_OPEN_ORDER_ADDRESSES[0],
        "Q" => PRIVILEGED_OPEN_ORDER_ADDRESSES[1],
        _ => {
            let at = "ABCDEF".find(name).expect("user");
            [[0x91, 0x23, 0x57, 0x42, 0x05, 0xe7][at]; 20]
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

fn name(who: &Address) -> String {
    ["A", "B", "C", "D", "E", "F", "P", "Q"]
        .into_iter()
        .find(|n| user(n) == *who)
        .map_or_else(|| hex(who), str::to_owned)
}

fn clock(time: ExchangeTime) -> String {
    time.words().map(|w| w.to_string()).join("/")
}

fn client(id: Option<[u8; 16]>) -> String {
    id.map_or("-".into(), |v| hex(&v))
}

fn change(record: &Record) -> String {
    let bytes = record.prefix[8..77].iter();
    let text: String = bytes
        .map(|b| b.map_or("..".into(), |v| format!("{v:02x}")))
        .collect();
    format!("change {text}")
}

/// The descriptions of an order's children, as the line of a stored order has
/// them up to the TIF byte (vectors of RE-006-i3915-linked-orders).
fn nested(children: &[PerpChildStatus]) -> String {
    if children.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = children
        .iter()
        .map(|child| {
            let (line, more) = match child {
                PerpChildStatus::Resting(s) => {
                    let line = status("status", &PerpOrderStatus { children: vec![], ..s.clone() });
                    (line, &s.children)
                }
                PerpChildStatus::Stored(s) => {
                    (stored_status(&PerpStoredStatus { children: vec![], ..s.clone() }), &s.children)
                }
            };
            let (row, condition) = line.split_once(" | ").unwrap_or((&line, "N/A 0000000000000000"));
            let mut f: Vec<&str> = row.split(' ').collect();
            // Without the kind, the user, the event time and the code.
            f.pop();
            let clock = f.iter().position(|v| v.contains('/')).unwrap();
            f.remove(clock);
            format!("{} | {condition}{}", f[2..].join(" "), nested(more))
        })
        .collect();
    format!(" {{{}}}", rows.join("; "))
}

/// A closed stored (trigger) order: the fields of `status`, the TIF byte 5
/// (none), then its condition text and trigger price.
fn stored_status(s: &PerpStoredStatus) -> String {
    format!(
        "status {} {} {} {} {} {} {:016x} {:016x} {:016x} {} {} {} {} 5 {} | {} {:016x}{}",
        name(&s.user),
        s.symbol,
        s.description,
        s.oid,
        s.timestamp,
        clock(s.time),
        s.price.to_bits(),
        s.size.to_bits(),
        s.size.to_bits(),
        s.side.as_u8(),
        u8::from(s.unspecified),
        u8::from(s.reduce_only),
        client(s.client_id),
        s.status,
        s.condition,
        s.trigger_price.to_bits(),
        nested(&s.children),
    )
}

/// A closed order's code, or the outcome of an incoming order: 0 and the
/// rejection status, or 1 for an accepted order. An activated trigger order
/// keeps its description, with the condition text `Triggered` and trigger
/// price 0.
fn status(kind: &str, s: &PerpOrderStatus) -> String {
    let code = match (kind, s.status) {
        ("order", 1) => "1".into(),
        ("order", code) => format!("0 {code}"),
        (_, code) => code.to_string(),
    };
    let description = match s.description {
        OrderDescription::Limit => "Limit",
        OrderDescription::Market => "Market",
        OrderDescription::StopLimit => "Stop Limit",
        OrderDescription::StopMarket => "Stop Market",
        OrderDescription::TrailingStopMarket => "Trailing Stop Market",
        OrderDescription::TakeProfitLimit => "Take Profit Limit",
        OrderDescription::TakeProfitMarket => "Take Profit Market",
    };
    let triggered = !matches!(s.description, OrderDescription::Limit | OrderDescription::Market);
    let line = format!(
        "{kind} {} {} {description} {} {} {} {:016x} {:016x} {:016x} {} {} {} {} {} {code}",
        name(&s.user),
        s.symbol,
        s.oid,
        s.timestamp,
        clock(s.time),
        s.price.to_bits(),
        s.size.to_bits(),
        s.original_size.to_bits(),
        s.side.as_u8(),
        u8::from(s.unspecified),
        u8::from(s.reduce_only),
        client(s.client_id),
        s.tif as u8,
    );
    let more = nested(&s.children);
    if triggered {
        format!("{line} | Triggered {:016x}{more}", 0)
    } else {
        line + &more
    }
}

/// One line per fill: both sides (user, order ID, position before, fee),
/// price, lots, notional, time and taker side.
/// Recipient, amount and shares of a builder, as the vectors print them.
fn builder_text<'a>(
    recipient: &Address,
    amount: u64,
    shares: impl Iterator<Item = (&'a Address, u64)>,
) -> String {
    let shares: Vec<String> = shares.map(|(who, n)| format!("{}:{n}", name(who))).collect();
    let shares = if shares.is_empty() { "-".into() } else { shares.join(",") };
    format!("{} {amount} {shares}", name(recipient))
}

/// One line per fill side with a builder: what the side carries and what its
/// fee record pays (none for a protected user).
fn paid_lines(done: &PerpExecution) -> Vec<String> {
    let mut out = vec![];
    for (j, (fill, settled)) in done.sweep.fills.iter().enumerate() {
        for (k, side) in fill.sides.iter().enumerate() {
            let amount = settled.applied.fees.charges[k].and_then(|c| c.builder_amount);
            let Some(b) = &side.builder else {
                assert_eq!(amount, None);
                continue;
            };
            let text = |n| builder_text(&b.builder, n, b.shares.iter().map(|s| (&s.builder, s.share)));
            let paid = amount.map_or("-".into(), text);
            out.push(format!("paid {j} {k} {} | {paid}", text(b.fee)));
        }
    }
    out
}

fn fill_line(fill: &PerpFill, applied: &AppliedPerpFill) -> String {
    let side = |i: usize| {
        let s = &fill.sides[i];
        // Side +0xb0 is the charge without the builder's amount.
        let fee = applied.fees.charges[i]
            .map_or("-".into(), |c| (c.net - c.builder_amount.unwrap_or(0) as i64).to_string());
        format!("{} {} {} {fee}", name(&s.user), s.oid, s.before)
    };
    format!(
        "fill {} {} {} {} {} {} {}",
        side(0),
        side(1),
        fill.price,
        fill.lots,
        fill.notional,
        clock(fill.time),
        fill.taker_side.as_u8(),
    )
}

fn fill_lines(done: &PerpExecution) -> Vec<String> {
    let fills = done.sweep.fills.iter();
    let mut out: Vec<String> = fills.map(|(fill, settled)| fill_line(fill, &settled.applied)).collect();
    out.extend(paid_lines(done));
    out
}

/// The records of closed orders from `from` up to `to` (lengths of `removals`
/// and `stored`): a stored order has no book change.
fn closing_lines(
    removals: &[PerpRemoval],
    statuses: &[PerpOrderStatus],
    stored: &[PerpStoredClosing],
) -> Vec<String> {
    assert_eq!(removals.len(), statuses.len());
    let mut out = vec![];
    let mut stored = stored.iter().peekable();
    for i in 0..=statuses.len() {
        while let Some(row) = stored.next_if(|row| row.at <= i) {
            out.push(stored_status(&row.status));
        }
        if i < statuses.len() {
            out.push(change(&removals[i].level_change()));
            out.push(status("status", &statuses[i]));
        }
    }
    assert!(stored.next().is_none());
    out
}

/// The sweep's resizes and removals, the closed taker or the resting order,
/// then the reconciliation of reduce-only orders, resting and stored.
fn settle_lines(done: &PerpExecution) -> Vec<String> {
    let mut out: Vec<String> = done.sweep.progress.changes.iter().map(change).collect();
    let (resting, stored) = done.before_disposition;
    out.extend(closing_lines(
        &done.removals[..resting],
        &done.statuses[..resting],
        &done.stored[..stored],
    ));
    let mut next = resting;
    match &done.disposition {
        PerpDisposition::Resting(record) => out.push(change(record)),
        PerpDisposition::Closed { .. } => {
            out.push(status("status", &done.statuses[next]));
            next += 1;
        }
    }
    out.extend(done.reduce_changes.iter().map(change));
    let later: Vec<_> = done.stored[stored..]
        .iter()
        .map(|row| PerpStoredClosing { at: row.at - next, ..row.clone() })
        .collect();
    out.extend(closing_lines(&done.removals[resting..], &done.statuses[next..], &later));
    out
}

struct CapHost<'a> {
    replay: &'a mut Replay,
    lines: Vec<String>,
}

impl OiCapHost for CapHost<'_> {
    type Events = Vec<String>;
    fn at_cap(&mut self, _: usize, asset: u64) -> bool {
        self.replay.house().order_caps.at_cap.contains(&PerpAsset(asset))
    }
    fn price(&mut self, _: usize, _: u64) -> u64 {
        unreachable!("the set is stored")
    }
    fn cancel(&mut self, _: usize, _: u64, price: u64) -> Vec<String> {
        let replay = &mut *self.replay;
        let mut terms = BTreeMap::new();
        for (_, oid) in replay.ex.aggressive_perp_orders(ASSET, price) {
            terms.insert(oid, replay.ex.perp_books.get_mut(&ASSET).unwrap().order_terms(oid).unwrap());
        }
        let cancelled =
            replay.ex.cancel_aggressive_perp_orders(ASSET, price, &mut NoopOverflowSink, |e| panic!("{e:?}"));
        let line = |cancelled| {
            let CancelledPerpOrder::Resting { order, .. } = cancelled else { panic!("a stored order") };
            let terms = terms[&order.oid];
            replay.closed(order, terms, None, OI_CAP_CANCEL_CODE)
        };
        cancelled.unwrap().into_iter().flat_map(line).collect()
    }
    fn publish(&mut self, _: usize, events: Vec<String>) {
        self.lines.extend(events);
    }
}

/// The activations of one price update.
#[derive(Default)]
struct Activated {
    lines: Vec<String>,
    fills: usize,
}

impl Activated {
    fn add(&mut self, who: Address, oid: u64, lines: Vec<String>) {
        let result: Vec<_> = lines[0].split(' ').skip(2).collect();
        let result = match result[0] {
            "ok" => format!("ok {}", result[2]),
            "price" => result[..3].join(" "),
            _ => result.join(" "),
        };
        self.lines.push(format!("activated {} {oid} {result}", name(&who)));
        self.fills += lines.iter().filter(|l| l.starts_with("fill ")).count();
        self.lines.extend(lines.into_iter().skip(1));
    }
}

struct Replay {
    ex: Exchange,
    global: GlobalPrices,
    /// No snapshot of the validators for the active epoch.
    no_epoch: bool,
    context: OrderContext,
    accounts: AccountState,
    priority_alo: bool,
    cash: i64,
    users: Vec<Address>,
    /// Print the trailing counters (vectors of RE-006-i3915-trailing-activation).
    trailing: bool,
    /// The builder of the following `place` operations.
    builder: Option<Builder>,
    /// Byte +0x1c of the market row: isolated margin only.
    only: u8,
}

impl Replay {
    /// `scenario name users cash priority_alo`
    fn new(users: &str, cash: i64, priority_alo: bool) -> Self {
        let mut ex = Exchange::new();
        let mut house = PerpDexClearinghouse {
            perp_meta: PerpMeta::new(
                Pdi(0),
                vec![PerpAssetMeta {
                    name: "ABC".into(),
                    sz_decimals: 2,
                    max_leverage: 25,
                }],
            ),
            oracle_prices: vec![50_000],
            ..Default::default()
        };
        house.margin.table_ids = vec![50];
        let tier = MarginTier {
            lower_bound: 0,
            max_leverage: 25,
            maintenance_deduction: 0,
        };
        house.margin.trade_tiers.insert(
            50,
            vec![TradeTier {
                margin: tier,
                cap: None,
            }],
        );
        house.order_caps.reference_prices.insert(ASSET, 50_000);
        house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
        house.funding.active_users = Some(Default::default());
        let seen = ExchangeTime::from_words([EPOCH_DAY, 20, 0]).unwrap();
        house.match_bands.insert(
            ASSET,
            MatchBands {
                timed_price: Some((Px(50_000), seen)),
                ..Default::default()
            },
        );
        for c in users.chars() {
            let account = house.funding.accounts.entry(user(&c.to_string()));
            account.or_default().cross_balance = cash;
        }
        ex.dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                house,
            )
            .unwrap();
        ex.next_order_id = 100;
        ex.priority_window_seconds = Some(120.);
        let mut accounts = AccountState::default();
        accounts.vaults.price = Some(1.);
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![],
            remainder: [254; 20],
        });
        accounts.sub_accounts.default_rates = [0.00045, 0.00015, 0., 0.];
        let risk = OrderRisk {
            first_tier_leverage: Some(25),
            account_gate: None,
        };
        let now = ExchangeTime::from_words([EPOCH_DAY, 25, 0]).unwrap();
        let mut replay = Self {
            ex,
            global: GlobalPrices::default(),
            no_epoch: false,
            context: OrderContext {
                user: [0; 20],
                markets: [(ASSET, risk)].into(),
                band: 0.25,
                account_mode: 0,
                now,
                activation_time: now,
                counter: 5001,
                activation_counter: 5001,
                base_counter: 1,
            },
            accounts,
            priority_alo,
            cash,
            users: users.chars().map(|c| user(&c.to_string())).collect(),
            trailing: false,
            builder: None,
            only: 0,
        };
        replay.set_clock(now);
        replay
    }

    fn set_cash(&mut self, who: Address, cash: i64) {
        let house = &mut self
            .ex
            .dex_registry
            .get_mut(registry::Pdi(0))
            .unwrap()
            .clearinghouse;
        house.funding.accounts.get_mut(&who).unwrap().cross_balance = cash;
    }

    /// `markets=<n>` of a scenario line: the second market, with the margin
    /// table and price of the first, and `n` as clearinghouse byte +0x509.
    fn second_market(&mut self, cap: u8) {
        let house = self.house();
        let first = house.perp_meta.universe[0].clone();
        house.perp_meta = PerpMeta::new(Pdi(0), vec![first.clone(), PerpAssetMeta { name: "DEF".into(), ..first }]);
        house.oracle_prices.push(50_000);
        house.margin.table_ids.push(50);
        house.margin.max_cross_leverage = cap;
    }

    fn house(&mut self) -> &mut PerpDexClearinghouse {
        &mut self.ex.dex_registry.get_mut(registry::Pdi(0)).unwrap().clearinghouse
    }

    /// The row writer 0x4203000: mode, leverage and table. A cross row that
    /// becomes isolated starts with balance 0.
    fn write_leverage(&mut self, who: Address, asset: PerpAsset, isolated: bool, leverage: u32) {
        let house = self.house();
        house.funding.touched.insert(who);
        let account = house.funding.accounts.entry(who).or_default();
        let row = account.positions.entry(asset.0).or_insert(FundedPosition {
            margin_mode: 0,
            isolated_balance: 0,
            size: 0,
            funding_accumulators: [0; 3],
        });
        if isolated && row.margin_mode == 0 {
            row.isolated_balance = 0;
        }
        row.margin_mode = isolated.into();
        house.margin.terms.insert((who, asset), PositionTerms { leverage, table_id: 50 });
        for index in [&mut house.margin.leverage_index, &mut house.funding.leverage_users] {
            leverage_aggregate::update(index, &who, asset.0, leverage).unwrap();
        }
    }

    /// What `leverage` (0x447c7d0) and `margin` (0x447d1d0) do in these
    /// sequences. Both gates belong to RE-010-i3929-update-leverage and
    /// RE-010-i3929-update-isolated-margin. A lower leverage of an open cross
    /// position and the withdrawable balance (0x4e) are not modelled.
    fn leverage(&mut self, who: Address, isolated: bool, leverage: u32) -> u16 {
        let house = self.house();
        if !isolated && house.match_bands[&ASSET].flagged {
            return 0x47;
        }
        if leverage > 25 {
            return 0x46;
        }
        let mark = house.oracle_prices[0];
        let row = house.funding.accounts.get(&who).and_then(|a| a.positions.get(&ASSET.0));
        if let Some(row) = row.filter(|row| row.size != 0) {
            if (row.margin_mode == 1) != isolated {
                return 0x48;
            }
            if leverage < house.margin.terms[&(who, ASSET)].leverage {
                assert!(isolated, "a lower leverage of an open cross position");
                let worth = row.isolated_balance + row.size * mark;
                if worth < (row.size * mark).abs() / i64::from(leverage) {
                    return 0x4a;
                }
            }
        }
        self.write_leverage(who, ASSET, isolated, leverage);
        0x1a2
    }

    fn margin(&mut self, who: Address, amount: i64, only: u8) -> u16 {
        let house = self.house();
        let cap = house.margin.max_cross_leverage;
        let mark = house.oracle_prices[0];
        let Some(account) = house.funding.accounts.get(&who) else {
            return 0x4b;
        };
        match (amount, only) {
            (0, _) => return 0x4c,
            (..0, 2) => return 0x51,
            _ if amount > account.cross_balance => return 0x4e,
            _ => (),
        }
        if !account.positions.contains_key(&ASSET.0) {
            // 0x420adb0 makes a cross row.
            self.write_leverage(who, ASSET, false, 20);
        }
        let house = self.house();
        house.funding.touched.insert(who);
        let leverage = house.margin.terms[&(who, ASSET)].leverage.min(cap.into());
        let account = house.funding.accounts.get_mut(&who).unwrap();
        let row = account.positions.get_mut(&ASSET.0).unwrap();
        if row.size == 0 {
            return 0x4d;
        }
        if row.margin_mode == 0 {
            return 0x50;
        }
        let worth = row.isolated_balance + amount + row.size * mark;
        if amount < 0 && worth < (row.size * mark).abs() / i64::from(leverage) {
            return 0x4f;
        }
        row.isolated_balance += amount;
        account.cross_balance -= amount;
        0x1a2
    }

    fn set_clock(&mut self, now: ExchangeTime) {
        self.context.now = now;
        self.ex.block_time_ms = now.unix_millis();
    }

    fn transact(&mut self, op: &str) -> Vec<String> {
        let f: Vec<&str> = op.split_whitespace().collect();
        let int = |i: usize| f[i].parse::<u64>().unwrap();
        let mut out = match f[0] {
            "clock" => {
                let words = [EPOCH_DAY, int(1) as u32, int(2) as u32];
                self.set_clock(ExchangeTime::from_words(words).unwrap());
                return vec![];
            }
            "begin" => return self.begin(&f[1..]),
            "halt" => return self.halt(),
            "halted" => {
                self.house().halted_perps.insert(ASSET);
                return vec![];
            }
            // `peer <order> <order>` and `child <parent> <child>...` write links.
            "peer" => {
                *self.links(int(1)).1 = Some(int(2));
                *self.links(int(2)).1 = Some(int(1));
                return vec![];
            }
            "child" => {
                for child in 2..f.len() {
                    self.links(int(1)).2.push(int(child));
                    *self.links(int(child)).0 = Some(int(1));
                }
                return vec![];
            }
            // The begin-block world has another date.
            "day" => {
                let [_, seconds, nanos] = self.context.now.words();
                self.set_clock(ExchangeTime::from_words([int(1) as u32, seconds, nanos]).unwrap());
                return vec![];
            }
            "prices" => return self.prices(&f[1..]),
            "global" => return self.global(&f[1..]),
            "refresh" => return self.refresh(&f[1..]),
            // Rows of price history, one for each second.
            "history" => {
                let [date, ..] = self.context.now.words();
                for i in 0..int(1) as u32 {
                    let time = ExchangeTime::from_words([date, int(2) as u32 + i, 0]).unwrap();
                    let row = [1, 2, 3].map(|px| PriceSlot { px, daily_px: 0, time: [0; 3] });
                    self.global.history.push_back((time, vec![row]));
                }
                return vec![];
            }
            "epoch" => {
                self.no_epoch = int(1) != 7;
                return vec![];
            }
            // The chain does not matter without reference prices.
            "chain" => return vec![],
            // World inputs: the third price with its second, and the second of the first price.
            "external" => {
                let time = ExchangeTime::from_words([self.context.now.words()[0], int(2) as u32, 0]).unwrap();
                self.house().match_bands.get_mut(&ASSET).unwrap().timed_price = Some((Px(int(1)), time));
                return vec![];
            }
            "halted" => {
                self.house().halted_perps.insert(PerpAsset(int(1)));
                return vec![];
            }
            "written" => {
                let time = [self.context.now.words()[0], int(1) as u32, 0];
                self.house().prices.slots.entry(ASSET).or_default()[0].1 = time;
                return vec![];
            }
            // The premium average with a window of 120 seconds: its two sums and sample count.
            "premium" => {
                let sum = |i: usize| f64::from_bits(u64::from_str_radix(f[i], 16).unwrap());
                let last = moment(ExchangeTime::from_words([self.context.now.words()[0], int(4) as u32, 0]).unwrap());
                let row = MarkAverage { numerator: sum(1), denominator: sum(2), samples: int(3), last, ..Default::default() };
                self.house().prices.premiums.insert(0, row);
                return vec![];
            }
            "cancel" => self.cancel(user(f[1]), int(2)),
            "activate" => self.activate(user(f[1]), int(2)),
            "trail" => self.trail(user(f[1]), &f[2..]),
            // The asset price at clearinghouse row +0x20 (the shaper's and the
            // scan's price).
            "mark" => {
                self.ex
                    .dex_registry
                    .get_mut(registry::Pdi(0))
                    .unwrap()
                    .clearinghouse
                    .oracle_prices[0] = int(1) as i64;
                return vec![];
            }
            // Row word +0: the price the band of an order is taken from.
            "seen" => {
                let px = int(1);
                let house = self.house();
                house.order_caps.reference_prices.insert(ASSET, px);
                let bands = house.match_bands.get_mut(&ASSET).unwrap();
                bands.timed_price = bands.timed_price.map(|(_, at)| (Px(px), at));
                return vec![];
            }
            // Bound, leverage and deduction of a second tier, and the limit of both.
            "tiers" => {
                let cap = (int(4) != 0).then(|| int(4));
                let tier = |lower_bound, max_leverage, maintenance_deduction| TradeTier {
                    margin: MarginTier { lower_bound, max_leverage, maintenance_deduction },
                    cap,
                };
                let rows = vec![tier(0, 25, 0), tier(int(1), int(2) as u8, int(3))];
                self.house().margin.trade_tiers.insert(50, rows);
                return vec![];
            }
            "cash" => {
                self.set_cash(user(f[1]), f[2].parse().unwrap());
                return vec![];
            }
            "only" => {
                self.only = int(1) as u8;
                self.house().match_bands.get_mut(&ASSET).unwrap().flagged = self.only != 0;
                return vec![];
            }
            "hold" => {
                let who = user(f[1]);
                self.write_leverage(who, OTHER, false, int(3) as u32);
                self.set_cash(who, f[4].parse().unwrap());
                let funding = &mut self.house().funding;
                funding.active_users.as_mut().unwrap().insert(who);
                let account = funding.accounts.get_mut(&who).unwrap();
                account.positions.get_mut(&OTHER.0).unwrap().size = f[2].parse().unwrap();
                vec![]
            }
            "leverage" => {
                let tag = self.leverage(user(f[1]), f[2] == "i", int(3) as u32);
                vec![format!("reply leverage {tag:#x}")]
            }
            "margin" => {
                let tag = self.margin(user(f[1]), f[2].parse().unwrap(), self.only);
                vec![format!("reply margin {tag:#x}")]
            }
            // The activations of a sweep follow as their own operations.
            "scan" | "sweep" => self.scan(),
            "builder" => {
                self.builder = (f[1] != "-").then(|| Builder {
                    builder: user(f[1]),
                    fee: int(2),
                    shares: f[3]
                        .split(',')
                        .filter_map(|v| v.split_once(':'))
                        .map(|(who, n)| BuilderShare {
                            builder: user(who),
                            share: n.parse().unwrap(),
                        })
                        .collect(),
                });
                return vec![];
            }
            // The trailing limit at exchange +0xa60.
            "cap" => {
                self.ex.open_orders.perp_trailing.limit = int(1);
                return vec![];
            }
            // World input: the best price of a stored trailing order.
            "best" => {
                let key = (ASSET, user(f[1]));
                let row = self.ex.open_orders.perp_stored.get_mut(&key).unwrap();
                let PerpTriggerRule::Trailing { best, .. } = &mut row.get_mut(&int(2)).unwrap().rule else {
                    panic!("not a trailing order");
                };
                *best = Px(int(3));
                return vec![];
            }
            "modify" => {
                let cloid = |text: &str| -> [u8; 16] {
                    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
                };
                let target = match f[2].strip_prefix("c:") {
                    Some(text) => ModifyTarget::Client(cloid(text)),
                    None => ModifyTarget::Oid(int(2)),
                };
                // The 56-byte order lane: prices in units of 10^-8, sizes of
                // 10^-8 coins (`perp_ledger::row` in src/hl-node).
                let mut row = [0u8; 56];
                match f[6].strip_prefix('t') {
                    // A trigger order: trigger price at +0, market byte, kind.
                    Some(spec) => {
                        let v: Vec<u64> = spec.split('/').map(|v| v.parse().unwrap()).collect();
                        row[0..8].copy_from_slice(&(v[0] * 10_000).to_le_bytes());
                        row[8] = v[1] as u8;
                        row[9] = v[2] as u8;
                    }
                    None => {
                        row[0] = int(6) as u8;
                        row[9] = 2;
                    }
                }
                row[16..24].copy_from_slice(&(int(4) * 10_000).to_le_bytes());
                row[24..32].copy_from_slice(&(int(5) * 1_000_000).to_le_bytes());
                if f[8] != "-" {
                    row[36] = 1;
                    row[37..53].copy_from_slice(&cloid(f[8]));
                }
                row[53] = u8::from(int(3) == 0);
                row[54] = int(7) as u8;
                self.modify(user(f[1]), target, &row, int(9) != 0)
            }
            "place" => {
                let order = PreparedOrder {
                    asset: ASSET,
                    side: Side::from_raw_byte(int(2) as u8),
                    price: int(3),
                    lots: int(4),
                    reduce_only: int(6) != 0,
                    order_type: match f[5].strip_prefix('t') {
                        Some(spec) => {
                            let v: Vec<u64> = spec.split('/').map(|v| v.parse().unwrap()).collect();
                            PreparedType::Trigger {
                                price: v[0],
                                market: v[1] != 0,
                                kind: v[2] as u8,
                            }
                        }
                        None => PreparedType::Limit(int(5) as u8),
                    },
                    client_id: (f[7] != "-").then(|| {
                        std::array::from_fn(|i| {
                            u8::from_str_radix(&f[7][2 * i..2 * i + 2], 16).unwrap()
                        })
                    }),
                };
                self.place(user(f[1]), &order, int(8) as u32)
            }
            // The calls of the order batch: 0x58e48e0 and 0x58edb20.
            "peers" => {
                self.ex.pair_perp_tpsl_orders(ASSET, user(f[1]), int(2), int(3));
                vec![]
            }
            "children" => {
                let ids: Vec<u64> = f[3].split(',').map(|v| v.parse().unwrap()).collect();
                self.ex.link_perp_tpsl_children(ASSET, user(f[1]), int(2), &ids);
                vec![]
            }
            // Set the open-order count of a user (exchange +0x968 on #115).
            "opened" => {
                self.ex.open_orders.counts.insert(user(f[1]), int(2));
                return vec![];
            }
            other => panic!("operation {other}"),
        };
        out.extend(self.state());
        out
    }

    /// The records and the state after `0x54c9c70`.
    fn halt(&mut self) -> Vec<String> {
        let now = self.context.now;
        let mut halted = HaltedMarket::default();
        let close = |ex: &mut Exchange, asset| {
            ex.close_halted_market(asset, now, &mut NoopOverflowSink, |e| panic!("{e:?}")).unwrap()
        };
        self.ex.halt_market(ASSET, now, close, |_, _, records| halted = records).unwrap();
        let mut out = vec!["reply halt".to_owned()];
        let HaltedMarket { orders, fills } = &halted;
        out.extend(fills.iter().map(|(fill, applied)| fill_line(fill, applied)));
        out.extend(closing_lines(&orders.removals, &orders.statuses, &orders.stored));
        for (j, (fill, applied)) in fills.iter().enumerate() {
            self.ex.credit_perp_fill(&mut self.accounts, fill, applied, &mut NoopOverflowSink).unwrap();
            out.push(format!("event fill {j}"));
            let mark = self.house().oracle_prices[0];
            out.extend((0..2).map(|side| format!("event side {j} {side} {mark}")));
        }
        out.extend(self.state());
        let house = self.house();
        let markets: Vec<String> = house.halted_perps.iter().map(|asset| asset.0.to_string()).collect();
        out.push(format!("halted {}", markets.join(",")));
        for (who, account) in &house.funding.accounts {
            // The entry value belongs to the caller of this crate.
            let closed = |position: &&FundedPosition| position.size == 0;
            out.extend(account.positions.values().filter(closed).map(|_| format!("entry {} 0", name(who))));
        }
        out
    }

    /// Parent, peer and children of a resting or stored order.
    fn links(&mut self, oid: u64) -> (&mut Option<u64>, &mut Option<u64>, &mut Vec<u64>) {
        let book = self.ex.perp_books.get_mut(&ASSET).unwrap();
        if let Some(who) = book.get_order(oid).map(|order| order.user) {
            let order = book.find_order_mut(&who, oid).unwrap();
            return (&mut order.parent_oid, &mut order.peer_oid, &mut order.child_oids);
        }
        let mut stored = self.ex.open_orders.perp_stored.values_mut();
        let order = stored.find_map(|orders| orders.get_mut(&oid)).unwrap();
        (&mut order.parent_oid, &mut order.peer_oid, &mut order.child_oids)
    }

    fn cancel(&mut self, who: Address, oid: u64) -> Vec<String> {
        let now = self.context.now;
        match self
            .ex
            .cancel_perp_order_records(ASSET, &who, oid, now, &mut NoopOverflowSink, |e| panic!("{e:?}"))
        {
            // 0x58e034d joins the missing-order exit at 0x58e055e when the
            // owner differs. Both return zero.
            Ok(closed) if closed == PerpClosings::default() => vec!["reply cancel 0".into()],
            Ok(closed) => {
                let mut out = vec!["reply cancel 2".into()];
                out.extend(closing_lines(&closed.removals, &closed.statuses, &closed.stored));
                out
            }
            Err(e) => vec![format!("rust error {e:?}")],
        }
    }

    /// The records of an order that left the book.
    fn closed(
        &self,
        order: OrderRecord,
        (tif, unspecified): (Tif, bool),
        kept: Option<OrderDescription>,
        code: u8,
    ) -> [String; 2] {
        let removal = PerpRemoval { asset: ASSET, order, code };
        let row = &removal.order;
        let request = InsertOrderRequest {
            user: row.user,
            oid: row.oid,
            side: row.side,
            limit_px: row.limit_px,
            sz: row.orig_sz,
            tif,
            reduce_only: row.reduce_only,
            timestamp: row.timestamp,
            cloid: row.cloid,
            builder: None,
        };
        let mut closed = self.describe(&request, row.sz, unspecified, code);
        if let Some(description) = kept {
            closed.description = description;
        }
        [change(&removal.level_change()), status("status", &closed)]
    }

    fn samples(&mut self) -> Vec<String> {
        let line = |(key, values): (&u64, &Vec<f64>)| {
            let values: Vec<_> = values.iter().map(|v| format!("{:016x}", v.to_bits())).collect();
            format!("samples {key} {}", if values.is_empty() { "-".into() } else { values.join(",") })
        };
        self.house().funding_samples.iter().map(line).collect()
    }

    /// `begin <oracle price> <at its cap> <deadlines> <samples> <due steps>`,
    /// the order of begin_block 0x54a9c70. After the state before the block
    /// come the records and the state of each step that changes something.
    fn begin(&mut self, f: &[&str]) -> Vec<String> {
        let list = |text: &str| -> Vec<String> {
            text.split(',').filter(|v| *v != "-").map(str::to_owned).collect()
        };
        let price: u64 = f[0].parse().unwrap();
        let samples = list(f[3]).iter().map(|v| f64::from_bits(u64::from_str_radix(v, 16).unwrap())).collect();
        let house = self.house();
        house.oracle_prices[0] = price as i64;
        house.order_caps.reference_prices.insert(ASSET, price);
        house.funding_samples.insert(0, samples);
        if f[1] == "1" {
            house.order_caps.at_cap.insert(ASSET);
        }
        let [day, now, _] = self.context.now.words();
        let moment = |s| Moment::from_unix_millis(ExchangeTime::from_words([day, s, 0]).unwrap().unix_millis());
        let entry = |d: String| {
            let deadline = moment(d[1..].parse().unwrap());
            (user(&d[..1]), Entry { fired_count: 0, deadline })
        };
        let mut tracker = Tracker { entries: list(f[2]).into_iter().map(entry).collect() };
        let due = list(f[4]);

        let mut last = [self.state(), self.samples()].concat();
        let mut out = last.clone();
        for step in [
            "distribute_funding",
            "update_funding_rates",
            "cancel_aggressive_orders_at_oi_cap",
            "deadlines",
            "reset_recent_ois",
        ] {
            let mut lines = vec![];
            match step {
                "deadlines" => {
                    for fired in collect_due(&mut tracker, moment(now).unwrap()) {
                        lines.extend(self.cancel_all(fired));
                    }
                }
                _ if !due.iter().any(|d| d == step) => {}
                "distribute_funding" => self.distribute(),
                "update_funding_rates" => self.sample(price),
                "cancel_aggressive_orders_at_oi_cap" => {
                    let mut bucket = Bucket { interval_ms: 1000.try_into().unwrap(), last_bucket: 0 };
                    let ms = self.ex.block_time_ms;
                    let dex = OiCapDex { index_word: 0, asset_count: 1, stored_set: true, prices: vec![price] };
                    let mut host = CapHost { replay: self, lines: vec![] };
                    let ran = cancel_aggressive_orders_at_oi_cap(&mut bucket, ms, &[dex], &[1], &mut host);
                    lines = host.lines;
                    assert_eq!((ran, bucket.last_bucket), (Ok(true), ms / 1000));
                }
                "reset_recent_ois" => self.house().order_caps.recent_oi.clear(),
                _ => unreachable!(),
            }
            let now = [self.state(), self.samples()].concat();
            if !lines.is_empty() || now != last {
                out.push(format!("step {step}"));
                out.extend(lines);
                out.extend(now.clone());
            }
            last = now;
        }
        out
    }

    fn distribute(&mut self) {
        let [date, seconds, nanos] = self.context.now.words();
        let time = Timestamp { date_word: date.try_into().unwrap(), seconds, nanos };
        let none = BTreeMap::new();
        let config = funding_rate::Config {
            baselines: &none,
            correction_bounds: &none,
            default_correction_bound: 0.0005,
            multipliers: &none,
        };
        let house = self.house();
        let rate = funding_rate::rate(0, &house.funding_samples, &config).unwrap_or(0.);
        house.distribute_funding(&[(0, rate)].into(), Some(time)).unwrap();
        house.funding_samples.values_mut().for_each(Vec::clear);
    }

    fn sample(&mut self, price: u64) {
        let config = funding_premium::Config {
            default_notional: 10_000_000,
            notional_overrides: &BTreeMap::new(),
            divide_by_hundred: &Default::default(),
            impact_mode: false,
        };
        let book = &self.ex.perp_books.get(&ASSET).unwrap();
        let [bids, asks] = [Side::Bid, Side::Ask].map(|side| {
            let row = |(i, level): (usize, L2Level)| {
                let slot = Slot::Order { quantity: level.sz.0, next: None };
                (Level { signed_price: level.px.0 as i64, head: Some(i) }, slot)
            };
            book.l2_levels(side, usize::MAX).into_iter().enumerate().map(row).unzip::<_, _, Vec<_>, Vec<_>>()
        });
        let side = |(levels, orders): &'static (Vec<Level>, Vec<Slot>)| funding_premium::Book { levels, orders };
        let [bids, asks] = [bids, asks].map(|rows| side(Box::leak(Box::new(rows))));
        let market = Market { dex: 0, decimals: &[2] };
        if let Some(premium) = premium(0, price, market, config, bids, asks).unwrap() {
            self.house().funding_samples.entry(0).or_default().push(premium.value);
        }
    }

    /// All orders of a user in the order of 0x54dd4f0, with its status 15.
    fn cancel_all(&mut self, who: Address) -> Vec<String> {
        let resting = self.ex.perp_books.get(&ASSET).map_or(vec![], |b| b.open_orders_for_user(&who));
        let resting: Vec<_> = resting.iter().map(|o| o.oid).collect();
        let stored = self.ex.open_orders.perp_stored.get(&(ASSET, who));
        let stored: Vec<_> = stored.into_iter().flat_map(|orders| orders.keys().copied()).collect();
        let mut out = vec![];
        for oid in resting {
            let terms = self.ex.perp_books.get_mut(&ASSET).unwrap().order_terms(oid).unwrap();
            let order = self.ex.cancel_perp_rest(ASSET, &who, oid, &mut NoopOverflowSink, |e| panic!("{e:?}"));
            out.extend(self.closed(order.unwrap(), terms, None, 15));
        }
        for oid in stored {
            let now = self.context.now;
            let removal = self.ex.remove_perp_stored(ASSET, &who, oid, 15).unwrap().unwrap();
            out.push(stored_status(&removal.describe(&self.house().perp_meta, ASSET, now).unwrap()));
        }
        out
    }

    fn modify(&mut self, who: Address, target: ModifyTarget, row: &[u8; 56], always: bool) -> Vec<String> {
        self.context.user = who;
        let inputs = PerpPretrade {
            context: &self.context,
            priority_alo: self.priority_alo,
            risk_flag: false,
        };
        let execution = PerpExecutionContext {
            accounts: &mut self.accounts,
            mode: 0,
            maker_builders: &Default::default(),
        };
        let result = self.ex.modify_perp_limit(
            target,
            row,
            always,
            inputs,
            execution,
            &mut NoopOverflowSink,
            |e| panic!("{e:?}"),
        );
        let line = match result {
            Ok(_) => "reply modify 0x1a2".to_owned(),
            Err(e) => match (e.status(), &e) {
                (Some(tag), PerpModifyError::NotPlaced(inner)) => {
                    let payload = match *inner {
                        OrderError::Market { reason, .. } => (reason ^ (1 << 63)).to_string(),
                        OrderError::PerpMinimum { limit_bits, .. } => format!("1 {limit_bits:016x}"),
                        OrderError::PostOnlyCross { bid_bits, .. } => format!("6 {bid_bits:016x}"),
                        other => format!("rust {other:?}"),
                    };
                    format!("reply modify {tag:#x} {payload}")
                }
                (Some(tag), _) => format!("reply modify {tag:#x}"),
                (None, _) => format!("rust error {e:?}"),
            },
        };
        vec![line]
    }

    /// `trail <user> <mode> <amount> <size> <activation|-> <sell> <reduce>`
    fn trail(&mut self, who: Address, f: &[&str]) -> Vec<String> {
        let int = |i: usize| f[i].parse::<u64>().unwrap();
        let retracement = match int(0) {
            0 => Retracement::Fraction(int(1)),
            _ => Retracement::Price(Px(int(1))),
        };
        let request = TrailingRequest {
            asset: ASSET,
            retracement,
            size: int(2),
            activation: if f[3] == "-" { 0 } else { int(3) },
            side: if int(4) != 0 { Side::Ask } else { Side::Bid },
            reduce_only: int(5) != 0,
        };
        self.context.user = who;
        let line = match self.ex.place_perp_trailing(who, request, &self.context) {
            Ok(oid) => format!("reply trail ok {oid}"),
            Err(OrderError::Notional { limit_bits }) => format!("reply trail 0x6c {limit_bits:016x}"),
            Err(OrderError::Band { percent_bits }) => format!("reply trail 0x63 {percent_bits:016x}"),
            Err(OrderError::Status(code)) => format!("reply trail {code:#x}"),
            Err(e) => format!("rust error {e:?}"),
        };
        vec![line]
    }

    fn scan(&mut self) -> Vec<String> {
        match self.ex.scan_perp_stored(ASSET) {
            Ok(None) => vec!["reply scan none".into()],
            Ok(Some(scan)) => {
                let mut line = format!("reply scan {} {} {}", scan.mid, scan.price, scan.asset.0);
                for (who, oid) in &scan.selected {
                    write!(line, " {}:{oid}", name(who)).unwrap();
                }
                vec![line]
            }
            Err(e) => vec![format!("rust error {e:?}")],
        }
    }

    fn activate(&mut self, who: Address, oid: u64) -> Vec<String> {
        Self::activate_in(&mut self.ex, &mut self.context, &mut self.accounts, self.priority_alo, who, oid)
    }

    fn activate_in(
        ex: &mut Exchange,
        context: &mut OrderContext,
        accounts: &mut AccountState,
        priority_alo: bool,
        who: Address,
        oid: u64,
    ) -> Vec<String> {
        context.user = who;
        let inputs = PerpPretrade {
            context,
            priority_alo,
            risk_flag: false,
        };
        let execution = PerpExecutionContext {
            accounts,
            mode: 0,
            maker_builders: &Default::default(),
        };
        let result = ex.activate_perp_stored(
            ASSET,
            who,
            oid,
            inputs,
            execution,
            &mut NoopOverflowSink,
            |e| panic!("{e:?}"),
        );
        match result {
            Ok(PerpActivation::MissingOwner) => vec!["reply activate missing 2".into()],
            Ok(PerpActivation::MissingOrder) => vec!["reply activate missing 3".into()],
            Ok(PerpActivation::PriceRefused {
                price,
                opposite,
                oid,
                side,
            }) => {
                let text = if opposite { "opp" } else { "limit" };
                vec![format!("reply activate price {} {text} {oid} {}", price.0, side.as_u8())]
            }
            Ok(PerpActivation::Rejected {
                error,
                closed,
                closings,
                rejection,
            }) => {
                let code = match error {
                    OrderError::Market { reason, .. } => (reason ^ (1 << 63)).to_string(),
                    OrderError::PerpMinimum { limit_bits, .. } => format!("1 {limit_bits:016x}"),
                    e => format!("rust {e:?}"),
                };
                let mut out = vec![format!("reply activate error {code}"), stored_status(&closed)];
                out.extend(closing_lines(&closings.removals, &closings.statuses, &closings.stored));
                out.push(stored_status(&rejection));
                out
            }
            Ok(PerpActivation::Executed { closed, execution }) => {
                // Result +0x18 is the engine's per-owner map of makers it
                // cancelled (self-trade, reduce-only) or removed for
                // capacity: `MatchProgress::removals`. `differences` puts
                // the decoded target map in place of the ring head.
                let mut out = vec![format!(
                    "reply activate ok {} {} {}",
                    execution.entry.pending.oid,
                    execution.sweep.fills.len(),
                    removal_map(&execution.sweep.progress.removals)
                )];
                out.extend(fill_lines(&execution));
                out.push(stored_status(&closed));
                out.extend(settle_lines(&execution));
                out
            }
            Err(e) => vec![format!("rust error {e:?}")],
        }
    }

    /// `prices <second> <spot> <mark> <external>`: the price update of the DEX. The fills of all
    /// activations are published after the last one, with the new mark price.
    fn prices(&mut self, f: &[&str]) -> Vec<String> {
        let [date, ..] = self.context.now.words();
        self.set_clock(ExchangeTime::from_words([date, f[0].parse().unwrap(), 0]).unwrap());
        let row = |text: &str| -> Vec<(u64, u64)> { text.parse().ok().map(|px| (0, px)).into_iter().collect() };
        let lists = [row(f[1]), row(f[2]), row(f[3])];
        let lists = [&lists[0][..], &lists[1][..], &lists[2][..]];
        let Self { ex, context, accounts, priority_alo, .. } = self;
        let mut done = Activated::default();
        ex.update_perp_prices::<OrderError>(registry::Pdi(0), lists, context.now, |ex, asset, who, oid| {
            assert_eq!(asset, ASSET);
            done.add(who, oid, Self::activate_in(ex, context, accounts, *priority_alo, who, oid));
            Ok(())
        })
        .unwrap();
        self.updated("reply prices 0x1a2".into(), vec![], done)
    }

    /// `global <second> <sender> <oracle/mark;...> <name=price;...> <usdt> <native>`: the action setGlobal.
    /// `A` signs for a validator of the epoch. `-` is absent, `''` is empty and `9*101` is a long text.
    fn global(&mut self, f: &[&str]) -> Vec<String> {
        let [date, ..] = self.context.now.words();
        self.set_clock(ExchangeTime::from_words([date, f[0].parse().unwrap(), 0]).unwrap());
        let text = |token: &str| match token.split_once('*') {
            _ if token == "-" => None,
            _ if token == "''" => Some(String::new()),
            Some((unit, count)) => Some(unit.repeat(count.parse().unwrap())),
            None => Some(token.to_owned()),
        };
        let pxs: Vec<[Option<String>; 2]> = f[2].split(';').filter(|_| f[2] != "none")
            .map(|row| row.split_once('/').map(|(a, b)| [text(a), text(b)]).unwrap()).collect();
        let pxs: Vec<_> = pxs.iter().map(|row| [row[0].as_deref(), row[1].as_deref()]).collect();
        let external: Vec<_> = f[3].split(';').filter(|_| f[3] != "-")
            .map(|row| row.split_once('=').map(|(a, b)| (text(a).unwrap(), text(b).unwrap())).unwrap()).collect();
        let external: Vec<_> = external.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let (usdt, native) = (text(f[4]), text(f[5]));
        let action = SetGlobal {
            pxs: &pxs,
            external_perp_pxs: &external,
            usdt_usdc_px: usdt.as_deref(),
            native_px: native.as_deref(),
        };
        let Self { ex, context, accounts, priority_alo, global, no_epoch, .. } = self;
        let mut done = Activated::default();
        let is_validator = f[1] == "A" && !*no_epoch;
        let result = ex.set_global::<OrderError>(global, &action, is_validator, context.now, |ex, asset, who, oid| {
            assert_eq!(asset, ASSET);
            done.add(who, oid, Self::activate_in(ex, context, accounts, *priority_alo, who, oid));
            Ok(())
        });
        let (reply, warnings) = match result.unwrap() {
            Ok(warnings) => ("reply global ok".into(), warnings),
            Err(tag) => (format!("reply global {tag:#x}"), vec![]),
        };
        self.global_lines(reply, warnings, done)
    }

    /// `refresh <second>`: the last update again, as `begin_block` does it for a stale oracle.
    fn refresh(&mut self, f: &[&str]) -> Vec<String> {
        let [date, ..] = self.context.now.words();
        self.set_clock(ExchangeTime::from_words([date, f[0].parse().unwrap(), 0]).unwrap());
        let Self { ex, context, accounts, priority_alo, global, .. } = self;
        let mut done = Activated::default();
        let warnings = ex.refresh_global::<OrderError>(global, context.now, |ex, _, who, oid| {
            done.add(who, oid, Self::activate_in(ex, context, accounts, *priority_alo, who, oid));
            Ok(())
        });
        self.global_lines("reply refresh ok".into(), warnings.unwrap(), done)
    }

    fn global_lines(&mut self, reply: String, warnings: Vec<String>, done: Activated) -> Vec<String> {
        let mut out = self.updated(reply, warnings, done);
        let GlobalPrices { usdt_usdc_px, native_px, history, update, updated } = &self.global;
        for (k, rows) in update.iter().enumerate().filter(|(_, rows)| !rows.is_empty()) {
            let rows: Vec<_> = rows.iter().map(|(asset, px)| format!("{asset}:{px}")).collect();
            out.push(format!("update {k} {}", rows.join(" ")));
        }
        out.push(format!("updated {}", updated.map_or("-".into(), clock)));
        out.push(format!("scalars {} {}", usdt_usdc_px.to_bits(), native_px.to_bits()));
        out.push(format!("history {}", history.len()));
        let ends = history.front().into_iter().chain(history.back().filter(|_| history.len() > 1));
        for (time, rows) in ends {
            let [a, b, c] = rows[0].map(|slot| slot.px);
            out.push(format!("history {} {a} {b} {c}", clock(*time)));
        }
        out
    }

    /// The lines after a price update.
    fn updated(&mut self, reply: String, warnings: Vec<String>, done: Activated) -> Vec<String> {
        let mut out = vec![reply];
        out.extend(warnings.into_iter().map(|text| format!("warning {text}")));
        out.extend(done.lines);
        let fills = done.fills;
        let mark = self.house().oracle_prices[0];
        for fill in 0..fills {
            out.push(format!("event fill {fill}"));
            out.extend([0, 1].map(|side| format!("event side {fill} {side} {mark}")));
        }
        out.extend(self.state());
        let house = self.house();
        let (external, external_time) = house.match_bands[&ASSET].timed_price.unwrap();
        let px = [house.order_caps.reference_prices[&ASSET], mark as u64, external.0];
        let words = |[a, b, c]: [u32; 3]| format!("{a}/{b}/{c}");
        let slots = house.prices.slots.get(&ASSET).copied().unwrap_or_default();
        for (k, time) in [slots[0].1, slots[1].1, external_time.words()].into_iter().enumerate() {
            out.push(format!("px {k} {} {}", px[k], words(time)));
        }
        for (name, rows) in [("premium", &house.prices.premiums), ("average", &house.prices.averages)] {
            for (key, row) in rows {
                let [a, b, c] = [row.numerator, row.denominator, row.window].map(f64::to_bits);
                let time = row.last.map_or("-".into(), |at| {
                    let (day, seconds, nanos) = at.parts();
                    let date = exchange::l1_shared::daycount_date::node115_date_from_ce_days(day);
                    words([date, seconds, nanos])
                });
                out.push(format!("{name} {key} {a:016x} {b:016x} {c:016x} {} {time}", row.samples));
            }
        }
        out
    }

    fn describe(
        &self,
        request: &InsertOrderRequest,
        size: Sz,
        unspecified: bool,
        code: u8,
    ) -> PerpOrderStatus {
        let house = &self
            .ex
            .dex_registry
            .get(registry::Pdi(0))
            .unwrap()
            .clearinghouse;
        let now = self.context.now;
        PerpOrderStatus::describe(
            &house.perp_meta,
            ASSET,
            request,
            size,
            unspecified,
            now,
            code,
        )
        .unwrap()
    }

    fn place(&mut self, who: Address, order: &PreparedOrder<PerpAsset>, bid: u32) -> Vec<String> {
        self.context.user = who;
        let builder = self.builder.clone();
        if matches!(order.order_type, PreparedType::Trigger { .. }) {
            let now = self.context.now;
            return match self.ex.store_perp_trigger(who, order, builder.as_ref(), now) {
                Ok(oid) => vec![format!("reply ok {oid} 1")],
                Err(OrderError::Market { reason, .. }) => {
                    vec![format!("reply error {}", reason ^ (1 << 63))]
                }
                Err(e) => vec![format!("rust error {e:?}")],
            };
        }
        let request = PlacementRequest {
            index: 0,
            user: who,
            order,
            bid,
            builder: builder.as_ref(),
        };
        let inputs = PerpPretrade {
            context: &self.context,
            priority_alo: self.priority_alo,
            risk_flag: false,
        };
        let result = match self.ex.execute_perp_limit(
            &request,
            inputs,
            PerpExecutionContext {
                accounts: &mut self.accounts,
                mode: 0,
                maker_builders: &Default::default(),
            },
            &mut NoopOverflowSink,
            |e| panic!("{e:?}"),
        ) {
            Ok(result) => result,
            Err(e) => return vec![format!("rust error {e:?}")],
        };
        let done = match result {
            PerpInsertion::Rejected {
                error,
                event,
                removals,
                statuses,
                stored,
            } => {
                let code = match error {
                    OrderError::Market { reason, .. } => (reason ^ (1 << 63)).to_string(),
                    OrderError::PerpMinimum { limit_bits, .. } => format!("1 {limit_bits:016x}"),
                    OrderError::PostOnlyCross {
                        bid_bits, ask_bits, ..
                    } => format!("6 {bid_bits:016x} {ask_bits:016x}"),
                    e => format!("rust {e:?}"),
                };
                let e = PerpOrderStatus {
                    user: event.user,
                    asset: event.asset,
                    symbol: event.symbol,
                    oid: event.oid,
                    timestamp: event.time.unix_millis(),
                    time: event.time,
                    description: event.description,
                    tif: event.tif,
                    side: event.side,
                    price: event.price,
                    size: event.size,
                    original_size: event.size,
                    unspecified: event.unspecified,
                    reduce_only: event.reduce_only,
                    client_id: event.client_id,
                    status: event.status,
                    children: vec![],
                };
                let mut out = vec![format!("reply error {code}")];
                out.extend(closing_lines(&removals, &statuses, &stored));
                out.push(status("order", &e));
                out.push("event end".into());
                return out;
            }
            PerpInsertion::Ready(done) => done,
        };
        let pending = &done.entry.pending;
        let resting = matches!(done.disposition, PerpDisposition::Resting(_));
        let mut out = vec![format!("reply ok {} {}", pending.oid, u8::from(resting))];
        out.extend(fill_lines(&done));
        out.extend(settle_lines(&done));
        let mut original = pending.as_book_request();
        original.sz = Sz(order.lots);
        // The crate has no builder for this record. A liquidation-market
        // order keeps the Limit description here, as in a rejection.
        let mut opened = self.describe(&original, original.sz, order.lots == 0, 1);
        if original.tif != Tif::FrontendMarket {
            opened.description = OrderDescription::Limit;
        }
        // 0x5b02270 pushes, per fill, the fill (tag 6) and one record per side
        // (tag 8) carrying the asset's oracle mark, then the order record, the
        // end marker and the accepted order (tag 10), flagged after a
        // self-trade cancellation.
        let mark = self
            .ex
            .dex_registry
            .get(registry::Pdi(0))
            .unwrap()
            .clearinghouse
            .oracle_prices[0];
        for j in 0..done.sweep.fills.len() {
            out.push(format!("event fill {j}"));
            out.extend((0..2).map(|k| format!("event side {j} {k} {mark}")));
        }
        out.push(status("order", &opened));
        out.push("event end".into());
        // Record +0x18 is the length of the cancelled-maker map at result +0x18
        // (cloned at 0x58fe013), whatever cancelled the makers.
        out.push(format!("event open {}", done.sweep.progress.removals.len()));
        out
    }

    fn state(&mut self) -> Vec<String> {
        let mut out = vec![];
        let next = self.ex.next_order_id;
        let mut owners = std::collections::BTreeSet::new();
        match self.ex.perp_books.get_mut(&ASSET) {
            None => out.push(format!("book {next} 0 0")),
            Some(book) => {
                let last = book.last_trade_px().map_or(0, |p| p.0);
                out.push(format!("book {next} {last} {}", book.total_sz().0));
                let rows: Vec<_> = book.open_orders().into_iter().cloned().collect();
                owners.extend(rows.iter().map(|r| r.user));
                // A reduce-only order's cap sits in its owner's queue.
                owners.extend(self.users.iter().copied());
                let queues: std::collections::BTreeMap<_, _> = owners
                    .iter()
                    .map(|who| {
                        let queue = book.take_reduce_only_orders(who);
                        book.restore_reduce_only_orders(*who, queue.clone());
                        (*who, queue)
                    })
                    .collect();
                for side in [Side::Bid, Side::Ask] {
                    for level in book.l2_levels(side, usize::MAX) {
                        let mut line = format!(
                            "level {} {} {} {}",
                            side.as_u8(),
                            level.px.0,
                            level.sz.0,
                            level.n_orders
                        );
                        let here = |r: &&_| {
                            let r: &exchange::orderbook::OrderRecord = r;
                            (r.side, r.limit_px) == (side, level.px)
                        };
                        for r in rows.iter().filter(here) {
                            let (tif, unspecified) = book.order_terms(r.oid).unwrap();
                            let cap = queues[&r.user]
                                .iter()
                                .find(|(oid, _)| *oid == r.oid)
                                .and_then(|(_, cap)| *cap)
                                .map_or("-".into(), |cap| cap.0.to_string());
                            write!(
                                line,
                                " {},{},{},{},{},{cap},{},{},{},{},{}",
                                r.oid,
                                name(&r.user),
                                r.sz.0,
                                r.orig_sz.0,
                                u8::from(r.reduce_only),
                                tif as u8,
                                u8::from(unspecified),
                                r.timestamp,
                                client(r.cloid),
                                book.order_priority(r.oid).unwrap_or(0),
                            )
                            .unwrap();
                        }
                        out.push(line);
                    }
                }
                // The tracker names resting and stored orders.
                for ((who, c), oid) in book.cloid_entries() {
                    out.push(format!("client {} {} {oid}", name(&who), hex(&c)));
                }
                for (who, queue) in &queues {
                    if !queue.is_empty() {
                        let oids: Vec<_> = queue.iter().map(|(oid, _)| oid.to_string()).collect();
                        out.push(format!("reduce {} {}", name(who), oids.join(",")));
                    }
                }
            }
        }
        // Stored trigger orders by owner address, then order ID.
        for ((asset, who), orders) in &self.ex.open_orders.perp_stored {
            assert_eq!(*asset, ASSET);
            for (oid, s) in orders {
                let o = &s.order;
                let (condition, unspecified) = match s.rule {
                    PerpTriggerRule::Fixed { condition, unspecified } => (condition, unspecified),
                    PerpTriggerRule::Trailing {
                        activation,
                        retracement,
                        best,
                        ..
                    } => {
                        let (mode, amount) = match retracement {
                            Retracement::Fraction(n) => (0, n),
                            Retracement::Price(p) => (1, p.0),
                        };
                        out.push(format!(
                            "trailing {} {oid} {} {} {} {} {} {mode} {amount} {} {}",
                            name(who),
                            o.side.as_u8(),
                            o.sz.0,
                            o.limit_px.0,
                            o.timestamp,
                            u8::from(o.reduce_only),
                            activation.0,
                            best.0,
                        ));
                        continue;
                    }
                };
                out.push(format!(
                    "trigger {} {oid} {} {} {} {} {} {} {} {} {}",
                    name(who),
                    o.side.as_u8(),
                    o.limit_px.0,
                    if unspecified { "-".into() } else { o.sz.0.to_string() },
                    condition.trigger_px.0,
                    u8::from(condition.is_market),
                    condition.tpsl as u8,
                    o.timestamp,
                    u8::from(o.reduce_only),
                    client(o.cloid),
                ));
            }
        }
        let house = &self
            .ex
            .dex_registry
            .get(registry::Pdi(0))
            .unwrap()
            .clearinghouse;
        for (who, account) in &house.funding.accounts {
            let active = house.funding.active_users.as_ref().unwrap().contains(who);
            let touched = house.funding.touched.contains(who);
            let open = self.ex.open_orders.counts.get(who).copied().unwrap_or(0);
            let position = account.positions.get(&ASSET.0).map(|p| {
                let terms = house.margin.terms[&(*who, ASSET)];
                let raw = if p.margin_mode == 0 {
                    "-".into()
                } else {
                    p.isolated_balance.to_string()
                };
                format!(
                    "{} {} {} {raw} {}",
                    p.size, p.margin_mode, terms.leverage, terms.table_id
                )
            });
            if account.cross_balance == self.cash
                && !active
                && !touched
                && open == 0
                && position.is_none()
            {
                continue;
            }
            out.push(format!(
                "user {} {} {} {} {open} {}",
                name(who),
                account.cross_balance,
                u8::from(active),
                u8::from(touched),
                position.unwrap_or("-".into())
            ));
        }
        let mut index = house.funding.leverage_users.clone();
        index.extend(house.margin.leverage_index.clone());
        for (who, entry) in index.by_key() {
            for (_, r) in entry.assets.by_key() {
                let [value_bid, value_ask] = r.side_values;
                let [lots_bid, lots_ask] = r.side_quantities;
                out.push(format!(
                    "index {} {} {} {value_bid} {value_ask} {lots_bid} {lots_ask} {} {}",
                    name(who),
                    entry.aggregate,
                    r.price,
                    r.size,
                    r.leverage
                ));
            }
        }
        out.push(format!(
            "house {} {} {} {} {}",
            house
                .funding
                .absolute_sizes
                .get(&ASSET.0)
                .copied()
                .unwrap_or(0),
            house.order_caps.recent_oi.get(&ASSET).copied().unwrap_or(0),
            house.fill_fee_counters.aggregate,
            house.fill_fee_counters.zero_fee_volume,
            self.accounts.vaults.fee_value
        ));
        if self.trailing {
            let counts = &self.ex.open_orders.perp_trailing;
            out.push(format!("trailing-count {} {}", counts.total, counts.limit));
            for (who, count) in &counts.per_user {
                out.push(format!("trailing-user {} {count}", name(who)));
            }
        }
        // Orders with a builder, resting or stored.
        let resting = self.ex.perp_books.get(&ASSET).map_or(vec![], |b| b.open_orders());
        let resting = resting.into_iter().map(|o| (o.oid, &o.builder));
        let stored = self.ex.open_orders.perp_stored.values().flatten();
        let mut fees: Vec<_> = resting.chain(stored.map(|(oid, s)| (*oid, &s.order.builder))).collect();
        fees.sort_by_key(|row| row.0);
        for (oid, builder) in fees {
            if let Some(b) = builder {
                let shares = b.shares.iter().map(|(who, n)| (who, *n));
                out.push(format!("fee {oid} {}", builder_text(&b.recipient, b.fee, shares)));
            }
        }
        // Orders with a parent, a peer or children, resting or stored.
        let resting = self.ex.perp_books.get(&ASSET).map_or(vec![], |b| b.open_orders());
        let resting = resting
            .into_iter()
            .map(|o| (o.oid, o.parent_oid, o.peer_oid, &o.child_oids));
        let stored = self.ex.open_orders.perp_stored.values().flatten();
        let stored = stored.map(|(oid, s)| (*oid, s.parent_oid, s.peer_oid, &s.child_oids));
        let mut links: Vec<_> = resting.chain(stored).collect();
        links.sort_by_key(|row| row.0);
        for (oid, parent, peer, children) in links {
            if parent.is_none() && peer.is_none() && children.is_empty() {
                continue;
            }
            let id = |v: Option<u64>| v.map_or("-".into(), |v| v.to_string());
            let kids: Vec<String> = children.iter().map(u64::to_string).collect();
            let kids = if kids.is_empty() { "-".into() } else { kids.join(",") };
            let word = if self.trailing { "link" } else { "links" };
            out.push(format!("{word} {oid} {} {} {kids}", id(parent), id(peer)));
        }
        for (who, account) in &house.funding.accounts {
            if let Some(p) = account.positions.get(&OTHER.0) {
                let leverage = house.margin.terms[&(*who, OTHER)].leverage;
                out.push(format!("held {} {} {leverage}", name(who), p.size));
            }
        }
        out
    }
}

/// `A:104,111 C:102`, or `-` for an empty map.
fn removal_map(map: &std::collections::BTreeMap<Address, Vec<u64>>) -> String {
    let rows: Vec<String> = map
        .iter()
        .map(|(who, oids)| {
            let ids: Vec<String> = oids.iter().map(u64::to_string).collect();
            format!("{}:{}", name(who), if ids.is_empty() { "-".into() } else { ids.join(",") })
        })
        .collect();
    if rows.is_empty() { "-".into() } else { rows.join(" ") }
}

/// Run every scenario and return the operations whose lines differ.
fn differences(vectors: &str) -> (usize, Vec<String>) {
    differences_with(vectors, ACTIVATION_CANCEL_MAP)
}

/// As `differences`, with the decoded activation maps `maps` (header, then
/// scenario, op, oid, cap, head, len, entries). A `reply activate ok` line
/// whose oid and last field (the ring head) equal its decoded row is
/// compared with the decoded entries in place of the head.
fn differences_with(vectors: &str, maps: &str) -> (usize, Vec<String>) {
    run_vectors(vectors, maps, false)
}

/// `LINK_VECTORS` have the number of an order's children in place of their
/// descriptions (`nested`).
fn count_children(row: &mut String) {
    let Some(at) = row.find(" {") else { return };
    let (mut depth, mut count) = (0, 1);
    for c in row[at..].chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ';' if depth == 1 => count += 1,
            _ => {}
        }
    }
    row.truncate(at);
    write!(row, " children {count}").unwrap();
}

/// As `differences_with`; `trailing` starts each replay as the trailing world
/// does (limit 1000 at exchange +0xa60) and prints the trailing counters.
fn run_vectors(vectors: &str, maps: &str, trailing: bool) -> (usize, Vec<String>) {
    let maps: std::collections::HashMap<(String, usize), Vec<String>> = maps
        .lines()
        .skip(1)
        .map(|l| {
            let f: Vec<String> = l.split('\t').map(str::to_owned).collect();
            ((f[0].clone(), f[1].parse().unwrap()), f)
        })
        .collect();
    let mut replay: Option<Replay> = None;
    let mut scenario = "";
    let mut op = 0usize;
    let mut operations = 0;
    let mut failed = vec![];
    let mut lines = vectors.lines().peekable();
    while let Some(line) = lines.next() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "scenario" => {
                let mut next = Replay::new(f[2], f[3].parse().unwrap(), f[4] == "1");
                for extra in &f[5..] {
                    let (who, cash) = extra.split_once('=').unwrap();
                    if who == "markets" {
                        next.second_market(cash.parse().unwrap());
                        continue;
                    }
                    next.set_cash(user(who), cash.parse().unwrap());
                }
                if trailing {
                    next.trailing = true;
                    next.ex.open_orders.perp_trailing.limit = 1000;
                }
                replay = Some(next);
                scenario = f[1];
                op = 0;
                continue;
            }
            ">" => op += 1,
            other => panic!("unexpected line {other}"),
        }
        let mut target: Vec<String> = vec![];
        while let Some(row) = lines.next_if(|l| !l.starts_with('>') && !l.starts_with("scenario")) {
            // The last field of an Ok activation is the ring head of the
            // map at result +0x18; replace it by the decoded entries.
            let decoded = row.strip_prefix("reply activate ok ").and_then(|rest| {
                let f: Vec<&str> = rest.split(' ').collect();
                let m = maps.get(&(scenario.to_owned(), op - 1))?;
                (f.len() == 3 && f[0] == m[2] && f[2] == m[4])
                    .then(|| format!("reply activate ok {} {} {}", f[0], f[1], m[6]))
            });
            target.push(decoded.unwrap_or_else(|| row.to_owned()));
        }
        let mut rust = replay.as_mut().unwrap().transact(&line[2..]);
        if !trailing {
            rust.iter_mut().for_each(count_children);
        }
        // The begin-block vectors have no lines for the operations before the block.
        let links = line.starts_with("> peers ") || line.starts_with("> children ");
        let done = |l: &String| l.starts_with("reply ok") || l.starts_with("reply trail ok") || l == "reply modify 0x1a2";
        if target.is_empty() && (links || rust.first().is_some_and(done)) {
            continue;
        }
        operations += 1;
        if rust != target {
            let mut text = format!("{scenario}: {}", &line[2..]);
            for row in target.iter().filter(|r| !rust.contains(r)) {
                write!(text, "\n  target {row}").unwrap();
            }
            for row in rust.iter().filter(|r| !target.contains(r)) {
                write!(text, "\n  rust   {row}").unwrap();
            }
            if !text.contains('\n') {
                write!(text, "\n  order of lines\n  {target:#?}\n  {rust:#?}").unwrap();
            }
            failed.push(text);
        }
    }
    (operations, failed)
}

#[test]
fn rust_modify_matches_target_call_for_call() {
    let (operations, failed) = differences(MODIFY_VECTORS);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed modify line must make its operation differ.
#[test]
fn edited_modify_vectors_are_detected() {
    let edits: [(&str, &str, &str); 4] = [
        // GTC becomes ALO: the TIF field of the new order.
        ("level 1 50010 900 1 101,A,900,900,0,-,0,", ",0,-,0,", ",0,-,2,"),
        // Not found, and the placement's reason inside 0x3d.
        ("reply modify 0x3b", "0x3b", "0x3c"),
        ("reply modify 0x3d 6", " 6", " 8"),
        // The removed order's slot is gone from the book.
        ("book 103 0 1000", "103", "102"),
    ];
    for (line, from, to) in edits {
        let row = MODIFY_VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = MODIFY_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], MODIFY_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn rust_trigger_modify_matches_target_call_for_call() {
    let (operations, failed) = differences(TRIGGER_VECTORS);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn rust_linked_orders_match_target_call_for_call() {
    let (operations, failed) = run_vectors(LINKED_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed trigger line must make its operation differ.
#[test]
fn edited_trigger_vectors_are_detected() {
    let edits: [(&str, &str, &str); 5] = [
        // A limit order cannot replace a stored trigger order without `always`.
        ("reply modify 0x3c", "0x3c", "0x1a2"),
        // The stored order's trigger price, kind and size option.
        ("trigger A 101 1 50000 1000 49000 0 0", " 49000 0 0", " 49000 0 1"),
        ("trigger A 104 1 50000 - 49000", " - ", " 0 "),
        // The client-ID tracker names the newest order with the ID.
        ("client A 07070707070707070707070707070701 101", " 101", " 100"),
        // The condition text of a cancelled stored order.
        ("status A ABC Stop Market 100", "Price below", "Price above"),
    ];
    for (line, from, to) in edits {
        let row = TRIGGER_VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = TRIGGER_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], TRIGGER_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn rust_trailing_matches_target_call_for_call() {
    let (operations, failed) = run_vectors(TRAILING_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn rust_trailing_modify_matches_target_call_for_call() {
    let (operations, failed) = run_vectors(TRAILING_MODIFY_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn rust_builder_orders_match_target_call_for_call() {
    let (operations, failed) = run_vectors(BUILDER_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn rust_isolated_orders_match_target_call_for_call() {
    let (operations, failed) = run_vectors(ISOLATED_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn rust_activation_minimum_matches_target_call_for_call() {
    let (operations, failed) = run_vectors(MINIMUM_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed line must make exactly its operation differ.
#[test]
fn edited_builder_and_trailing_modify_vectors_are_detected() {
    let edits: [(&str, &str, &str, &str); 12] = [
        // The fee in an isolated balance, the status of an activation short of
        // margin, the losing close and a fill limited by the other market.
        (ISOLATED_VECTORS, "user A 94000000 1 1 0 600 1 5 -24013500 50", "-24013500", "-24000000"),
        (ISOLATED_VECTORS, "status A ABC Stop Market 102 25000 16138266/25/0 4013cccccccccccd 4034000000000000 4034000000000000 1 0 0 - 5 5", " 5 5 ", " 5 19 "),
        (ISOLATED_VECTORS, "reply error 4", " 4", " 3"),
        (ISOLATED_VECTORS, "fill A 101 0 495000 B 100 0 165000 50000 22000", " 22000 ", " 24000 "),
        (MINIMUM_VECTORS, "reply activate error 1", " 1 ", " 2 "),
        (TRAILING_MODIFY_VECTORS, "reply modify 0x3c", "0x3c", "0x3b"),
        // The amount paid, the shares, and a protected user's missing record.
        (BUILDER_VECTORS, "paid 0 1 E 7 F:40000 | E 1050", "1050", "1051"),
        (BUILDER_VECTORS, "paid 0 1 E 7 F:40000 | E 1050", "| E 1050 F:40000", "| E 1050 -"),
        (BUILDER_VECTORS, "paid 0 1 E 10 - | -", "| -", "| E 1500 -"),
        // The builder a replacement and a stored order keep.
        (BUILDER_VECTORS, "fee 102 E 7 F:40000", "E 7", "E 1"),
        // Second fill of a taker short of margin: fees 10 and 100.
        (BUILDER_VECTORS, "fill A 102 30000 217575 C 101", "9670", "9730"),
        (BUILDER_VECTORS, "paid 1 1 E 100 - | E 456500 -", "456500", "456501"),
    ];
    for (vectors, line, from, to) in edits {
        let row = vectors.lines().position(|l| l.starts_with(line)).expect(line);
        let edited: Vec<String> = vectors
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], vectors.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn rust_scan_matches_target_call_for_call() {
    let (operations, failed) = run_vectors(SCAN_VECTORS, "", true);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed scan line must make its operation differ.
#[test]
fn edited_scan_vectors_are_detected() {
    let edits: [(&str, &str, &str); 7] = [
        // The selection and its order (sizes 300, 300, 600, 900, 1500).
        ("reply scan 50000 40000 0 B:105 A:107 C:106 A:104 C:108", "A:107 C:106", "C:106 A:107"),
        // A price below the trigger (50960) of a sell is selected.
        ("reply scan 50000 50959 0 A:104", " A:104", ""),
        // No ask: none.
        ("reply scan none", "none", "50000 52000 0"),
        // The midpoint rounds down.
        ("reply scan 49996 50000 0", "49996", "49997"),
        // Best follows a rising price; the stored limit follows the trigger.
        ("trailing A 104 1 400 45865 25000 0 0 2000 0 52000", " 52000", " 51000"),
        ("trailing A 104 1 400 45865 25000 0 0 2000 0 52000", "45865", "45864"),
        // A waiting order reaches its activation price: best set, not selected.
        ("trailing A 104 1 300 44524 25000 0 0 3000 51000 51000", " 51000 51000", " 51000 0"),
    ];
    for (line, from, to) in edits {
        let row = SCAN_VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = SCAN_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], SCAN_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

/// Each edit of a committed trailing line must make its operation differ.
#[test]
fn edited_trailing_vectors_are_detected() {
    let edits: [(&str, &str, &str); 8] = [
        // The total against the limit and a user's tenth order.
        ("reply trail 0xdf", "0xdf", "0xe0"),
        // The available amount of the shaper.
        ("reply trail 0x6c 41b1e1a300000000", "41b1", "41b2"),
        // The shaper's limit price of a fractional sell.
        ("trailing A 104 1 400 44101 25000 0 0 2000 0 50000", "44101", "44100"),
        // A waiting order (best 0) is not found.
        ("reply activate missing 3", " 3", " 2"),
        // The trigger recomputed from a moved best (52000, 2%).
        ("status A ABC Trailing Stop Market 104 25000 16138266/25/0 4011a3f141205bc0 4010000000000000 4010000000000000 1 0 0 - 5 3 | Activation immediate, retracement 2%, best 5.2 4014624dd2f1a9fc", "a9fc", "a9fd"),
        // The engine's price test after consumption.
        ("reply activate error 0", " 0", " 5"),
        // Counters.
        ("trailing-count 1 1000", " 1 ", " 2 "),
        ("trailing-user A 1", " 1", " 2"),
    ];
    for (line, from, to) in edits {
        let row = TRAILING_VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = TRAILING_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], TRAILING_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn rust_trigger_activation_matches_target_call_for_call() {
    let (operations, failed) = differences(ACTIVATION_VECTORS);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed activation line must make its operation differ.
#[test]
fn edited_activation_vectors_are_detected() {
    let edits: [(&str, &str, &str); 8] = [
        // Owner never seen against an owner without the order.
        ("reply activate missing 2", " 2", " 3"),
        // The checked price, and the text for the slippage price.
        ("reply activate price 44101 limit 100 1", "44101", "44100"),
        ("reply activate price 44101 limit 100 1", "limit", "opp"),
        // The reduce-only refusal and its status code 21.
        ("reply activate error 5", " 5", " 19"),
        ("status A ABC Stop Limit 101 25000 16138266/40/0 4014000000000000 0000000000000000 0000000000000000 1 1 1 - 5 21", " 21 ", " 3 "),
        // The consumed order's status code and the remainder of a market
        // trigger, closed with its description.
        ("status A ABC Stop Market 102 25000 16138266/40/0", " 5 3 |", " 5 2 |"),
        ("status A ABC Stop Market 102 40000", "Triggered", "Price below 4.9"),
        // The activated order rests with the current time.
        ("level 1 49980 700 1 101,A,700,1000,0,-,2,0,40000", ",40000,", ",25000,"),
    ];
    for (line, from, to) in edits {
        let row = ACTIVATION_VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = ACTIVATION_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], ACTIVATION_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

/// Each edit of a decoded activation map, and of the ring head it must
/// agree with, makes exactly one operation differ.
#[test]
fn edited_activation_cancel_maps_are_detected() {
    let rows = [
        ("self_trade\t3\t102\t4\t3\t1\tA:100", "A:100", "A:101"),
        ("self_trade\t3\t102\t4\t3\t1\tA:100", "A:100", "-"),
        ("random_10\t18\t112\t4\t3\t1\tA:104,111", "A:104,111", "A:111,104"),
        ("random_10\t18\t112\t4\t3\t1\tA:104,111", "A:104,111", "B:104,111"),
        ("random_7\t6\t105\t4\t3\t1\tB:100", "\t3\t1\t", "\t0\t1\t"),
    ];
    for (line, from, to) in rows {
        assert_eq!(ACTIVATION_CANCEL_MAP.lines().filter(|l| *l == line).count(), 1, "{line}");
        let edited = ACTIVATION_CANCEL_MAP.replacen(line, &line.replacen(from, to, 1), 1);
        let (_, failed) = differences_with(ACTIVATION_VECTORS, &edited);
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
    // An empty decoded map on an activation that cancelled nothing.
    let line = ACTIVATION_CANCEL_MAP.lines().find(|l| l.ends_with("\t0\t0\t0\t-")).unwrap();
    let edited = ACTIVATION_CANCEL_MAP.replacen(line, &line.replacen("\t-", "\tA:1", 1), 1);
    assert_eq!(differences_with(ACTIVATION_VECTORS, &edited).1.len(), 1);
    // The ring head printed by the target must agree with the decoded row.
    let line = "reply activate ok 102 1 3";
    assert_eq!(ACTIVATION_VECTORS.lines().filter(|l| *l == line).count(), 1);
    let edited = ACTIVATION_VECTORS.replacen(line, "reply activate ok 102 1 0", 1);
    assert_eq!(differences(&edited).1.len(), 1);
}

#[test]
fn rust_engine_matches_target_call_for_call() {
    let (operations, failed) = differences(VECTORS);
    assert!(operations > 0);
    assert!(
        failed.is_empty(),
        "{} of {operations} operations differ\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Each edit of a committed target line must make its operation differ.
#[test]
fn edited_vectors_are_detected() {
    let edits: [(&str, &str, &str); 10] = [
        // Fill quantity, maker fee and FIFO order on one level.
        (
            "fill C 103 700 6750 B 101",
            " 300 15000000",
            " 301 15000000",
        ),
        ("fill C 103 700 6750 B 101", "2250", "2251"),
        (
            "level 1 50000 1000 2 100,A,500",
            "100,A,500,500",
            "100,A,499,500",
        ),
        // A maker removal and its code, and a reduce-only queue entry.
        (
            "status A ABC Limit 100 25000 16138266/25/0 4014000000000000 4014000000000000",
            " 2 9",
            " 2 1",
        ),
        ("change 0300000000000000", "0300", "0200"),
        ("reduce B 102,103", "102,103", "103"),
        // Client-ID tracker and the cancellation reply.
        (
            "client A 07070707070707070707070707070701 101",
            " 101",
            " 100",
        ),
        ("reply cancel 0", "cancel 0", "cancel 1"),
        // The side record's mark and the cancelled owners in the accepted order's record.
        ("event side 0 1 50000", "50000", "50001"),
        ("event open 1", "open 1", "open 0"),
    ];
    for (line, from, to) in edits {
        let row = VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| {
                if i == row {
                    l.replacen(from, to, 1)
                } else {
                    l.to_owned()
                }
            })
            .collect();
        assert_ne!(edited[row], VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
    // Two events of one operation in the opposite order.
    let lines: Vec<&str> = VECTORS.lines().collect();
    let at = lines
        .windows(2)
        .position(|w| w[0].starts_with("fill ") && w[1].starts_with("fill "))
        .unwrap();
    let mut swapped = lines.clone();
    swapped.swap(at, at + 1);
    let (_, failed) = differences(&(swapped.join("\n") + "\n"));
    assert_eq!(failed.len(), 1);
}

#[test]
fn begin_block_changes_positions_and_orders_as_the_target_does() {
    let (runs, failed) = differences(BEGIN_VECTORS);
    // Each run is two operations, the date and the block.
    assert_eq!(runs, 2 * 18);
    assert!(failed.is_empty(), "{} of {runs} operations differ\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_begin_block_vectors_are_detected() {
    let edits: [(&str, &str, &str); 7] = [
        // An input: the oracle price at which the orders are 1% away.
        ("> begin 49400 1 - - cancel", "49400", "49490"),
        ("> begin 50000 0 E20,D25,F26", "F26", "F25"),
        ("> begin 50000 0 - 3f50624dd2f1a9fc distribute", "3f50", "3f51"),
        // An output: the status of a cancelled order, a balance and a sample.
        ("status E ABC Limit 105 1704067225000 16580630/25/0 4013fdf3b645a1cb", " 2 8", " 2 15"),
        ("user B 69984625 ", "69984625", "69984626"),
        ("samples 0 3f88dfded5818e00", "8e00", "8e01"),
        ("house 2000 0 ", " 0 ", " 1 "),
    ];
    for (line, from, to) in edits {
        let row = BEGIN_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edit = |(i, l): (usize, &str)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() };
        let edited: Vec<String> = BEGIN_VECTORS.lines().enumerate().map(edit).collect();
        assert_ne!(edited[row], BEGIN_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn a_halt_closes_orders_and_positions_as_the_target_does() {
    let (operations, failed) = differences(HALT_VECTORS);
    assert_eq!(operations, 218);
    assert!(failed.is_empty(), "{} of {operations} operations differ\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_halt_vectors_are_detected() {
    // A mark price, an order number, a status, a child that closes later, a queue and a halt.
    for (scenario, from, to) in [
        ("positions-higher-price", "> mark 50100", "> mark 50101"),
        ("positions", "- B 103 600", "- B 104 600"),
        ("orders", " 2 12", " 2 2"),
        ("reduce-only", "halted 0", "reduce B 104\nhalted 0"),
        ("halted-before", "> halted", "> day 16580630"),
    ] {
        let start = HALT_VECTORS.find(&format!("scenario {scenario} ")).unwrap();
        let end = HALT_VECTORS[start + 1..].find("scenario ").map_or(HALT_VECTORS.len(), |i| start + 1 + i);
        let part = &HALT_VECTORS[start..end];
        assert!(differences(part).1.is_empty(), "{scenario}");
        let edited = part.replacen(from, to, 1);
        assert_ne!(edited, part, "{scenario}: {from}");
        assert!(!differences(&edited).1.is_empty(), "{scenario}: {from}");
    }
}

#[test]
fn trades_with_linked_orders_change_the_links_as_the_target_does() {
    let (operations, failed) = differences(LINK_VECTORS);
    assert_eq!(operations, 254);
    assert!(failed.is_empty(), "{} of {operations} operations differ\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_link_vectors_are_detected() {
    let edits: [(&str, &str, &str); 5] = [
        // An input: the peer of the order that trades.
        ("> peer 100 101", "101", "104"),
        // Outputs: the links that a fill leaves, and the peer that goes with the order.
        ("links 102 - 103 -", " - 103", " 100 103"),
        ("links 100 - - 102,103", "102,103", "103"),
        ("status A ABC Limit 103 25000 16138266/25/0 4014020c49ba5e35 4044", " 2 11", " 2 2"),
        ("event open 1", "open 1", "open 0"),
    ];
    for (line, from, to) in edits {
        let row = LINK_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edit = |(i, l): (usize, &str)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() };
        let edited: Vec<String> = LINK_VECTORS.lines().enumerate().map(edit).collect();
        assert_ne!(edited[row], LINK_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

/// Each edit of a committed line about linked orders must be detected.
#[test]
fn edited_linked_vectors_are_detected() {
    let row = |start: &str, has: &str| {
        LINKED_VECTORS
            .lines()
            .position(|l| l.starts_with(start) && l.contains(has))
            .unwrap_or_else(|| panic!("{start} .. {has}"))
    };
    let edits: [(usize, &str, &str); 7] = [
        // The peer of a filled order goes with code 11.
        (row("status A ABC", " 5 11 | "), " 5 11 | ", " 5 2 | "),
        // The peer link that a resting order keeps.
        (row("link 102 - 103 -", ""), " 103 ", " - "),
        // A stored parent's child list names the consumed order still.
        (row("link 100 - - 101,102", ""), "101,102", "102"),
        // A child of a closing order inside its record.
        (row("status A ABC", " {ABC "), " {ABC ", " {DEF "),
        (row("status A ABC", "; ABC "), "; ABC ", "; DEF "),
        // The activated order that its cancelled parent took along.
        (row("reply activate error 19", ""), "19", "8"),
        // The open-order cap does not hold back an activated order.
        (row("user A 100000000 0 0 9000", ""), "9000", "8999"),
    ];
    for (row, from, to) in edits {
        let edited: Vec<String> = LINKED_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], LINKED_VECTORS.lines().nth(row).unwrap(), "{from}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert_eq!(failed.len(), 1, "{from}: {failed:?}");
    }
}

#[test]
fn price_updates_activate_orders_as_the_target_does() {
    let (operations, failed) = run_vectors(PRICE_VECTORS, "", true);
    assert_eq!(operations, 207 + 3 * 45 + 6);
    assert!(failed.is_empty(), "{} of {operations} operations differ\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_price_vectors_are_detected() {
    let edits: [(&str, &str, &str); 7] = [
        // Inputs: a price given to the update, and the time of the last oracle price.
        ("> prices 26 50000 51100 -", "51100", "51000"),
        ("> prices 26 - 50000 -", "26", "25"),
        // Outputs: a price, both averages, the result of an activation and its mark price.
        ("px 1 48250 ", "48250", "48251"),
        ("premium 0 3fb503792d5564c7", "64c7", "64c8"),
        ("average 0 4014000000000000", "4014", "4015"),
        ("activated A 112 error 23", "23", "5"),
        ("event side 2 1 49000", "49000", "50000"),
    ];
    for (line, from, to) in edits {
        let row = PRICE_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edit = |(i, l): (usize, &str)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() };
        let edited: Vec<String> = PRICE_VECTORS.lines().enumerate().map(edit).collect();
        assert_ne!(edited[row], PRICE_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert!(!failed.is_empty(), "{line}");
    }
}

#[test]
fn set_global_changes_prices_and_orders_as_the_target_does() {
    let (operations, failed) = run_vectors(GLOBAL_VECTORS, "", true);
    assert_eq!(operations, 185);
    assert!(failed.is_empty(), "{} of {operations} operations differ\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn price_changes_activate_linked_orders_as_the_target_does() {
    let (operations, failed) = run_vectors(LINKED_PRICE_VECTORS, "", true);
    assert!(failed.is_empty(), "{} of {operations} operations differ\n{}", failed.len(), failed.join("\n"));
    // The rows of the target, and the 122 lines about the market before them.
    assert_eq!(operations, 162 + 3 * 40 + 2);
}

#[test]
fn edited_linked_price_vectors_are_detected() {
    let edits: [(&str, &str, &str); 6] = [
        // Inputs: a link between peers, and the children of a parent.
        ("> peers A 102 103", "peers A 102 103", "peers C 102 103"),
        ("> children A 100 101,102", "101,102", "101"),
        // Outputs: the peer that goes with a filled order, the peer that is
        // gone when its turn comes, a link, and a child in the record of its parent.
        ("status A ABC Take Profit Market 102 ", " 5 11 | ", " 5 2 | "),
        ("activated A 103 missing 3", "3 missing", "2 missing"),
        ("link 102 - 103 -", " 103 ", " - "),
        ("status A ABC Take Profit Limit 100 ", "{ABC ", "{DEF "),
    ];
    for (line, from, to) in edits {
        let row = LINKED_PRICE_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edit = |(i, l): (usize, &str)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() };
        let edited: Vec<String> = LINKED_PRICE_VECTORS.lines().enumerate().map(edit).collect();
        assert_ne!(edited[row], LINKED_PRICE_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert!(!failed.is_empty(), "{line}");
    }
}

#[test]
fn edited_global_vectors_are_detected() {
    let edits: [(&str, &str, &str); 9] = [
        // Inputs: the sender, the text of a price, an external price, a name and a second.
        ("> global 27 A 4.8/4.8 - 0 21", " A ", " B "),
        ("> global 28 A 05.0/+5.0", "05.0", "05.1"),
        ("> global 27 A 5/5 AAA=1;ABC=4.8;ZZZ=9", "4.8", "4.81"),
        ("> global 26 A 5/5 B*101=5", "101", "100"),
        ("> refresh 41", "41", "42"),
        // Outputs: the two single prices, the history, a warning and the kept update.
        ("scalars 4607182418800017408 4626322717216342016", "016", "017"),
        ("history 100", "100", "101"),
        ("warning Missing price", "Mark", "Spot"),
        ("update 2 0:", "0:", "1:"),
    ];
    for (line, from, to) in edits {
        let row = GLOBAL_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edit = |(i, l): (usize, &str)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() };
        let edited: Vec<String> = GLOBAL_VECTORS.lines().enumerate().map(edit).collect();
        assert_ne!(edited[row], GLOBAL_VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = run_vectors(&(edited.join("\n") + "\n"), "", true);
        assert!(!failed.is_empty(), "{line}");
    }
}

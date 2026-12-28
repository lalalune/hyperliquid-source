//! Trades of perpetual orders: fills, positions, fees and user volume.
//!
//! The order path of `exchange` does the matching, the margin tests and the
//! writes of `0x44859a0` and `0x4479590`. This module stores what they read and
//! change, and adds the two writers that #115 calls after the match loop
//! (`0x2419810`): the volume of both users (`0x44896f0`) and the entry value of
//! both positions (`0x4487910`).
//!
//! A ledger without [`Trading`] refuses a block with an order that trades.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::ops::{Deref, DerefMut};

use action_wire::Address;
use chrono::{Datelike, NaiveDate};
use dex_registry::registry::Pdi;
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::{referral_code, set_referrer};
use exchange::action_dispatch::schedule_cancel::Volume;
use exchange::action_dispatch::sub_accounts;
use exchange::action_dispatch::vault::{self, FeeRoutes};
use exchange::action_dispatch::withdraw::FeeShares;
use exchange::clock::ExchangeTime;
use exchange::halt_market::HaltedMarket;
use exchange::orchestrator::{Exchange, PerpDexClearinghouse};
use exchange::perp_fill_margin::PerpFill;
use exchange::perp_order_ids::PerpInsertion;
use exchange::perp_pretrade::PerpPretrade;
use exchange::perp_remainder::{PerpDisposition, PerpExecutionContext};
use exchange::placement::{Placement, PlacementRequest};
use exchange::placement_accounts::PlacementState;
use exchange::trading::OrderError;
use node115_assets::PerpAsset;
use node115_assets::qtys::NoopOverflowSink;
use node115_base::bucket_guard::BucketGuard;
use node115_fees::credit::compute_fill_fee_triple;
use node115_staking::EpochSnapshot;
use node115_staking::jailing::JailingTime;
use node115_position_transition::{Fill, Origin, Row, select_side};

mod referrals;
pub use referrals::ReferralTerms;
pub(crate) use referrals::ReferralLinks;

use crate::fee_tiers::{self, FeeTiers};
use crate::funding::Funding;
use crate::global_prices::Opening;
use crate::ledgers::{put, take};
use crate::sub_accounts::SubAccounts;

/// What #115 reads from its state for a trade. Nothing here changes them.
#[derive(Clone, Debug, PartialEq)]
pub struct TradeTerms {
    /// Fractions that the taker and the maker pay, if [`FeeTiers`] selects no others.
    pub fee_rates: [f64; 2],
    /// Price of the collateral token in USD, at +0x4e0 of the main DEX.
    pub quote_price: f64,
    /// The accounts that share the fees, and the one that gets the rest.
    pub fee_shares: Vec<(Address, f64)>,
    pub fee_remainder: Address,
    /// At +0x509 of the main DEX.
    pub max_withdraw_leverage: u8,
}

/// The part of a position that a market and a leverage do not give.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// In lots, negative for a short.
    pub size: i64,
    /// Balance of an isolated position.
    pub isolated_balance: i64,
    pub funding: [i64; 3],
    /// At +0x30 of the position, in units of 10^-6 USD.
    pub entry_value: u64,
}

/// Trading state of the main DEX.
#[derive(Clone, Debug, PartialEq)]
pub struct Trading {
    pub terms: TradeTerms,
    /// Clears the recent open interest at the start of each bucket.
    pub recent_oi_guard: BucketGuard,
    /// Distributes funding at the start of each bucket.
    pub funding_guard: BucketGuard,
    /// Stored in a section of its own. Without it, a block that would pay
    /// funding for a position is refused.
    pub funding: Option<Funding>,
    /// Stored in a section of its own. Without it, all users have the same rates,
    /// as with a schedule of #115 that has no rows.
    pub fee_tiers: Option<FeeTiers>,
    positions: BTreeMap<(Address, u64), Held>,
    /// Recent change of the open interest by market.
    recent_oi: BTreeMap<u64, i64>,
    volumes: BTreeMap<Address, (u64, u64)>,
    aggregate: i64,
    fee_value: i64,
    zero_fee_volume: u64,
}

/// What the first block of a bucket does with funding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Due {
    pub payments: bool,
    pub sample: bool,
}

type HeldRow = ((Address, u64), ((i64, i64), ((i64, (i64, i64)), u64)));

pub(crate) fn advance(guard: &mut BucketGuard, time_ms: u64) -> bool {
    match time_ms.checked_div(guard.bucket_millis) {
        Some(bucket) if bucket > guard.last_bucket => {
            guard.last_bucket = bucket;
            true
        }
        _ => false,
    }
}

impl Trading {
    pub fn new(terms: TradeTerms, recent_oi_guard: BucketGuard, funding_guard: BucketGuard) -> Self {
        Self {
            terms,
            recent_oi_guard,
            funding_guard,
            funding: None,
            fee_tiers: None,
            positions: BTreeMap::new(),
            recent_oi: BTreeMap::new(),
            volumes: BTreeMap::new(),
            aggregate: 0,
            fee_value: 0,
            zero_fee_volume: 0,
        }
    }

    pub fn position(&self, user: &Address, asset: u32) -> Option<Held> {
        self.positions.get(&(*user, asset.into())).copied().filter(|held| held.size != 0)
    }

    /// What `user` holds in each market, also if the size is 0.
    pub(crate) fn positions_of(&self, user: &Address) -> impl Iterator<Item = (u64, Held)> {
        self.positions.range((*user, 0)..=(*user, u64::MAX)).map(|(key, held)| (key.1, *held))
    }

    #[cfg(test)]
    pub(crate) fn recent_oi(&self, asset: u64) -> i64 {
        self.recent_oi.get(&asset).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn hold(&mut self, user: Address, asset: u32, held: Held) {
        self.positions.insert((user, asset.into()), held);
    }

    /// Volume of `user` in units of 0.01 USD.
    pub fn volume(&self, user: &Address) -> u64 {
        self.volumes.get(user).map_or(0, |volume| volume.0)
    }

    /// Main clearinghouse +0x4a8. The signed total is converted before
    /// division at 0x2a50aa3 and 0x2a50bd7, including beyond 2^53.
    pub(crate) fn total_net_deposit(&self) -> f64 {
        self.aggregate as f64 / 1e6
    }

    /// The tracker at +0x178 of the fee state.
    pub fn fee_value(&self) -> i64 {
        self.fee_value
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(trading: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, trading.is_some());
        let Some(t) = trading else {
            return out;
        };
        let terms = &t.terms;
        put(&mut out, (terms.fee_rates.map(f64::to_bits), terms.quote_price.to_bits()));
        let shares = terms.fee_shares.iter().map(|(user, rate)| (*user, rate.to_bits()));
        put(&mut out, shares.collect::<Vec<_>>());
        put(&mut out, (terms.fee_remainder, terms.max_withdraw_leverage));
        for guard in [t.recent_oi_guard, t.funding_guard] {
            put(&mut out, (guard.bucket_millis, guard.last_bucket));
        }
        let held = t.positions.iter().map(|(key, p)| {
            let [a, b, c] = p.funding;
            (*key, ((p.size, p.isolated_balance), ((a, (b, c)), p.entry_value)))
        });
        put(&mut out, held.collect::<Vec<HeldRow>>());
        put(&mut out, t.recent_oi.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(&mut out, t.volumes.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(&mut out, (t.aggregate, (t.fee_value, t.zero_fee_volume)));
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let (rates, price): ([u64; 2], u64) = take(input)?;
        let shares = take::<Vec<(Address, u64)>>(input)?;
        let (fee_remainder, max_withdraw_leverage) = take(input)?;
        let terms = TradeTerms {
            fee_rates: rates.map(f64::from_bits),
            quote_price: f64::from_bits(price),
            fee_shares: shares.into_iter().map(|(user, rate)| (user, f64::from_bits(rate))).collect(),
            fee_remainder,
            max_withdraw_leverage,
        };
        let mut guard = || {
            take(input).map(|(bucket_millis, last_bucket)| BucketGuard { bucket_millis, last_bucket })
        };
        let mut out = Self::new(terms, guard()?, guard()?);
        for (key, ((size, isolated_balance), ((a, (b, c)), entry_value))) in take::<Vec<HeldRow>>(input)? {
            let held = Held { size, isolated_balance, funding: [a, b, c], entry_value };
            if held == Held::default() {
                return Err("an empty position".into());
            }
            out.positions.insert(key, held);
        }
        out.recent_oi = take::<Vec<_>>(input)?.into_iter().collect();
        out.volumes = take::<Vec<_>>(input)?.into_iter().collect();
        (out.aggregate, (out.fee_value, out.zero_fee_volume)) = take(input)?;
        Ok(Some(out))
    }

    /// The guards that `0x2bdf8f0` checks in this state. The result says what is
    /// left to do with the books and balances.
    pub(crate) fn begin_block(&mut self, time_ms: u64) -> Result<Due, String> {
        if advance(&mut self.recent_oi_guard, time_ms) {
            self.recent_oi.clear();
        }
        let payments = advance(&mut self.funding_guard, time_ms);
        let Some(funding) = &mut self.funding else {
            if payments && self.positions.values().any(|p| p.size != 0) {
                return Err("funding of open positions needs its terms".into());
            }
            return Ok(Due::default());
        };
        Ok(Due { payments, sample: advance(&mut funding.sample_guard, time_ms) })
    }

    /// The fees of the schedule at +0x68 of the fee state.
    pub(crate) fn base_rates(&self) -> [f64; 4] {
        let [taker, maker] = self.terms.fee_rates;
        let [spot_taker, spot_maker] = self.fee_tiers.as_ref().map_or([0.0; 2], |tiers| tiers.spot_rates);
        [taker, maker, spot_taker, spot_maker]
    }

    /// Select the fees of `users` for the day of `time_ms`.
    pub(crate) fn select_fees(
        &mut self,
        users: &BTreeSet<Address>,
        sub_accounts: &SubAccounts,
        level: impl Fn(&Address) -> f64,
        time_ms: u64,
        links: &mut ReferralLinks,
        spots: &crate::spot_trades::SpotTrades,
    ) -> Result<u64, String> {
        let base = self.base_rates();
        match &mut self.fee_tiers {
            Some(tiers) => {
                let endings = tiers.select(base, users, sub_accounts, level, fee_tiers::day(time_ms), spots)?;
                Ok(FeeTiers::settle(endings, links))
            }
            None => Ok(0),
        }
    }

    /// Put this state where the order path reads it. The accounts must already
    /// have their positions of size 0.
    pub(crate) fn load(&self, ex: &mut Exchange, house: &mut PerpDexClearinghouse) -> Result<Live, String> {
        let mut live = Live { trades: true, ..Live::default() };
        for (&(user, asset), held) in &self.positions {
            let account = house.funding.accounts.get_mut(&user);
            let position = account.and_then(|account| account.positions.get_mut(&asset));
            let position = position.ok_or("a position without a leverage")?;
            position.size = held.size;
            position.isolated_balance = held.isolated_balance;
            position.funding_accumulators = held.funding;
            let size = held.size.checked_abs().ok_or("a position out of range")?;
            let total = house.funding.absolute_sizes.entry(asset).or_default();
            *total = total.saturating_add(size);
            live.entries.insert((user, asset), held.entry_value);
        }
        if let Some(funding) = &self.funding {
            house.funding_samples = funding.samples.clone();
        }
        house.margin.max_cross_leverage = self.terms.max_withdraw_leverage;
        house.order_caps.reset_interval_ms = NonZeroU64::new(self.recent_oi_guard.bucket_millis);
        house.order_caps.recent_oi = self.recent_oi.iter().map(|(&asset, &n)| (PerpAsset(asset), n)).collect();
        house.fill_fee_counters.zero_fee_volume = self.zero_fee_volume;
        let volume = |(&user, &(scaled, raw)): (&Address, &(u64, u64))| (user, Volume { scaled, raw });
        ex.open_orders.volumes.perpetual = vec![self.volumes.iter().map(volume).collect()];

        live.accounts.sub_accounts.default_rates = self.base_rates();
        live.accounts.sub_accounts.settings = self.fee_tiers.as_ref().map_or_else(BTreeMap::new, FeeTiers::settings);
        if let Some(tiers) = &self.fee_tiers {
            tiers.prepare(&mut live.accounts.fees);
            live.accounts.fees.referral_discount = tiers.referral_discount;
            live.accounts.fees.discounts = tiers.stake.iter().map(|row| [row.bps_of_max_supply_staked, row.discount]).collect();
        }
        let vaults = &mut live.accounts.vaults;
        vaults.price = Some(self.terms.quote_price);
        vaults.fee_routes = Some(FeeRoutes {
            rates: self.terms.fee_shares.clone(),
            remainder: self.terms.fee_remainder,
        });
        (vaults.aggregate, vaults.fee_value) = (self.aggregate, self.fee_value);
        Ok(live)
    }

    /// The reverse of `load`.
    pub(crate) fn store(&mut self, venue: &mut Venue) -> Result<(), String> {
        let Venue { ex, live, .. } = venue;
        if let Some(tiers) = &mut self.fee_tiers {
            for credit in live.credits.drain(..) {
                tiers.add_volume(credit.user, credit.day, credit.side, credit.taker_side, credit.amount);
            }
            tiers.set_settings(std::mem::take(&mut live.accounts.sub_accounts.settings));
        }
        self.volumes = match ex.open_orders.volumes.perpetual.first() {
            Some(volumes) => volumes.iter().map(|(user, v)| (*user, (v.scaled, v.raw))).collect(),
            None => BTreeMap::new(),
        };
        let house = main_dex(ex)?;
        if let Some(funding) = &mut self.funding {
            funding.samples = std::mem::take(&mut house.funding_samples);
        }
        self.recent_oi = house.order_caps.recent_oi.iter().map(|(asset, &n)| (asset.0, n)).collect();
        self.zero_fee_volume = house.fill_fee_counters.zero_fee_volume;
        (self.aggregate, self.fee_value) = (live.accounts.vaults.aggregate, live.accounts.vaults.fee_value);
        self.positions.clear();
        for (&user, account) in &house.funding.accounts {
            for (&asset, p) in &account.positions {
                let held = Held {
                    size: p.size,
                    isolated_balance: p.isolated_balance,
                    funding: p.funding_accumulators,
                    entry_value: live.entries.get(&(user, asset)).copied().unwrap_or(0),
                };
                if held != Held::default() {
                    self.positions.insert((user, asset), held);
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn main_dex(ex: &mut Exchange) -> Result<&mut PerpDexClearinghouse, String> {
    let dex = ex.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?;
    Ok(&mut dex.clearinghouse)
}

/// What trades change outside of [`Exchange`] during a block.
#[derive(Debug, Default)]
pub(crate) struct Live {
    /// Does the ledger have [`Trading`]?
    trades: bool,
    pub(crate) accounts: AccountState,
    pub(crate) mode: u8,
    /// Entry values of positions by account and market.
    entries: BTreeMap<(Address, u64), u64>,
    /// The volume of each side of each fill, in order.
    credits: Vec<Credit>,
    /// Accounts with a position that closed or changed its sign.
    pub closed: BTreeSet<Address>,
}

#[derive(Debug)]
struct Credit {
    user: Address,
    /// Days since 1970.
    day: i32,
    side: u8,
    taker_side: u8,
    amount: u64,
}

impl PlacementState for Live {
    fn accounts(&mut self) -> &mut AccountState {
        &mut self.accounts
    }
}

/// An exchange with the state that its trades need.
pub(crate) struct Venue {
    pub ex: Exchange,
    pub live: Live,
    /// Of the main DEX, for `setGlobal`.
    pub prices: exchange::set_global::GlobalPrices,
    pub opening: Opening,
    /// The time of a cancel by an address of HLP in this block.
    pub hlp_cancel: Option<[u32; 3]>,
}

impl Deref for Venue {
    type Target = Exchange;
    fn deref(&self) -> &Exchange {
        &self.ex
    }
}

impl DerefMut for Venue {
    fn deref_mut(&mut self) -> &mut Exchange {
        &mut self.ex
    }
}

impl Venue {
    /// `0x2bee760` for a market of the main DEX: its orders are cancelled, and
    /// its positions trade with the zero address at the mark price.
    pub fn halt_market(&mut self, asset: u32, now: ExchangeTime) -> Result<(), String> {
        let Self { ex, live, .. } = self;
        let mut halted = Ok(HaltedMarket::default());
        let close = |ex: &mut Exchange, asset| ex.close_halted_market(asset, now, &mut NoopOverflowSink, |_| {});
        ex.halt_market(PerpAsset(asset.into()), now, close, |_, _, records| halted = records)
            .map_err(|error| format!("halt: {error:?}"))?;
        for (fill, applied) in &halted.map_err(|error| format!("halt: {error:?}"))?.fills {
            ex.credit_perp_fill(&mut live.accounts, fill, applied, &mut NoopOverflowSink)
                .map_err(|error| format!("perpetual fee credit: {error:?}"))?;
            for side in 0..2 {
                live.record(ex, fill, side)?;
            }
        }
        Ok(())
    }

    /// Share a fee that was debited (`0x4482950`).
    pub fn pay_fee(&mut self, fee: u64, epoch: Option<&EpochSnapshot>) -> Result<(), String> {
        self.share_fee(FeeShares::split(fee, epoch).ok_or("a fee out of range")?)
    }

    /// The validators of the active epoch get their shares first, and the rest
    /// goes to the fee routes (`0x4479590`).
    pub fn share_fee(&mut self, shares: FeeShares) -> Result<(), String> {
        let funding = &mut main_dex(&mut self.ex)?.funding;
        for (signer, share) in shares.validators {
            let balance = &mut funding.accounts.entry(signer).or_default().cross_balance;
            *balance = balance.saturating_add_unsigned(share);
        }
        if shares.rest != 0 {
            self.route_fee(shares.rest)?;
        }
        Ok(())
    }

    /// Call 0x4479590 for the second fee lane, including zero when the
    /// caller requires the recipient rows.
    pub(crate) fn route_fee(&mut self, amount: i64) -> Result<(), String> {
        if !self.live.trades {
            return Err("a fee without the fee routes of trades".into());
        }
        let accounts = &mut self.live.accounts;
        let paid = self.ex.perp_fee_distribution(PerpAsset(0), accounts, [0, amount]);
        let paid = paid.map_err(|e| format!("{e:?}"))?;
        paid.credit(&mut main_dex(&mut self.ex)?.funding);
        accounts.vaults.fee_value = paid.fee_value;
        Ok(())
    }
}

impl Live {
    pub fn trades(&self) -> bool {
        self.trades
    }

    /// The fees of the schedule, and those of users.
    pub fn fees(&mut self) -> &mut sub_accounts::SubAccounts {
        &mut self.accounts.sub_accounts
    }

    pub fn mode(&self) -> u8 {
        self.mode
    }

    /// Spot balances are here only while spot orders run.
    pub fn spot(&mut self) -> &mut clearinghouse::spot_clearinghouse::SpotClearinghouse {
        &mut self.accounts.rewards.spot
    }

    pub fn account_state(&mut self) -> &mut AccountState {
        &mut self.accounts
    }

    /// Both fee credits and registrations change this state during a block.
    pub fn referrals(&mut self) -> &mut referral_code::State {
        &mut self.accounts.referrals
    }

    pub fn assign_referrer(&mut self, user: Address, code: &str, now: set_referrer::Moment) -> set_referrer::Status {
        self.accounts.assign_referrer(user, code, now)
    }

    /// The price, the fees and the sum of the changes of balances, but no vault.
    pub fn vaults(&mut self) -> &mut vault::State {
        &mut self.accounts.vaults
    }

    /// Match an order, then rest what is left of it if it may. The outer error
    /// refuses the block.
    pub fn execute(
        &mut self,
        ex: &mut Exchange,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
    ) -> Result<Result<Placement<PerpAsset>, OrderError>, String> {
        let asset = request.order.asset;
        let book = ex.perp_books.get(&asset);
        let orders = book.map_or(Vec::new(), |book| book.open_orders());
        if book.is_some_and(|book| orders.iter().any(|order| crate::perp_ledger::links_leave_the_book(book, order))) {
            return Err("trading in a book with these linked orders is not implemented".into());
        }
        let context = PerpExecutionContext {
            accounts: &mut self.accounts,
            mode: self.mode,
            // A resting order has its own.
            maker_builders: &BTreeMap::new(),
        };
        let result = ex.execute_perp_limit(request, inputs, context, &mut NoopOverflowSink, |_| {});
        let execution = match result {
            Ok(PerpInsertion::Ready(execution)) => execution,
            Ok(PerpInsertion::Rejected { error, .. }) | Err(error) => return Ok(Err(error)),
        };
        if request.order.lots == 0 && matches!(execution.disposition, PerpDisposition::Resting(_)) {
            // Books here do not store that the size follows the position.
            return Err("a resting order without a size is not implemented".into());
        }
        for (fill, settled) in &execution.sweep.fills {
            // 0x44896f0 updates both volumes and distributes the scaled
            // referral payment before the next order can quote a fee.
            ex.credit_perp_fill(&mut self.accounts, fill, &settled.applied, &mut NoopOverflowSink)
                .map_err(|error| format!("perpetual fee credit: {error:?}"))?;
            for side in 0..2 {
                self.record(ex, fill, side)?;
            }
        }
        self.closed.extend(&execution.sweep.progress.users.closed_or_flipped);
        Ok(execution.placement(ex))
    }

    /// The calls of `0x2419810` for one side of a fill.
    fn record(&mut self, ex: &mut Exchange, fill: &PerpFill, side: usize) -> Result<(), String> {
        let user = fill.sides[side].user;
        let price = self.accounts.vaults.price.ok_or("no price of the collateral")?;
        // The main DEX has no third part.
        let (scaled, _, _) = compute_fill_fee_triple(fill.notional, price, false, false, None);
        let [date, ..] = fill.time.words();
        let date = NaiveDate::from_yo_opt(date as i32 >> 13, date >> 4 & 0x1ff).ok_or("no date of a fill")?;
        let day = date.num_days_from_ce() - JailingTime::EPOCH.major;
        let taker_side = fill.taker_side.as_u8();
        self.credits.push(Credit { user, day, side: side as u8, taker_side, amount: scaled });

        let account = main_dex(ex)?.funding.accounts.get(&user);
        let position = account.and_then(|account| account.positions.get(&fill.asset.0));
        let size = position.ok_or("a fill without a position")?.size;
        let mut row = Row { size, value: self.entries.get(&(user, fill.asset.0)).copied().unwrap_or(0) };
        let terms =
            Fill { unit_value: fill.price, quantity: fill.lots, added_value: fill.notional };
        select_side(&fill_context(fill), side as u32)
            .ok_or("a side without a position")?
            // The notification goes to the address sets that the order path
            // has already updated.
            .update(&mut row, Origin::Existing, terms, 0, NonZeroU64::MIN)
            .map_err(|stop| format!("entry value: {stop:?}"))?;
        self.entries.insert((user, fill.asset.0), row.value);
        Ok(())
    }
}

/// The two side records of the fill that `0x4487910` reads.
fn fill_context(fill: &PerpFill) -> [u8; 0x240] {
    let mut out = [0; 0x240];
    for (side, record) in fill.sides.iter().zip(out.chunks_exact_mut(0x120)) {
        record[..4].copy_from_slice(&1u32.to_le_bytes());
        record[8..0x10].copy_from_slice(&side.before.to_le_bytes());
        record[0xf8..0x10c].copy_from_slice(&side.user);
    }
    out
}

#[cfg(test)]
impl Trading {
    pub(crate) fn aggregate_for_test(&self) -> i64 {
        self.aggregate
    }

    pub(crate) fn sample() -> Self {
        let guard = |bucket_millis, last_bucket| BucketGuard { bucket_millis, last_bucket };
        Self {
            terms: TradeTerms {
                fee_rates: [0.25, -0.5],
                quote_price: 1.5,
                fee_shares: vec![([105; 20], 0.75), ([104; 20], 0.125)],
                fee_remainder: [106; 20],
                max_withdraw_leverage: 107,
            },
            recent_oi_guard: guard(108, 109),
            funding_guard: guard(110, 111),
            funding: Some(Funding::sample_state()),
            fee_tiers: Some(FeeTiers::sample()),
            positions: [
                (([93; 20], 0), Held { size: -112, isolated_balance: 113, funding: [114, -115, 116], entry_value: 117 }),
                // Closed, with the funding of all time.
                (([94; 20], 0), Held { funding: [118, 0, 0], ..Held::default() }),
            ]
            .into(),
            recent_oi: [(0, -119)].into(),
            volumes: [([93; 20], (120, 121))].into(),
            aggregate: -122,
            fee_value: 123,
            zero_fee_volume: 124,
        }
    }
}

#[cfg(test)]
mod perp_dex_status_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perp_ledger::{self, PerpLedger, PerpMarket};
    use crate::{isolated_margin, leverage, usd};
    use action_wire::user::orders::{Grouping, Order, OrderType, Quantity, TimeInForce};
    use clearinghouse::margin_user_state::MarginTier;
    use clearinghouse::spot_clearinghouse::SpotClearinghouse;
    use exchange::perp_trade_limits::TradeTier;
    use node115_assets::{Px, Side, Sz};
    use node115_orderbook::Books;
    use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
    use node115_orderbook::relations::link_peers;
    use node115_orderbook::tif_name_codec::Tif;

    #[test]
    fn a_stored_position_is_not_empty() {
        let mut trading = Trading::sample();
        let decode = |t: &Trading| Trading::decode(&mut &Trading::encode(Some(t))[..]);
        // Its terms of funding and its daily volumes have sections of their own.
        (trading.funding, trading.fee_tiers) = (None, None);
        assert_eq!(decode(&trading), Ok(Some(trading.clone())));
        trading.positions.insert(([1; 20], 0), Held::default());
        assert!(decode(&trading).is_err());
        assert_eq!(Trading::encode(None), [0]);
    }

    #[test]
    fn a_new_bucket_clears_the_recent_interest_and_stops_at_open_positions() {
        let mut t = Trading { funding: None, ..Trading::sample() };
        t.recent_oi_guard = BucketGuard { bucket_millis: 10, last_bucket: 5 };
        t.funding_guard = BucketGuard { bucket_millis: 100, last_bucket: 0 };
        // The same bucket, and an earlier one.
        for time in [59, 49] {
            t.begin_block(time).unwrap();
            assert_eq!((t.recent_oi.len(), t.recent_oi_guard.last_bucket), (1, 5));
        }
        t.begin_block(60).unwrap();
        assert_eq!((t.recent_oi.len(), t.recent_oi_guard.last_bucket), (0, 6));
        assert!(t.begin_block(100).is_err());
        let mut t = Trading { funding_guard: BucketGuard { bucket_millis: 100, last_bucket: 0 }, ..t };
        t.positions.retain(|_, p| p.size == 0);
        t.begin_block(100).unwrap();
        assert_eq!(t.funding_guard.last_bucket, 1);
        // A guard without a period does nothing.
        t.funding_guard = BucketGuard::new(0);
        t.begin_block(u64::MAX).unwrap();
        assert_eq!(t.funding_guard.last_bucket, 0);
    }

    const NOW: u64 = 1_735_689_600_000;
    const A: Address = [1; 20];
    const B: Address = [2; 20];
    const C: Address = [3; 20];
    const SHARE: Address = [4; 20];
    const REST: Address = [5; 20];

    struct State {
        perps: PerpLedger,
        books: Books<u32>,
    }

    impl State {
        /// One market at 1 USD with 10x leverage, and 10 USD for each account.
        fn new() -> Self {
            let mut perps = PerpLedger::default();
            perps.markets.push(PerpMarket {
                name: "ABC".into(),
                sz_decimals: 2,
                margin_table: 50,
                oracle_px: 10_000,
                mark_px: 10_000,
            });
            let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
            perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
            perps.price_band = 0.5;
            perps.next_order_id = 100;
            perps.balances = [A, B, C].map(|user| (user, 10_000_000)).into();
            let terms = TradeTerms {
                fee_rates: [0.0005, 0.0001],
                quote_price: 1.0,
                fee_shares: vec![(SHARE, 0.25)],
                fee_remainder: REST,
                max_withdraw_leverage: 5,
            };
            perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(3_600_000)));
            Self { perps, books: Books::new() }
        }

        fn run<R>(&mut self, operation: impl FnOnce(&mut Venue) -> Result<R, String>) -> Result<R, String> {
            // Every step also goes through the stored form.
            let mut bytes = self.perps.encode();
            bytes.extend(self.perps.encode_leverages());
            bytes.extend(Trading::encode(self.perps.trading.as_ref()));
            let input = &mut &bytes[..];
            let mut read = PerpLedger::decode(input).unwrap();
            read.decode_leverages(input).unwrap();
            read.trading = Trading::decode(input).unwrap();
            assert_eq!((&read, input.len()), (&self.perps, 0));
            self.perps = read;
            self.perps.with_exchange(&mut self.books, |venue, _, _| operation(venue))
        }

        fn place(&mut self, user: Address, order: Order) -> Result<Result<u64, OrderError>, String> {
            let batch = perp_ledger::batch(&[order], Grouping::Na, None).unwrap();
            let ledger = self.perps.clone();
            self.run(|venue| perp_ledger::place(venue, &ledger, user, NOW, &batch, &perp_ledger::BuilderTerms::of(user))).map(|rows| rows.unwrap().remove(0))
        }

        fn ok(&mut self, user: Address, order: Order) -> u64 {
            self.place(user, order).unwrap().unwrap()
        }

        fn held(&self, user: Address) -> (i64, u64) {
            let held = self.perps.trading.as_ref().unwrap().position(&user, 0);
            held.map_or((0, 0), |held| (held.size, held.entry_value))
        }

        fn volume(&self, user: Address) -> u64 {
            self.perps.trading.as_ref().unwrap().volume(&user)
        }

        /// The size of each resting order by its ID.
        fn resting(&self) -> Vec<(u64, u64)> {
            let book = self.books.get(&0);
            book.map_or(Vec::new(), |book| book.open_orders().iter().map(|o| (o.oid, o.sz.0)).collect())
        }
    }

    /// 1,000 lots at 10,000 are 10 USD.
    fn order(is_buy: bool, price: u64, lots: u64) -> Order {
        Order {
            asset: 0,
            is_buy,
            price: Quantity::from_atoms(price * 10_000).unwrap(),
            size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        }
    }

    fn ioc(order: Order) -> Order {
        Order { order_type: OrderType::Limit(TimeInForce::Ioc), ..order }
    }

    #[test]
    fn a_fill_moves_cash_positions_fees_and_volume() {
        let mut s = State::new();
        assert_eq!(s.ok(A, order(false, 10_000, 1_000)), 100);
        assert_eq!(s.perps.reserved_margin(&A), 1_000_000);
        // At the price of the maker, not at 10,100.
        assert_eq!(s.ok(B, order(true, 10_100, 1_000)), 101);
        assert_eq!((s.held(A), s.held(B)), ((-1_000, 10_000_000), (1_000, 10_000_000)));
        // 0.0001 and 0.0005 of 10 USD, of which a quarter is shared.
        let balances = [(A, 19_999_000), (B, -5_000), (C, 10_000_000), (SHARE, 1_500), (REST, 4_500)];
        assert_eq!(s.perps.balances, balances.into());
        assert_eq!(s.perps.trading.as_ref().unwrap().fee_value(), 6_000);
        assert_eq!([A, B, C].map(|user| s.volume(user)), [1_000, 1_000, 0]);
        assert_eq!((s.resting(), s.perps.reserved_margin(&A)), (vec![], 0));
    }

    #[test]
    fn what_is_left_of_an_order_rests_or_not() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(C, order(false, 10_100, 1_000));
        let oid = s.ok(B, order(true, 10_000, 1_500));
        assert_eq!((s.held(B).0, s.held(C).0), (1_000, 0));
        assert!(s.resting().contains(&(oid, 500)));
        // 1,000 at 10,100 for C, with nothing at 10,200.
        s.ok(A, ioc(order(true, 10_200, 1_700)));
        assert_eq!((s.held(A), s.held(C)), ((0, 0), (-1_000, 10_100_000)));
        assert_eq!(s.resting(), [(oid, 500)]);
        assert_eq!([A, B, C].map(|user| s.volume(user)), [2_010, 1_000, 1_010]);
    }

    #[test]
    fn a_reduction_scales_the_entry_value_and_a_flip_replaces_it() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 3_000));
        s.ok(B, order(true, 10_000, 3_000));
        s.ok(C, order(true, 10_200, 4_000));
        let before = s.perps.balances[&B];
        s.ok(B, Order { reduce_only: true, ..ioc(order(false, 10_100, 1_200)) });
        // 1,200 lots at 10,200, less 0.0005 of them.
        assert_eq!(s.perps.balances[&B], before + 12_240_000 - 6_120);
        assert_eq!((s.held(B), s.held(C)), ((1_800, 18_000_000), (1_200, 12_240_000)));
        // This closes 1,800 and opens a short of 1,000.
        s.ok(B, ioc(order(false, 10_100, 2_800)));
        assert_eq!((s.held(B), s.held(C)), ((-1_000, 10_200_000), (4_000, 40_800_000)));
        let total: i64 = [A, B, C].iter().map(|user| s.held(*user).0).sum();
        assert_eq!(total, 0);
    }

    #[test]
    fn trades_keep_the_cash_of_all_accounts() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_200));
        s.ok(C, order(false, 10_300, 1_300));
        s.ok(B, order(true, 10_300, 2_200));
        s.ok(A, order(true, 10_250, 2_000));
        s.ok(B, order(false, 10_200, 2_200));
        assert_eq!([A, B, C].map(|user| s.held(user).0), [800, 200, -1_000]);
        assert_eq!(s.perps.balances.values().sum::<i64>(), 30_000_000);
        assert_eq!([A, B, C].map(|user| s.held(user).0).iter().sum::<i64>(), 0);
    }

    #[test]
    fn a_taker_trades_as_much_as_its_margin_allows() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 2_000));
        s.perps.balances.insert(B, 1_050_000);
        // A tenth of the value. `0x447fe90` leaves out the fee of an opening.
        s.ok(B, order(true, 10_000, 2_000));
        assert_eq!((s.held(A).0, s.held(B).0), (-1_050, 1_050));
        assert_eq!((s.resting(), s.perps.balances[&B]), (vec![(100, 950)], 1_050_000 - 10_500_000 - 5_250));
        // Nothing is left for another one.
        let reply = s.place(B, order(true, 10_000, 1_000)).unwrap();
        assert!(matches!(reply, Err(OrderError::Market { .. })), "{reply:?}");
        assert_eq!((s.held(B).0, s.resting()), (1_050, vec![(100, 950)]));
    }

    #[test]
    fn margins_follow_the_mark_price_and_the_price_gate_the_oracle_price() {
        let prices = |oracle_px, mark_px| {
            let mut s = State::new();
            s.ok(A, order(false, 10_000, 2_000));
            (s.perps.markets[0].oracle_px, s.perps.markets[0].mark_px) = (oracle_px, mark_px);
            s.perps.balances.insert(B, 1_050_000);
            let batch = perp_ledger::batch(&[ioc(order(true, 10_000, 2_000))], Grouping::Na, None).unwrap();
            let ledger = s.perps.clone();
            let reply = s.run(|venue| perp_ledger::place(venue, &ledger, B, NOW, &batch, &perp_ledger::BuilderTerms::of(B))).unwrap();
            let reply = reply.map(|mut rows| rows.remove(0).map_err(|error| error.status().unwrap()));
            (reply, s.held(B).0)
        };
        assert_eq!(prices(10_000, 10_000), (Ok(Ok(101)), 1_050));
        // A lot costs a tenth of the mark price and the loss against it:
        // 1,050,000 / (990 + 100).
        assert_eq!(prices(10_000, 9_900), (Ok(Ok(101)), 963));
        // At most a tenth above the oracle price, or this order fails.
        assert_eq!(prices(9_091, 10_000), (Ok(Ok(101)), 1_050));
        assert_eq!(prices(9_090, 10_000), (Ok(Err(0xc8)), 0));
        // A band of one half ends at twice the mark price. It rejects the action.
        assert_eq!(prices(10_000, 5_000), (Ok(Ok(101)), 190));
        assert_eq!(prices(10_000, 4_999), (Err(0x63), 0));
    }

    #[test]
    fn a_maker_that_cannot_trade_is_removed() {
        for same in [true, false] {
            let mut s = State::new();
            s.ok(A, order(false, 10_000, 1_000));
            if !same {
                s.perps.balances.insert(A, 0);
            }
            let taker = if same { A } else { B };
            let oid = s.ok(taker, order(true, 10_000, 1_000));
            assert_eq!((s.held(A), s.held(B), s.volume(taker)), ((0, 0), (0, 0), 0));
            assert_eq!(s.resting(), [(oid, 1_000)]);
        }
    }

    #[test]
    fn a_position_holds_margin_against_a_withdrawal() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        let spot = &mut SpotClearinghouse::default();
        let mut withdraw = |s: &mut State, amount: &str| {
            s.run(|venue| usd::class_transfer(main_dex(venue)?, spot, &SubAccounts::default(), B, amount, false))
        };
        // 9.995 USD with the position at its value, less a fifth of 10 USD:
        // 5 is below the leverage of the account.
        // `/info` gives the same limit.
        let shows = |s: &State, amount: &str| {
            let reply = crate::clearinghouse_state::json(&s.perps, &B, "", NOW).unwrap();
            assert!(reply.contains(&format!(r#""withdrawable":"{amount}""#)), "{reply}");
        };
        shows(&s, "7.995");
        assert_eq!(withdraw(&mut s, "7.995001"), Ok(Err(0x34)));
        assert_eq!(withdraw(&mut s, "7.995"), Ok(Ok(())));
        assert_eq!(withdraw(&mut s, "0.000001"), Ok(Err(0x34)));
        // A loss of 0.1 USD for the long.
        s.perps.balances.insert(B, -5_000);
        s.perps.markets[0].mark_px = 9_900;
        s.perps.markets[0].oracle_px = 5_000;
        shows(&s, "7.915");
        assert_eq!(withdraw(&mut s, "7.915001"), Ok(Err(0x34)));
        assert_eq!(withdraw(&mut s, "7.915"), Ok(Ok(())));
        assert_eq!(s.held(B), (1_000, 10_000_000));
    }

    #[test]
    fn an_isolated_position_has_a_balance_of_its_own() {
        let mut s = State::new();
        let choose = |leverage, is_cross| {
            move |venue: &mut Venue| leverage::update(venue, B, leverage::Request { asset: 0, is_cross, leverage })
        };
        s.run(choose(2, false)).unwrap().unwrap();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        // Half of 10 USD moves to the position, which also pays the fee.
        let held = s.perps.trading.as_ref().unwrap().position(&B, 0).unwrap();
        assert_eq!((s.perps.balances[&B], held.isolated_balance), (5_000_000, 5_000_000 - 10_000_000 - 5_000));
        // The balance of 4.995 is enough for a third, but not for a half again.
        assert_eq!(s.run(choose(3, true)), Ok(Err(0x48)));
        s.run(choose(3, false)).unwrap().unwrap();
        assert_eq!(s.run(choose(2, false)), Ok(Err(0x4a)));
        for (mark_px, result) in [(10_009, Err(0x4a)), (10_010, Ok(()))] {
            s.perps.markets[0].mark_px = mark_px;
            assert_eq!(s.run(choose(2, false)), Ok(result));
        }
        s.perps.markets[0].mark_px = 10_000;
        assert_eq!(s.perps.trading.as_ref().unwrap().position(&B, 0), Some(held));
        // Closing it gives all of it back.
        s.ok(C, order(true, 10_000, 1_000));
        s.ok(B, order(false, 10_000, 1_000));
        assert_eq!((s.perps.balances[&B], s.held(B)), (9_990_000, (0, 0)));
        s.run(choose(3, true)).unwrap().unwrap();
        assert_eq!(s.perps.leverage(&B, 0).map(|c| (c.is_cross, c.leverage)), Some((true, 3)));
    }

    #[test]
    fn margin_moves_into_and_out_of_an_isolated_position() {
        let mut s = State::new();
        let choose = |leverage| {
            move |venue: &mut Venue| {
                leverage::update(venue, B, leverage::Request { asset: 0, is_cross: false, leverage })
            }
        };
        let add = |s: &mut State, user, ntli| {
            let request = isolated_margin::Request { asset: 0, ntli };
            s.run(|venue| isolated_margin::update(venue, user, request)).unwrap()
        };
        let balances = |s: &State| {
            let held = s.perps.trading.as_ref().unwrap().position(&B, 0).unwrap();
            (s.perps.balances[&B], held.isolated_balance)
        };
        s.run(choose(2)).unwrap().unwrap();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        assert_eq!(balances(&s), (5_000_000, -5_005_000));
        // Worth 4.995 USD, which is less than half of 10 already.
        assert_eq!(add(&mut s, B, -1), Err(0x4f));
        assert_eq!(add(&mut s, B, 5_000_001), Err(0x4e));
        assert_eq!(balances(&s), (5_000_000, -5_005_000));
        assert_eq!(add(&mut s, B, 5_000_000), Ok(()));
        assert_eq!(balances(&s), (0, -5_000));
        assert_eq!(add(&mut s, B, -4_995_001), Err(0x4f));
        assert_eq!(add(&mut s, B, -4_995_000), Ok(()));
        assert_eq!(balances(&s), (4_995_000, -5_000_000));
        // The terms let out no more than a leverage of 5 does.
        s.run(choose(10)).unwrap().unwrap();
        assert_eq!(add(&mut s, B, -3_000_001), Err(0x4f));
        assert_eq!(add(&mut s, B, -3_000_000), Ok(()));
        assert_eq!(balances(&s), (7_995_000, -8_000_000));
        // Adding needs no margin, even if the position is worth nothing.
        s.perps.markets[0].mark_px = 5_000;
        assert_eq!(add(&mut s, B, 1), Ok(()));
        assert_eq!(balances(&s), (7_994_999, -7_999_999));
        // What an order holds cannot move. 10 USD at 10x hold 1 USD.
        s.perps.markets[0].mark_px = 10_000;
        s.ok(B, order(true, 10_000, 1_000));
        assert_eq!(s.perps.reserved_margin(&B), 1_000_000);
        assert_eq!(add(&mut s, B, 6_995_000), Err(0x4e));
        assert_eq!(add(&mut s, B, 6_994_999), Ok(()));
        assert_eq!((s.held(B), balances(&s)), ((1_000, 10_000_000), (1_000_000, -1_005_000)));
    }

    #[test]
    fn moves_of_isolated_margin_are_refused_with_the_tags_of_node_115() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_000));
        s.run(|venue| leverage::update(venue, B, leverage::Request { asset: 0, is_cross: false, leverage: 2 }))
            .unwrap()
            .unwrap();
        const UNKNOWN: Address = [9; 20];
        const LIMIT: i64 = 0x0ccc_cccc_cccc_cccc;
        let add = |s: &mut State, user, asset, ntli| {
            let request = isolated_margin::Request { asset, ntli };
            s.run(|venue| isolated_margin::update(venue, user, request)).unwrap()
        };
        for (user, asset, ntli, tag) in [
            (UNKNOWN, 1, LIMIT, 0x64),
            (UNKNOWN, 0, LIMIT, 0x154),
            (UNKNOWN, 0, -LIMIT, 0x154),
            (UNKNOWN, 0, i64::MIN, 0x154),
            (UNKNOWN, 0, 1 - LIMIT, 0x4b),
            (UNKNOWN, 0, 0, 0x4b),
            (B, 0, 0, 0x4c),
            (B, 0, 10_000_001, 0x4e),
            // A leverage without a size.
            (B, 0, 10_000_000, 0x4d),
            (B, 0, -1, 0x4d),
        ] {
            assert_eq!(add(&mut s, user, asset, ntli), Err(tag), "{user:?} {asset} {ntli}");
        }
        assert!(!s.perps.balances.contains_key(&UNKNOWN));
        assert_eq!(s.perps.leverage(&B, 0).map(|c| (c.is_cross, c.leverage)), Some((false, 2)));
        // This account has no row for the market, and gets the first one.
        assert_eq!(add(&mut s, C, 0, 10_000_001), Err(0x4e));
        assert_eq!(s.perps.leverage(&C, 0), None);
        assert_eq!(add(&mut s, C, 0, 1), Err(0x4d));
        let first = leverage::Choice { is_cross: true, leverage: 10, margin_table: 50 };
        assert_eq!(s.perps.leverage(&C, 0), Some(first));

        s.ok(B, order(true, 10_000, 1_000));
        for ntli in [1, -1] {
            assert_eq!(add(&mut s, A, 0, ntli), Err(0x50));
        }
        // Both sums are tried before the margin.
        let set = |s: &mut State, cash, isolated| {
            s.perps.balances.insert(B, cash);
            let positions = &mut s.perps.trading.as_mut().unwrap().positions;
            positions.get_mut(&(B, 0)).unwrap().isolated_balance = isolated;
        };
        set(&mut s, i64::MAX, i64::MIN);
        assert_eq!(add(&mut s, B, 0, -1), Err(0xc3));
        set(&mut s, i64::MAX, 0);
        assert_eq!(add(&mut s, B, 0, -1), Err(0xc4));
        set(&mut s, i64::MAX - 1, -1_000_000);
        assert_eq!(add(&mut s, B, 0, -1), Ok(()));
        assert_eq!(s.perps.balances[&B], i64::MAX);
    }

    #[test]
    fn the_leverage_of_open_cross_positions_needs_their_margin() {
        let mut s = State::new();
        let market = PerpMarket { name: "DEF".into(), ..s.perps.markets[0].clone() };
        s.perps.markets.push(market);
        for asset in [0, 1] {
            s.ok(A, Order { asset, ..order(false, 10_000, 1_000) });
            s.ok(B, Order { asset, ..order(true, 10_000, 1_000) });
        }
        // The margin of an order does not count.
        s.perps.balances.insert(B, 0);
        s.ok(B, order(true, 9_000, 1_200));
        let positions = |s: &State| {
            let trading = s.perps.trading.as_ref().unwrap();
            [A, B].map(|user| [0, 1].map(|asset| trading.position(&user, asset)))
        };
        let before = positions(&s);
        let set = |s: &mut State, cash: i64, leverage, is_cross| {
            s.perps.balances.insert(B, cash);
            let request = leverage::Request { asset: 1, is_cross, leverage };
            let result = s.run(|venue| leverage::update(venue, B, request)).unwrap();
            result.map(|()| s.perps.leverage(&B, 1).map(|c| (c.leverage, c.margin_table)).unwrap())
        };
        // Both are worth 10 USD. One needs 1 USD and the other 5.
        assert_eq!(set(&mut s, -14_000_001, 2, true), Err(0x49));
        assert_eq!(set(&mut s, -14_000_000, 2, true), Ok((2, 50)));
        assert_eq!(set(&mut s, -14_000_000, 2, false), Err(0x48));
        // More leverage is always fine up to that of the size.
        assert_eq!(set(&mut s, -30_000_000, 3, true), Ok((3, 50)));
        let tier = |lower_bound, max_leverage| TradeTier {
            margin: MarginTier { lower_bound, max_leverage, maintenance_deduction: 0 },
            cap: None,
        };
        s.perps.margin_tables.insert(50, vec![tier(0, 10), tier(10_000_000, 5)]);
        assert_eq!(set(&mut s, 0, 6, true), Err(0x53));
        assert_eq!(set(&mut s, 0, 5, true), Ok((5, 50)));
        s.perps.margin_tables.insert(50, vec![tier(0, 10), tier(10_000_001, 5)]);
        assert_eq!(set(&mut s, 0, 6, true), Ok((6, 50)));
        // Another table of the market needs its maintenance margin: 0.5 and 1 USD.
        s.perps.markets[1].margin_table = 51;
        s.perps.margin_tables.insert(51, vec![tier(0, 10), tier(10_000_000, 5)]);
        assert_eq!(set(&mut s, 0, 6, true), Err(0x53));
        s.perps.margin_tables.insert(51, vec![tier(0, 5)]);
        assert_eq!(set(&mut s, 0, 6, true), Err(0x46));
        assert_eq!(set(&mut s, -18_500_001, 5, true), Err(0x52));
        // Less leverage needs 1 and 2 USD too.
        assert_eq!(set(&mut s, -18_500_000, 5, true), Err(0x49));
        assert_eq!(set(&mut s, -17_000_000, 5, true), Ok((5, 51)));
        assert_eq!(positions(&s), before);
        assert_eq!(s.perps.trading.as_ref().unwrap().position(&B, 1).unwrap().size, 1_000);
    }

    #[test]
    fn a_table_without_tiers_has_no_maintenance_margin() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        // The market moves to a table without tiers, whose largest leverage
        // is 3. #115 stops at the maintenance margin of the open position
        // under it (`0x447cbfb`, `0x38b55e4`), so the block is refused.
        s.perps.markets[0].margin_table = 51;
        s.perps.margin_tables.insert(51, vec![]);
        let request = leverage::Request { asset: 0, is_cross: true, leverage: 3 };
        let refused = s.run(|venue| leverage::update(venue, B, request)).unwrap_err();
        assert!(refused.contains("NoMatchingTier"), "{refused}");
    }

    #[test]
    fn an_isolated_position_holds_no_cash() {
        let mut s = State::new();
        s.run(|venue| leverage::update(venue, B, leverage::Request { asset: 0, is_cross: false, leverage: 2 }))
            .unwrap()
            .unwrap();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        let spot = &mut SpotClearinghouse::default();
        let mut withdraw = |amount: &str| s.run(|venue| usd::class_transfer(main_dex(venue)?, spot, &SubAccounts::default(), B, amount, false));
        assert_eq!(withdraw("5.000001"), Ok(Err(0x34)));
        assert_eq!(withdraw("5"), Ok(Ok(())));
    }

    #[test]
    fn state_that_no_trade_touches_stays() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        let trading = s.perps.trading.as_mut().unwrap();
        // Each side adds its 10 USD.
        assert_eq!((trading.recent_oi.clone(), trading.zero_fee_volume), ([(0, 20_000_000)].into(), 0));
        assert_eq!(trading.volumes[&A], (1_000, 1_000));
        trading.positions.get_mut(&(B, 0)).unwrap().funding = [5, 6, 7];
        (trading.aggregate, trading.fee_value, trading.zero_fee_volume) = (-8, 9, 10);
        let before = s.perps.clone();
        let size = s.run(|venue| Ok(main_dex(venue)?.funding.absolute_sizes[&0])).unwrap();
        assert_eq!((size, &s.perps), (2_000, &before));

        // A further trade adds to it. The last of the three counts from then on.
        s.ok(C, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        let trading = s.perps.trading.as_ref().unwrap();
        assert_eq!(trading.volumes[&B], (2_000, 2_000));
        assert_eq!(trading.positions[&(B, 0)].funding, [5, 6, 0]);
        assert_eq!((trading.recent_oi[&0], trading.fee_value), (40_000_000, 9 + 6_000));
        // Without a position, the first one remains, also for a new leverage.
        s.ok(A, order(true, 10_000, 2_000));
        s.ok(B, order(false, 10_000, 2_000));
        s.run(|venue| leverage::update(venue, B, leverage::Request { asset: 0, is_cross: true, leverage: 3 }))
            .unwrap()
            .unwrap();
        let closed = Held { funding: [5, 0, 0], ..Held::default() };
        assert_eq!(s.perps.trading.as_ref().unwrap().positions[&(B, 0)], closed);
    }

    #[test]
    fn orders_with_a_link_out_of_the_book_refuse_the_block() {
        let mut s = State::new();
        for oid in [50, 51] {
            let request = InsertOrderRequest {
                oid,
                user: A,
                side: Side::Ask,
                limit_px: Px(10_000),
                sz: Sz(1_000),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: NOW,
                cloid: None,
                builder: None,
            };
            let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
            s.books.insert_order(0, request, risk, sink).unwrap();
        }
        // The peer is not in the book.
        link_peers(s.books.get_mut(&0).unwrap(), &A, 50, 52);
        assert!(s.place(B, order(true, 10_000, 1_000)).unwrap_err().contains("these linked orders"));
    }

    #[test]
    fn closing_a_position_removes_its_reduce_only_orders() {
        let mut s = State::new();
        s.ok(A, order(false, 10_000, 3_000));
        s.ok(B, order(true, 10_000, 3_000));
        let stop = s.ok(B, Order { reduce_only: true, ..order(false, 10_500, 3_000) });
        s.ok(C, order(true, 10_000, 1_200));
        s.ok(B, order(false, 10_000, 1_200));
        // It shrinks with the position, then it goes with it.
        assert_eq!(s.resting(), [(stop, 1_800)]);
        s.ok(C, order(true, 10_000, 1_800));
        s.ok(B, order(false, 10_000, 1_800));
        assert_eq!((s.held(B), s.resting()), ((0, 0), vec![]));
        assert_eq!(s.perps.reserved_margin(&B), 0);
        // A reduction that follows the size of the position is not stored.
        s.ok(C, order(false, 10_000, 1_000));
        s.ok(B, order(true, 10_000, 1_000));
        let whole = Order { reduce_only: true, ..order(false, 10_500, 0) };
        assert!(s.place(B, whole).unwrap_err().contains("without a size"));
    }
}

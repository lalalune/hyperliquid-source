//! `setGlobal` (action arm 25, `0x54358a0`): validators set the oracle and mark
//! prices of the main DEX. In `begin_block` the last update is repeated when it
//! is old (`refresh_main_perp_dex_stale_oracle`, `0x54b1127`).
//!
//! The action itself is `exchange::set_global`. This is its state between
//! blocks. A block is refused where the target would do more: with trigger
//! orders, which do not name their market here, and with an account below its
//! maintenance margin, whose positions the target closes. The evidence is in
//! `research/work-items/RE-010-i3919-set-global`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use action_wire::user::nested::NestedAction;
use clearinghouse::margin_user_state::MarginRequirement;
use exchange::Address;
use exchange::action_dispatch::reference_oracle::MarkAverage;
use exchange::action_dispatch::set_referrer::Moment;
use exchange::begin_block::{Bucket, MainOracleGuard};
use exchange::clock::ExchangeTime;
use exchange::orchestrator::{Exchange, PerpDexClearinghouse};
use exchange::post_only::post_only_until;
use exchange::set_global::{GlobalPrices, SetGlobal};
use exchange::trading::{OrderContext, OrderError};
use node115_assets::{PerpAsset, Px};
use node115_base::bucket_guard::BucketGuard;

use crate::ledgers::{put, take};
use crate::leverage::available;
use crate::trades::{Venue, main_dex};

const UNIX_EPOCH: [u32; 3] = [0xf6401a, 0, 0];

/// What the node keeps of the prices of the main DEX besides `PerpMarket`. The
/// price at the start of the day (row word `+0x08`) and the history at `+0x48e8`
/// are missing. Nothing here reads them.
#[derive(Clone, Debug, PartialEq)]
pub struct PriceLedger {
    assets: BTreeMap<u64, AssetPrices>,
    /// `+0x4488`, by price slot: the last update.
    update: [Vec<(u64, u64)>; 3],
    updated: Option<[u32; 3]>,
    /// `+0x7a0` and `+0x7a8`, in USD.
    pub usdt_usdc_px: f64,
    pub native_px: f64,
    /// `+0x4480` if the tag at `+0x4478` is 1: the age in seconds from which an
    /// update is repeated.
    pub stale_after: Option<f64>,
    /// `+0x4528`. #115 reads its period from the state file. With 0 no update
    /// is repeated.
    pub refresh_guard: BucketGuard,
    /// `+0x4e04` and `+0x4d98`, `post_only_until_time` and `post_only_until_height`.
    pub post_only_until: Option<([u32; 3], u64)>,
    /// `+0x4df8`, `last_hlp_cancel_time`. `None` until this node sees such a
    /// cancel, as the value in the first state is not known. No period begins then.
    pub last_hlp_cancel: Option<[u32; 3]>,
}

/// What `0x55ff970` and its copies compare. The default is open.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Opening {
    /// `post_only_until_time`, unless the block has reached it.
    pub not_before: Option<ExchangeTime>,
    pub from_height: u64,
    pub height: u64,
    pub initial_height: u64,
}

impl Opening {
    /// `context.now` has whole milliseconds only, so a time that the block has reached is left out.
    pub(crate) fn apply(self, context: OrderContext) -> OrderContext {
        OrderContext {
            activation_time: self.not_before.unwrap_or(context.now),
            activation_counter: self.from_height,
            counter: self.height,
            base_counter: self.initial_height,
            ..context
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct AssetPrices {
    /// When the oracle, the mark and the external price came.
    times: [[u32; 3]; 3],
    external_px: u64,
    /// The book against the oracle price, and the book price in USD.
    premium: Option<MarkAverage>,
    average: Option<MarkAverage>,
}

impl Default for PriceLedger {
    fn default() -> Self {
        Self {
            assets: BTreeMap::new(),
            update: Default::default(),
            updated: None,
            usdt_usdc_px: 0.0,
            native_px: 0.0,
            stale_after: None,
            refresh_guard: BucketGuard::new(0),
            post_only_until: None,
            last_hlp_cancel: None,
        }
    }
}

type Time = (u32, (u32, u32));
type AverageRow = ((u64, u64), (u64, (u64, Option<(i32, (u32, u32))>)));
type AssetRow = (u64, ((Vec<Time>, u64), (Option<AverageRow>, Option<AverageRow>)));

fn time_row([date, seconds, nanos]: [u32; 3]) -> Time {
    (date, (seconds, nanos))
}

fn time((date, (seconds, nanos)): Time) -> Result<[u32; 3], String> {
    let words = [date, seconds, nanos];
    // The zero words of a slot without a price are not a time.
    if words != [0; 3] && ExchangeTime::from_words(words).is_none() {
        return Err("invalid time of a price".into());
    }
    Ok(words)
}

fn average_row(row: &MarkAverage) -> AverageRow {
    let last = row.last.map(|at| at.parts()).map(|(day, seconds, nanos)| (day, (seconds, nanos)));
    ((row.numerator.to_bits(), row.denominator.to_bits()), (row.window.to_bits(), (row.samples, last)))
}

fn average(((numerator, denominator), (window, (samples, last))): AverageRow) -> Result<MarkAverage, String> {
    let last = last.map(|(day, (seconds, nanos))| Moment::new(day, seconds, nanos).ok_or("invalid time of a sample"));
    Ok(MarkAverage {
        numerator: f64::from_bits(numerator),
        denominator: f64::from_bits(denominator),
        window: f64::from_bits(window),
        samples,
        last: last.transpose()?,
    })
}

impl PriceLedger {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let row = |(&asset, row): (&u64, &AssetPrices)| -> AssetRow {
            let averages = (row.premium.as_ref().map(average_row), row.average.as_ref().map(average_row));
            (asset, ((row.times.map(time_row).to_vec(), row.external_px), averages))
        };
        put(&mut out, self.assets.iter().map(row).collect::<Vec<_>>());
        for list in &self.update {
            put(&mut out, list.clone());
        }
        put(&mut out, self.updated.map(time_row));
        put(&mut out, (self.usdt_usdc_px.to_bits(), self.native_px.to_bits()));
        put(&mut out, self.stale_after.map(f64::to_bits));
        put(&mut out, (self.refresh_guard.bucket_millis, self.refresh_guard.last_bucket));
        out
    }

    /// Sections of their own at the end, so that a state without them still decodes. One zero byte for `None`.
    pub(crate) fn encode_hlp_cancel(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.last_hlp_cancel.map(time_row));
        out
    }

    pub(crate) fn decode_hlp_cancel(&mut self, input: &mut &[u8]) -> Result<(), String> {
        self.last_hlp_cancel = take::<Option<Time>>(input)?.map(time).transpose()?;
        Ok(())
    }

    pub(crate) fn encode_post_only(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.post_only_until.map(|(at, height)| (time_row(at), height)));
        out
    }

    pub(crate) fn decode_post_only(&mut self, input: &mut &[u8]) -> Result<(), String> {
        let words = take::<Option<(Time, u64)>>(input)?;
        self.post_only_until = words.map(|(at, height)| Ok::<_, String>((time(at)?, height))).transpose()?;
        Ok(())
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        for (asset, ((times, external_px), (premium, average_px))) in take::<Vec<AssetRow>>(input)? {
            let times: Vec<_> = times.into_iter().map(time).collect::<Result<_, _>>()?;
            let row = AssetPrices {
                times: times.try_into().map_err(|_| "a market has three prices")?,
                external_px,
                premium: premium.map(average).transpose()?,
                average: average_px.map(average).transpose()?,
            };
            out.assets.insert(asset, row);
        }
        for list in &mut out.update {
            *list = take(input)?;
        }
        out.updated = take::<Option<Time>>(input)?.map(time).transpose()?;
        let (usdt, native) = take(input)?;
        (out.usdt_usdc_px, out.native_px) = (f64::from_bits(usdt), f64::from_bits(native));
        out.stale_after = take::<Option<u64>>(input)?.map(f64::from_bits);
        let (bucket_millis, last_bucket) = take(input)?;
        out.refresh_guard = BucketGuard { bucket_millis, last_bucket };
        Ok(out)
    }

    /// Put this into the exchange of a block.
    pub(crate) fn load(&self, house: &mut PerpDexClearinghouse) -> GlobalPrices {
        for (&key, row) in &self.assets {
            let asset = PerpAsset(key);
            house.prices.slots.insert(asset, row.times.map(|time| (0, time)));
            if let Some(time) = ExchangeTime::from_words(row.times[2]) {
                house.match_bands.entry(asset).or_default().timed_price = Some((Px(row.external_px), time));
            }
            house.prices.premiums.extend(row.premium.clone().map(|row| (key, row)));
            house.prices.averages.extend(row.average.clone().map(|row| (key, row)));
        }
        GlobalPrices {
            usdt_usdc_px: self.usdt_usdc_px,
            native_px: self.native_px,
            update: self.update.clone(),
            updated: self.updated.and_then(ExchangeTime::from_words),
            history: Default::default(),
        }
    }

    /// Take the prices back after a block that changed them.
    pub(crate) fn store(&mut self, house: &PerpDexClearinghouse, prices: GlobalPrices) {
        if prices.history.is_empty() {
            return;
        }
        for (&asset, slots) in &house.prices.slots {
            let row = AssetPrices {
                times: slots.map(|(_, time)| time),
                external_px: house.match_bands.get(&asset).and_then(|b| b.timed_price).map_or(0, |(px, _)| px.0),
                premium: house.prices.premiums.get(&asset.0).cloned(),
                average: house.prices.averages.get(&asset.0).cloned(),
            };
            self.assets.insert(asset.0, row);
        }
        self.update = prices.update;
        self.updated = prices.updated.map(ExchangeTime::words);
        (self.usdt_usdc_px, self.native_px) = (prices.usdt_usdc_px, prices.native_px);
    }

    /// `0x54ae08f..0x54ae383` at the begin of a block, before the repetition of an update.
    pub(crate) fn renew_post_only(&mut self, chain: u8, now: ExchangeTime, height: u64) {
        let last = self.last_hlp_cancel.and_then(ExchangeTime::from_words);
        if let Some((at, height)) = last.and_then(|last| post_only_until(chain, now, height, last)) {
            self.post_only_until = Some((at.words(), height));
        }
    }

    /// The words do not change after the begin of a block.
    pub(crate) fn opening(&self, now: ExchangeTime, height: u64, initial_height: u64) -> Opening {
        let (at, from_height) = self.post_only_until.unwrap_or_default();
        let not_before = ExchangeTime::from_words(at).filter(|&at| now < at);
        Opening { not_before, from_height, height, initial_height }
    }

    /// Is the last update to be repeated in this block (`0x54b0cca..0x54b1036`)?
    /// Not while orders can only be post-only, unless the hardfork is 5,000 blocks
    /// old. The guard moves only for an old update. `block_time` is the argument of
    /// the block (`0x54ac25e`), which can be before the clock `now`.
    pub(crate) fn refresh_is_due(&mut self, now: ExchangeTime, block_time: ExchangeTime, opening: Opening) -> bool {
        let Some(interval_ms) = NonZeroU64::new(self.refresh_guard.bucket_millis) else { return false };
        let mut guard = MainOracleGuard {
            delay_seconds: self.stale_after,
            activation_time: opening.not_before.unwrap_or(now),
            activation_counter: opening.from_height,
            base_counter: opening.initial_height,
            bucket: Bucket { interval_ms, last_bucket: self.refresh_guard.last_bucket },
        };
        // An update that never came is as old as can be.
        let updated = self.updated.and_then(ExchangeTime::from_words).or(ExchangeTime::from_words(UNIX_EPOCH));
        let is_due = guard.advance(now, block_time, opening.height, updated) == Ok(true);
        self.refresh_guard.last_bucket = guard.bucket.last_bucket;
        is_due
    }
}

/// A `setGlobal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pxs: Vec<[Option<String>; 2]>,
    external_perp_pxs: BTreeMap<String, String>,
    usdt_usdc_px: Option<String>,
    native_px: Option<String>,
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        let NestedAction::SetGlobal { pxs, external_perp_pxs, scalar_updates } = NestedAction::decode(action)? else {
            return None;
        };
        let text = |text: Option<&str>| text.map(str::to_owned);
        let names = external_perp_pxs.len();
        let external: BTreeMap<_, _> =
            external_perp_pxs.iter().map(|row| (row.0.to_owned(), row.1.to_owned())).collect();
        // Which row of a repeated name #115 keeps is not known.
        (external.len() == names).then(|| Self {
            pxs: pxs.iter().map(|row| [text(row.0), text(row.1)]).collect(),
            external_perp_pxs: external,
            usdt_usdc_px: text(scalar_updates.usdt_usdc_px),
            native_px: text(scalar_updates.native_px),
        })
    }

    /// The warnings of the reply, or its error tag.
    pub fn run(
        &self,
        venue: &mut Venue,
        is_validator: bool,
        now: ExchangeTime,
        has_triggers: bool,
    ) -> Result<Result<Vec<String>, u16>, String> {
        let pxs: Vec<_> = self.pxs.iter().map(|row| row.each_ref().map(Option::as_deref)).collect();
        let external: Vec<_> = self.external_perp_pxs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let action = SetGlobal {
            pxs: &pxs,
            external_perp_pxs: &external,
            usdt_usdc_px: self.usdt_usdc_px.as_deref(),
            native_px: self.native_px.as_deref(),
        };
        let Venue { ex, prices, .. } = venue;
        let updates = prices.history.len();
        let reply = ex.set_global(prices, &action, is_validator, now, activate).map_err(|e| e.0)?;
        if prices.history.len() != updates {
            check(ex, has_triggers)?;
        }
        Ok(reply)
    }
}

/// `0x54b1127`.
pub(crate) fn refresh(venue: &mut Venue, now: ExchangeTime, has_triggers: bool) -> Result<(), String> {
    let Venue { ex, prices, .. } = venue;
    ex.refresh_global(prices, now, activate).map_err(|e| e.0)?;
    check(ex, has_triggers)
}

struct Refusal(String);

impl From<OrderError> for Refusal {
    fn from(error: OrderError) -> Self {
        Self(format!("price update: {error:?}"))
    }
}

/// The exchange of a block has no trigger orders. [`check`] refuses stored ones.
fn activate(_: &mut Exchange, _: PerpAsset, _: Address, _: u64) -> Result<(), Refusal> {
    Err(Refusal("a trigger order in a block".into()))
}

fn check(ex: &mut Exchange, has_triggers: bool) -> Result<(), String> {
    if has_triggers {
        return Err("a price update with trigger orders is not implemented".into());
    }
    match is_below_margin(main_dex(ex)?)? {
        true => Err("a price update that liquidates is not implemented".into()),
        false => Ok(()),
    }
}

/// `0x4479a20`: has any account less than its maintenance margin?
fn is_below_margin(house: &PerpDexClearinghouse) -> Result<bool, String> {
    for (user, account) in &house.funding.accounts {
        let is_cross = |key: &u64| account.positions[key].margin_mode == 0;
        // One cross position stands for all.
        let cross = account.positions.keys().find(|key| is_cross(key));
        if cross.is_none() && account.cross_balance < 0 {
            return Ok(true);
        }
        for &key in cross.into_iter().chain(account.positions.keys().filter(|key| !is_cross(key))) {
            let asset = PerpAsset(key);
            let terms = *house.margin.terms.get(&(*user, asset)).ok_or("a position without a leverage")?;
            if available(house, account, *user, asset, terms, MarginRequirement::Maintenance)? < 0 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
impl PriceLedger {
    pub(crate) fn sample() -> Self {
        let time = |seconds| [0xf6401a, seconds, 174];
        let row = |window, last| MarkAverage { numerator: 0.25, denominator: 1.5, window, samples: 175, last };
        let asset = AssetPrices {
            times: [time(176), time(177), time(178)],
            external_px: 179,
            premium: Some(row(120.0, Moment::new(738_000, 180, 181))),
            average: Some(row(30.0, None)),
        };
        Self {
            assets: [(0, asset)].into(),
            update: [vec![(0, 182)], vec![], vec![(0, 183)]],
            updated: Some(time(184)),
            usdt_usdc_px: 1.001,
            native_px: 20.5,
            stale_after: Some(10.0),
            refresh_guard: BucketGuard { bucket_millis: 185, last_bucket: 186 },
            post_only_until: Some((time(187), 188)),
            last_hlp_cancel: Some(time(189)),
        }
    }

    /// The lines of the vectors after a price update.
    pub(crate) fn lines(&self, market: &crate::perp_ledger::PerpMarket) -> Vec<String> {
        let words = |[a, b, c]: [u32; 3]| format!("{a}/{b}/{c}");
        let row = &self.assets[&0];
        let px = [market.oracle_px, market.mark_px, row.external_px];
        let mut out: Vec<_> = (0..3).map(|k| format!("px {k} {} {}", px[k], words(row.times[k]))).collect();
        for (name, row) in [("premium", &row.premium), ("average", &row.average)] {
            let Some(row) = row else { continue };
            let [a, b, c] = [row.numerator, row.denominator, row.window].map(f64::to_bits);
            let last = row.last.map_or("-".into(), |at| {
                let (day, seconds, nanos) = at.parts();
                words([l1_shared::daycount_date::node115_date_from_ce_days(day), seconds, nanos])
            });
            out.push(format!("{name} 0 {a:016x} {b:016x} {c:016x} {} {last}", row.samples));
        }
        for (k, rows) in self.update.iter().enumerate().filter(|(_, rows)| !rows.is_empty()) {
            out.push(format!("update {k} {}", rows.iter().map(|(a, px)| format!("{a}:{px}")).collect::<Vec<_>>().join(" ")));
        }
        out.push(format!("updated {}", self.updated.map_or("-".into(), words)));
        out.push(format!("scalars {} {}", self.usdt_usdc_px.to_bits(), self.native_px.to_bits()));
        out
    }

    pub(crate) fn set_updated(&mut self, at: [u32; 3]) {
        self.updated = Some(at);
    }

    /// The third price of market 0, and when the first one came.
    pub(crate) fn hold(&mut self, external_px: u64, external: [u32; 3], oracle: [u32; 3]) {
        let times = [oracle, [0; 3], external];
        self.assets.insert(0, AssetPrices { times, external_px, premium: None, average: None });
    }
}

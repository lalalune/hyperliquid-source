//! Selected #115 begin-block transitions in 0x2bdf8f0.
//! RE-010-node115-exchange-transitions documents the two clock sources,
//! guard locations, and the boundary at the clearinghouse call.

use crate::bole_liquidation::BeginBlockPhase;
use crate::clock::ExchangeTime;
use crate::orchestrator::{Exchange, PerpDexClearinghouse};
use crate::perp_batch::CancelledPerpOrder;
use crate::perp_rest_risk::RestOverflow;
use crate::trading::OrderError;
use crate::Address;
use dex_registry::registry::Pdi;
use node115_assets::{OverflowSink, Pdi as AssetGroup, PerpAsset, Side, PDI_STRIDE};
use node115_funding_rate::{rate, Config};
use node115_orderbook::OrderRecord;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::time::Duration;

/// Both words are persisted by the caller. There is no inferred default period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub interval_ms: NonZeroU64,
    pub last_bucket: u64,
}

impl Bucket {
    /// Unsigned comparison. A jump over several periods triggers a single run.
    pub fn advance(&mut self, millis: u64) -> bool {
        let current = millis / self.interval_ms;
        if current <= self.last_bucket {
            return false;
        }
        self.last_bucket = current;
        true
    }
}

impl BeginBlockPhase {
    /// Offset of (period, last bucket) relative to the exchange owner.
    pub const fn bucket_offset(self) -> usize {
        match self {
            Self::DistributeFunding => 0x4158,
            Self::UpdateFundingRates => 0x4168,
            Self::CancelAggressiveOrdersAtOiCap => 0x4178,
            Self::PruneBookEmptyUserStates => 0x4188,
            Self::RefreshMainPerpDexStaleOracle => 0x39b8,
            Self::RefreshHip3StaleMarkPxs => 0x41d8,
            Self::ApplyBoleLiquidations => 0x718,
        }
    }

    /// Call only when the guard is reached. In particular the main oracle
    /// check has an additional eligibility branch before 0x2be65c5.
    pub fn advance_if_reached(
        self,
        bucket: &mut Bucket,
        exchange_ms: u64,
        argument_ms: u64,
    ) -> bool {
        // At 0x2be1dd8 the second context word supplies the timestamp used
        // by the later guards, independently of the owner clock at +0x60.
        let clock = match self {
            Self::DistributeFunding
            | Self::UpdateFundingRates
            | Self::CancelAggressiveOrdersAtOiCap
            | Self::PruneBookEmptyUserStates => exchange_ms,
            Self::RefreshMainPerpDexStaleOracle
            | Self::RefreshHip3StaleMarkPxs
            | Self::ApplyBoleLiquidations => argument_ms,
        };
        bucket.advance(clock)
    }
}

/// The per-row inputs read by 0x2bdfc53..0x2bdfda9. The group word is
/// read from the clearinghouse, not derived from the row's position.
pub struct FundingRow<'a> {
    pub group: AssetGroup,
    pub item_count: u64,
    pub config: Config<'a>,
    /// Logical keys of the tree rooted at clearinghouse +0x4c8.
    pub exclusions: &'a BTreeSet<u64>,
}

#[derive(Debug, Default, PartialEq)]
pub struct FundingBatch {
    /// The common map passed to every clearinghouse at 0x2bdfe9e.
    pub rates: BTreeMap<u64, f64>,
    /// Trace of the temporary vector released at 0x2bdfde2.
    pub missing_keys: Vec<u64>,
}

/// Rust diagnostics for a checked key or an interrupted settlement call.
#[derive(Debug, PartialEq, Eq)]
pub enum FundingStop<E> {
    KeyOverflow { row: Pdi, index: u64 },
    Settlement { row: Pdi, cause: E },
}

impl Exchange {
    /// Begin the block and handle the distribution guard at +0x4158.
    /// The supplied closure is the boundary at 0x44770f0. It receives all
    /// rates before that clearinghouse's sample vectors are cleared.
    pub fn begin_block_with_funding<E>(
        &mut self,
        height: u64,
        block_time_ms: u64,
        bucket: &mut Bucket,
        rows: &[FundingRow<'_>],
        mut settle: impl FnMut(Pdi, &mut PerpDexClearinghouse, &BTreeMap<u64, f64>) -> Result<(), E>,
    ) -> Result<Option<FundingBatch>, FundingStop<E>> {
        self.begin_block(height, block_time_ms);
        if !bucket.advance(self.block_time_ms) {
            return Ok(None);
        }

        // The mismatch diagnostics at 0x2bdfbd4 and 0x2bdfe09 are assumed
        // to return normally. Both continuations take the shorter length.
        let paired = &rows[..rows.len().min(self.dex_registry.len())];
        let mut batch = FundingBatch::default();
        for (i, row) in paired.iter().enumerate() {
            let pdi = Pdi(i);
            let ch = &self.dex_registry.get(pdi).unwrap().clearinghouse;
            for index in 0..row.item_count {
                let asset = row
                    .group
                    .perp_checked(index)
                    .ok_or(FundingStop::KeyOverflow { row: pdi, index })?;
                let key = asset.0;
                let value = rate(key, &ch.funding_samples, &row.config).unwrap_or_else(|| {
                    if key < PDI_STRIDE && !row.exclusions.contains(&key) {
                        batch.missing_keys.push(key);
                    }
                    0.0
                });
                batch.rates.insert(key, value);
            }
        }

        for (i, row) in paired.iter().enumerate() {
            let pdi = Pdi(i);
            let ch = &mut self.dex_registry.get_mut(pdi).unwrap().clearinghouse;
            settle(pdi, ch, &batch.rates)
                .map_err(|cause| FundingStop::Settlement { row: pdi, cause })?;
            // The last-rate map and summary are observations for Rust callers.
            ch.last_funding_rates.clear();
            for index in 0..row.item_count {
                let key = row.group.perp_checked(index).unwrap().0;
                ch.last_funding_rates.insert(key, batch.rates[&key]);
            }
            self.updated_funding_rates += ch.last_funding_rates.len();
            // 0x2bdffa4 resets length only, including for unqueried keys.
            for samples in ch.funding_samples.values_mut() {
                samples.clear();
            }
        }
        Ok(Some(batch))
    }
}

/// Guard calls between book pruning and the main oracle. An absent auction
/// denotes tag 2. A missing OI bucket denotes a non-main DEX row.
#[derive(Debug, PartialEq, Eq)]
pub struct Maintenance {
    /// Slots in address order, +0x3a00, +0x3a40 and +0x3a80.
    pub auctions: [Option<Bucket>; 3],
    /// Owner +0x4078
    pub prune_votes: Bucket,
    /// DEX +0x3c0, in registry order.
    pub reset_oi: Vec<Option<Bucket>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceCall {
    GasAuctionRestart(usize),
    PruneExpiredVotes,
    ResetRecentOis(Pdi),
}

impl Maintenance {
    /// Emit each reached call with its actual enable bit. The target calls
    /// its timed wrappers even when the bucket has not advanced.
    pub fn advance(
        &mut self,
        argument_time: ExchangeTime,
        mut observe: impl FnMut(MaintenanceCall, bool),
    ) {
        let millis = argument_time.unix_millis();
        // 0x60a4d0 selects stack +0x30, +0x28, +0x20, then the exit.
        for i in [1, 0, 2] {
            if let Some(guard) = &mut self.auctions[i] {
                observe(MaintenanceCall::GasAuctionRestart(i), guard.advance(millis));
            }
        }
        observe(
            MaintenanceCall::PruneExpiredVotes,
            self.prune_votes.advance(millis),
        );
        for (i, guard) in self.reset_oi.iter_mut().enumerate() {
            if let Some(guard) = guard {
                observe(
                    MaintenanceCall::ResetRecentOis(Pdi(i)),
                    guard.advance(millis),
                );
            }
        }
    }
}

/// Eligibility checks before +0x39b8. Word names describe only how the
/// caller compares them. Unrelated hooks between these checks are excluded.
#[derive(Debug, Clone, Copy)]
pub struct MainOracleGuard {
    /// Delay at owner +0x3910, present when the tag at +0x3908 equals 1.
    pub delay_seconds: Option<f64>,
    /// Owner +0x4294 and +0x4228.
    pub activation_time: ExchangeTime,
    pub activation_counter: u64,
    /// Owner +0x10. The alternative branch adds 5000 with saturation.
    pub base_counter: u64,
    pub bucket: Bucket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingMainDex;

impl MainOracleGuard {
    /// 0x2be635a..0x2be66b6. The argument timestamp and owner timestamp
    /// are distinct. A missing first DEX reaches a bounds failure only
    /// after the activation checks pass.
    pub fn advance(
        &mut self,
        exchange_time: ExchangeTime,
        argument_time: ExchangeTime,
        current_counter: u64,
        main_last_update: Option<ExchangeTime>,
    ) -> Result<bool, MissingMainDex> {
        let Some(delay) = self.delay_seconds else {
            return Ok(false);
        };
        if (exchange_time < self.activation_time || current_counter < self.activation_counter)
            && current_counter < self.base_counter.saturating_add(5000)
        {
            return Ok(false);
        }
        let updated = main_last_update.ok_or(MissingMainDex)?;
        // 0x15ed960 falls back to rounded microseconds when the ordinary
        // seconds conversion refuses the input. Nonfinite products map to zero.
        let duration = Duration::try_from_secs_f64(delay).unwrap_or_else(|_| {
            let micros = (delay * 1e6).round();
            Duration::from_micros(if micros.is_finite() { micros as u64 } else { 0 })
        });
        if argument_time < updated.deadline(duration) {
            return Ok(false);
        }
        Ok(self.bucket.advance(argument_time.unix_millis()))
    }
}

/// Outcome of the new-day step 0x54acb72..0x54acdf4 of the begin_block
/// copy 0x54a9c70.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewDay {
    /// The stored day at owner +0x6c is not before today (+0x60).
    Same,
    /// The step ran with this packed cutoff date, today minus 20 days.
    Rolled { cutoff: i32 },
    /// The chrono subtraction overflowed; the target panics at 0x54b5b2e.
    CutoffOverflow,
}

/// One dated window, dex +0x2f8 or spot clearinghouse +0x4d0, in its small
/// form. Keys are packed dates compared as signed words.
pub type DayWindow = std::collections::VecDeque<(i32, [u64; 2])>;

/// The new-day step. Both dates are packed chrono words. The windows of all
/// perp dexes are rebuilt in registry order, then the spot window. Each keeps
/// the entries from the binary-search partition point of key < cutoff on,
/// in a buffer of exactly that length (0x3ceb880). Then each dex rotates its
/// 0x60-byte rows: words 0, 4 and 8 are copied into words 1, 5 and 9.
/// The parallel visits of the user states that follow each rebuild
/// (0x3ec18c0, 0x3ddbb40) are in `begin_block_new_day_windows`. +0x6c is not
/// written here.
pub fn begin_block_new_day(
    last_day: i32,
    today: i32,
    dex_windows: &mut [DayWindow],
    spot_window: &mut DayWindow,
    dex_rows: &mut [Vec<[u64; 12]>],
) -> NewDay {
    let cutoff = match new_day_cutoff(last_day, today) {
        NewDay::Rolled { cutoff } => cutoff,
        other => return other,
    };
    for window in dex_windows.iter_mut().chain(std::iter::once(spot_window)) {
        let keep = window.partition_point(|(day, _)| *day < cutoff);
        *window = window.split_off(keep);
    }
    for row in dex_rows.iter_mut().flatten() {
        row[1] = row[0];
        row[5] = row[4];
        row[9] = row[8];
    }
    NewDay::Rolled { cutoff }
}

/// The date test and cutoff of the new-day step: `Same` unless the stored day
/// is before today, else today - 20 days (0x16290d0), or the chrono overflow.
fn new_day_cutoff(last_day: i32, today: i32) -> NewDay {
    if last_day >= today {
        return NewDay::Same;
    }
    let cutoff =
        l1_shared::daycount_date::node115_date_from_ce_days(crate::clock::ce_day(today) - 20)
            as i32;
    if cutoff == 0 {
        return NewDay::CutoffOverflow;
    }
    NewDay::Rolled { cutoff }
}

/// Largest kept length that a rebuild returns in the small form
/// (`cmp r13, 0x1f; ja` at 0x3cebba2 in 0x3ceb880 and 0x3cec1d2 in 0x3cebeb0).
pub const DAY_MAP_SMALL_MAX: usize = 31;

/// A dated map in either of its two forms. The small form is a deque
/// `{cap, ptr, head, len}`; the first word `i64::MIN` selects a B-tree
/// `{root, height, length}` whose keys are unique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DayMap {
    Small(DayWindow),
    Tree(BTreeMap<i32, [u64; 2]>),
}

impl DayMap {
    /// The rebuild of 0x3ceb880 (dex and spot windows) and 0x3cebeb0 (user
    /// windows): keep the entries from the first key >= `cutoff` on. A small
    /// window keeps the suffix after the binary-search partition point. A tree
    /// is split at `cutoff`; a kept part of at most 31 entries is returned in
    /// the small form with capacity equal to its length, a larger one stays a
    /// tree. The dropped part is freed.
    pub fn trim(&mut self, cutoff: i32) {
        match self {
            DayMap::Small(window) => {
                let keep = window.partition_point(|(day, _)| *day < cutoff);
                *window = window.split_off(keep);
            }
            DayMap::Tree(tree) => {
                let kept = tree.split_off(&cutoff);
                *self = if kept.len() <= DAY_MAP_SMALL_MAX {
                    let mut small = DayWindow::with_capacity(kept.len());
                    small.extend(kept);
                    DayMap::Small(small)
                } else {
                    DayMap::Tree(kept)
                };
            }
        }
    }
}

/// A dated window and the windows of the users visited after it: a perp dex
/// (window +0x2f8, users at +0x68/+0x70, stride 0x98, user window +0x28) or
/// the spot clearinghouse (window +0x4d0, users at +0x378/+0x380, stride
/// 0x70, user window +0x20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayOwner {
    pub window: DayMap,
    pub users: Vec<DayMap>,
}

/// One rebuild of the new-day step, in the target's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayVisit {
    Dex(usize),
    DexUser(usize, usize),
    Spot,
    SpotUser(usize),
}

/// The window part of the new-day step with the user visits included. For
/// each perp dex in registry order, 0x44732a0 rebuilds its window and then
/// every user's window (0x3ec18c0 -> 0x3674a40); then 0x3bfa110 does the same
/// for the spot clearinghouse (0x3ddbb40 -> 0x3674a40). The rayon visits are
/// in user order when run sequentially; the users are independent. The row
/// rotation is `begin_block_new_day`'s.
pub fn begin_block_new_day_windows(
    last_day: i32,
    today: i32,
    dexes: &mut [DayOwner],
    spot: &mut DayOwner,
    mut visit: impl FnMut(DayVisit, i32),
) -> NewDay {
    let outcome = new_day_cutoff(last_day, today);
    let NewDay::Rolled { cutoff } = outcome else {
        return outcome;
    };
    for (i, dex) in dexes.iter_mut().enumerate() {
        dex.window.trim(cutoff);
        visit(DayVisit::Dex(i), cutoff);
        for (j, user) in dex.users.iter_mut().enumerate() {
            user.trim(cutoff);
            visit(DayVisit::DexUser(i, j), cutoff);
        }
    }
    spot.window.trim(cutoff);
    visit(DayVisit::Spot, cutoff);
    for (j, user) in spot.users.iter_mut().enumerate() {
        user.trim(cutoff);
        visit(DayVisit::SpotUser(j), cutoff);
    }
    outcome
}

/// A perp dex row (0x510 bytes at owner +0x1338) as the step
/// `cancel_aggressive_orders_at_oi_cap` of 0x54a9c70 reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OiCapDex {
    /// Row +0x50. The row's assets are `index_word * 10000 + i`.
    pub index_word: u64,
    /// Row +0x10, the number of assets scanned.
    pub asset_count: u64,
    /// Row +0x378 holds `i64::MIN`; the price routine is then not asked.
    pub stored_set: bool,
    /// Word 0 of the 0x60-byte rows at +0x150 (length +0x158).
    pub prices: Vec<u64>,
}

/// Where the step panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OiCapStop {
    /// No perp dex (+0x1340 is 0); unwrap at clearinghouses.rs:11:29
    /// (0x54b58ee), before the guard.
    NoDex,
    /// `index_word * 10000` or `+ i` overflows: pdi.rs:32:14.
    AssetMul,
    AssetAdd,
    /// No book row `asset / 10000`: unwrap at perp_dex.rs:34:33.
    BookRow,
    /// No book `asset % 10000` in that row: books.rs:19:47.
    Book,
    /// No dex `asset / 10000`: unwrap at clearinghouses.rs:11:29.
    Dex,
    /// The fallback price row is out of bounds: oracle.rs:438:18.
    Price,
}

/// The step's external calls. The at-cap test (RE-006-oi-cap-at-cap-test-115)
/// belongs to another component.
pub trait OiCapHost {
    /// What the cancels of one book leave for the publisher.
    type Events;
    fn at_cap(&mut self, row: usize, asset: u64) -> bool;
    /// Zero means no price; the step then reads the dex's price row.
    fn price(&mut self, dex: usize, asset: u64) -> u64;
    /// 0x58f73d0: [`Exchange::cancel_aggressive_perp_orders`].
    fn cancel(&mut self, dex: usize, book: u64, price: u64) -> Self::Events;
    /// 0x593b2f0
    fn publish(&mut self, dex: usize, events: Self::Events);
}

/// The status of an order that the step cancels (the last argument of
/// 0x58e0fa0 at its call in 0x58f73d0).
pub const OI_CAP_CANCEL_CODE: u8 = 8;

impl Exchange {
    /// The resting orders more than 1% beyond `price` on the side of the
    /// taker: bids above it and asks below it. By user, then by order ID.
    /// 0x58f73d0 also goes over the stored orders of each user, but it looks
    /// every ID up in the book and so finds none of them.
    pub fn aggressive_perp_orders(&self, asset: PerpAsset, price: u64) -> Vec<(Address, u64)> {
        let orders = self.perp_books.get(&asset).map_or(vec![], |book| book.open_orders());
        let aggressive = |order: &&OrderRecord| {
            let above = order.limit_px.0 as f64 / price as f64 - 1.0;
            (if order.side == Side::Ask { -above } else { above }) > 0.01
        };
        let mut out: Vec<_> = orders.into_iter().filter(aggressive).map(|o| (o.user, o.oid)).collect();
        out.sort_unstable();
        out
    }

    /// 0x58f73d0. All orders are selected before the first cancel. One that
    /// went with the links of an earlier one is passed over.
    pub fn cancel_aggressive_perp_orders(
        &mut self,
        asset: PerpAsset,
        price: u64,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<Vec<CancelledPerpOrder>, OrderError> {
        let mut out = vec![];
        for (user, oid) in self.aggressive_perp_orders(asset, price) {
            out.extend(self.cancel_perp_order(asset, &user, oid, sink, &mut report)?);
        }
        Ok(out)
    }
}

/// The step `cancel_aggressive_orders_at_oi_cap` of begin_block 0x54a9c70
/// (0x54ab437..0x54abc85; bucket at owner +0x4ce8, the exchange clock).
/// `book_rows[d]` is the book count of book row `d` (owner +0x4638, 0x200-byte
/// rows, count at +0x10). Returns whether the guard admitted the step; the
/// bucket is stored before the scan, so it stays advanced after a later stop.
/// All markets at their cap are collected before the first cancel.
pub fn cancel_aggressive_orders_at_oi_cap(
    bucket: &mut Bucket,
    exchange_ms: u64,
    dexes: &[OiCapDex],
    book_rows: &[u64],
    host: &mut impl OiCapHost,
) -> Result<bool, OiCapStop> {
    if dexes.is_empty() {
        return Err(OiCapStop::NoDex);
    }
    if !bucket.advance(exchange_ms) {
        return Ok(false);
    }
    let mut candidates = Vec::new();
    for (row, dex) in dexes.iter().enumerate() {
        for i in 0..dex.asset_count {
            let asset = dex
                .index_word
                .checked_mul(10_000)
                .ok_or(OiCapStop::AssetMul)?
                .checked_add(i)
                .ok_or(OiCapStop::AssetAdd)?;
            if host.at_cap(row, asset) {
                candidates.push(asset);
            }
        }
    }
    for asset in candidates {
        let d = asset / 10_000;
        let book = asset % 10_000;
        let books = *usize::try_from(d)
            .ok()
            .and_then(|d| book_rows.get(d))
            .ok_or(OiCapStop::BookRow)?;
        if book >= books {
            return Err(OiCapStop::Book);
        }
        let dex = dexes.get(d as usize).ok_or(OiCapStop::Dex)?;
        let d = d as usize;
        let mut price = 0;
        if !dex.stored_set {
            price = host.price(d, asset);
        }
        if price == 0 {
            price = *dex.prices.get(book as usize).ok_or(OiCapStop::Price)?;
        }
        let events = host.cancel(d, book, price);
        host.publish(d, events);
    }
    Ok(true)
}

/// How a book's `user_states` map (book +0xe8) is stored: a B-tree behind the
/// niche word `i64::MIN`, or a sorted ring of 0x70-byte entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatesForm {
    Tree,
    Ring,
}

/// One `user_states` entry as the prune step reads it: the 20-byte user and
/// the length words of the value's `b` (+0x38) and `u` (+0x50) maps. The
/// value's `r` vector plays no part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneUser {
    pub user: [u8; 20],
    pub b_len: u64,
    pub u_len: u64,
}

/// The parts of a 0x120-byte book the step reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneBook {
    pub form: UserStatesForm,
    /// In user order.
    pub users: Vec<PruneUser>,
    /// Slab slots (+0x88, 0x110 bytes each): the state word at +0 and the
    /// user at +0xf8. Only the first `slab_len` (+0x90) are read.
    pub slab: Vec<(u64, [u8; 20])>,
    pub slab_len: usize,
}

/// A B-tree left with fewer entries than this is stored as a ring
/// (`cmp rax, 0x20; setb` at 0x4de14e8 / 0x4de35e8).
pub const USER_STATES_TREE_MIN: usize = 32;

/// The per-book work of 0x5942dc0 (perp) and 0x5943f40 (spot): an entry is
/// removed when its `b` and `u` lengths are both zero and no slab slot among
/// the first `slab_len` with a low state dword other than 2 (vacant) holds its
/// user. A tree then holding fewer than 32 entries becomes a ring, whether or
/// not anything was removed; a ring stays a ring. Returns the removed users.
pub fn prune_book_user_states(book: &mut PruneBook) -> Vec<[u8; 20]> {
    let held: BTreeSet<[u8; 20]> = book
        .slab
        .iter()
        .take(book.slab_len)
        .filter(|(state, _)| *state as u32 != 2)
        .map(|(_, user)| *user)
        .collect();
    let mut removed = vec![];
    book.users.retain(|entry| {
        let keep = entry.b_len != 0 || entry.u_len != 0 || held.contains(&entry.user);
        if !keep {
            removed.push(entry.user);
        }
        keep
    });
    if book.form == UserStatesForm::Tree && book.users.len() < USER_STATES_TREE_MIN {
        book.form = UserStatesForm::Ring;
    }
    removed
}

/// The step `prune_book_empty_user_states` of begin_block 0x54a9c70
/// (0x54abc85..0x54ac215; bucket at owner +0x4cf8, the exchange clock). When
/// the guard admits it, every book of every perp book row (owner +0x4638,
/// driver 0x5b3d500) and then every spot book (owner +0x4650, driver
/// 0x5b34420) is pruned. Returns whether the guard admitted the step.
pub fn prune_book_empty_user_states(
    bucket: &mut Bucket,
    exchange_ms: u64,
    perp_rows: &mut [Vec<PruneBook>],
    spot_books: &mut [PruneBook],
) -> bool {
    if !bucket.advance(exchange_ms) {
        return false;
    }
    for book in perp_rows.iter_mut().flatten().chain(spot_books.iter_mut()) {
        prune_book_user_states(book);
    }
    true
}

/// A gas-auction slot (0x40 bytes at owner +0x3a00, +0x3a40, +0x3a80; the
/// whole slot is absent when its first dword is 2). Field names describe how
/// the restart uses the words; +0x30 is never read or written by the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasAuction {
    /// Tag word +0 (1 = present) and +8.
    pub amount: Option<u64>,
    /// +0x10 (period) and +0x18 (last bucket).
    pub bucket: Bucket,
    /// +0x20
    pub multiplier: u64,
    /// +0x28, written by the restart.
    pub value: u64,
    /// +0x38
    pub fallback: u64,
}

impl GasAuction {
    /// The work 0x422d025..0x422d04e inside the timed wrapper 0x422cff0: a
    /// present amount times the multiplier replaces the value unless the
    /// product overflows (then the value is kept); with no amount the
    /// fallback does. The tag word is cleared in both cases (the amount word
    /// +8 is left as it was).
    pub fn restart(&mut self) {
        match self.amount.take() {
            Some(amount) => {
                if let Some(value) = amount.checked_mul(self.multiplier) {
                    self.value = value;
                }
            }
            None => self.value = self.fallback,
        }
    }
}

/// The step `gas_auction_restart` of begin_block 0x54a9c70
/// (0x54ac215..0x54ac48d), also inlined at 0x54b8b72 (copy 0x54b66b0) and
/// 0x2be1dbc (driver 0x2bdf8f0). The slots are visited +0x3a40, +0x3a00,
/// +0x3a80 (indices 1, 0, 2 of the address-ordered array); each present slot
/// advances its bucket on the argument time and calls the timed wrapper with
/// the decision, which restarts the auction only when it is set. Returns the
/// wrapper calls as (slot index, restarted).
pub fn restart_gas_auctions(
    slots: &mut [Option<GasAuction>; 3],
    argument_time: ExchangeTime,
) -> Vec<(usize, bool)> {
    let millis = argument_time.unix_millis();
    let mut calls = vec![];
    for i in [1, 0, 2] {
        if let Some(slot) = &mut slots[i] {
            let restart = slot.bucket.advance(millis);
            if restart {
                slot.restart();
            }
            calls.push((i, restart));
        }
    }
    calls
}

/// A token gas-auction row (0x50 bytes) of the list at owner +0x38e0
/// (`Option<Vec<_>>`, absent when the capacity word is `i64::MIN`). The
/// auction words are those of [`GasAuction`]; +0x30 indexes the spot token
/// records (0x158 bytes, precision byte +0x49) behind owner +0x90.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenGasAuction {
    pub auction: GasAuction,
    /// +0x30
    pub token: usize,
    /// +0x40..+0x45
    pub pending: [u8; 5],
    /// +0x45..+0x4a
    pub previous: [u8; 5],
}

/// One kept item of the collect 0x3d72dd0 (0x20 bytes): the row's position
/// in the list, the five bytes moved to `previous`, and the amount divided
/// by ten to the token's precision when the row had one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenGasAuctionRow {
    pub index: u64,
    pub previous: [u8; 5],
    pub amount: Option<f64>,
}

/// The bounds check of `l1/src/spot_meta.rs:119:33` (0x423090e / 0x3d732c6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenIndexOutOfRange {
    pub row: usize,
    pub token: usize,
}

/// Ten to the `precision`, by repeated multiplication: the table at
/// 0x7cab68 holds exactly these 256 values.
fn ten_to(precision: u8) -> f64 {
    (0..precision).fold(1.0_f64, |v, _| v * 10.0)
}

/// The collect 0x3d72dd0 run by begin_block 0x54a9c70 at 0x54ac527 (first
/// kept row through 0x42306f0, the rest through its copy inlined at
/// 0x3d72fd0). For each row in order: a present amount is scaled first
/// (and its token index checked, also when the bucket does not move); the
/// bucket advances on the argument time; the timed wrapper 0x422cff0 is
/// called with the decision (`on_call`), and when set the auction restarts,
/// `previous` takes `pending`, the first pending byte is cleared, and the row
/// is kept. Rows before a failed index check keep their changes.
pub fn restart_token_gas_auctions(
    rows: &mut [TokenGasAuction],
    argument_time: ExchangeTime,
    precisions: &[u8],
    mut on_call: impl FnMut(usize, bool),
) -> Result<Vec<TokenGasAuctionRow>, TokenIndexOutOfRange> {
    let millis = argument_time.unix_millis();
    let mut kept = vec![];
    for (i, row) in rows.iter_mut().enumerate() {
        let amount = match row.auction.amount {
            Some(amount) => {
                let precision = *precisions.get(row.token).ok_or(TokenIndexOutOfRange {
                    row: i,
                    token: row.token,
                })?;
                Some(amount as f64 / ten_to(precision))
            }
            None => None,
        };
        let restart = row.auction.bucket.advance(millis);
        on_call(i, restart);
        if restart {
            row.auction.restart();
            row.previous = row.pending;
            row.pending[0] = 0;
            kept.push(TokenGasAuctionRow {
                index: i as u64,
                previous: row.previous,
                amount,
            });
        }
    }
    Ok(kept)
}

/// The gate of the spot period step of begin_block 0x54a9c70
/// (0x54acdf4..0x54acee6), inlined at 0x54b96cb (copy 0x54b66b0) and
/// 0x2be28e6 (driver 0x2bdf8f0). `previous` is the time behind the third
/// context word, `now` the exchange time at owner +0x60, both as
/// (packed date, seconds, nanoseconds) words; `chain` is the byte at owner
/// +0xb9a (+0x170a in the copy layout). For byte 2 (Testnet) the step is due
/// when `hour * 60 + minute` of the two seconds words differ; dates and
/// nanoseconds are not read. For every other byte it is due when the previous
/// date is before today, as signed words. When due, the target calls
/// 0x3bf6950(spot clearinghouse +0x80, copy of now, chain, owner +0x3ad8).
pub fn spot_period_step_due(chain: u8, previous: [u32; 3], now: [u32; 3]) -> bool {
    if chain == 2 {
        let minute_of_day = |seconds: u32| (seconds / 3600) * 60 + (seconds / 60) % 60;
        minute_of_day(previous[1]) != minute_of_day(now[1])
    } else {
        (previous[0] as i32) < (now[0] as i32)
    }
}

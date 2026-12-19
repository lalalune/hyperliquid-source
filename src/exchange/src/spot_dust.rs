//! Per-user spot dust selection of node #115's spot period step.
//!
//! begin_block 0x54a9c70 calls the spot period step 0x3bf6950 when the gate
//! modelled by `begin_block::spot_period_step_due` is due. That step collects,
//! over the spot user states, the `Some` results of 0x38d9ee0, called once
//! per user with (spot clearinghouse, spot meta clone, the books at exchange
//! `+0x4648`, the chain byte, the exchange time). This module models
//! 0x38d9ee0; the run that backs it is
//! `research/work-items/RE-008-node115-begin-block-spot-dust-select/`.
//!
//! The name "dust" is an inference: the step selects, per user, the balances
//! smaller than one unit of the token's size decimals whose value is at most a
//! fixed amount, and the ledger status list carries "Spot Dust Conversion"
//! (`spot_status.rs`). [`collect_spot_dust`] models how 0x3bf6950 folds the
//! selections into the map it returns to begin_block
//! (`research/work-items/RE-008-node115-begin-block-spot-dust-collect/`);
//! [`dust_conversion`] models begin_block's loop over that map up to the
//! order it places (`research/work-items/RE-008-node115-begin-block-spot-dust-order/`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use node115_assets::meta::native_ticks::spot_relative;
use node115_assets::meta::tick_rows::SpotTicks;
use node115_base::l1_map::L1Map;

use crate::clock::ExchangeTime;

/// Users compared at 0x38d9f0d, 0x38d9f31 and 0x38d9f5d (20 bytes each:
/// `.rodata` 0x450f10 + 0x4557b0 and 0x4543c0 + 0x455bb0) and never selected.
pub const SKIPPED_USERS: [[u8; 20]; 3] = [[0; 20], [0xee; 20], [0xfe; 20]];

/// The 1,209,600.0 s (`.rodata` 0x4597b8) added to a token's deploy time on
/// the testnet path, through `Duration::from_secs_f64` 0x15ed960.
pub const TESTNET_WINDOW: Duration = Duration::from_secs(14 * 86_400);

/// Value limits (`0x5f5e100`, `0x3b9aca00`, `0x174876e800`).
pub const LIMIT: u64 = 100_000_000;
pub const TESTNET_NEW_LIMIT: u64 = 1_000_000_000;
pub const TESTNET_OLD_LIMIT: u64 = 100_000_000_000;

/// The chain byte of the Testnet variant.
pub const TESTNET: u8 = 2;

/// One row of the spot meta's token table (stride 0x158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DustToken {
    /// `+0x48`.
    pub sz_decimals: u8,
    /// `+0x49`.
    pub wei_decimals: u8,
    /// `+0x58`/`+0x60`: indices into the spot universe, searched in order.
    pub spots: Vec<u64>,
    /// `+0x120`: packed date, seconds and nanoseconds (valid Chrono words).
    pub deployed: [u32; 3],
}

/// A user's balance row, in the order of the user's token map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DustBalance {
    pub token: u64,
    pub total: u64,
    pub hold: u64,
}

/// What 0x38d9ee0 reads besides the user and their balances.
#[derive(Debug, Clone, Copy)]
pub struct DustMarkets<'a> {
    /// Spot clearinghouse `+0x0` (tag 1) / `+0x8`.
    pub native_token: Option<u64>,
    /// Spot clearinghouse `+0x5c8`: the users who opted out.
    pub opted_out: &'a BTreeSet<[u8; 20]>,
    pub tokens: &'a [DustToken],
    /// Quote token (`+0x8` of each 32-byte universe row).
    pub spot_quotes: &'a [u64],
    /// Best bid and ask of each spot book (0x46dfb90 on book `+0xa8`).
    pub best_prices: &'a [(u64, u64)],
    pub chain: u8,
    /// Valid Chrono words of the exchange time.
    pub now: [u32; 3],
}

/// The panics 0x38d9ee0 can reach, by Location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DustPanic {
    /// `l1/src/spot_meta.rs:119:33` (0x38da97e): no token row.
    TokenIndex,
    /// `l1/src/spot_meta.rs:590:25` (bounds check): a spot index past the universe.
    SpotIndex,
    /// `l1/src/books.rs:14:16` (bounds check): no book for the spot.
    BookIndex,
    /// `l1/src/spot_meta.rs:1206:57`, raised inside the value conversion
    /// 0x434f660 when `wei - sz` underflows or `10^(wei - sz)` overflows.
    /// 0x38d9ee0's own check of the same scale (0x38da927) comes after it.
    ValueScale,
}

fn scale(token: &DustToken) -> Result<u64, DustPanic> {
    token
        .wei_decimals
        .checked_sub(token.sz_decimals)
        .and_then(|d| 10u64.checked_pow(d.into()))
        .ok_or(DustPanic::ValueScale)
}

fn limit(markets: &DustMarkets<'_>, token: &DustToken) -> u64 {
    if markets.chain != TESTNET {
        return LIMIT;
    }
    let time = |words| ExchangeTime::from_words(words).expect("valid Chrono words");
    if time(markets.now) >= time(token.deployed).deadline(TESTNET_WINDOW) {
        TESTNET_OLD_LIMIT
    } else {
        TESTNET_NEW_LIMIT
    }
}

/// 0x38d9ee0: the `(token, total)` pairs selected for `user`, or `None` when
/// the user is skipped or nothing is selected.
pub fn select_spot_dust(
    markets: &DustMarkets<'_>,
    user: [u8; 20],
    balances: &[DustBalance],
) -> Result<Option<Vec<(u64, u64)>>, DustPanic> {
    if SKIPPED_USERS.contains(&user) || markets.opted_out.contains(&user) {
        return Ok(None);
    }
    let mut selected = Vec::new();
    for balance in balances {
        if balance.token == 0 || markets.native_token == Some(balance.token) {
            continue;
        }
        let token = usize::try_from(balance.token)
            .ok()
            .and_then(|i| markets.tokens.get(i))
            .ok_or(DustPanic::TokenIndex)?;
        let mut spot = None;
        for &s in &token.spots {
            let quote = usize::try_from(s)
                .ok()
                .and_then(|i| markets.spot_quotes.get(i))
                .ok_or(DustPanic::SpotIndex)?;
            if *quote == 0 {
                spot = Some(s);
                break;
            }
        }
        let Some(spot) = spot else { continue };
        let &(bid, ask) = usize::try_from(spot)
            .ok()
            .and_then(|i| markets.best_prices.get(i))
            .ok_or(DustPanic::BookIndex)?;
        let mid = (bid & ask) + ((bid ^ ask) >> 1);
        if bid == 0 || ask == 0 || mid == 0 {
            continue;
        }
        // 0x434f660: on overflow the amount is divided first.
        let factor = scale(token)?;
        let value = match balance.total.checked_mul(mid) {
            Some(product) => product / factor,
            None => match (balance.total / factor).checked_mul(mid) {
                Some(value) => value,
                None => continue,
            },
        };
        if balance.total == 0 || balance.total >= factor || value > limit(markets, token) {
            continue;
        }
        // 0x38da7d7: hold + total must not wrap and must not exceed total.
        if balance.hold.checked_add(balance.total) == Some(balance.total) {
            selected.push((balance.token, balance.total));
        }
    }
    Ok((!selected.is_empty()).then_some(selected))
}

/// What 0x3bf6950 returns: per token, the selected users and their amounts.
pub type DustGroups = L1Map<u64, L1Map<[u8; 20], u64>>;

/// 0x3bf6950 after its parallel collection: the per-user selections of
/// [`select_spot_dust`] over the user rows (spot clearinghouse `+0x370`), kept
/// in a map by user, are folded in user order and, per user, token order into
/// `token -> (user -> amount)`. A running total per token (0x3cd0da0 /
/// 0x3f14f20, `add` at 0x3bf7eb6) must not wrap: an amount that would wrap it
/// is left out of the result and out of the total (`jb` 0x3bf7ebb), and later
/// users of that token are still added.
///
/// A panic of the selection is reported for the first user row, in Vec order,
/// that raises one; the vectors of the collect packet raise none.
pub fn collect_spot_dust(
    markets: &DustMarkets<'_>,
    users: &[([u8; 20], Vec<DustBalance>)],
) -> Result<DustGroups, DustPanic> {
    let mut selections = BTreeMap::new();
    for (user, balances) in users {
        if let Some(selected) = select_spot_dust(markets, *user, balances)? {
            // The selection is itself a map by token (L1Map insert 0x3ce4890).
            selections.insert(*user, selected.into_iter().collect::<BTreeMap<_, _>>());
        }
    }
    let mut totals: BTreeMap<u64, u64> = BTreeMap::new();
    let mut groups = DustGroups::new();
    for (user, selected) in selections {
        for (token, amount) in selected {
            let total = totals.entry(token).or_insert(0);
            let Some(next) = total.checked_add(amount) else {
                continue;
            };
            *total = next;
            groups.entry(token).or_default().insert(user, amount);
        }
    }
    Ok(groups)
}

/// Chain byte for which begin_block caps the conversion value (`cmpb $0x3`
/// at 0x54ad460).
pub const CAPPED_CHAIN: u8 = 3;
/// The cap for token 1 (`0xe8d4a51000`) and for every other token
/// (`0x45d964b800`); a value equal to the cap passes.
pub const TOKEN1_VALUE_CAP: u64 = 1_000_000_000_000;
pub const VALUE_CAP: u64 = 300_000_000_000;
/// The fraction of the mid price the order is priced at (`0.5` at 0x459490),
/// then rounded (0x63efe40) and moved one tick up.
pub const MID_FRACTION: f64 = 0.5;

/// What begin_block's loop `0x54acf10..0x54ae021` does with one token group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DustConversion {
    /// No call for this group; the loop goes on with the next token.
    Skip,
    /// The sum is below one size unit: the spot clearinghouse calls at
    /// `0x54ad5e5..0x54ad639` (0x3bf61d0, 0x3bfc7e0, 0x3bfc100) follow.
    ZeroLots { px: u64 },
    /// The order handed to 0x54c9200 on the token's first spot with quote
    /// token 0, after 0x3bf61d0 / 0x3bfc7e0 (the byte argument is 0 and the
    /// stack argument 7 on every vector).
    Order { pair: u64, px: u64, size: u64 },
}

/// The bounds checks of the loop, by panic block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DustConversionPanic {
    /// 0x54af604: `Option::unwrap` on the token row (Location 0x64768d8).
    Token,
    /// 0x54b58d8: a spot index past the universe (Location 0x6476678).
    Spot,
    /// 0x54b58c9: no book for the spot (Location 0x64b6648).
    Book,
    /// 0x434f580 with `wei < sz` or an overflowing `10^(wei - sz)`; not
    /// reached by the vectors.
    Scale,
}

/// begin_block 0x54a9c70, `0x54ad0a3..0x54ad7b3`, for the group of `token`
/// with the selected `amounts` (0x3bf6950's map, in user order).
///
/// The sum is checked (0x4e36790; a wrap skips the group). The order price is
/// `spot_relative(ticks, pair, advance, mid, 0.5)`: `round(mid * 0.5)`,
/// clamped, at least 1, then one tick of 0x5a01310 above its tick multiple.
/// The size is the sum in whole size units (0x434f580). A product that wraps
/// skips the group, and so does a value above the cap on chain byte 3.
pub fn dust_conversion(
    markets: &DustMarkets<'_>,
    ticks: &SpotTicks<'_>,
    token: u64,
    amounts: &[u64],
) -> Result<DustConversion, DustConversionPanic> {
    let Some(sum) = amounts.iter().try_fold(0u64, |s, &a| s.checked_add(a)) else {
        return Ok(DustConversion::Skip);
    };
    let row = usize::try_from(token)
        .ok()
        .and_then(|i| markets.tokens.get(i))
        .ok_or(DustConversionPanic::Token)?;
    let mut pair = None;
    for &s in &row.spots {
        let quote = usize::try_from(s)
            .ok()
            .and_then(|i| markets.spot_quotes.get(i))
            .ok_or(DustConversionPanic::Spot)?;
        if *quote == 0 {
            pair = Some(s);
            break;
        }
    }
    let Some(pair) = pair else {
        return Ok(DustConversion::Skip);
    };
    let index = usize::try_from(pair).map_err(|_| DustConversionPanic::Book)?;
    let &(bid, ask) = markets
        .best_prices
        .get(index)
        .ok_or(DustConversionPanic::Book)?;
    let mid = (bid & ask) + ((bid ^ ask) >> 1);
    if bid == 0 || ask == 0 || mid == 0 {
        return Ok(DustConversion::Skip);
    }
    let px = spot_relative(ticks, index, true, mid, MID_FRACTION);
    let unit = scale(row).map_err(|_| DustConversionPanic::Scale)?;
    let size = sum / unit;
    let Some(value) = px.checked_mul(size) else {
        return Ok(DustConversion::Skip);
    };
    let cap = if token == 1 {
        TOKEN1_VALUE_CAP
    } else {
        VALUE_CAP
    };
    if markets.chain == CAPPED_CHAIN && value > cap {
        return Ok(DustConversion::Skip);
    }
    Ok(if size == 0 {
        DustConversion::ZeroLots { px }
    } else {
        DustConversion::Order { pair, px, size }
    })
}

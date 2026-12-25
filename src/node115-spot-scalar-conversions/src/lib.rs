//! Two node 115 scalar conversions using the spot metadata decimal difference.

pub mod indexed;
#[derive(Clone, Copy, Debug)]
pub struct Decimals {
    /// Bytes +0x48 and +0x49 of the 0x158-byte metadata row.
    pub field_48: u8,
    pub field_49: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    PairIndex,
    TokenIndex,
    DecimalScale,
}

pub struct Metadata<'a> {
    /// Token selector at +8 of each 32-byte pair record.
    pub pair_tokens: &'a [u64],
    pub tokens: &'a [Decimals],
}

impl Metadata<'_> {
    fn factor(&self, token: u64) -> Result<u64, Stop> {
        let row = usize::try_from(token)
            .ok()
            .and_then(|index| self.tokens.get(index))
            .ok_or(Stop::TokenIndex)?;
        let exponent = row
            .field_49
            .checked_sub(row.field_48)
            .ok_or(Stop::DecimalScale)?;
        10_u64
            .checked_pow(u32::from(exponent))
            .ok_or(Stop::DecimalScale)
    }

    /// 0x46aa2e0. The zero quotient becomes one after a successful calculation.
    /// A zero divisor or overflowing fallback product returns zero.
    pub fn scaled_ratio(&self, value: u64, token: u64, divisor: u64) -> Result<u64, Stop> {
        let factor = self.factor(token)?;
        if divisor == 0 {
            return Ok(0);
        }
        let quotient = if let Some(product) = value.checked_mul(factor) {
            product / divisor
        } else {
            let Some(product) = (value / divisor).checked_mul(factor) else {
                return Ok(0);
            };
            product
        };
        Ok(quotient.max(1))
    }

    /// 0x3c201e0. On product overflow the native path tries exact cancellation
    /// in operand order, then truncates the larger operand before multiplying.
    pub fn unscale_product(&self, lhs: u64, rhs: u64, pair: u64) -> Result<u64, Stop> {
        let token = usize::try_from(pair)
            .ok()
            .and_then(|index| self.pair_tokens.get(index))
            .ok_or(Stop::PairIndex)?;
        let factor = self.factor(*token)?;
        if let Some(product) = lhs.checked_mul(rhs) {
            return Ok(product / factor);
        }
        let (divide, other) = if lhs.is_multiple_of(factor) {
            (lhs, rhs)
        } else if rhs.is_multiple_of(factor) {
            (rhs, lhs)
        } else {
            (lhs.max(rhs), lhs.min(rhs))
        };
        Ok((divide / factor).checked_mul(other).unwrap_or(0))
    }
}

/// Success path at 0x22e5239. Source +0x48 is independent of the amount
/// quotient. Round to binary64 before scaling, including above 2^53.
pub fn scale_spot_field(raw: u64) -> f64 {
    (raw as f64) * 60.0
}

/// Selected fields produced by 0x2a80cb0 for the batch route at 0x2d36e42.
#[derive(Debug, PartialEq)]
pub struct BatchScalars {
    pub amount: f64,
    pub first_price: f64,
    pub second_price: f64,
    pub second_present: bool,
    pub side: u8,
    /// Output +0x50. Units inferred from the paired 60 and 1000 scales.
    pub interval: u64,
}

// 0x2a80eac: reject nonfinite products before the saturating cast.
// Dividing the original input by 60 loses the intermediate rounding.
fn interval(value: f64) -> u64 {
    let scaled = (value * 1000.0).round();
    if scaled.is_finite() {
        scaled as u64 / 60_000
    } else {
        0
    }
}

// Both binary64 tables round each successive multiplication.
fn divisor(exponent: u8) -> f64 {
    (0..exponent).fold(1.0, |v, _| v * 10.0)
}

/// Project the conversion result at rsp+0x210 onto the scalar fields of
/// the downstream record. None means a different producer branch. Assumes
/// intervening helpers return normally and metadata remains unchanged.
/// Pair rows supply token indices at +0 and +8, respectively.
pub fn batch_scalars(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    tokens: &[Decimals],
) -> Result<Option<BatchScalars>, Stop> {
    let Some(pair) = batch_pair(record) else {
        return Ok(None);
    };
    let word = |offset: usize| u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap());
    trigger_scalars(
        pair,
        word(32),
        word(8),
        word(48),
        record[16] & 1,
        f64::from_bits(word(40)),
        pairs,
        tokens,
    )
    .map(Some)
}

// 0x2a80cb0 accepts a stored trigger as well as the freshly decoded batch.
// Only the batch producer masks the side byte.
fn trigger_scalars(
    pair: u64,
    quantity: u64,
    first: u64,
    second: u64,
    side: u8,
    seconds: f64,
    pairs: &[[u64; 2]],
    tokens: &[Decimals],
) -> Result<BatchScalars, Stop> {
    let [base, quote] = *pairs.get(pair as usize).ok_or(Stop::PairIndex)?;
    let token = |i: u64| tokens.get(i as usize).ok_or(Stop::TokenIndex);
    let amount = if quantity == 0 {
        0.0
    } else {
        quantity as f64 / divisor(token(base)?.field_48)
    };
    // Even zero prices go through both lookups and checked subtraction.
    let exponent = token(quote)?
        .field_49
        .checked_sub(token(base)?.field_48)
        .ok_or(Stop::DecimalScale)?;
    let scale = divisor(exponent);
    Ok(BatchScalars {
        amount,
        first_price: first as f64 / scale,
        second_price: second as f64 / scale,
        second_present: second != 0,
        side,
        interval: interval(seconds),
    })
}

/// Empty or singleton tables at metadata +0x48, projected onto the
/// fields consulted by the lookup at 0x3c087b0.
#[derive(Clone, Copy, Debug)]
pub struct AssetLinks {
    /// First row fields +8 and +16 (base token and linked identifier).
    pub token: Option<[u64; 2]>,
    /// Second row fields +0x98, +0x18 and +0x38 (identifier and sides).
    pub sides: Option<[u64; 3]>,
}

/// Normal-return key at output +0x10 of the same route as batch_scalars.
/// Requires both lookup tables to have at most one row. The key is
/// prepared before decimal validation and is independent of the quote.
pub fn batch_asset_key(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    links: AssetLinks,
) -> Result<Option<String>, Stop> {
    let Some(pair) = batch_pair(record) else {
        return Ok(None);
    };
    pair_asset_key(pair, pairs, links).map(Some)
}

fn pair_asset_key(pair: u64, pairs: &[[u64; 2]], links: AssetLinks) -> Result<String, Stop> {
    let [base, _] = *pairs.get(pair as usize).ok_or(Stop::PairIndex)?;
    const OFFSET: u64 = 100_000_000;
    let mut index = pair;
    if let (Some([key, value]), Some([id, first, second])) = (links.token, links.sides)
        && key == base
        && value == id
        && (base == first || base == second)
    {
        let side = u64::from(base != first);
        index = value.saturating_mul(10).saturating_add(OFFSET + side);
    }
    Ok(match index {
        0 => "PURR/USDC".into(),
        1..OFFSET => format!("@{index}"),
        _ => format!("#{}", index - OFFSET),
    })
}

fn batch_pair(record: &[u8; 64]) -> Option<u64> {
    (record[..2] == 0x1a2u16.to_le_bytes() && record[16] != 2)
        .then(|| u64::from_le_bytes(record[24..32].try_into().unwrap()))
}

/// Numeric fields returned by 0x2a81550. When +0 is zero the +8
/// payload is inactive. No price is then read from the metadata.
#[derive(Debug, PartialEq)]
pub struct SideTwoScalars {
    pub price: Option<f64>,
    pub amount: f64,
    pub additional_amount: f64,
    pub fixed_eight: f64,
    pub interval: u64,
}

/// Project the first 64 bytes of the converter argument. Assumes stable
/// metadata and successful key construction. Quantities at +8 and +48
/// each require the base exponent only when nonzero.
pub fn side_two_scalars(
    input: &[u8; 64],
    pairs: &[[u64; 2]],
    tokens: &[Decimals],
) -> Result<SideTwoScalars, Stop> {
    let word = |offset: usize| u64::from_le_bytes(input[offset..offset + 8].try_into().unwrap());
    let [base, quote] = *pairs.get(word(0) as usize).ok_or(Stop::PairIndex)?;
    let token = |index: u64| tokens.get(index as usize).ok_or(Stop::TokenIndex);
    let quantity = |value: u64| -> Result<f64, Stop> {
        if value == 0 {
            return Ok(0.0);
        }
        Ok(value as f64 / divisor(token(base)?.field_48))
    };
    let amount = quantity(word(8))?;
    let additional_amount = quantity(word(48))?;
    let interval = interval(f64::from_bits(word(16)));
    let price = match word(24) {
        0 => None,
        value => {
            let exponent = token(quote)?
                .field_49
                .checked_sub(token(base)?.field_48)
                .ok_or(Stop::DecimalScale)?;
            Some(value as f64 / divisor(exponent))
        }
    };
    Ok(SideTwoScalars {
        price,
        amount,
        additional_amount,
        fixed_eight: word(56) as f64 / 100_000_000.0,
        interval,
    })
}

/// Tag 418 with side 2 reaches 0x2d2e170, which supplies two zero
/// quantities at +48 and +56. Timestamp +40 is unused by this projection.
pub fn batch_side_two(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    tokens: &[Decimals],
) -> Result<Option<SideTwoScalars>, Stop> {
    if record[..2] != 0x1a2u16.to_le_bytes() || record[16] != 2 {
        return Ok(None);
    }
    let mut input = [0; 64];
    input[..40].copy_from_slice(&record[24..]);
    side_two_scalars(&input, pairs, tokens).map(Some)
}

/// Tag 418 after a successful lookup in 0x2d301b0. The caller supplies
/// the selected 104-byte value (excluding the ring key) and the rows
/// referenced at event +16. Assumes overflow diagnostics return normally.
pub fn accumulate_side_two(value: &mut [u8; 104], rows: &[[u8; 648]]) {
    accumulate_reporting(value, rows, |_| {});
}

/// Tag 418 diagnostic sites, in terms of the overflowing addition.
/// Repeated overflows at the same site each emit a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuantityOverflow {
    RowAmount,
    RowFixed,
    StoredAmount,
    StoredFixed,
}

fn accumulate_reporting(
    value: &mut [u8; 104],
    rows: &[[u8; 648]],
    mut report: impl FnMut(QuantityOverflow),
) {
    fn read(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }

    let mut add = |a: u64, b, site| {
        a.checked_add(b).unwrap_or_else(|| {
            report(site);
            u64::MAX
        })
    };
    let Some(first) = rows.first() else { return };
    let mut amount = 0u64;
    let mut fixed = 0u64;
    for row in rows {
        // Both diagnostics precede the key check at 0x2d30688.
        amount = add(amount, read(row, 608), QuantityOverflow::RowAmount);
        fixed = add(fixed, read(row, 616), QuantityOverflow::RowFixed);
        if row[600..608] != first[600..608] {
            return;
        }
    }
    // The predicate applies to the totals, not to individual rows.
    if amount == 0 || amount > fixed {
        return;
    }
    for (offset, delta, site) in [
        (48, amount, QuantityOverflow::StoredAmount),
        (56, fixed, QuantityOverflow::StoredFixed),
    ] {
        let next = add(read(value, offset), delta, site);
        value[offset..offset + 8].copy_from_slice(&next.to_le_bytes());
    }
}

/// Sorted ring variant at 0x2d30277. Each key precedes a converter argument.
pub type SideTwoRing = std::collections::VecDeque<(u64, [u8; 104])>;

/// Logical index or insertion position, including across the physical split.
#[inline(never)]
pub fn side_two_position(ring: &SideTwoRing, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|row| row.0.cmp(key))
}

/// Project the tag 418 ring path through the two quantity stores.
/// A miss leaves the ring untouched. The return indicates a lookup hit,
/// even when the aggregate contributes zero.
pub fn accumulate_side_two_ring(ring: &mut SideTwoRing, key: u64, rows: &[[u8; 648]]) -> bool {
    let Ok(index) = side_two_position(ring, &key) else {
        return false;
    };
    accumulate_side_two(&mut ring[index].1, rows);
    true
}

/// Logical alternatives selected by the descriptor at 0x2d301fe.
/// Rust container layouts are not an ABI for captured memory.
pub enum SideTwoStore {
    Ring(SideTwoRing),
    Tree(std::collections::BTreeMap<u64, [u8; 104]>),
}

impl SideTwoStore {
    /// Both internal and leaf keys carry values. A miss never inserts.
    pub fn selected(&mut self, key: u64) -> Option<&mut [u8; 104]> {
        match self {
            Self::Ring(ring) => {
                let index = side_two_position(ring, &key).ok()?;
                Some(&mut ring[index].1)
            }
            Self::Tree(tree) => tree.get_mut(&key),
        }
    }

    /// Tag 418 through the stores preceding the call at 0x2d3042c.
    pub fn accumulate(&mut self, key: u64, rows: &[[u8; 648]]) -> bool {
        let Some(value) = self.selected(key) else {
            return false;
        };
        accumulate_side_two(value, rows);
        true
    }
}

/// Numeric effects only. Formatting and downstream calls are omitted.
#[derive(Debug, PartialEq)]
pub enum QuantityEffect {
    Missing,
    Accumulated,
    Bypassed,
    Converted(SideTwoScalars),
}

impl SideTwoStore {
    /// Event dispatch in 0x2d301b0 assuming successful formatting.
    /// For tag 200, word is event +8. For tag 418, rows are the slice
    /// at +16/+24. Other tags use neither in this projection.
    pub fn event_quantities(
        &mut self,
        key: u64,
        tag: u16,
        word: u64,
        rows: &[[u8; 648]],
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
    ) -> Result<QuantityEffect, Stop> {
        let Some(value) = self.selected(key) else {
            return Ok(QuantityEffect::Missing);
        };
        match tag {
            418 => {
                accumulate_side_two(value, rows);
                Ok(QuantityEffect::Accumulated)
            }
            // A register BT uses the low six bits. The nonnegative
            // fallback index 2 is clear in the same mask.
            200 if word >> 63 == 0 || (0x07fc_02f9u64 >> (word & 63)) & 1 == 0 => {
                Ok(QuantityEffect::Bypassed)
            }
            _ => side_two_scalars(value[..64].try_into().unwrap(), pairs, tokens)
                .map(QuantityEffect::Converted),
        }
    }
}

/// Active bytes passed at 0x2d31455 or 0x2d31517, before callee effects.
#[derive(Debug, PartialEq, Eq)]
pub enum SideTwoAction {
    Signal(u64),
    Queue([u8; 40]),
}

/// On a second lookup hit, supply the already resolved 12-byte time.
/// Unlike the display interval, the limit uses whole minutes truncated
/// directly from binary64 seconds, rejecting non-normal quotients.
pub fn advance_side_two(
    value: &mut [u8; 104],
    key: u64,
    time: [u8; 12],
    account: [u8; 20],
) -> SideTwoAction {
    value[72..84].copy_from_slice(&time);
    let word = |offset: usize| u64::from_le_bytes(value[offset..offset + 8].try_into().unwrap());
    let count = word(64).saturating_add(1);
    let reached = word(48) >= word(8);
    let minutes = f64::from_bits(word(16)) / 60.0;
    let whole = if minutes.is_normal() {
        minutes as u64
    } else {
        0
    };
    let limit = whole.saturating_mul(2).saturating_add(1);
    value[64..72].copy_from_slice(&count.to_le_bytes());
    if reached || count > limit {
        SideTwoAction::Signal((1 << 63) + 2)
    } else {
        let mut entry = [0; 40];
        entry[..8].copy_from_slice(&key.to_le_bytes());
        entry[8..20].copy_from_slice(&time);
        entry[20..].copy_from_slice(&account);
        SideTwoAction::Queue(entry)
    }
}

/// Packed clock words: date (year << 13 | ordinal << 4 | flags), seconds
/// of the day, and nanoseconds (1e9 or more inside a leap second).
type Clock = [u32; 3];

/// Selected at 0x2d310ee/0x2d31318 when a date leaves years -262143..=262142.
const CLOCK_MAX: Clock = [0x7fff_d6de, 86_399, 999_999_999];
const NANOS: i64 = 1_000_000_000;

/// Days from 0001-01-01 (day 0, a Monday) to 1 January of `year`.
fn days_before(year: i64) -> i64 {
    let p = year - 1;
    365 * p + p.div_euclid(4) - p.div_euclid(100) + p.div_euclid(400)
}

fn date_word(year: i64, ordinal: i64) -> u32 {
    let common = year % 4 != 0 || (year % 100 == 0 && year % 400 != 0);
    // Weekday of the previous 31 December, Monday encoded as 7.
    let weekday = ((days_before(year) - 1).rem_euclid(7) + 6) % 7 + 1;
    (year as u32) << 13 | (ordinal as u32) << 4 | u32::from(common) << 3 | weekday as u32
}

fn day_of(date: u32) -> i64 {
    days_before(i64::from(date as i32 >> 13)) + i64::from(date >> 4 & 511) - 1
}

fn date_at(day: i64) -> Option<u32> {
    let (cycles, rest) = (day.div_euclid(146_097), day.rem_euclid(146_097));
    let before = |y: i64| 365 * y + y / 4 - y / 100 + y / 400;
    let mut y = (rest / 365).min(399);
    while before(y) > rest {
        y -= 1;
    }
    let year = cycles * 400 + y + 1;
    (-262_143..=262_142)
        .contains(&year)
        .then(|| date_word(year, rest - before(y) + 1))
}

/// Add a duration with `add` below 1e9 nanoseconds. Here it is 30 s or
/// more, or zero added to a clock outside a leap second, so a leap second
/// is always left first. 0x162a9a0 would keep a shorter addition inside it.
fn clock_add([date, seconds, nanos]: Clock, secs: i64, add: i64) -> Option<Clock> {
    let mut frac = i64::from(nanos);
    if frac >= NANOS {
        frac -= NANOS;
    }
    let mut total = i64::from(seconds) + secs;
    frac += add;
    if frac >= NANOS {
        frac -= NANOS;
        total += 1;
    }
    let date = date_at(day_of(date) + total.div_euclid(86_400))?;
    Some([date, total.rem_euclid(86_400) as u32, frac as u32])
}

/// Signed binary64 seconds from `earlier` to `later`: whole seconds plus
/// nanoseconds / 1e9, a leap second counting once.
fn seconds_between(later: Clock, earlier: Clock) -> f64 {
    let mut secs = (day_of(later[0]) - day_of(earlier[0])) * 86_400 + i64::from(later[1])
        - i64::from(earlier[1]);
    if later[1] > earlier[1] && i64::from(earlier[2]) >= NANOS {
        secs += 1;
    } else if later[1] < earlier[1] && i64::from(later[2]) >= NANOS {
        secs -= 1;
    }
    let frac = i64::from(later[2]) - i64::from(earlier[2]);
    let (mut secs, mut frac) = (secs + frac.div_euclid(NANOS), frac.rem_euclid(NANOS));
    if secs < 0 && frac > 0 {
        secs += 1;
        frac -= NANOS;
    }
    secs as f64 + frac as f64 / 1e9
}

/// Clock candidates of [0x2d30fda, 0x2d31338) for the stored clock (value
/// +72) and the context clock (context +96). The first is 30 s after the
/// stored clock. The adjusted one adds whole 30 s periods, rounded up, to
/// reach the context. Durations cap at i64::MAX nanoseconds, and dates
/// past the year range give CLOCK_MAX. Valid clocks are assumed.
/// Returns [first, context, adjusted] for dispatch_quantities.
pub fn side_two_times(stored: [u8; 12], context: [u8; 12]) -> [[u8; 12]; 3] {
    let words = |b: [u8; 12]| -> Clock {
        [0, 4, 8].map(|i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()))
    };
    let bytes = |c: Clock| {
        let mut b = [0; 12];
        for (dst, word) in b.chunks_exact_mut(4).zip(c) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        b
    };
    let first = clock_add(words(stored), 30, 0).unwrap_or(CLOCK_MAX);
    let periods = (seconds_between(words(context), first).max(0.0) / 30.0).ceil();
    let nanos = (u128::from((periods * 30.0) as u64) * NANOS as u128).min(i64::MAX as u128) as i64;
    let adjusted = clock_add(first, nanos / NANOS, nanos % NANOS).unwrap_or(CLOCK_MAX);
    [bytes(first), context, bytes(adjusted)]
}

fn scheduled_time(first: [u8; 12], context_time: [u8; 12], adjusted: [u8; 12]) -> [u8; 12] {
    // 0x2d31122 compares the first word signed, then two unsigned.
    let order = |t: [u8; 12]| {
        (
            i32::from_le_bytes(t[..4].try_into().unwrap()),
            u32::from_le_bytes(t[4..8].try_into().unwrap()),
            u32::from_le_bytes(t[8..].try_into().unwrap()),
        )
    };
    if order(first) < order(context_time) {
        adjusted
    } else {
        first
    }
}

/// Decoded caller inputs. The account identifies this store. The key
/// selects a value within it. Rows are used only for tag 418.
pub struct SideTwoEvent<'a> {
    pub account: [u8; 20],
    pub key: u64,
    pub tag: u16,
    pub word: u64,
    pub rows: &'a [[u8; 648]],
}

impl SideTwoStore {
    /// Join the two lookups at 0x2d301b0 and 0x2d30eb0 under stable
    /// storage. Supply both time helper results, and context +96, as
    /// side_two_times returns them. Stops before the final signal or
    /// queue call.
    pub fn dispatch_quantities(
        &mut self,
        event: SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        first: [u8; 12],
        context_time: [u8; 12],
        adjusted: [u8; 12],
    ) -> Result<(QuantityEffect, Option<SideTwoAction>), Stop> {
        let effect =
            self.event_quantities(event.key, event.tag, event.word, event.rows, pairs, tokens)?;
        let action = match effect {
            QuantityEffect::Accumulated | QuantityEffect::Bypassed => {
                let time = scheduled_time(first, context_time, adjusted);
                self.selected(event.key)
                    .map(|value| advance_side_two(value, event.key, time, event.account))
            }
            QuantityEffect::Missing | QuantityEffect::Converted(_) => None,
        };
        Ok((effect, action))
    }
}

/// Successful second-store removal at 0x2d2d6b4. The caller passes
/// the value to 0x2a81550 after testing the side discriminator.
#[derive(Debug, PartialEq, Eq)]
pub struct RemovedQuantity {
    pub value: [u8; 104],
    pub cleanup_account: bool,
}

/// Signal continuation with the first store exhausted (0x2d2d04e)
/// and the account already resolved to a sorted second-store ring.
/// Error 212 also covers a removed value with the absent niche at +34.
/// In that case deletion stands but the account cleanup path is skipped.
pub fn remove_side_two(ring: &mut SideTwoRing, key: u64) -> Result<RemovedQuantity, u16> {
    let index = side_two_position(ring, &key).map_err(|_| 212u16)?;
    let (_, value) = ring.remove(index).unwrap();
    if value[34] == 2 {
        return Err(212);
    }
    Ok(RemovedQuantity {
        value,
        cleanup_account: ring.is_empty(),
    })
}

/// First two words of the side-two queue. Buffer addresses are opaque tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueStorage {
    pub capacity: u64,
    pub buffer: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrowthStop {
    Capacity,
    Allocation { alignment: u64, bytes: u64 },
}

impl QueueStorage {
    /// Full-queue branch at 0x24b9700, through the error split at 0x141e264.
    /// The callback receives an old buffer only on reallocation. It models
    /// preservation of previous rows and returns zero on failure. Length
    /// and row writes belong to the caller after a successful return.
    pub fn grow(
        &mut self,
        allocate: impl FnOnce(Option<u64>, u64) -> u64,
    ) -> Result<(), GrowthStop> {
        let capacity = self
            .capacity
            .checked_mul(2)
            .ok_or(GrowthStop::Capacity)?
            .max(4);
        // The native row has 8-byte alignment even though our serialized
        // [u8; 40] heap used for the ordering model has byte alignment.
        let count = usize::try_from(capacity).map_err(|_| GrowthStop::Capacity)?;
        let layout = std::alloc::Layout::array::<[u64; 5]>(count)
            .map_err(|_| GrowthStop::Capacity)?;
        let bytes = layout.size() as u64;
        let buffer = allocate((self.capacity != 0).then_some(self.buffer), bytes);
        if buffer == 0 {
            return Err(GrowthStop::Allocation {
                alignment: layout.align() as u64,
                bytes,
            });
        }
        *self = Self { capacity, buffer };
        Ok(())
    }
}

/// The 40-byte queue at owner +0 precedes the account table at +24.
/// Input must already satisfy the minimum-heap order. Allocation is
/// assumed to succeed, as on the normal return path of 0x24b96e0.
#[inline(never)]
pub fn enqueue_side_two(heap: &mut Vec<[u8; 40]>, entry: &[u8; 40]) {
    fn priority(row: &[u8; 40]) -> (i32, u32, u32, &[u8], u64) {
        (
            i32::from_le_bytes(row[8..12].try_into().unwrap()),
            u32::from_le_bytes(row[12..16].try_into().unwrap()),
            u32::from_le_bytes(row[16..20].try_into().unwrap()),
            &row[20..],
            u64::from_le_bytes(row[..8].try_into().unwrap()),
        )
    }
    let mut index = heap.len();
    heap.push(*entry);
    while index != 0 {
        let parent = (index - 1) / 2;
        if priority(&heap[parent]) <= priority(entry) {
            break;
        }
        heap[index] = heap[parent];
        index = parent;
    }
    heap[index] = *entry;
}

#[derive(Debug, PartialEq, Eq)]
pub enum QuantityContinuation {
    NoAction,
    Queued,
    RingRemoval(Result<RemovedQuantity, u16>),
    TreeRemoval(Result<RemovedQuantity, u16>),
    /// Converted route, [0x2d3047e, 0x2d3062e): the tag-4 record (not
    /// modelled) is appended first, then 0x2d2d020 receives the owner,
    /// account and key as at 0x2d32b38. An error result is only dropped.
    ConvertedRemoval(Result<RemovedQuantity, u16>),
}

impl SideTwoStore {
    // Insertion tests the old length, removal tests the new length.
    // An absent value terminates collection in both callers.
    fn demote_small_tree(&mut self) -> bool {
        let Self::Tree(tree) = self else {
            return false;
        };
        if tree.len() >= 32 {
            return false;
        }
        let mut ring = SideTwoRing::with_capacity(tree.len());
        ring.extend(
            std::mem::take(tree)
                .into_iter()
                .take_while(|(_, v)| v[34] != 2),
        );
        let empty = ring.is_empty();
        *self = Self::Ring(ring);
        empty
    }

    /// Commit the staged value to the resolved account (0x2d2e434).
    /// Assumes unique sorted keys. Only a miss at 64 or more ring rows
    /// triggers promotion. Reusing a sequence replaces the entire value.
    pub fn store_quantity(&mut self, sequence: u64, value: [u8; 104]) {
        self.demote_small_tree();
        if let Self::Ring(ring) = self {
            match side_two_position(ring, &sequence) {
                Ok(i) => {
                    ring[i].1 = value;
                    return;
                }
                Err(i) if ring.len() < 64 => {
                    ring.insert(i, (sequence, value));
                    return;
                }
                Err(_) => *self = Self::Tree(std::mem::take(ring).into_iter().collect()),
            }
        }
        if let Self::Tree(tree) = self {
            tree.insert(sequence, value);
        }
    }

    /// Remove from a resolved second store. At 0x2d2d417 even a miss
    /// can demote a small tree. Collection ends at the first absent
    /// value (0x237a6b6), before the removed value is checked.
    pub fn remove_quantity(&mut self, key: u64) -> Result<RemovedQuantity, u16> {
        let tree = match self {
            Self::Tree(tree) => tree,
            Self::Ring(ring) => return remove_side_two(ring, key),
        };
        let removed = tree.remove(&key);
        let cleanup_account = self.demote_small_tree();
        let value = removed.filter(|v| v[34] != 2).ok_or(212u16)?;
        Ok(RemovedQuantity {
            value,
            cleanup_account,
        })
    }

    /// Continue the second lookup under the same assumptions as
    /// dispatch_quantities and remove_side_two. Times are the first
    /// candidate, context time and adjusted candidate, in that order.
    /// Only a lookup miss takes no action.
    pub fn schedule_quantities(
        &mut self,
        event: SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        [first, context, adjusted]: [[u8; 12]; 3],
        heap: &mut Vec<[u8; 40]>,
    ) -> Result<(QuantityEffect, QuantityContinuation), Stop> {
        let key = event.key;
        let (effect, action) =
            self.dispatch_quantities(event, pairs, tokens, first, context, adjusted)?;
        let next = match action {
            None if matches!(effect, QuantityEffect::Converted(_)) => {
                QuantityContinuation::ConvertedRemoval(self.remove_quantity(key))
            }
            None => QuantityContinuation::NoAction,
            Some(SideTwoAction::Queue(entry)) => {
                enqueue_side_two(heap, &entry);
                QuantityContinuation::Queued
            }
            Some(SideTwoAction::Signal(_)) => match self {
                Self::Ring(ring) => QuantityContinuation::RingRemoval(remove_side_two(ring, key)),
                Self::Tree(_) => QuantityContinuation::TreeRemoval(self.remove_quantity(key)),
            },
        };
        Ok((effect, next))
    }
}

/// Side-two fields of the tag-4 journal entry at 0x2d32d53.
/// The stored context and the account passed by the caller are distinct.
#[derive(Debug, PartialEq)]
pub struct TerminalEntry {
    pub asset: String,
    pub scalars: SideTwoScalars,
    pub timestamp_ms: u64,
    pub context: [u8; 20],
    pub flags: [u8; 3],
    pub key: u64,
    pub clock: [u8; 12],
    pub account: [u8; 20],
}

impl TerminalEntry {
    /// Project active bytes only. Skip the native string descriptor,
    /// inactive payloads, padding and the unused tail of the union.
    pub fn write_fields(&self, dst: &mut [u8; 712]) {
        self.write_with_signal(dst, (1 << 63) + 2);
    }

    fn from_value(
        v: &[u8; 104],
        asset: String,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        key: u64,
        clock: [u8; 12],
        account: [u8; 20],
    ) -> Result<Self, Stop> {
        Ok(Self {
            asset,
            scalars: side_two_scalars(v[..64].try_into().unwrap(), pairs, tokens)?,
            timestamp_ms: u64::from_le_bytes(v[40..48].try_into().unwrap()),
            context: v[84..].try_into().unwrap(),
            flags: [v[34], v[32], v[33]],
            key,
            clock,
            account,
        })
    }

    fn write_with_signal(&self, dst: &mut [u8; 712], signal: u64) {
        let q = &self.scalars;
        let mut word = |i, v: u64| dst[i..i + 8].copy_from_slice(&v.to_le_bytes());
        word(0, 4);
        word(8, u64::from(q.price.is_some()));
        if let Some(price) = q.price {
            word(16, price.to_bits());
        }
        word(64, q.amount.to_bits());
        word(72, q.additional_amount.to_bits());
        word(80, q.fixed_eight.to_bits());
        word(88, q.interval);
        word(96, self.timestamp_ms);
        word(128, signal);
        word(152, self.key);
        dst[56] = 2;
        dst[104..124].copy_from_slice(&self.context);
        dst[124..127].copy_from_slice(&self.flags);
        dst[160..172].copy_from_slice(&self.clock);
        dst[172..192].copy_from_slice(&self.account);
    }
}

impl SideTwoStore {
    /// Continue scheduling through the side-two call at 0x2d32c50.
    /// Empty or singleton links, successful allocation and outer cleanup
    /// assumed. A conversion stop after removal leaves the deletion in place.
    pub fn process_quantities(
        &mut self,
        event: SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        links: AssetLinks,
        times: [[u8; 12]; 3],
        heap: &mut Vec<[u8; 40]>,
    ) -> Result<(QuantityEffect, QuantityContinuation, Option<TerminalEntry>), Stop> {
        self.process_with_key(event, pairs, tokens, times, heap, |pair| {
            pair_asset_key(pair, pairs, links)
        })
    }

    fn process_with_key<E: From<Stop>>(
        &mut self,
        event: SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        times: [[u8; 12]; 3],
        heap: &mut Vec<[u8; 40]>,
        asset: impl FnOnce(u64) -> Result<String, E>,
    ) -> Result<(QuantityEffect, QuantityContinuation, Option<TerminalEntry>), E> {
        let key = event.key;
        let account = event.account;
        let clock = times[1];
        let (effect, next) = self.schedule_quantities(event, pairs, tokens, times, heap)?;
        let entry = match &next {
            QuantityContinuation::TreeRemoval(Ok(r)) | QuantityContinuation::RingRemoval(Ok(r)) => {
                let v = &r.value;
                let pair = u64::from_le_bytes(v[..8].try_into().unwrap());
                Some(TerminalEntry::from_value(
                    v,
                    asset(pair)?,
                    pairs,
                    tokens,
                    key,
                    clock,
                    account,
                )?)
            }
            _ => None,
        };
        Ok((effect, next, entry))
    }
}

/// Outer map at owner +24. Keys compare as twenty unsigned bytes.
/// As with SideTwoStore, ring entries must be sorted and unique.
pub enum SideTwoAccounts {
    Ring(std::collections::VecDeque<([u8; 20], SideTwoStore)>),
    Tree(std::collections::BTreeMap<[u8; 20], SideTwoStore>),
}

impl SideTwoAccounts {
    fn demote_small_tree(&mut self) {
        if let Self::Tree(tree) = self {
            if tree.len() < 32 {
                *self = Self::Ring(std::mem::take(tree).into_iter().collect());
            }
        }
    }

    /// Second-store branch of 0x2d2d020, after the first store returned
    /// tag two. This lookup never inserts a vacant account. Only a
    /// successful final removal reaches the outer erase at 0x2d2d743.
    pub fn remove_quantity(&mut self, account: [u8; 20], key: u64) -> Result<RemovedQuantity, u16> {
        let removed = match self {
            Self::Ring(rows) => {
                let index = rows
                    .binary_search_by_key(&account, |row| row.0)
                    .map_err(|_| 212u16)?;
                let removed = rows[index].1.remove_quantity(key)?;
                if removed.cleanup_account {
                    rows.remove(index);
                }
                removed
            }
            Self::Tree(tree) => {
                let mut entry = match tree.entry(account) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry,
                    _ => return Err(212),
                };
                let removed = entry.get_mut().remove_quantity(key)?;
                if removed.cleanup_account {
                    entry.remove();
                    self.demote_small_tree();
                }
                removed
            }
        };
        Ok(removed)
    }

    /// Entry at 0x2dba200 followed by or_default at 0x2423d30.
    /// Even a subsequent quantity miss leaves a newly inserted account.
    pub fn account(&mut self, key: [u8; 20]) -> &mut SideTwoStore {
        let empty = || SideTwoStore::Ring(SideTwoRing::new());
        self.demote_small_tree();
        let mut index = 0;
        if let Self::Ring(rows) = self {
            match rows.binary_search_by_key(&key, |row| row.0) {
                Ok(i) => index = i,
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (key, empty()));
                    index = i;
                }
                Err(_) => *self = Self::Tree(std::mem::take(rows).into_iter().collect()),
            }
        }
        match self {
            Self::Ring(rows) => &mut rows[index].1,
            Self::Tree(tree) => tree.entry(key).or_insert_with(empty),
        }
    }

    /// Resolve the account before the first quantity lookup at 0x2d301fe.
    /// The second entry probe uses the same key with no intervening outer edits.
    pub fn dispatch_quantities(
        &mut self,
        event: SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        tokens: &[Decimals],
        first: [u8; 12],
        context_time: [u8; 12],
        adjusted: [u8; 12],
    ) -> Result<(QuantityEffect, Option<SideTwoAction>), Stop> {
        self.account(event.account).dispatch_quantities(
            event,
            pairs,
            tokens,
            first,
            context_time,
            adjusted,
        )
    }
}

/// Side-one quantity rows (first store of 0x2d2d020, owner +56): an
/// 8-byte key and an 88-byte value whose byte 8 is the `Option` niche.
pub type SideOneRing = std::collections::VecDeque<(u64, [u8; 88])>;

/// One account's side-one quantities. Ring keys must be sorted and unique.
pub enum SideOneStore {
    Ring(SideOneRing),
    Tree(std::collections::BTreeMap<u64, [u8; 88]>),
}

impl SideOneStore {
    /// Removal inlined in 0x2d2f510 at [0x2d2f544, 0x2d2f8fa). A ring
    /// miss changes nothing. A tree below 32 rows becomes a ring after a
    /// hit or a miss (0x2d2f789), and the collection 0x2346150 stops at
    /// the first absent value. A removed absent value reads as nothing,
    /// but its deletion stands.
    fn remove(&mut self, key: u64) -> Option<[u8; 88]> {
        let removed = match self {
            Self::Ring(ring) => {
                let index = ring.binary_search_by_key(&key, |row| row.0).ok()?;
                ring.remove(index).map(|(_, value)| value)
            }
            Self::Tree(quantities) => {
                let removed = quantities.remove(&key);
                if quantities.len() < 32 {
                    let rows = std::mem::take(quantities)
                        .into_iter()
                        .take_while(|(_, v)| v[8] != 2)
                        .collect();
                    *self = Self::Ring(rows);
                }
                removed
            }
        };
        removed.filter(|value| value[8] != 2)
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Ring(ring) => ring.is_empty(),
            Self::Tree(tree) => tree.is_empty(),
        }
    }
}

/// Side-one account map at owner +56. Keys compare as twenty unsigned
/// bytes; ring rows must be sorted and unique.
pub enum SideOneAccounts {
    Ring(std::collections::VecDeque<([u8; 20], SideOneStore)>),
    Tree(std::collections::BTreeMap<[u8; 20], SideOneStore>),
}

impl SideOneAccounts {
    /// First store of 0x2d2d020, 0x2d2f510. Its account entry 0x2db1cb0
    /// first turns an account tree below 32 accounts into a ring
    /// (0x2db1cdd) and, when the account is missing, a ring of 64 or more
    /// accounts into a tree (0x2db1dae). An account whose store is empty
    /// after the removal is erased, even after a miss, and the map is not
    /// demoted after that erase (0x2424e80). These changes stand whatever
    /// the second store returns.
    pub fn remove_quantity(&mut self, account: [u8; 20], key: u64) -> Option<[u8; 88]> {
        if let Self::Tree(accounts) = self
            && accounts.len() < 32
        {
            *self = Self::Ring(std::mem::take(accounts).into_iter().collect());
        }
        match self {
            Self::Ring(rows) => match rows.binary_search_by_key(&account, |row| row.0) {
                Ok(index) => {
                    let removed = rows[index].1.remove(key);
                    if rows[index].1.is_empty() {
                        rows.remove(index);
                    }
                    removed
                }
                Err(_) => {
                    if rows.len() >= 64 {
                        *self = Self::Tree(std::mem::take(rows).into_iter().collect());
                    }
                    None
                }
            },
            Self::Tree(tree) => match tree.entry(account) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let removed = entry.get_mut().remove(key);
                    if entry.get().is_empty() {
                        entry.remove();
                    }
                    removed
                }
                std::collections::btree_map::Entry::Vacant(_) => None,
            },
        }
    }
}

/// Value removed by 0x2d2d020, by store.
#[derive(Debug, PartialEq, Eq)]
pub enum SpotRemoval {
    /// First store: out +8 is 0 and the 88-byte value is at out +16.
    SideOne([u8; 88]),
    /// Second store: out +8 is 1.
    SideTwo(RemovedQuantity),
}

/// 0x2d2d020 from its entry: the first store, then the second store only
/// when the first returned nothing. Side-one changes made by the first
/// store stand when the second store returns error 212.
pub fn remove_spot_quantity(
    side_one: &mut SideOneAccounts,
    side_two: &mut SideTwoAccounts,
    account: [u8; 20],
    key: u64,
) -> Result<SpotRemoval, u16> {
    match side_one.remove_quantity(account, key) {
        Some(value) => Ok(SpotRemoval::SideOne(value)),
        None => side_two
            .remove_quantity(account, key)
            .map(SpotRemoval::SideTwo),
    }
}

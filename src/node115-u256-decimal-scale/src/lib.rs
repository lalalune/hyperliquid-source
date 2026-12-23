//! Four-limb decimal conversion at node 115 VA 0x434f910.

/// Returns the native optional amount. The input is four little-endian u64
/// limbs. Division writes the quotient back even if narrowing then refuses it.
/// Multiplication works on a copy, including on success.
pub fn scale_amount(input: &mut [u64; 4], exponent: i8) -> Option<u64> {
    let factor = 10_u64.checked_pow(u32::from(exponent.unsigned_abs()))?;
    let scaled = if exponent < 0 {
        let mut product = *input;
        let mut carry = 0_u128;
        for limb in &mut product {
            let wide = u128::from(*limb) * u128::from(factor) + carry;
            *limb = wide as u64;
            carry = wide >> 64;
        }
        if carry != 0 {
            return None;
        }
        product
    } else {
        let mut remainder = 0_u128;
        for limb in input.iter_mut().rev() {
            let dividend = (remainder << 64) | u128::from(*limb);
            *limb = (dividend / u128::from(factor)) as u64;
            remainder = dividend % u128::from(factor);
        }
        *input
    };
    let [amount, 0, 0, 0] = scaled else {
        return None;
    };
    (amount < 0x0ccc_cccc_cccc_cccc).then_some(amount)
}

/// Active fields of the record passed at 0x2c738a0, 0x54882d5 and 0x548b415.
/// The intervening word is forwarded bitwise, independent of the multiplier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct ScaledRow {
    pub amount: u64,
    pub forwarded: u64,
    pub adjusted: u64,
    pub flag: u8,
}

/// One in-bounds metadata row. Supply the result of 0x4345480 as an
/// optional four-limb value. The native scaler receives a scratch copy.
/// None resumes iteration without publishing a record.
pub fn scale_row(
    metadata: &[u8; 0x158],
    decoded: Option<[u64; 4]>,
    multiplier: f64,
    forwarded: u64,
    flag: u8,
) -> Option<ScaledRow> {
    if metadata[0x12c] != 1 {
        return None;
    }
    let mut scratch = decoded?;
    let amount = scale_amount(&mut scratch, metadata[0x141] as i8)?;
    if multiplier <= 1.01 {
        // Convert before multiplying. The saturating cast maps negative
        // products and 0 * -infinity to zero. Positive overflow is
        // unreachable given the scaler bound and multiplier gate.
        let adjusted = (amount as f64 * multiplier) as u64;
        Some(ScaledRow {
            amount,
            forwarded,
            adjusted,
            flag,
        })
    } else {
        None
    }
}

impl ScaledRow {
    /// Credit the adjusted quantity after row publication. A zero flag
    /// skips entry resolution entirely. The overflow hook models the call
    /// through 0x64e4ea8 before the saturated write, even for an already
    /// full slot. Returns whether the caller enters post-credit processing.
    pub fn credit<'a>(
        self,
        resolve: impl FnOnce() -> &'a mut u64,
        on_overflow: impl FnOnce(),
    ) -> bool {
        if self.flag == 0 {
            return false;
        }
        let slot = resolve();
        *slot = slot.checked_add(self.adjusted).unwrap_or_else(|| {
            on_overflow();
            u64::MAX
        });
        true
    }
}

/// The last date could not be shifted back by the queue span.
/// Native callers enter the NaiveDate overflow path before taking pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateOverflow;

/// Deque path after a flagged credit. Dates are opaque native u32 words.
/// The date hook models the nonzero return test at 0x2c73b00. A successful
/// result contains the optional pair passed to the next asset loop.
pub fn drain_credits(
    asset: u64,
    mode: u8,
    pending: &mut u64,
    entries: &mut std::collections::VecDeque<(u32, u64)>,
    date_check: impl FnOnce(u32, i32) -> bool,
    on_overflow: impl FnMut(),
) -> Result<Option<(u64, u64)>, DateOverflow> {
    drain_batch(
        asset,
        mode,
        pending,
        (entries.len(), entries.back().map(|pair| pair.0)),
        || entries.pop_front().unwrap(),
        date_check,
        on_overflow,
    )
}

// Snapshot the span and last date before mutation. A pop can change the
// representation, so dispatch on the current queue for every removal.
fn drain_batch(
    asset: u64,
    mode: u8,
    pending: &mut u64,
    (len, last): (usize, Option<u32>),
    mut pop: impl FnMut() -> (u32, u64),
    date_check: impl FnOnce(u32, i32) -> bool,
    mut on_overflow: impl FnMut(),
) -> Result<Option<(u64, u64)>, DateOverflow> {
    if let Some(last) = last {
        let span = u32::try_from(len - 1).unwrap_or(0);
        if span > 1 << 31 || !date_check(last, span.wrapping_neg() as i32) {
            return Err(DateOverflow);
        }
    }

    let mut total = std::mem::take(pending);
    let (threshold, count) = if mode == 2 { (3, 2) } else { (38, 30) };
    if len >= threshold {
        for _ in 0..count {
            let (date, value) = pop();
            if date != 0 {
                total = total.checked_add(value).unwrap_or_else(|| {
                    on_overflow();
                    u64::MAX
                });
            }
        }
    }
    Ok((total != 0).then_some((asset, total)))
}

/// Shift a valid packed NaiveDate by whole days (helper at 0x16290d0).
/// Year occupies the signed high 19 bits, followed by ordinal and flags.
/// The caller observes only whether the resulting word is nonzero.
pub fn shift_credit_date(date: u32, offset: i32) -> Option<u32> {
    // Day zero is January 1 of year zero, a leap year.
    fn start(y: i32) -> i32 {
        365 * y + (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400
    }
    let year = (date as i32) >> 13;
    let ordinal = ((date >> 4) & 511) as i32;
    let day = start(year.rem_euclid(400)) + ordinal - 1;
    let shifted = day.checked_add(offset)?;
    let cycle = year.div_euclid(400) + shifted.div_euclid(146097);
    let day = shifted.rem_euclid(146097);
    // Leap days can move the estimate at most one year forward.
    let mut y = day / 365;
    if start(y) > day {
        y -= 1;
    }
    let year = cycle * 400 + y;
    if !(-262143..=262142).contains(&year) {
        return None;
    }
    let ordinal = day - start(y) + 1;
    let common = start(y + 1) - start(y) == 365;
    let flags = (start(y) + 3) % 7 + 1 + 8 * i32::from(common);
    Some(((year << 13) | (ordinal << 4) | flags) as u32)
}

/// Drain entries with valid packed dates, including the native date guard.
/// The guard checks the last date even below the drain threshold.
pub fn drain_dated_credits(
    asset: u64,
    mode: u8,
    pending: &mut u64,
    entries: &mut std::collections::VecDeque<(u32, u64)>,
    on_overflow: impl FnMut(),
) -> Result<Option<(u64, u64)>, DateOverflow> {
    drain_credits(
        asset,
        mode,
        pending,
        entries,
        |date, delta| shift_credit_date(date, delta).is_some(),
        on_overflow,
    )
}

/// Logical variants of the dated credit queue at 0x2dcfda0 and 0x4de3d10.
/// For valid packed dates, supply the tree in chronological (signed) order.
/// The deque must have unique dates in that same signed order.
#[derive(Debug)]
pub enum CreditQueue {
    Tree(std::collections::BTreeMap<i32, u64>),
    Ring(std::collections::VecDeque<(u32, u64)>),
}

impl CreditQueue {
    /// Remove the first pair. Even a miss on an empty tree converts it.
    /// The threshold applies to the remainder, including during a batch.
    pub fn pop_credit(&mut self) -> Option<(u32, u64)> {
        let tree = match self {
            Self::Tree(tree) => tree,
            Self::Ring(ring) => return ring.pop_front(),
        };
        let first = tree.pop_first();
        if tree.len() < 32 {
            let remaining = std::mem::take(tree)
                .into_iter()
                .map(|(date, value)| (date as u32, value))
                .collect();
            *self = Self::Ring(remaining);
        }
        first.map(|(date, value)| (date as u32, value))
    }

    /// Post-credit drain for either storage variant, given valid packed dates.
    /// A short tree retains its representation until a pop actually runs.
    pub fn drain(
        &mut self,
        asset: u64,
        mode: u8,
        pending: &mut u64,
        on_overflow: impl FnMut(),
    ) -> Result<Option<(u64, u64)>, DateOverflow> {
        let snapshot = match self {
            Self::Tree(tree) => (
                tree.len(),
                tree.last_key_value().map(|(&date, _)| date as u32),
            ),
            Self::Ring(ring) => (ring.len(), ring.back().map(|pair| pair.0)),
        };
        drain_batch(
            asset,
            mode,
            pending,
            snapshot,
            || self.pop_credit().unwrap(),
            |date, delta| shift_credit_date(date, delta).is_some(),
            on_overflow,
        )
    }
}

impl CreditQueue {
    // Entry selection at 0x2dbbe70 and 0x4dc7560. A large ring can stay
    // a ring indefinitely on hits. Promote only before a missing insert.
    fn date_slot(&mut self, date: u32) -> &mut u64 {
        let key = date as i32;
        if let Self::Tree(tree) = self {
            if tree.len() < 32 {
                *self = Self::Ring(
                    std::mem::take(tree)
                        .into_iter()
                        .map(|(day, value)| (day as u32, value))
                        .collect(),
                );
            }
        }
        let index = if let Self::Ring(ring) = self {
            match ring.binary_search_by_key(&key, |pair| pair.0 as i32) {
                Ok(i) => Some(i),
                Err(i) if ring.len() < 64 => {
                    ring.insert(i, (date, 0));
                    Some(i)
                }
                Err(_) => {
                    *self = Self::Tree(
                        ring.drain(..)
                            .map(|(day, value)| (day as i32, value))
                            .collect(),
                    );
                    None
                }
            }
        } else {
            None
        };
        match self {
            Self::Tree(tree) => tree.entry(key).or_default(),
            Self::Ring(ring) => &mut ring[index.unwrap()].1,
        }
    }

    /// Apply a published row to its packed date before testing the drain
    /// threshold. Even a zero adjusted amount creates a missing date.
    pub fn credit_date(&mut self, date: u32, row: ScaledRow, on_overflow: impl FnOnce()) -> bool {
        row.credit(|| self.date_slot(date), on_overflow)
    }
}

/// Shared setup for the asset loops at 0x2c736e0, 0x5488110 and 0x548b250.
#[derive(Debug, Clone, Copy)]
pub struct CreditPass {
    date: u32,
    mode: u8,
    weight: f64,
}

/// Active fields of one iterator value. The queue starts at +0, the
/// publication destination at +0x20 is supplied by the caller's hook.
pub struct AssetCredit {
    pub queue: CreditQueue,
    pub pending: u64, // +0x40
    pub flag: u8,     // +0x98
}

impl CreditPass {
    /// Packed date fields +0x60 and +0x6c compare as signed words.
    /// Only tag 1 supplies a rate. MAXSD selects positive zero on NaN.
    pub fn new(date: u32, previous: u32, mode: u8, rate: Option<f64>) -> Option<Self> {
        if previous as i32 >= date as i32 {
            return None;
        }
        let weight = (rate.unwrap_or(0.0) - 0.000085).max(0.0).min(0.1);
        Some(Self { date, mode, weight })
    }

    /// Process one iterator pair. The asset indexes the metadata table and
    /// labels any output. Decode models 0x4345480 on the two address fields.
    /// Publication and entry changes precede the fallible date check.
    pub fn process(
        &self,
        asset: u64,
        state: &mut AssetCredit,
        metadata: &[[u8; 0x158]],
        decode: impl FnOnce() -> Option<[u64; 4]>,
        publish: impl FnOnce(u32, ScaledRow),
        mut on_overflow: impl FnMut(),
    ) -> Result<Option<(u64, u64)>, DateOverflow> {
        let row = &metadata[asset as usize];
        if row[0x12c] != 1 {
            return Ok(None);
        }
        let Some(scaled) = scale_row(
            row,
            decode(),
            self.weight / 365.25,
            self.weight.to_bits(),
            state.flag,
        ) else {
            return Ok(None);
        };
        publish(self.date, scaled);
        if !state.queue.credit_date(self.date, scaled, &mut on_overflow) {
            return Ok(None);
        }
        state
            .queue
            .drain(asset, self.mode, &mut state.pending, on_overflow)
    }
}

/// Ring element at 0x2dc5623. The signed key precedes the four-word value.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatedRow {
    pub date: i32,
    pub row: ScaledRow,
}

/// Per-asset publication map at +0x20. Both variants require unique
/// dates in signed order. Independent of the credit queue at +0.
#[derive(Debug)]
pub enum Publications {
    Ring(std::collections::VecDeque<DatedRow>),
    Tree(std::collections::BTreeMap<i32, ScaledRow>),
}

impl Publications {
    /// At 0x2dc53e0 and 0x4dd2240 a hit returns the displaced row.
    /// None models the scratch flag 2 on a miss. The native caller
    /// discards this result before testing the new row's flag.
    pub fn publish(&mut self, date: u32, row: ScaledRow) -> Option<ScaledRow> {
        let key = date as i32;
        if let Self::Tree(tree) = self {
            if tree.len() >= 32 {
                return tree.insert(key, row);
            }
            let rows = std::mem::take(tree)
                .into_iter()
                .map(|(date, row)| DatedRow { date, row })
                .collect();
            *self = Self::Ring(rows);
        }
        let Self::Ring(ring) = self else {
            unreachable!()
        };
        match ring.binary_search_by(|entry| entry.date.cmp(&key)) {
            Ok(i) => Some(std::mem::replace(&mut ring[i].row, row)),
            Err(i) if ring.len() < 64 => {
                ring.insert(i, DatedRow { date: key, row });
                None
            }
            Err(_) => {
                let mut tree: std::collections::BTreeMap<_, _> = ring
                    .drain(..)
                    .map(|entry| (entry.date, entry.row))
                    .collect();
                let old = tree.insert(key, row);
                *self = Self::Tree(tree);
                old
            }
        }
    }
}

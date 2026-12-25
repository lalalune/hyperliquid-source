//! Indexed path of the batch metadata lookup (0x3c087b0).

use super::{AssetLinks, batch_pair, pair_asset_key};

#[path = "../../node115-u64-key-hash/lib.rs"]
mod hash;

/// Compact row projections in the same order as the native vector.
/// For multi-row tables supply the original control bytes including
/// the trailing group mirror. Bucket zero is the word just before ctrl.
pub struct LinkTable<'a, const N: usize> {
    pub rows: &'a [[u64; N]],
    pub seeds: [u64; 2],
    pub controls: &'a [u8],
    pub buckets: &'a [usize],
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    PairIndex,
    /// Candidate index outside the vector, a native bounds stop.
    RowIndex,
    /// Invalid projection or a full probe cycle without an empty lane.
    InvalidTable,
}

impl<const N: usize> LinkTable<'_, N> {
    // Both projections have their lookup key in column zero.
    fn find(&self, key: u64) -> Result<Option<[u64; N]>, LookupError> {
        use LookupError::*;
        match self.rows {
            [] => return Ok(None),
            [row] => return Ok((row[0] == key).then_some(*row)),
            _ => {}
        }
        let count = self.buckets.len();
        if !count.is_power_of_two() {
            return Err(InvalidTable);
        }
        let hash = hash::fresh_hash(self.seeds[0], self.seeds[1], key);
        let tag = (hash >> 57) as u8;
        let mask = count - 1;
        let mut start = hash as usize & mask;
        // Triangular group offsets visit each group once for power-of-two
        // capacities. The bound only affects malformed, unterminated tables.
        for step in 1..=count.div_ceil(16) {
            let group = self.controls.get(start..start + 16).ok_or(InvalidTable)?;
            for (lane, &control) in group.iter().enumerate() {
                if control == tag {
                    let index = self.buckets[(start + lane) & mask];
                    let row = self.rows.get(index).ok_or(RowIndex)?;
                    if row[0] == key {
                        return Ok(Some(*row));
                    }
                }
            }
            if group.contains(&0xff) {
                return Ok(None);
            }
            start = (start + step * 16) & mask;
        }
        Err(InvalidTable)
    }
}

/// Same fields as AssetLinks, including the two independent indices.
/// Token rows project +8/+16 of stride 24. Side rows project
/// +152/+24/+56 of stride 160. Only valid native pointers are modeled.
pub fn indexed_asset_key(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    tokens: &LinkTable<'_, 2>,
    sides: &LinkTable<'_, 3>,
) -> Result<Option<String>, LookupError> {
    let Some(pair) = batch_pair(record) else {
        return Ok(None);
    };
    indexed_pair_key(pair, pairs, tokens, sides).map(Some)
}

fn indexed_pair_key(
    pair: u64,
    pairs: &[[u64; 2]],
    tokens: &LinkTable<'_, 2>,
    sides: &LinkTable<'_, 3>,
) -> Result<String, LookupError> {
    let [base, _] = *pairs.get(pair as usize).ok_or(LookupError::PairIndex)?;
    let token = tokens.find(base)?;
    let sides = match token {
        Some([_, id]) => sides.find(id)?,
        None => None,
    };
    pair_asset_key(pair, pairs, AssetLinks { token, sides }).map_err(|_| LookupError::PairIndex)
}

/// Normal-return values written by 0x2a80cb0, excluding padding and
/// string ownership. Bytes +64..+80 are initialized to zero.
#[derive(Debug, PartialEq)]
pub struct BatchOutput {
    pub key: String,
    pub scalars: super::BatchScalars,
    pub reserved: [u8; 16],
    pub timestamp_ms: u64,
    pub context: [u8; 20],
    pub flags: [u8; 3],
}

#[derive(Debug, PartialEq, Eq)]
pub enum BatchError {
    Lookup(LookupError),
    Scalar(super::Stop),
}

// 0x2d36d3d. Packed signed year, nine ordinal bits, four ignored bits.
// The largest magnitude is below 2^54 milliseconds even for raw u32 fields.
fn timestamp_ms([packed, seconds, nanos]: [u32; 3]) -> u64 {
    let prior = i64::from((packed as i32) >> 13) - 1;
    let ordinal = i64::from((packed >> 4) & 511);
    let days =
        prior * 365 + prior.div_euclid(4) - prior.div_euclid(100) + prior.div_euclid(400) + ordinal
            - 719_163;
    let millis = (days * 86_400 + i64::from(seconds)) * 1000 + i64::from(nanos / 1_000_000);
    millis.max(0) as u64
}

/// Assemble the batch route at 0x2d36e42. Clock words are at +96..+108
/// of the object reached through argument three +104. Context is the
/// twenty bytes at argument three +128. Both are supplied as snapshots.
pub fn batch_output(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    decimals: &[super::Decimals],
    tokens: &LinkTable<'_, 2>,
    sides: &LinkTable<'_, 3>,
    clock: [u32; 3],
    context: [u8; 20],
) -> Result<Option<BatchOutput>, BatchError> {
    let Some(key) = indexed_asset_key(record, pairs, tokens, sides).map_err(BatchError::Lookup)?
    else {
        return Ok(None);
    };
    let scalars = super::batch_scalars(record, pairs, decimals).map_err(BatchError::Scalar)?;
    Ok(scalars.map(|scalars| BatchOutput {
        key,
        scalars,
        reserved: [0; 16],
        timestamp_ms: timestamp_ms(clock),
        context,
        flags: [record[58], record[56], record[57]],
    }))
}

/// Projected tag-4 entry at 0x2d36f5b. Rust owns the key independently.
#[derive(Debug, PartialEq)]
pub struct BatchEntry {
    pub sequence: u64,
    pub clock: [u32; 3],
    pub output: BatchOutput,
}

impl BatchEntry {
    /// Overlay known fixed-width fields on a diagnostic snapshot. Excludes
    /// the string descriptor, inactive payloads, padding and unused tail.
    /// This is not an owned native entry.
    pub fn write_fields(&self, dst: &mut [u8; 712]) {
        let mut clock = [0; 12];
        for (chunk, word) in clock.chunks_exact_mut(4).zip(self.clock) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        self.output.write_entry(
            dst,
            self.sequence,
            clock,
            self.output.context,
            (1 << 63) | 4,
        );
    }
}

impl BatchOutput {
    fn write_entry(
        &self,
        dst: &mut [u8; 712],
        key: u64,
        clock: [u8; 12],
        account: [u8; 20],
        reason: u64,
    ) {
        let q = &self.scalars;
        for (offset, word) in [
            (0, 4u64),
            (8, u64::from(q.second_present)),
            (16, q.second_price.to_bits()),
            (48, q.first_price.to_bits()),
            (64, q.amount.to_bits()),
            (88, q.interval),
            (96, self.timestamp_ms),
            (128, reason),
            (152, key),
        ] {
            dst[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
        }
        dst[56] = q.side;
        dst[72..88].copy_from_slice(&self.reserved);
        dst[104..124].copy_from_slice(&self.context);
        dst[124..127].copy_from_slice(&self.flags);
        dst[160..172].copy_from_slice(&clock);
        dst[172..192].copy_from_slice(&account);
    }
}

/// State reached via argument three +104 (counter at +72) and +112 (vector).
#[derive(Default, Debug)]
pub struct BatchJournal {
    pub sequence: u64,
    pub entries: Vec<BatchEntry>,
}

impl BatchJournal {
    /// Returns the appended index on the scalar path. Other tags leave
    /// state alone. Side 2 consumes a sequence number before diverging
    /// into a separate handler whose effects are outside this projection.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        record: &[u8; 64],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        tokens: &LinkTable<'_, 2>,
        sides: &LinkTable<'_, 3>,
        clock: [u32; 3],
        context: [u8; 20],
    ) -> Result<Option<usize>, BatchError> {
        if record[..2] != 0x1a2u16.to_le_bytes() {
            return Ok(None);
        }
        let sequence = self.sequence;
        self.sequence = sequence.saturating_add(1);
        let Some(output) = batch_output(record, pairs, decimals, tokens, sides, clock, context)?
        else {
            return Ok(None);
        };
        let index = self.entries.len();
        self.entries.push(BatchEntry {
            sequence,
            clock,
            output,
        });
        Ok(Some(index))
    }
}

impl From<super::Stop> for BatchError {
    fn from(stop: super::Stop) -> Self {
        Self::Scalar(stop)
    }
}

impl super::SideTwoStore {
    /// The running view at 0x2a81550 reads both indices after removal.
    /// Only the removed pair is looked up. Errors leave the removal committed.
    pub fn process_indexed_quantities(
        &mut self,
        event: super::SideTwoEvent<'_>,
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        times: [[u8; 12]; 3],
        heap: &mut Vec<[u8; 40]>,
    ) -> Result<
        (
            super::QuantityEffect,
            super::QuantityContinuation,
            Option<super::TerminalEntry>,
        ),
        BatchError,
    > {
        self.process_with_key(event, pairs, decimals, times, heap, |pair| {
            indexed_pair_key(pair, pairs, links.0, links.1).map_err(BatchError::Lookup)
        })
    }
}

/// Initial tag-4 entry at 0x2d2e34d. Its signal differs from removal.
#[derive(Debug, PartialEq)]
pub struct InitialEntry(super::TerminalEntry);

impl InitialEntry {
    pub fn asset(&self) -> &str {
        &self.0.asset
    }

    pub fn write_fields(&self, dst: &mut [u8; 712]) {
        self.0.write_with_signal(dst, 1 << 63);
    }
}

/// Resolved arguments for 0x2d2e170 after the sequence increment.
/// The journal uses the original clock, the heap uses the resolved deadline.
pub struct SideTwoStart {
    pub sequence: u64,
    pub clock: [u32; 3],
    pub deadline: [u8; 12],
    pub account: [u8; 20],
}

impl SideTwoStart {
    /// Append and enqueue before the outer account lookup. Return the
    /// value staged for insertion, without mutating the account store.
    pub fn apply(
        &self,
        record: &[u8; 64],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        entries: &mut Vec<InitialEntry>,
        heap: &mut Vec<[u8; 40]>,
    ) -> Result<Option<[u8; 104]>, BatchError> {
        if record[..2] != 418u16.to_le_bytes() || record[16] != 2 {
            return Ok(None);
        }
        let mut value = [0; 104];
        value[..40].copy_from_slice(&record[24..]);
        value[40..48].copy_from_slice(&timestamp_ms(self.clock).to_le_bytes());
        value[64] = 1;
        value[72..84].copy_from_slice(&self.deadline);
        value[84..].copy_from_slice(&self.account);

        let pair = u64::from_le_bytes(value[..8].try_into().unwrap());
        let asset = indexed_pair_key(pair, pairs, links.0, links.1).map_err(BatchError::Lookup)?;
        let mut clock = [0; 12];
        for (bytes, word) in clock.chunks_exact_mut(4).zip(self.clock) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        entries.push(InitialEntry(super::TerminalEntry::from_value(
            &value,
            asset,
            pairs,
            decimals,
            self.sequence,
            clock,
            self.account,
        )?));
        let mut item = [0; 40];
        item[..8].copy_from_slice(&self.sequence.to_le_bytes());
        item[8..].copy_from_slice(&value[72..]);
        super::enqueue_side_two(heap, &item);
        Ok(Some(value))
    }
}

/// One second from the packed clock at 0x2d36b4b, for valid calendar
/// words, seconds within a day and nanoseconds below two billion.
fn initial_deadline([date, seconds, nanos]: [u32; 3]) -> [u8; 12] {
    // The positive duration consumes a leap second before advancing.
    let mut next = [date, seconds + 1, nanos % 1_000_000_000];
    if next[1] == 86_400 {
        next[1] = 0;
        let ordinal = (date >> 4) & 511;
        if ordinal < 366 - ((date >> 3) & 1) {
            next[0] += 16;
        } else {
            let year = ((date as i32) >> 13) + 1;
            if year > 262_142 {
                // Null date result selects the fixed maximum at 0x4679d0.
                next = [0x7fff_d6de, 86_399, 999_999_999];
            } else {
                // Derive the flags arithmetically over a Gregorian cycle.
                let y = year.rem_euclid(400);
                let prior = y - 1;
                let leaps = prior.div_euclid(4) - prior.div_euclid(100) + prior.div_euclid(400);
                let weekday = (365 * y + leaps + 4).rem_euclid(7) + 1;
                let common = y % 4 != 0 || (y % 100 == 0 && y != 0);
                next[0] = (year as u32) << 13 | 16 | (u32::from(common) << 3) | weekday as u32;
            }
        }
    }
    let mut bytes = [0; 12];
    for (dst, word) in bytes.chunks_exact_mut(4).zip(next) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Side-two projection for one resolved account, with the shared counter,
/// entry stream and deadline queue supplied at their current positions.
pub struct SideTwoBatch {
    pub sequence: u64,
    pub entries: Vec<InitialEntry>,
    pub heap: Vec<[u8; 40]>,
    pub account: [u8; 20],
    pub store: super::SideTwoStore,
}

impl SideTwoBatch {
    /// Dispatch only side two. Other records are left for the caller.
    /// Conversion stops expose the counter write at 0x2d36b21.
    pub fn submit(
        &mut self,
        record: &[u8; 64],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        clock: [u32; 3],
    ) -> Result<Option<u64>, BatchError> {
        let Some(start) = SideTwoStart::begin(&mut self.sequence, self.account, clock, record)
        else {
            return Ok(None);
        };
        let sequence = start.sequence;
        let value = start.apply(
            record,
            pairs,
            decimals,
            links,
            &mut self.entries,
            &mut self.heap,
        )?;
        if let Some(value) = value {
            self.store.store_quantity(sequence, value);
            return Ok(Some(sequence));
        }
        Ok(None)
    }
}

impl SideTwoStart {
    fn begin(
        counter: &mut u64,
        account: [u8; 20],
        clock: [u32; 3],
        record: &[u8; 64],
    ) -> Option<Self> {
        if record[..2] != 418u16.to_le_bytes() || record[16] != 2 {
            return None;
        }
        let sequence = *counter;
        *counter = sequence.saturating_add(1);
        Some(Self {
            sequence,
            clock,
            deadline: initial_deadline(clock),
            account,
        })
    }
}

/// Shared owner across submissions. The account comes from the current
/// caller context at +128, while the counter and queue belong to the owner.
pub struct SideTwoLedger {
    pub sequence: u64,
    pub entries: Vec<InitialEntry>,
    pub heap: Vec<[u8; 40]>,
    pub accounts: super::SideTwoAccounts,
}

impl SideTwoLedger {
    /// Submit side two only. In particular a conversion stop must not
    /// create a vacant account or trigger an outer representation change.
    pub fn submit(
        &mut self,
        account: [u8; 20],
        record: &[u8; 64],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        clock: [u32; 3],
    ) -> Result<Option<u64>, BatchError> {
        let Some(start) = SideTwoStart::begin(&mut self.sequence, account, clock, record) else {
            return Ok(None);
        };
        let Some(value) = start.apply(
            record,
            pairs,
            decimals,
            links,
            &mut self.entries,
            &mut self.heap,
        )?
        else {
            return Ok(None);
        };
        self.accounts
            .account(account)
            .store_quantity(start.sequence, value);
        Ok(Some(start.sequence))
    }
}

/// Journal payload on the converted branch of 0x2d301b0. The status is
/// an owned string here. Its native descriptor occupies +128..+152.
#[derive(Debug, PartialEq)]
pub struct ConvertedEntry {
    pub view: super::TerminalEntry,
    pub status: String,
}

impl ConvertedEntry {
    /// Leave both string descriptors, padding and inactive bytes untouched.
    pub fn write_fields(&self, dst: &mut [u8; 712]) {
        let descriptor = u64::from_le_bytes(dst[128..136].try_into().unwrap());
        self.view.write_with_signal(dst, descriptor);
    }
}

impl super::SideTwoAccounts {
    /// Converted events only (0x2d30465). Supply the successful formatting
    /// result of the tag-200 or general branch. A missing quantity skips
    /// the append. Conversion stops precede both append and removal.
    pub fn journal_conversion(
        &mut self,
        first: &mut super::SideOneAccounts,
        account: [u8; 20],
        key: u64,
        clock: [u8; 12],
        status: String,
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        journal: &mut Vec<ConvertedEntry>,
    ) -> Result<(), BatchError> {
        let Some(value) = self.account(account).selected(key) else {
            return Ok(());
        };
        let pair = u64::from_le_bytes(value[..8].try_into().unwrap());
        let asset = indexed_pair_key(pair, pairs, links.0, links.1).map_err(BatchError::Lookup)?;
        let view =
            super::TerminalEntry::from_value(value, asset, pairs, decimals, key, clock, account)?;
        journal.push(ConvertedEntry { view, status });
        // 0x2d305ab removes first-store keys in preference to the source
        // of the view. Even an error only drops the result at 0x2d30629.
        let _ = super::remove_spot_quantity(first, self, account, key);
        Ok(())
    }
}

/// Exit from the tag-200 branch of 0x2d301b0. Continue hands off to
/// 0x2d30eb0. DisplayPanic denotes the diverging call at 0x2d307c1.
#[derive(Debug, PartialEq, Eq)]
pub enum Tag200Exit {
    Missing,
    Continue,
    DisplayPanic,
    Recorded,
}

impl super::SideTwoAccounts {
    /// Run through the journal and removal on the converting branch.
    /// The formatter consumes the original event word, not its bit index.
    pub fn journal_tag200(
        &mut self,
        first: &mut super::SideOneAccounts,
        account: [u8; 20],
        key: u64,
        clock: [u8; 12],
        word: u64,
        display: impl FnOnce(u64) -> Result<String, std::fmt::Error>,
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        journal: &mut Vec<ConvertedEntry>,
    ) -> Result<Tag200Exit, BatchError> {
        if self.account(account).selected(key).is_none() {
            return Ok(Tag200Exit::Missing);
        }
        // BT at 0x2d302ef wraps the index modulo 64. Nonnegative
        // words select bit two, which is clear.
        if word >> 63 == 0 || (0x07fc_02f9u64 >> (word & 63)) & 1 == 0 {
            return Ok(Tag200Exit::Continue);
        }
        let Ok(status) = display(word) else {
            return Ok(Tag200Exit::DisplayPanic);
        };
        self.journal_conversion(
            first, account, key, clock, status, pairs, decimals, links, journal,
        )?;
        Ok(Tag200Exit::Recorded)
    }
}

/// Display input for the converting subset of tag 200. The event stores
/// these words at +8, +16 and +24. Only the BBO arm reads the latter two.
#[derive(Clone, Copy, Debug)]
pub struct Tag200Status([u64; 3]);

impl Tag200Status {
    /// Restrict the full jump-table index to known converting variants.
    /// BT alone also accepts aliases that are not valid discriminants.
    pub fn from_words(words: [u64; 3]) -> Option<Self> {
        let index = words[0] ^ (1 << 63);
        (index < 27 && (0x07fc_02f9u64 >> index) & 1 != 0).then_some(Self(words))
    }

    pub fn word(self) -> u64 {
        self.0[0]
    }
}

// Both BBO arguments at 0x41c9e57 use the same nested default
// format (0x44dbe80), with a reference to a single double.
struct BboQuote<'a>(&'a f64);

impl std::fmt::Display for BboQuote<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}", *self.0)
    }
}

impl std::fmt::Display for Tag200Status {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [word, first, second] = self.0;
        out.write_str(match word ^ (1 << 63) {
            0 => "Price must be divisible by tick size.",
            3 => "Insufficient margin to place order.",
            4 => "Order would exceed maximum position size for current leverage. Reduce leverage to increase maximum position size.",
            5 => "Reduce only order would increase position.",
            6 => {
                return write!(
                    out,
                    "Post only order would have immediately matched, bbo was {}@{}.",
                    BboQuote(&f64::from_bits(first)),
                    BboQuote(&f64::from_bits(second))
                );
            }
            7 => "Post only order would have immediately matched.",
            9 => "Invalid TP/SL price.",
            18 => "Insufficient spot balance",
            19 => "Price too far from oracle",
            20 => "Outcome has been settled",
            21 => "Cross margin currently only supports reduce-only orders",
            22 => "Cross margin disabled",
            23 => "Halted",
            24 => "Too many open orders",
            25 => "Invalid priority rate for order",
            26 => "Priority ALO orders cannot be reduce only.",
            _ => unreachable!("validated tag-200 status"),
        })
    }
}

/// The first-store removal at 0x2d32c5f supplies an 88-byte state to
/// 0x2a80cb0. Its timestamp and user survive independently of the caller.
/// Pass the successful payload only (byte 8 equal to 2 denotes a miss).
pub fn removed_trigger(
    state: &[u8; 88],
    pairs: &[[u64; 2]],
    decimals: &[super::Decimals],
    links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
) -> Result<BatchOutput, BatchError> {
    let word = |i: usize| u64::from_le_bytes(state[i..i + 8].try_into().unwrap());
    let pair = word(16);
    let key = indexed_pair_key(pair, pairs, links.0, links.1).map_err(BatchError::Lookup)?;
    let scalars = super::trigger_scalars(
        pair,
        word(24),
        word(0),
        word(40),
        state[8],
        f64::from_bits(word(32)),
        pairs,
        decimals,
    )?;
    Ok(BatchOutput {
        key,
        scalars,
        reserved: [0; 16],
        timestamp_ms: word(56),
        context: state[64..84].try_into().unwrap(),
        flags: [state[50], state[48], state[49]],
    })
}

/// Terminal signal sent by 0x2d31455. Removal chooses the state type,
/// even when the advancing quantity was in the second store.
#[derive(Debug, PartialEq)]
pub enum SignalEntry {
    Trigger {
        view: BatchOutput,
        key: u64,
        clock: [u8; 12],
        account: [u8; 20],
    },
    Running(super::TerminalEntry),
}

impl SignalEntry {
    /// Preserve native descriptors, inactive fields and padding.
    pub fn write_fields(&self, dst: &mut [u8; 712]) {
        match self {
            Self::Trigger {
                view,
                key,
                clock,
                account,
            } => view.write_entry(dst, *key, *clock, *account, (1 << 63) + 2),
            Self::Running(entry) => entry.write_fields(dst),
        }
    }
}

impl super::SideTwoAccounts {
    /// 0x2d32af0 with the fixed terminal reason from 0x2d31430.
    /// Removal error 212 is dropped. Metadata stops leave the removal
    /// committed but precede the journal append. Assumes allocation succeeds.
    pub fn journal_terminal_signal(
        &mut self,
        first: &mut super::SideOneAccounts,
        account: [u8; 20],
        key: u64,
        clock: [u8; 12],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        journal: &mut Vec<SignalEntry>,
    ) -> Result<(), BatchError> {
        let entry = match super::remove_spot_quantity(first, self, account, key) {
            Err(_) => return Ok(()),
            Ok(super::SpotRemoval::SideOne(value)) => SignalEntry::Trigger {
                view: removed_trigger(&value, pairs, decimals, links)?,
                key,
                clock,
                account,
            },
            Ok(super::SpotRemoval::SideTwo(removed)) => {
                let value = &removed.value;
                let pair = u64::from_le_bytes(value[..8].try_into().unwrap());
                let asset =
                    indexed_pair_key(pair, pairs, links.0, links.1).map_err(BatchError::Lookup)?;
                SignalEntry::Running(super::TerminalEntry::from_value(
                    value, asset, pairs, decimals, key, clock, account,
                )?)
            }
        };
        journal.push(entry);
        Ok(())
    }
}

impl super::SideTwoAccounts {
    /// Scheduler at 0x2d30eb0, including the second lookup. Valid stored
    /// and context clocks are required. The running row advances before
    /// either continuation, even if a trigger shadows it on removal.
    pub fn schedule_spot_quantity(
        &mut self,
        first: &mut super::SideOneAccounts,
        account: [u8; 20],
        key: u64,
        clock: [u8; 12],
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        heap: &mut Vec<[u8; 40]>,
        journal: &mut Vec<SignalEntry>,
    ) -> Result<(), BatchError> {
        let Some(value) = self.account(account).selected(key) else {
            return Ok(());
        };
        let stored = value[72..84].try_into().unwrap();
        let [candidate, _, adjusted] = super::side_two_times(stored, clock);
        let time = super::scheduled_time(candidate, clock, adjusted);
        match super::advance_side_two(value, key, time, account) {
            super::SideTwoAction::Queue(entry) => {
                super::enqueue_side_two(heap, &entry);
                Ok(())
            }
            super::SideTwoAction::Signal(_) => self.journal_terminal_signal(
                first, account, key, clock, pairs, decimals, links, journal,
            ),
        }
    }
}

impl super::SideTwoAccounts {
    /// Tag 418 at 0x2d3038f. A rejected aggregate still advances the
    /// selected quantity. A lookup miss skips the scheduler entirely.
    /// Report each overflow at the point of its diagnostic call.
    pub fn journal_tag418(
        &mut self,
        first: &mut super::SideOneAccounts,
        account: [u8; 20],
        key: u64,
        clock: [u8; 12],
        rows: &[[u8; 648]],
        report: impl FnMut(super::QuantityOverflow),
        pairs: &[[u64; 2]],
        decimals: &[super::Decimals],
        links: (&LinkTable<'_, 2>, &LinkTable<'_, 3>),
        heap: &mut Vec<[u8; 40]>,
        journal: &mut Vec<SignalEntry>,
    ) -> Result<(), BatchError> {
        let Some(value) = self.account(account).selected(key) else {
            return Ok(());
        };
        super::accumulate_reporting(value, rows, report);
        self.schedule_spot_quantity(
            first, account, key, clock, pairs, decimals, links, heap, journal,
        )
    }
}

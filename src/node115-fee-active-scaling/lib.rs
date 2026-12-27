#![no_std]
#![forbid(unsafe_code)]
//! Active-field projection of node115 0x46a6860, not an owning/native ABI.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Returned,
    FirstDiagnostic,
    InnerDiagnostic,
    LastDiagnostic,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub exit: Exit,
    /// None explicitly excludes inactive payload; it is never a zero byte.
    pub output: [Option<u8>; 120],
}
fn word(raw: &[u8; 120], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}
fn put(output: &mut [Option<u8>; 120], at: usize, value: u64) {
    copy(output, at, &value.to_le_bytes());
}
fn copy(output: &mut [Option<u8>; 120], at: usize, bytes: &[u8]) {
    for (slot, byte) in output[at..at + bytes.len()].iter_mut().zip(bytes) {
        *slot = Some(*byte);
    }
}
fn failure(exit: Exit, seed: u8) -> Observation {
    Observation {
        exit,
        output: [Some(seed); 120],
    }
}
/// Checked multiplication order is observable at actual pre-call frontiers.
/// Raw variants are not asserted to be valid original enum/container states.
pub fn scale(raw: &[u8; 120], seed: u8) -> Observation {
    let Some(first) = word(raw, 0x60).checked_mul(100) else {
        return failure(Exit::FirstDiagnostic, seed);
    };
    let Some(second) = word(raw, 0x68).checked_mul(100) else {
        return failure(Exit::FirstDiagnostic, seed);
    };
    let outer = word(raw, 0) == 1;
    let outer_value = if outer {
        let Some(value) = word(raw, 8).checked_mul(100) else {
            return failure(Exit::FirstDiagnostic, seed);
        };
        Some(value)
    } else {
        None
    };
    let inner = word(raw, 0x28) != 0x8000_0000_0000_0000;
    let inner_value = if inner {
        let Some(value) = word(raw, 0x40).checked_mul(100) else {
            return failure(Exit::InnerDiagnostic, seed);
        };
        Some(value)
    } else {
        None
    };
    let Some(last) = word(raw, 0x70).checked_mul(100) else {
        return failure(Exit::LastDiagnostic, seed);
    };
    let mut output = [Some(seed); 120];
    put(&mut output, 0, u64::from(outer));
    if let Some(value) = outer_value {
        put(&mut output, 8, value);
        copy(&mut output, 0x10, &raw[0x10..0x24]);
    } else {
        output[8..36].fill(None);
    }
    copy(&mut output, 0x28, &raw[0x28..0x38]);
    if let Some(value) = inner_value {
        copy(&mut output, 0x38, &raw[0x38..0x40]);
        put(&mut output, 0x40, value);
        copy(&mut output, 0x48, &raw[0x48..0x5c]);
    } else {
        output[56..92].fill(None);
    }
    put(&mut output, 0x60, first);
    put(&mut output, 0x68, second);
    put(&mut output, 0x70, last);
    Observation {
        exit: Exit::Returned,
        output,
    }
}

/// Arguments observed at a sized release, with flags fixed at zero.
/// No pointer is dereferenced and no allocation validity is implied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    pub address: u64,
    pub bytes: u64,
}

fn release(count: u64, address: u64) -> Release {
    Release {
        address,
        bytes: count.wrapping_mul(32),
    }
}

/// Conditional release sites in the 0x4489d52 -> 0x4489d83 call sequence.
#[derive(Debug, PartialEq, Eq)]
pub enum Cleanup {
    /// The diagnostic unwinds out of the scaler. Distribution is unreachable.
    ScaleUnwind(Option<Release>),
    /// Only if distribution leaves the scaled +0x28/+0x30 header unchanged.
    Distribution {
        on_return: Option<Release>,
        on_unwind: Option<Release>,
    },
}

/// Project the caller's two exits using the header as read *after* distribution.
pub fn distribution_cleanup(count: u64, address: u64) -> Cleanup {
    let args = release(count, address);
    Cleanup::Distribution {
        on_return: (count != 0 && count != 1 << 63).then_some(args),
        on_unwind: ((count as i64) > 0).then_some(args),
    }
}

/// Predict conditional releases without invoking a diagnostic or distributor.
/// For a modified header, recompute the success arm with distribution_cleanup.
pub fn scale_with_cleanup(raw: &[u8; 120], seed: u8) -> (Observation, Cleanup) {
    let observed = scale(raw, seed);
    let count = word(raw, 0x28);
    let address = word(raw, 0x30);
    let cleanup = match observed.exit {
        Exit::Returned => distribution_cleanup(count, address),
        Exit::InnerDiagnostic => {
            Cleanup::ScaleUnwind((count != 0).then_some(release(count, address)))
        }
        Exit::FirstDiagnostic | Exit::LastDiagnostic => {
            Cleanup::ScaleUnwind((count << 1 != 0).then_some(release(count, address)))
        }
    };
    (observed, cleanup)
}

/// Raw loop bounds at 0x3c1b1d0. Equal cursors bypass rows but still dispatch
/// the remainder. These addresses convey no permission to read memory.
#[derive(Debug, PartialEq, Eq)]
pub struct SecondaryEntry {
    pub cursor: u64,
    pub end: u64,
    pub remaining: u64,
    pub destination: [u8; 20],
}

fn active<const N: usize>(obs: &Observation, at: usize) -> [u8; N] {
    core::array::from_fn(|i| obs.output[at + i].expect("active scaled field"))
}

fn scaled_word(obs: &Observation, at: usize) -> u64 {
    u64::from_le_bytes(active(obs, at))
}

/// Conditional on earlier ledger calls returning. None means no secondary
/// dispatch. The release count and logical row length are distinct fields.
pub fn secondary_entry(raw: &[u8; 120]) -> Result<Option<SecondaryEntry>, Exit> {
    let obs = scale(raw, 0);
    if obs.exit != Exit::Returned {
        return Err(obs.exit);
    }
    if scaled_word(&obs, 0x28) == 1 << 63 {
        return Ok(None);
    }
    let remaining = scaled_word(&obs, 0x40);
    if remaining == 0 {
        return Ok(None);
    }
    let cursor = scaled_word(&obs, 0x30);
    let rows = scaled_word(&obs, 0x38);
    Ok(Some(SecondaryEntry {
        cursor,
        end: cursor.wrapping_add(rows.wrapping_mul(32)),
        remaining,
        destination: active(&obs, 0x48),
    }))
}

/// Selected words in the payer cell and the resolved primary recipient cell.
/// Lookup and insertion effects are outside this projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimaryWords {
    pub protocol: u64,
    pub net: u64,
    pub paid: u64,
    pub recipient_credit: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryDiagnostic {
    ProtocolAdd,
    RebateSubtract,
    ProtocolSubtract,
    NetAdd,
    PaidAdd,
    CreditAdd,
}

/// Observe the ledger words immediately before each arithmetic hook in
/// 0x3c1ae50. Continue as if the hook and all lookups return normally.
/// A scaling failure reaches neither the hook nor a ledger store.
pub fn apply_primary(
    raw: &[u8; 120],
    words: &mut PrimaryWords,
    mut report: impl FnMut(PrimaryDiagnostic, PrimaryWords),
) -> Result<(), Exit> {
    use PrimaryDiagnostic::*;
    let obs = scale(raw, 0);
    if obs.exit != Exit::Returned {
        return Err(obs.exit);
    }
    let protocol = scaled_word(&obs, 0x70);
    words.protocol = words.protocol.checked_add(protocol).unwrap_or_else(|| {
        report(ProtocolAdd, *words);
        u64::MAX
    });
    if scaled_word(&obs, 0) != 1 {
        return Ok(());
    }
    let primary = scaled_word(&obs, 8);
    let gross = scaled_word(&obs, 0x60);
    let rebate = scaled_word(&obs, 0x68);
    let after_rebate = gross.checked_sub(rebate).unwrap_or_else(|| {
        report(RebateSubtract, *words);
        0
    });
    let net = after_rebate.checked_sub(protocol).unwrap_or_else(|| {
        report(ProtocolSubtract, *words);
        0
    });
    words.net = words.net.checked_add(net).unwrap_or_else(|| {
        report(NetAdd, *words);
        u64::MAX
    });
    words.paid = words.paid.checked_add(primary).unwrap_or_else(|| {
        report(PaidAdd, *words);
        u64::MAX
    });
    words.recipient_credit = words
        .recipient_credit
        .checked_add(primary)
        .unwrap_or_else(|| {
            report(CreditAdd, *words);
            u64::MAX
        });
    Ok(())
}

/// Ledger words reached by 0x3c1a250, in lookup order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditWord {
    Recipient, // +8 in the first cell
    Secondary, // +0 in the nested map under state +0x138
}

/// A lookup may insert a cell. An error models stopping at the lookup,
/// without assuming the target returns an error value.
pub trait CreditLedger {
    type Stop;
    fn lookup(
        &mut self,
        which: CreditWord,
        user: &[u8; 20],
        key: u64,
    ) -> Result<&mut u64, Self::Stop>;
}

/// Row or remainder credit. The hook sees the old value. Stopping here
/// leaves that word untouched and retains any preceding store.
pub fn credit_secondary<L: CreditLedger>(
    ledger: &mut L,
    user: &[u8; 20],
    key: u64,
    amount: u64,
    mut overflow: impl FnMut(CreditWord, u64) -> Result<(), L::Stop>,
) -> Result<(), L::Stop> {
    if amount == 0 {
        return Ok(());
    }
    for which in [CreditWord::Recipient, CreditWord::Secondary] {
        let slot = ledger.lookup(which, user, key)?;
        *slot = match slot.checked_add(amount) {
            Some(sum) => sum,
            None => {
                overflow(which, *slot)?;
                u64::MAX
            }
        };
    }
    Ok(())
}

impl SecondaryEntry {
    /// Consume a fresh secondary_entry. The reader supplies only the used
    /// prefix of each 32-byte row. Addresses are opaque, including on wrap.
    /// A stop preserves earlier credits and prevents further reads or fallback.
    pub fn distribute<L: CreditLedger>(
        self,
        key: u64,
        ledger: &mut L,
        mut read: impl FnMut(u64) -> Result<[u8; 28], L::Stop>,
        mut overflow: impl FnMut(CreditWord, u64) -> Result<(), L::Stop>,
    ) -> Result<(), L::Stop> {
        let total = self.remaining as f64;
        let mut remaining = self.remaining;
        if self.end.wrapping_sub(self.cursor) & 31 != 0 {
            return credit_secondary(ledger, &self.destination, key, remaining, overflow);
        }
        let mut cursor = self.cursor;
        while cursor != self.end {
            let row = read(cursor)?;
            cursor = cursor.wrapping_add(32);
            let numerator = u64::from_le_bytes(row[..8].try_into().unwrap());
            let fraction = numerator as f64 / 100_000.0;
            if fraction > 1.01 {
                continue;
            }
            // Finite nonnegative product. Rust's saturating cast covers
            // the target's split at 2^63 and its upper clamp.
            let amount = (fraction * total) as u64;
            if let Some(next) = remaining.checked_sub(amount) {
                credit_secondary(
                    ledger,
                    row[8..].try_into().unwrap(),
                    key,
                    amount,
                    &mut overflow,
                )?;
                remaining = next;
            }
        }
        credit_secondary(ledger, &self.destination, key, remaining, overflow)
    }
}

/// Arguments to the allocation diagnostic at 0x3c109e1 or 0x3c1125e.
#[derive(Debug, PartialEq, Eq)]
pub struct CloneFailure {
    pub alignment: u64,
    pub bytes: u64,
}

/// Active clone header in the alternate caller, before distribution.
#[derive(Debug, PartialEq, Eq)]
pub struct FillRows {
    pub length: u64,
    pub address: u64,
}

/// Project 0x3c1095f through the row clone. Allocation returns a synthetic
/// address (zero on failure). Copy receives destination, source and byte count.
/// No memory is accessed through these addresses. None denotes an absent header.
pub fn clone_fill_rows(
    side: &[u8; 0xb0],
    allocate: impl FnOnce(u64) -> u64,
    copy_rows: impl FnOnce(u64, u64, u64),
) -> Result<Option<FillRows>, CloneFailure> {
    if side_word(side, 0x60) == 1 << 63 {
        return Ok(None);
    }
    let length = side_word(side, 0x70);
    let bytes = length.wrapping_mul(32);
    if length > i64::MAX as u64 / 32 {
        return Err(CloneFailure {
            alignment: 0,
            bytes,
        });
    }
    let address = if length == 0 {
        8
    } else {
        let destination = allocate(bytes);
        if destination == 0 {
            return Err(CloneFailure {
                alignment: 8,
                bytes,
            });
        }
        copy_rows(destination, side_word(side, 0x68), bytes);
        destination
    };
    Ok(Some(FillRows { length, address }))
}

fn side_word(side: &[u8; 0xb0], offset: usize) -> u64 {
    u64::from_le_bytes(side[offset..offset + 8].try_into().unwrap())
}

/// Active arguments and saved release at 0x3c10bc9. Unlike 0x4489d83,
/// this path passes the side amounts directly, without multiplying by 100.
#[derive(Debug, PartialEq, Eq)]
pub struct FillDistribution {
    /// Active bytes of the RCX argument. None excludes padding and inactive payload.
    pub argument: [Option<u8>; 120],
    pub gross: u64,
    pub rebate: u64,
    pub protocol: u64,
    pub primary: Option<(u64, [u8; 20])>,
    /// Conditional on reaching the secondary check in the distributor.
    pub secondary: Option<SecondaryEntry>,
    /// Same arguments on normal return and on the distribution landing pad.
    pub release: Option<Release>,
}

/// Kind 2 bypasses distribution. For other kinds assume all intervening
/// ledger operations succeed and the side remains unchanged.
pub fn fill_distribution(
    side: &[u8; 0xb0],
    allocate: impl FnOnce(u64) -> u64,
    copy_rows: impl FnOnce(u64, u64, u64),
) -> Result<Option<FillDistribution>, CloneFailure> {
    let kind = side_word(side, 0x38);
    if kind == 2 {
        return Ok(None);
    }
    let rows = clone_fill_rows(side, allocate, copy_rows)?;
    let release = rows
        .as_ref()
        .and_then(|h| (h.length != 0).then_some(release(h.length, h.address)));
    // At 0x3c10b3f the caller packs a normalized tag and a cloned
    // header even when the distributor will skip a zero remainder.
    let mut argument = [None; 120];
    put(&mut argument, 0, kind & 1);
    if kind & 1 != 0 {
        copy(&mut argument, 8, &side[0x40..0x5c]);
    }
    if let Some(h) = &rows {
        put(&mut argument, 40, h.length);
        put(&mut argument, 48, h.address);
        put(&mut argument, 56, h.length);
        copy(&mut argument, 64, &side[0x78..0x94]);
    } else {
        put(&mut argument, 40, 1 << 63);
    }
    copy(&mut argument, 96, &side[0x98..0xb0]);
    let secondary = rows.and_then(|h| {
        let remaining = side_word(side, 0x78);
        (remaining != 0).then(|| SecondaryEntry {
            cursor: h.address,
            end: h.address.wrapping_add(h.length * 32),
            remaining,
            destination: side[0x80..0x94].try_into().unwrap(),
        })
    });
    Ok(Some(FillDistribution {
        argument,
        gross: side_word(side, 0x98),
        rebate: side_word(side, 0xa0),
        protocol: side_word(side, 0xa8),
        primary: (kind & 1 != 0)
            .then(|| (side_word(side, 0x40), side[0x48..0x5c].try_into().unwrap())),
        secondary,
        release,
    }))
}

/// Ledger work before the alternate distribution call. The selected side
/// is also the source for fill_distribution, even with no ledger writes.
#[derive(Debug, PartialEq, Eq)]
pub struct FillRoute<'a> {
    pub side: &'a [u8; 0xb0],
    pub key: u64,
    pub peer: Option<&'a [u8; 20]>,
    pub current: Option<&'a [u8; 20]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FillBounds {
    pub index: u64,
    pub count: u64,
}

/// Project from 0x3c105eb with the saved index, table and two flag bytes.
/// Kind 2 exits before this table check. Earlier bounds checks are external.
pub fn fill_route<'a>(
    pair: &'a [[u8; 0x128]; 2],
    select_second: u8,
    current_only: u8,
    table: &[[u64; 4]],
    index: u64,
) -> Result<Option<FillRoute<'a>>, FillBounds> {
    let selected = usize::from(select_second != 0);
    let side = pair[selected][..0xb0].try_into().unwrap();
    let kind = side_word(side, 0x38);
    if kind == 2 {
        return Ok(None);
    }
    let key = table.get(index as usize).ok_or(FillBounds {
        index,
        count: table.len() as u64,
    })?[1];
    let both = current_only == 0 && {
        let gross = side_word(side, 0x98);
        let net = if kind & 1 != 0 {
            gross.saturating_sub(side_word(side, 0x40))
        } else {
            gross
        };
        let threshold = if side_word(side, 0x60) == 1 << 63 {
            0
        } else {
            side_word(side, 0x78)
        };
        net > threshold
    };
    let user = |i: usize| pair[i][0x100..0x114].try_into().unwrap();
    Ok(Some(FillRoute {
        side,
        key,
        peer: both.then(|| user(1 - selected)),
        current: (both || current_only != 0).then(|| user(selected)),
    }))
}

/// Lookup of the word under the user's +0xa0 map in the fill caller.
/// Stops describe interrupted calls, not a target Result ABI.
pub trait FillLedger {
    type Stop;
    fn fill_word(&mut self, user: &[u8; 20], key: u64) -> Result<&mut u64, Self::Stop>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum FillFailure<T> {
    Ledger(T),
    Clone(CloneFailure),
}

impl FillRoute<'_> {
    /// Apply the saved credit at stack +0x10, including zero. A returning
    /// overflow hook precedes saturation. A later stop retains prior writes.
    /// Assumes lookup and hook calls leave the input side unchanged.
    pub fn credit_then_distribute<L: FillLedger>(
        self,
        ledger: &mut L,
        credit: u64,
        mut overflow: impl FnMut(&[u8; 20], u64) -> Result<(), L::Stop>,
        allocate: impl FnOnce(u64) -> u64,
        copy_rows: impl FnOnce(u64, u64, u64),
    ) -> Result<Option<FillDistribution>, FillFailure<L::Stop>> {
        for user in [self.peer, self.current].into_iter().flatten() {
            let word = ledger
                .fill_word(user, self.key)
                .map_err(FillFailure::Ledger)?;
            *word = match word.checked_add(credit) {
                Some(value) => value,
                None => {
                    overflow(user, *word).map_err(FillFailure::Ledger)?;
                    u64::MAX
                }
            };
        }
        fill_distribution(self.side, allocate, copy_rows).map_err(FillFailure::Clone)
    }
}

/// At 0x3c102a0 the low bit of the helper tag qualifies its proposed
/// replacement. Paths joining directly at 0x3c102ba supply no proposal.
pub fn fill_base(original: u64, proposal: Option<(u8, u64)>) -> u64 {
    match proposal {
        Some((tag, value)) if tag & 1 != 0 && value < 0x028f_5c28_f5c2_8f5c => value,
        _ => original,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct FillAmount {
    /// Saved at stack +0x158 before the lookup.
    pub scaled: u64,
    /// Saved at stack +0x10 after a successful classification.
    pub credit: u64,
}

/// None denotes the signed conversion failure at 0x3c1121b.
/// The mode is the low return byte from 0x3d4e450.
pub fn fill_amount(base: u64, mode: u8, factor: f64) -> Option<FillAmount> {
    let scaled = match mode {
        0 => base,
        1 => base / 5,
        _ => {
            let product = i64::try_from(base).ok()? as f64 * factor;
            if product.is_finite() {
                (product as i64).max(0) as u64
            } else {
                0
            }
        }
    };
    Some(FillAmount {
        scaled,
        credit: scaled / 1_000_000,
    })
}

/// Logical view of the set at +0x210 (flattened in unsigned key order)
/// and the two indexed collections at +0x58 and +0xe8.
pub struct FillClassification<'a> {
    pub sorted_keys: &'a [u64],
    pub entries: &'a [[u64; 3]],
    pub linked_count: u64,
}

pub trait FillProbe {
    /// Low return tag byte and returned index, including miss payloads.
    fn entry(&mut self, key: u64) -> (u8, u64);
    fn linked(&mut self, key: u64) -> (u8, u64);
}

impl FillClassification<'_> {
    /// At 0x3c105da both a set hit and an entry hit clear the flag.
    /// The linked probe can stop the caller but cannot restore the flag.
    fn current_only(&self, key: u64, probe: &mut impl FillProbe) -> Result<bool, FillBounds> {
        if self.sorted_keys.binary_search(&key).is_ok() {
            return Ok(false);
        }
        let entry = match self.entries {
            [] => return Ok(true),
            [one] if one[1] == key => one,
            [_] => return Ok(true),
            many => {
                let (tag, index) = probe.entry(key);
                if tag & 1 == 0 {
                    return Ok(true);
                }
                many.get(index as usize).ok_or(FillBounds {
                    index,
                    count: many.len() as u64,
                })?
            }
        };
        if self.linked_count >= 2 {
            let (tag, index) = probe.linked(entry[2]);
            if tag & 1 != 0 && index >= self.linked_count {
                return Err(FillBounds {
                    index,
                    count: self.linked_count,
                });
            }
        }
        Ok(false)
    }

    /// Project the caller after scaling through the two distinct table
    /// reads. Even kind 2 can stop in classification before skipping.
    pub fn route<'a>(
        &self,
        pair: &'a [[u8; 0x128]; 2],
        select_second: u8,
        table: &[[u64; 4]],
        index: u64,
        probe: &mut impl FillProbe,
    ) -> Result<Option<FillRoute<'a>>, FillBounds> {
        let row = table.get(index as usize).ok_or(FillBounds {
            index,
            count: table.len() as u64,
        })?;
        let flag = self.current_only(row[0], probe)?;
        fill_route(pair, select_second, u8::from(flag), table, index)
    }
}

/// Shared state for the spot mode call and the subsequent credit lookup.
/// Keys are in unsigned order. Both lookups see the same immutable table.
pub struct FillMarket<'a> {
    pub table: &'a [[u64; 4]],
    pub fifth_keys: &'a [u64],
    pub classification: FillClassification<'a>,
    pub factor: f64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FillStop {
    Spot(FillBounds),
    Fallback(FillBounds),
    SignedConversion,
    Classification(FillBounds),
}

impl FillMarket<'_> {
    /// From 0x3c102ba, after any base replacement. The fallback at
    /// 0x3c07600 and the inlined route test separately probe the same maps.
    /// A nonzero fallback byte selects floating scaling even for byte 1.
    pub fn prepare<'a>(
        &self,
        pair: &'a [[u8; 0x128]; 2],
        select_second: u8,
        index: u64,
        base: u64,
        probe: &mut impl FillProbe,
    ) -> Result<(FillAmount, Option<FillRoute<'a>>), FillStop> {
        let (amount, _, route) =
            self.prepare_classified(pair, select_second, index, base, probe)?;
        Ok((amount, route))
    }

    fn prepare_classified<'a>(
        &self,
        pair: &'a [[u8; 0x128]; 2],
        select_second: u8,
        index: u64,
        base: u64,
        probe: &mut impl FillProbe,
    ) -> Result<(FillAmount, bool, Option<FillRoute<'a>>), FillStop> {
        let row = self
            .table
            .get(index as usize)
            .ok_or(FillStop::Spot(FillBounds {
                index,
                count: self.table.len() as u64,
            }))?;
        let key = row[0];
        let mode = if self.fifth_keys.binary_search(&row[0]).is_ok() {
            1
        } else if self
            .classification
            .current_only(key, probe)
            .map_err(FillStop::Fallback)?
        {
            0
        } else {
            2
        };
        let amount = fill_amount(base, mode, self.factor).ok_or(FillStop::SignedConversion)?;
        let current_only = self
            .classification
            .current_only(key, probe)
            .map_err(FillStop::Classification)?;
        let route = fill_route(
            pair,
            select_second,
            u8::from(current_only),
            self.table,
            index,
        )
        .map_err(FillStop::Classification)?;
        Ok((amount, current_only, route))
    }
}

/// Fill suffix at +0x250, following the two 296-byte sides.
pub struct FillHeader {
    pub price: u64,
    pub index: u64,
    pub multiplier: u64,
}

/// Logical views of valid, unsigned-sorted sets and the value map.
/// Each decimal pair projects bytes +0x48 and +0x49 of a 344-byte row.
pub struct FillPricing<'a> {
    pub quote_keys: &'a [u64],
    pub base_keys: &'a [u64],
    pub values: &'a [(u64, u64)],
    pub decimals: &'a [[u8; 2]],
}

#[derive(Debug, PartialEq, Eq)]
pub enum PricingStop {
    Row(FillBounds),
    MissingToken,
    FallbackUnderflow,
    FallbackPower,
    ScalePower,
}

fn fill_product(value: u64, multiplier: u64) -> u64 {
    value
        .checked_mul(multiplier)
        .filter(|&n| n < i64::MAX as u64)
        .unwrap_or(0)
}

impl FillPricing<'_> {
    fn token(&self, key: u64) -> Result<[u8; 2], PricingStop> {
        self.decimals
            .get(key as usize)
            .copied()
            .ok_or(PricingStop::MissingToken)
    }

    fn value(&self, key: u64) -> Result<u64, PricingStop> {
        if let Ok(i) = self.values.binary_search_by_key(&key, |entry| entry.0) {
            return Ok(self.values[i].1);
        }
        // 0x3c49360 uses row zero's upper decimal, even for a nonzero key.
        let size = self.token(key)?[0];
        let delta = self.decimals[0][1]
            .checked_sub(size)
            .ok_or(PricingStop::FallbackUnderflow)?;
        10u64
            .checked_pow(delta.into())
            .ok_or(PricingStop::FallbackPower)
    }

    /// Entry at 0x3c10000 through the join at 0x3c102ba.
    pub fn price_fill(&self, header: &FillHeader, table: &[[u64; 4]]) -> Result<u64, PricingStop> {
        let &[base, quote, _, _] =
            table
                .get(header.index as usize)
                .ok_or(PricingStop::Row(FillBounds {
                    index: header.index,
                    count: table.len() as u64,
                }))?;
        if quote != 0 && self.quote_keys.binary_search(&quote).is_err() {
            return if self.base_keys.binary_search(&base).is_ok() {
                Ok(fill_product(self.value(base)?, header.multiplier))
            } else {
                Ok(0)
            };
        }

        let original = fill_product(header.price, header.multiplier);
        let value = self.value(quote)?;
        let divisor = if quote == 0 {
            1
        } else {
            let [size, wei] = self.token(quote)?;
            wei.checked_sub(size)
                .and_then(|n| 10u64.checked_pow(n.into()))
                .ok_or(PricingStop::ScalePower)?
        };
        // 0x434f74f divides the original before retrying a failed product.
        let candidate = original
            .checked_mul(value)
            .map(|n| n / divisor)
            .or_else(|| (original / divisor).checked_mul(value));
        Ok(fill_base(original, candidate.map(|n| (1, n))))
    }
}

/// The RSI, low DL and RCX inputs to 0x3c10000. Context is an opaque
/// address used only for checking the handoff to 0x3c1ae50.
pub struct FillInput<'a> {
    pub pair: &'a [[u8; 296]; 2],
    pub header: FillHeader,
    pub select_second: u8,
    pub context: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FillCall<'a> {
    pub context: u64,
    pub user: &'a [u8; 20],
    pub key: u64,
    pub distribution: FillDistribution,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchStop<T> {
    Pricing(PricingStop),
    Preparation(FillStop),
    CreditOrClone(FillFailure<T>),
}

impl<'a> FillInput<'a> {
    /// Stop at the distribution call or the kind-2 join. The selected
    /// identity is passed even if neither ledger word was requested.
    pub fn dispatch<L: FillLedger>(
        &self,
        pricing: &FillPricing<'_>,
        market: &FillMarket<'_>,
        probe: &mut impl FillProbe,
        ledger: &mut L,
        overflow: impl FnMut(&[u8; 20], u64) -> Result<(), L::Stop>,
        (allocate, copy_rows): (impl FnOnce(u64) -> u64, impl FnOnce(u64, u64, u64)),
    ) -> Result<(FillVolume<'a>, Option<FillCall<'a>>), DispatchStop<L::Stop>> {
        let raw = pricing
            .price_fill(&self.header, market.table)
            .map_err(DispatchStop::Pricing)?;
        let (amount, current_only, route) = market
            .prepare_classified(self.pair, self.select_second, self.header.index, raw, probe)
            .map_err(DispatchStop::Preparation)?;
        let selected = usize::from(self.select_second != 0);
        let user = |i: usize| self.pair[i][256..276].try_into().unwrap();
        // A kind-2 skip loses the route, but still reaches the
        // single-user volume loop when classification set the flag.
        let both = route.as_ref().is_some_and(|r| r.peer.is_some());
        let volume = FillVolume {
            scaled: amount.scaled,
            credit: amount.credit,
            raw_credit: raw / 1_000_000,
            select_second: self.select_second,
            current: (current_only || both).then(|| user(selected)),
            peer: both.then(|| user(1 - selected)),
            aggregate: both || (current_only && selected != 0),
        };
        let Some(route) = route else {
            return Ok((volume, None));
        };
        let key = route.key;
        let user = user(selected);
        let distribution = route
            .credit_then_distribute(ledger, amount.credit, overflow, allocate, copy_rows)
            .map_err(DispatchStop::CreditOrClone)?;
        Ok((
            volume,
            distribution.map(|distribution| FillCall {
                context: self.context,
                user,
                key,
                distribution,
            }),
        ))
    }
}

/// Continuation at 0x3c10bed after normal distribution and release,
/// or directly on bypass. Assumes the fill record was not modified.
#[derive(Debug, PartialEq, Eq)]
pub struct FillVolume<'a> {
    pub scaled: u64,
    pub credit: u64,
    pub raw_credit: u64,
    select_second: u8,
    current: Option<&'a [u8; 20]>,
    peer: Option<&'a [u8; 20]>,
    aggregate: bool,
}

/// Distinct map lookups in the volume tail. Totals are [scaled, raw].
/// Per-key words are indexed by the match byte at record offset 20.
pub trait VolumeLedger {
    type Stop;
    fn user_totals(&mut self, user: &[u8; 20]) -> Result<&mut [u64; 2], Self::Stop>;
    fn by_key(&mut self, user: &[u8; 20], key: u32) -> Result<&mut [u64; 2], Self::Stop>;
    fn aggregate(&mut self, key: u32) -> Result<&mut [u64; 2], Self::Stop>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeWord {
    UserScaled,
    UserRaw,
    Key(usize),
    AggregateScaled,
    AggregateRaw,
}

impl FillVolume<'_> {
    /// Key and match byte come from fill offsets 0x278 and 0x284.
    /// Returning diagnostics saturate one word. A stop preserves every
    /// preceding write, even within the same user or aggregate pair.
    pub fn apply<L: VolumeLedger>(
        &self,
        key: u32,
        marker: u8,
        ledger: &mut L,
        mut overflow: impl FnMut(VolumeWord, u64) -> Result<(), L::Stop>,
    ) -> Result<(), L::Stop> {
        let mut add = |word: &mut u64, delta: u64, kind| {
            *word = match word.checked_add(delta) {
                Some(n) => n,
                None => {
                    overflow(kind, *word)?;
                    u64::MAX
                }
            };
            Ok(())
        };
        let matched = marker == self.select_second;
        for (user, lane) in [(self.current, matched), (self.peer, !matched)] {
            let Some(user) = user else { continue };
            let totals = ledger.user_totals(user)?;
            if self.scaled >= 1_000_000 {
                add(&mut totals[0], self.credit, VolumeWord::UserScaled)?;
            }
            add(&mut totals[1], self.raw_credit, VolumeWord::UserRaw)?;
            if self.scaled >= 1_000_000 {
                let pair = ledger.by_key(user, key)?;
                let index = usize::from(lane);
                add(&mut pair[index], self.credit, VolumeWord::Key(index))?;
            }
        }
        if self.aggregate {
            let totals = ledger.aggregate(key)?;
            add(&mut totals[0], self.credit, VolumeWord::AggregateScaled)?;
            add(&mut totals[1], self.raw_credit, VolumeWord::AggregateRaw)?;
        }
        Ok(())
    }
}

extern crate alloc;
use alloc::collections::VecDeque;

/// Compact volume rows at the two fill call sites. The key is signed
/// even though FillVolume transports its raw 32 bits.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeRow {
    pub key: i32,
    pub words: [u64; 2],
}

/// Shared search at 0x4551c20. Requires strictly increasing logical keys.
pub fn volume_search(rows: &VecDeque<VolumeRow>, key: &i32) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

/// Return the selected words, or None at the promotion boundary before
/// any insertion. A hit at length 64 still uses the compact representation.
pub fn compact_volume(rows: &mut VecDeque<VolumeRow>, bits: u32) -> Option<&mut [u64; 2]> {
    let key = bits as i32;
    let index = match volume_search(rows, &key) {
        Ok(found) => found,
        Err(_) if rows.len() >= 64 => return None,
        Err(slot) => {
            rows.insert(slot, VolumeRow { key, words: [0; 2] });
            slot
        }
    };
    Some(&mut rows[index].words)
}

/// Existing user volume state. The two totals are scaled then raw.
#[derive(Default)]
pub struct UserVolume<R = VecDeque<VolumeRow>> {
    pub totals: [u64; 2],
    pub rows: R,
}

/// Projection boundaries, not errors reported by the node.
#[derive(Debug, PartialEq, Eq)]
pub enum CompactStop {
    ResolveUser([u8; 20]),
    PromoteUser([u8; 20], u32),
    PromoteAggregate(u32),
}

/// Compact portion of the fill ledger. Supply unique resolved identities
/// and signed-key ordered rows. The outer user index is fixture-independent
/// and makes no claim about hash table layout or missing-user allocation.
#[derive(Default)]
pub struct CompactVolumes {
    pub users: alloc::collections::BTreeMap<[u8; 20], UserVolume>,
    pub aggregate: VecDeque<VolumeRow>,
}

impl CompactVolumes {
    fn resolved(&mut self, user: &[u8; 20]) -> Result<&mut UserVolume, CompactStop> {
        self.users
            .get_mut(user)
            .ok_or(CompactStop::ResolveUser(*user))
    }
}

impl VolumeLedger for CompactVolumes {
    type Stop = CompactStop;

    fn user_totals(&mut self, user: &[u8; 20]) -> Result<&mut [u64; 2], Self::Stop> {
        Ok(&mut self.resolved(user)?.totals)
    }

    fn by_key(&mut self, user: &[u8; 20], key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        compact_volume(&mut self.resolved(user)?.rows, key)
            .ok_or(CompactStop::PromoteUser(*user, key))
    }

    fn aggregate(&mut self, key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        compact_volume(&mut self.aggregate, key).ok_or(CompactStop::PromoteAggregate(key))
    }
}

use alloc::collections::BTreeMap;
use core::num::NonZeroI32;

/// Signed volume index for the two fill paths. Bulk loading at 0x354ed5f
/// treats a zero key as end of input. Only nonzero keys are modeled here.
/// Start with at most 64 strictly increasing rows. No removals are modeled.
pub enum VolumeIndex {
    Ring(VecDeque<(NonZeroI32, [u64; 2])>),
    Tree(BTreeMap<NonZeroI32, [u64; 2]>),
}

impl Default for VolumeIndex {
    fn default() -> Self {
        Self::Ring(VecDeque::new())
    }
}

impl VolumeIndex {
    /// Trees below 32 rows return to signed deque order before the search.
    /// A hit at capacity keeps the deque. A miss moves all rows before
    /// looking up the vacant entry, including when the deque wraps.
    pub fn entry(&mut self, key: NonZeroI32) -> &mut [u64; 2] {
        if let Self::Tree(tree) = self {
            if tree.len() < 32 {
                *self = Self::Ring(core::mem::take(tree).into_iter().collect());
            }
        }
        let mut slot = 0;
        if let Self::Ring(rows) = self {
            match rows.binary_search_by_key(&key, |row| row.0) {
                Ok(i) => slot = i,
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (key, [0; 2]));
                    slot = i;
                }
                Err(_) => {
                    *self = Self::Tree(core::mem::take(rows).into_iter().collect());
                }
            }
        }
        match self {
            Self::Ring(rows) => &mut rows[slot].1,
            Self::Tree(tree) => tree.entry(key).or_default(),
        }
    }
}

/// Retained volume state for resolved fill identities, including promoted rows.
#[derive(Default)]
pub struct IndexedVolumes {
    pub users: BTreeMap<[u8; 20], UserVolume<VolumeIndex>>,
    pub aggregate: VolumeIndex,
}

/// Input boundaries of the projection. Zero is reserved during bulk loading.
/// An unsupported key stops at the lookup and leaves earlier totals visible.
#[derive(Debug, PartialEq, Eq)]
pub enum IndexStop {
    ResolveUser([u8; 20]),
    ZeroKey,
    /// The supplied diagnostic stopped before writing this word.
    Diagnostic(VolumeWord),
}

impl IndexedVolumes {
    fn resolved(&mut self, user: &[u8; 20]) -> Result<&mut UserVolume<VolumeIndex>, IndexStop> {
        self.users
            .get_mut(user)
            .ok_or(IndexStop::ResolveUser(*user))
    }

    fn key(bits: u32) -> Result<NonZeroI32, IndexStop> {
        NonZeroI32::new(bits as i32).ok_or(IndexStop::ZeroKey)
    }
}

impl VolumeLedger for IndexedVolumes {
    type Stop = IndexStop;

    fn user_totals(&mut self, user: &[u8; 20]) -> Result<&mut [u64; 2], Self::Stop> {
        Ok(&mut self.resolved(user)?.totals)
    }

    fn by_key(&mut self, user: &[u8; 20], key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        Ok(self.resolved(user)?.rows.entry(Self::key(key)?))
    }

    fn aggregate(&mut self, key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        Ok(self.aggregate.entry(Self::key(key)?))
    }
}

/// Physical user map at fill state +0x370. Keep the hash supplied by
/// 0x4717440 distinct from the 20-byte identity compared by 0x3ee69c0.
pub struct VolumeBucketRow {
    pub hash: u64,
    pub user: [u8; 20],
    pub volume: UserVolume<VolumeIndex>,
}

/// Borrowed table in slot order (bucket i lives at ctrl - 8*(i+1)).
/// Controls include the trailing 16-byte mirror. Row storage must have
/// spare capacity for a miss. Use Vec buffers for dense replacement.
pub struct VolumeTable<'a, C: ?Sized = [u8], B: ?Sized = [usize]> {
    pub controls: &'a mut C,
    pub buckets: &'a mut B,
    pub growth: usize,
    pub items: usize,
    pub rows: &'a mut alloc::vec::Vec<VolumeBucketRow>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TableStop {
    Layout,
    ProbeBounds(usize),
    Rehash,
    ReserveBounds(usize),
    ItemOverflow,
    GrowRows,
    EntryBounds(usize),
}

/// Fixed snapshots can only reclaim tombstones. Vec-backed tables
/// can install both halves of a replacement after validating the rows.
pub trait VolumeBuffer<T>: AsMut<[T]> {
    fn vector(&mut self) -> Option<&mut alloc::vec::Vec<T>> {
        None
    }
}
impl<T> VolumeBuffer<T> for [T] {}
impl<T, const N: usize> VolumeBuffer<T> for [T; N] {}
impl<T> VolumeBuffer<T> for alloc::vec::Vec<T> {
    fn vector(&mut self) -> Option<&mut alloc::vec::Vec<T>> {
        Some(self)
    }
}

impl<C: VolumeBuffer<u8> + ?Sized, B: VolumeBuffer<usize> + ?Sized> VolumeTable<'_, C, B> {
    /// Resolve once. On dense reserve, publish the new table only after
    /// reindexing succeeds, then resume push without another user lookup.
    pub fn resolve(&mut self, user: [u8; 20], hash: u64) -> Result<usize, TableStop> {
        let mut view: VolumeTable<'_> = VolumeTable {
            controls: self.controls.as_mut(),
            buckets: self.buckets.as_mut(),
            growth: self.growth,
            items: self.items,
            rows: self.rows,
        };
        let result = view.probe(user, hash);
        self.items = view.items;
        self.growth = view.growth;
        if result != Err(TableStop::Rehash) {
            return result;
        }

        let controls = self.controls.vector().ok_or(TableStop::Rehash)?;
        let buckets = self.buckets.vector().ok_or(TableStop::Rehash)?;
        let old = buckets.len();
        if self.items > old {
            return Err(TableStop::Layout);
        }
        let n = old.checked_mul(2).ok_or(TableStop::Layout)?;
        let mut tags = alloc::vec![255; n + 16];
        let mut indices = alloc::vec![0; n];
        let mut next: VolumeTable<'_> = VolumeTable {
            controls: &mut tags,
            buckets: &mut indices,
            growth: if n == 8 { 7 } else { n - n / 8 } - self.items,
            items: self.items,
            rows: self.rows,
        };
        // 0x3ee2180 scans in physical order and stops after items
        // full slots, regardless of the vector's order or length.
        let mut remaining = self.items;
        for (&tag, &index) in controls.iter().zip(buckets.iter()) {
            if remaining == 0 {
                break;
            }
            if tag >= 128 {
                continue;
            }
            let stored = next
                .rows
                .get(index)
                .ok_or(TableStop::ReserveBounds(index))?
                .hash;
            let slot = next.space(stored)?;
            next.mark(slot, (stored >> 57) as u8);
            next.buckets[slot] = index;
            remaining -= 1;
        }
        if remaining != 0 {
            return Err(TableStop::Layout);
        }
        let slot = next.space(hash)?;
        let result = next.append(slot, user, hash);
        self.items = next.items;
        self.growth = next.growth;
        *controls = tags;
        *buckets = indices;
        result
    }
}

impl VolumeTable<'_> {
    fn append(&mut self, slot: usize, user: [u8; 20], hash: u64) -> Result<usize, TableStop> {
        // Reject before any partial write: a GrowRows/overflow stop must
        // not publish a control/bucket/items entry with no row behind it.
        if self.rows.len() == self.rows.capacity() {
            return Err(TableStop::GrowRows);
        }
        let index = self.items;
        let items = index.checked_add(1).ok_or(TableStop::ItemOverflow)?;
        self.growth -= usize::from(self.controls[slot] & 1);
        self.mark(slot, (hash >> 57) as u8);
        self.items = items;
        self.buckets[slot] = index;
        self.rows.push(VolumeBucketRow {
            user,
            hash,
            volume: UserVolume::default(),
        });
        (index < self.rows.len())
            .then_some(index)
            .ok_or(TableStop::EntryBounds(index))
    }

    fn mark(&mut self, slot: usize, value: u8) {
        let mask = self.buckets.len() - 1;
        self.controls[slot] = value;
        self.controls[(slot.wrapping_sub(16) & mask) + 16] = value;
    }

    // Reserve and push search only for space. In particular they must
    // not compare user keys again after the first lookup missed.
    fn space(&self, hash: u64) -> Result<usize, TableStop> {
        let n = self.buckets.len();
        let mask = n - 1;
        let mut cursor = hash as usize & mask;
        for step in 1..=n.div_ceil(16) {
            if let Some(bit) = self.controls[cursor..cursor + 16]
                .iter()
                .position(|&b| b >= 128)
            {
                let slot = (cursor + bit) & mask;
                return if self.controls[slot] >= 128 {
                    Ok(slot)
                } else {
                    self.controls[..n]
                        .iter()
                        .position(|&b| b >= 128)
                        .ok_or(TableStop::Layout)
                };
            }
            cursor = (cursor + step * 16) & mask;
        }
        Err(TableStop::Layout)
    }

    // 0x3ee1cce adds the pending insertion before 0x3ee1d10 compares
    // items + 1 with half the capacity. Equality stays in place. Deleted marks
    // now mean pending work. An exchange leaves the source pending.
    fn reserve_one(&mut self) -> Result<(), TableStop> {
        let n = self.buckets.len();
        let mask = n - 1;
        let capacity = if n <= 8 { mask } else { n - n / 8 };
        if self.items >= capacity / 2 {
            return Err(TableStop::Rehash);
        }
        for i in 0..n {
            self.mark(i, if self.controls[i] < 128 { 128 } else { 255 });
        }
        for i in 0..n {
            while self.controls[i] == 128 {
                let index = self.buckets[i];
                let hash = self
                    .rows
                    .get(index)
                    .ok_or(TableStop::ReserveBounds(index))?
                    .hash;
                let tag = (hash >> 57) as u8;
                let next = self.space(hash)?;
                let group = |slot: usize| (slot.wrapping_sub(hash as usize) & mask) / 16;
                if group(i) == group(next) {
                    self.mark(i, tag);
                } else {
                    let empty = self.controls[next] == 255;
                    self.mark(next, tag);
                    if empty {
                        self.mark(i, 255);
                        self.buckets[next] = index;
                    } else {
                        self.buckets.swap(i, next);
                    }
                }
            }
        }
        self.growth = capacity - self.items;
        Ok(())
    }

    /// Probe, then complete the occupied or vacant entry (0x4717fb0).
    /// Returns the index in the 0x70-byte target vector. A boundary
    /// after a partial write is terminal for this snapshot.
    fn probe(&mut self, user: [u8; 20], hash: u64) -> Result<usize, TableStop> {
        let n = self.buckets.len();
        if n < 4 || !n.is_power_of_two() || self.controls.len() != n + 16 {
            return Err(TableStop::Layout);
        }
        let mask = n - 1;
        let tag = (hash >> 57) as u8;
        let mut start = hash as usize & mask;
        let mut vacant = None;
        for group in 1..=n.div_ceil(16) {
            let block = &self.controls[start..start + 16];
            for (bit, &byte) in block.iter().enumerate() {
                if byte == tag {
                    let index = self.buckets[(start + bit) & mask];
                    let row = self.rows.get(index).ok_or(TableStop::ProbeBounds(index))?;
                    if row.user == user {
                        return Ok(index);
                    }
                }
            }
            // Push probes from the same hash, retaining the first deleted
            // slot even if lookup must visit later groups to exclude a hit.
            if vacant.is_none() {
                vacant = block
                    .iter()
                    .position(|&b| b >= 128)
                    .map(|i| (start + i) & mask);
            }
            if block.contains(&255) {
                let mut slot = vacant.ok_or(TableStop::Layout)?;
                if self.controls[slot] < 128 {
                    slot = self.controls[..n]
                        .iter()
                        .position(|&c| c >= 128)
                        .ok_or(TableStop::Layout)?;
                }
                if self.growth == 0 && self.controls[slot] & 1 != 0 {
                    self.reserve_one()?;
                    slot = self.space(hash)?;
                }
                return self.append(slot, user, hash);
            }
            start = (start + group * 16) & mask;
        }
        Err(TableStop::Layout)
    }
}

/// Errors at the physical user table and the subsequent volume writes.
#[derive(Debug, PartialEq, Eq)]
pub enum MappedStop {
    Table(TableStop),
    Volume(IndexStop),
}

impl FillVolume<'_> {
    /// Resolve each participating user once, in caller order. Pass the
    /// selected physical row to both total and key updates, even when
    /// the inserted bucket points to an older row. Hashing is supplied
    /// at the two 0x4717440 call boundaries.
    pub fn apply_mapped<C: VolumeBuffer<u8> + ?Sized, B: VolumeBuffer<usize> + ?Sized>(
        &self,
        key: u32,
        marker: u8,
        table: &mut VolumeTable<'_, C, B>,
        aggregate: &mut VolumeIndex,
        hash: impl FnMut(&[u8; 20]) -> u64,
        mut overflow: impl FnMut(VolumeWord, u64) -> Result<(), IndexStop>,
    ) -> Result<(), MappedStop> {
        let mut ledger = MappedLedger {
            table,
            aggregate,
            hash,
            selected: None,
        };
        self.apply(key, marker, &mut ledger, |kind, old| {
            overflow(kind, old).map_err(MappedStop::Volume)
        })
    }
}

struct MappedLedger<'a, 'b, H, C: ?Sized, B: ?Sized> {
    table: &'a mut VolumeTable<'b, C, B>,
    aggregate: &'a mut VolumeIndex,
    hash: H,
    selected: Option<usize>,
}

impl<H: FnMut(&[u8; 20]) -> u64, C: VolumeBuffer<u8> + ?Sized, B: VolumeBuffer<usize> + ?Sized>
    VolumeLedger for MappedLedger<'_, '_, H, C, B>
{
    type Stop = MappedStop;

    fn user_totals(&mut self, user: &[u8; 20]) -> Result<&mut [u64; 2], Self::Stop> {
        let slot = self
            .table
            .resolve(*user, (self.hash)(user))
            .map_err(MappedStop::Table)?;
        self.selected = Some(slot);
        Ok(&mut self.table.rows[slot].volume.totals)
    }

    fn by_key(&mut self, user: &[u8; 20], key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        let slot = self
            .selected
            .take()
            .ok_or(MappedStop::Volume(IndexStop::ResolveUser(*user)))?;
        let key = IndexedVolumes::key(key).map_err(MappedStop::Volume)?;
        Ok(self.table.rows[slot].volume.rows.entry(key))
    }

    fn aggregate(&mut self, key: u32) -> Result<&mut [u64; 2], Self::Stop> {
        let key = IndexedVolumes::key(key).map_err(MappedStop::Volume)?;
        Ok(self.aggregate.entry(key))
    }
}

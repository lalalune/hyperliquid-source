//! Vault amount helper (`0x44a9430`) and base-conversion accumulation loop (`0x3beb980`).
//!
//! Anchored to node #115 evidence packets:
//! - `research/work-items/vaults-amount-helper-115`
//! - `research/work-items/vaults-base-conversion-115`

pub mod index;

use crate::weight_update::amount::{BaseFallback, BaseOverflow, BaseStop, IndexedAmounts};
use crate::{sat_add_i64, sat_add_u64};

/// Overflow event emitted by [`vault_amount`] (`0x44a9430`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmountOverflow {
    /// Unsigned `held + extra` overflowed `u64::MAX` (`0x6487460`).
    Sum,
    /// Signed `base + (total / 100)` overflowed `i64::MAX` (`0x648ba50`).
    Total,
}

/// Result of [`vault_amount`] (`0x44a9430`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultAmountResult {
    pub value: i64,
    pub overflows: Vec<AmountOverflow>,
}

/// Reconstructs the arithmetic core of node #115 vault amount helper `0x44a9430`.
///
/// Combines:
/// - `base`: signed cell value from the first lookup (defaults to `default_cell` if absent),
/// - `held`: unsigned held value from the second lookup (0 if absent),
/// - `extra`: optional unsigned bonus when present in the third store and `(extra_flag & 1) == 0`.
///
/// Computes `total = held.saturating_add(extra)`, `quotient = total / 100`
/// (unsigned floor division via `0x28f5c28f5c28f5c3`), and returns
/// `base + quotient` saturating at `i64::MAX` while recording any overflow events.
pub fn vault_amount(
    base_cell: Option<i64>,
    default_cell: i64,
    held: u64,
    present_in_third: bool,
    extra_flag: u8,
    extra_value: u64,
) -> VaultAmountResult {
    let mut overflows = Vec::new();
    let base = base_cell.unwrap_or(default_cell);
    let extra = if present_in_third && (extra_flag & 1) == 0 {
        extra_value
    } else {
        0
    };
    let (total, sum_ovf) = sat_add_u64(held, extra);
    if sum_ovf {
        overflows.push(AmountOverflow::Sum);
    }
    let quotient = total / 100;
    let sum = (base as i128) + (quotient as i128);
    let value = if sum > i64::MAX as i128 {
        overflows.push(AmountOverflow::Total);
        i64::MAX
    } else {
        sum as i64
    };
    VaultAmountResult { value, overflows }
}

/// Divisor-selection mode for the base-conversion entry body (`0x3beb980`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ConversionMode {
    Zero = 0,
    DirectDivisor = 1,
    ScaledDown = 2,
    ScaledUp = 3,
    CappedDivisor = 4,
}

/// One row consumed by the base-conversion entry body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversionRow {
    pub tag: u32,
    /// Only the low dword is stored at row +4.
    pub divisor: u64,
    pub offset: i64,
    pub multiplier: i64,
    pub precision: u32,
}

/// Per-entry output of [`base_entry_amount`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAmount {
    pub carries_offset: bool,
    pub first: i64,
    pub second: u64,
    pub magnitude: u64,
    pub offset: i64,
    pub quotient: u64,
    pub offset_overflowed: bool,
}

/// Failure / halt reasons of the base-conversion family (`0x3beb980`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversionStop {
    /// Input `value >= 2^63` or `value * multiplier` out of `i64` range.
    UnwrapPanic,
    /// Division by zero in mode 1 or mode 4.
    DivideByZeroHalt,
    /// `key % 10_000 >= rows.len()`.
    IndexOutOfBounds { index: usize, len: usize },
}

/// Per-entry calculation of `0x3beb980` (`vaults-base-conversion-115`).
///
/// For modes `ScaledDown` (2) and `ScaledUp` (3), the caller supplies the
/// external scaling callback `scale_fn(mode, magnitude, precision)` matching
/// the native indirect prep/scale hook.
pub fn base_entry_amount<F>(
    row: ConversionRow,
    value: u64,
    mode: ConversionMode,
    cap_divisor: u64,
    mut scale_fn: F,
) -> Result<EntryAmount, ConversionStop>
where
    F: FnMut(ConversionMode, u64, u32) -> u64,
{
    if value >= (1u64 << 63) {
        return Err(ConversionStop::UnwrapPanic);
    }
    let product128 = (value as i128) * (row.multiplier as i128);
    if product128 < i64::MIN as i128 || product128 > i64::MAX as i128 {
        return Err(ConversionStop::UnwrapPanic);
    }
    let product = product128 as i64;
    let magnitude = product.unsigned_abs();

    // 0x448b847 and 0x448b868 load a dword. Mode 4 compares it
    // against the zero-extended low byte of r8 (0x448b86d).
    let divisor = u64::from(row.divisor as u32);
    let quotient = match mode {
        ConversionMode::Zero => 0,
        ConversionMode::DirectDivisor => {
            if divisor == 0 {
                return Err(ConversionStop::DivideByZeroHalt);
            }
            magnitude / divisor
        }
        ConversionMode::CappedDivisor => {
            let d = divisor.min(u64::from(cap_divisor as u8));
            if d == 0 {
                return Err(ConversionStop::DivideByZeroHalt);
            }
            magnitude / d
        }
        ConversionMode::ScaledDown | ConversionMode::ScaledUp => {
            scale_fn(mode, magnitude, row.precision)
        }
    };

    if row.tag == 1 {
        let (total, offset_overflowed) = sat_add_i64(product, row.offset);
        let second = total.max(0) as u64;
        Ok(EntryAmount {
            carries_offset: true,
            first: total,
            second,
            magnitude,
            offset: row.offset,
            quotient,
            offset_overflowed,
        })
    } else {
        Ok(EntryAmount {
            carries_offset: false,
            first: product,
            second: quotient,
            magnitude,
            offset: 0,
            quotient,
            offset_overflowed: false,
        })
    }
}

/// Four-accumulator output of [`accumulate_base_conversion`] (`0x3beb980`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversionAccumulators {
    pub signed_total: i64,
    pub unsigned_second: u64,
    pub unsigned_magnitude: u64,
    pub signed_offset_total: i64,
    pub signed_overflows: usize,
    pub unsigned_overflows: usize,
}

/// Accumulation loop of node #115 `0x3beb980`.
///
/// Iterates ordered `(key, row)` entries, skipping rows with `row.tag != 0`
/// unless `include_tagged` is true. Looks up `values[key % 10_000]` with
/// explicit bounds checking and saturating accumulation across all 4 slots.
pub fn accumulate_base_conversion<F>(
    start: i64,
    include_tagged: bool,
    items: &[(u64, ConversionRow)],
    values: &[u64],
    mode: ConversionMode,
    cap_divisor: u64,
    scale_fn: F,
) -> Result<ConversionAccumulators, ConversionStop>
where
    F: FnMut(ConversionMode, u64, u32) -> u64,
{
    accumulate_rows(
        start,
        include_tagged,
        items.iter().copied(),
        values,
        |x| *x,
        mode,
        cap_divisor,
        scale_fn,
    )
}

/// Amount prepass at 0x44a9430 with the three shared lazy defaults.
/// Each address lookup initializes its fallback even on a hit. A stop at
/// 0x44a949d precedes the held lookup and both remaining initializers.
/// Address tables must satisfy the weight-update index invariants.
pub fn packed_amount(
    key: &crate::Address,
    amounts: &IndexedAmounts<'_>,
    values: &[[u64; 12]],
) -> Result<(VaultAmountResult, ConversionAccumulators), ConversionStop> {
    packed_amount_reporting(key, amounts, values, |_| {})
        .map_err(|e| conversion_stop(e, values.len()))
}

fn conversion_stop(stop: BaseStop, len: usize) -> ConversionStop {
    match stop {
        BaseStop::Bounds { index, .. } => ConversionStop::IndexOutOfBounds { index, len },
        BaseStop::InvalidProduct => ConversionStop::UnwrapPanic,
        BaseStop::ZeroDivisor => ConversionStop::DivideByZeroHalt,
    }
}

/// Retain diagnostics from completed rows on a later stop. On a bounds
/// failure the loop also writes four partial words to the caller's buffer.
/// Settlement diagnostics are returned separately on success.
pub fn packed_amount_reporting(
    key: &crate::Address,
    amounts: &IndexedAmounts<'_>,
    values: &[[u64; 12]],
    report: impl FnMut(BaseOverflow),
) -> Result<(VaultAmountResult, ConversionAccumulators), BaseStop> {
    let converted = convert_reporting(amounts.base.lookup(key), values, report)?;
    let held = amounts.held.lookup(key).balances.held();
    Ok((
        finish_third(key, converted.signed_total, held, &amounts.third),
        converted,
    ))
}

/// Returning diagnostic calls made while preparing a weight change.
/// The address identifies the amount lookup active at each nested call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightDiagnostic {
    Weight(crate::weight_update::OverflowSite),
    Conversion(crate::Address, BaseOverflow),
    Settlement(crate::Address, AmountOverflow),
}

/// Prepare the snapshot inputs at 0x44add10. A failed conversion prevents
/// later child lookups and leaves no change available for write_back.
/// Children must be supplied in tree order. The running amount only
/// affects diagnostics and is discarded at the snapshot join.
pub fn prepare_packed_weight(
    initial: i64,
    delta: i64,
    owner: crate::weight_update::AmountOwner<'_>,
    amounts: &IndexedAmounts<'_>,
    values: &[[u64; 12]],
    mut report: impl FnMut(WeightDiagnostic),
) -> Result<crate::weight_update::WeightChange, (crate::Address, BaseStop)> {
    use crate::weight_update::{OverflowSite, WeightChange};

    let change = WeightChange::prepare(initial, delta, || {
        report(WeightDiagnostic::Weight(OverflowSite::Total))
    });
    if delta <= 0 {
        return Ok(change);
    }
    let children = if owner.mode == 2 {
        owner.children.unwrap_or_default()
    } else {
        &[]
    };
    let mut aggregate = 0i64;
    for &key in std::iter::once(&owner.key).chain(children) {
        let (amount, _) = packed_amount_reporting(&key, amounts, values, |event| {
            report(WeightDiagnostic::Conversion(key, event))
        })
        .map_err(|stop| (key, stop))?;
        for event in amount.overflows {
            report(WeightDiagnostic::Settlement(key, event));
        }
        aggregate = aggregate.checked_add(amount.value).unwrap_or_else(|| {
            report(WeightDiagnostic::Weight(OverflowSite::ChildAmount));
            aggregate.saturating_add(amount.value)
        });
    }
    Ok(change)
}

/// Inputs saved across the amount prepass in 0x44ad9e0. The owner key
/// selects the first amount, while the target selects the share to adjust.
pub struct PackedWeightUpdate<'a> {
    pub initial: i64,
    pub delta: i64,
    pub owner: crate::weight_update::AmountOwner<'a>,
    pub target: crate::Address,
    pub seed: [u8; 12],
}

impl PackedWeightUpdate<'_> {
    /// Snapshot and rewrite the owner's weights only after all lookups
    /// return. A stop preserves the rows but retains prior diagnostics and
    /// any lazy defaults initialized by the amount calls.
    pub fn apply(
        self,
        rows: &mut std::collections::BTreeMap<crate::Address, crate::weight_update::Value>,
        amounts: &IndexedAmounts<'_>,
        values: &[[u64; 12]],
        report: impl FnMut(WeightDiagnostic),
    ) -> Result<(), (crate::Address, BaseStop)> {
        let change = prepare_packed_weight(
            self.initial,
            self.delta,
            self.owner,
            amounts,
            values,
            report,
        )?;
        change.write_back(rows, self.target, self.seed);
        Ok(())
    }
}

/// Direct-mode call at 0x44a949d. Each payload excludes the ring key.
/// Values are 96-byte records in little-endian target word order.
pub fn convert_base_store(
    cell: &BaseFallback,
    values: &[[u64; 12]],
) -> Result<ConversionAccumulators, ConversionStop> {
    convert_reporting(cell, values, |_| {}).map_err(|e| conversion_stop(e, values.len()))
}

fn convert_reporting(
    cell: &BaseFallback,
    values: &[[u64; 12]],
    mut report: impl FnMut(BaseOverflow),
) -> Result<ConversionAccumulators, BaseStop> {
    let mut signed_overflows = 0;
    let mut unsigned_overflows = 0;
    let sums = cell.convert_rows(values, |event| {
        match event {
            BaseOverflow::Row | BaseOverflow::Signed => signed_overflows += 1,
            BaseOverflow::Unsigned => unsigned_overflows += 1,
        }
        report(event);
    })?;
    Ok(ConversionAccumulators {
        signed_total: sums.total,
        unsigned_second: sums.reserve,
        unsigned_magnitude: sums.magnitude,
        signed_offset_total: sums.adjusted_start,
        signed_overflows,
        unsigned_overflows,
    })
}

fn accumulate_rows<V>(
    start: i64,
    include_tagged: bool,
    items: impl Iterator<Item = (u64, ConversionRow)>,
    values: &[V],
    value: impl Fn(&V) -> u64,
    mode: ConversionMode,
    cap_divisor: u64,
    mut scale_fn: impl FnMut(ConversionMode, u64, u32) -> u64,
) -> Result<ConversionAccumulators, ConversionStop> {
    let mut acc = ConversionAccumulators {
        signed_total: start,
        unsigned_second: 0,
        unsigned_magnitude: 0,
        signed_offset_total: start,
        signed_overflows: 0,
        unsigned_overflows: 0,
    };

    for (key, row) in items {
        if row.tag != 0 && !include_tagged {
            continue;
        }
        let index = (key % 10_000) as usize;
        if index >= values.len() {
            return Err(ConversionStop::IndexOutOfBounds {
                index,
                len: values.len(),
            });
        }
        let entry =
            base_entry_amount(row, value(&values[index]), mode, cap_divisor, &mut scale_fn)?;
        if entry.offset_overflowed {
            acc.signed_overflows += 1;
        }
        let (s0, o0) = sat_add_i64(acc.signed_total, entry.first);
        acc.signed_total = s0;
        if o0 {
            acc.signed_overflows += 1;
        }
        let (u1, o1) = sat_add_u64(acc.unsigned_second, entry.second);
        acc.unsigned_second = u1;
        if o1 {
            acc.unsigned_overflows += 1;
        }
        let (u2, o2) = sat_add_u64(acc.unsigned_magnitude, entry.magnitude);
        acc.unsigned_magnitude = u2;
        if o2 {
            acc.unsigned_overflows += 1;
        }
        let carried = if entry.carries_offset {
            entry.offset
        } else {
            0
        };
        let (s3, o3) = sat_add_i64(acc.signed_offset_total, carried);
        acc.signed_offset_total = s3;
        if o3 {
            acc.signed_overflows += 1;
        }
    }

    Ok(acc)
}

/// Logical cell selected by the first lookup in 0x44a9430. Items must be
/// supplied in native iteration order because each addition saturates.
#[derive(Clone, Copy, Debug)]
pub struct ConversionCell<'a> {
    pub start: i64,
    pub items: &'a [(u64, ConversionRow)],
}

/// Reconstruct the conversion call at 0x44a949d and the following amount
/// arithmetic. The second return retains the conversion diagnostics.
/// An absent extra represents a miss in the third store.
pub fn vault_amount_from_rows(
    cell: Option<ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
    held: u64,
    extra: Option<(u8, u64)>,
) -> Result<(VaultAmountResult, ConversionAccumulators), ConversionStop> {
    amount_after_conversion(cell, default, values, || (held, extra))
}

fn amount_after_conversion(
    cell: Option<ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
    lookup: impl FnOnce() -> (u64, Option<(u8, u64)>),
) -> Result<(VaultAmountResult, ConversionAccumulators), ConversionStop> {
    let converted = convert_cell(cell, default, values)?;
    let (held, extra) = lookup();
    let (flag, bonus) = extra.unwrap_or_default();
    let result = vault_amount(
        Some(converted.signed_total),
        0,
        held,
        extra.is_some(),
        flag,
        bonus,
    );
    Ok((result, converted))
}

fn convert_cell(
    cell: Option<ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
) -> Result<ConversionAccumulators, ConversionStop> {
    let selected = cell.unwrap_or(default);
    accumulate_base_conversion(
        selected.start,
        true,
        selected.items,
        values,
        ConversionMode::DirectDivisor,
        0, // Direct division ignores the cap byte.
        |_, _, _| unreachable!("direct division never calls the scaling hook"),
    )
}

/// Resolve the third address index and its factor store after both earlier
/// address selections. The conversion at 0x3694920 uses key and selector zero.
/// A base conversion stop must leave the third lazy default untouched.
pub fn vault_amount_with_third(
    key: &crate::Address,
    cell: Option<ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
    held: Option<HeldStore<'_>>,
    default_held: HeldStore<'_>,
    third: &crate::weight_update::amount::ThirdAmounts<'_>,
) -> Result<(VaultAmountResult, ConversionAccumulators), ConversionStop> {
    let converted = convert_cell(cell, default, values)?;
    let balance = held_amount(held, default_held);
    Ok((
        finish_third(key, converted.signed_total, balance, third),
        converted,
    ))
}

fn finish_third(
    key: &crate::Address,
    base: i64,
    balance: u64,
    third: &crate::weight_update::amount::ThirdAmounts<'_>,
) -> VaultAmountResult {
    use crate::weight_update::amount::AmountOverflow as Site;
    let mut overflows = Vec::new();
    let value = third.finish(key, base, balance, |site| {
        overflows.push(match site {
            Site::UnsignedSum => AmountOverflow::Sum,
            Site::SignedTotal => AmountOverflow::Total,
        });
    });
    VaultAmountResult { value, overflows }
}

/// Second map value in the amount helper. Only the first word of each
/// three-word value is interpreted. Deque keys must be sorted and unique.
#[derive(Clone, Copy, Debug)]
pub enum HeldStore<'a> {
    Deque(&'a std::collections::VecDeque<[u64; 4]>),
    Tree(&'a std::collections::BTreeMap<u64, [u64; 3]>),
}

/// 0x44a94dd..0x44a95bf selects the default only on a missing map
/// value. A selected store without key zero contributes zero.
pub fn held_amount(store: Option<HeldStore<'_>>, default: HeldStore<'_>) -> u64 {
    match store.unwrap_or(default) {
        HeldStore::Deque(rows) => rows
            .binary_search_by_key(&0, |row| row[0])
            .ok()
            .and_then(|index| rows.get(index))
            .map_or(0, |row| row[1]),
        HeldStore::Tree(rows) => rows.get(&0).map_or(0, |value| value[0]),
    }
}

/// Third map value. Only key membership matters for the call at 0x44a9687.
/// Deque keys must be sorted and unique. Payload words remain opaque.
#[derive(Clone, Copy, Debug)]
pub enum BonusStore<'a> {
    Deque(&'a std::collections::VecDeque<[u64; 5]>),
    Tree(&'a std::collections::BTreeMap<u64, [u64; 4]>),
}

/// Amount from resolved stores. The caller supplies the extra calculation
/// for this store and its context, with both native scalar arguments zero.
/// It runs only after successful conversion and a third-store key-zero hit.
pub fn vault_amount_from_stores(
    cell: Option<ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
    held: Option<HeldStore<'_>>,
    default_held: HeldStore<'_>,
    bonus: BonusStore<'_>,
    calculate_extra: impl FnOnce() -> (u8, u64),
) -> Result<(VaultAmountResult, ConversionAccumulators), ConversionStop> {
    amount_after_conversion(cell, default, values, || {
        let amount = held_amount(held, default_held);
        let present = match bonus {
            BonusStore::Deque(rows) => rows.binary_search_by_key(&0, |row| row[0]).is_ok(),
            BonusStore::Tree(rows) => rows.contains_key(&0),
        };
        (amount, present.then(calculate_extra))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_zero_does_not_retry_the_default_store() {
        let default = std::collections::BTreeMap::from([(0, [713, 1, 2])]);
        let fallback = HeldStore::Tree(&default);
        let entries = std::collections::VecDeque::from([[1, 999, 0, 0]]);
        assert_eq!(held_amount(None, fallback), 713);
        assert_eq!(held_amount(Some(HeldStore::Deque(&entries)), fallback), 0);
    }

    #[test]
    fn selected_cell_converts_tagged_rows_before_adding_held_amount() {
        let row = ConversionRow {
            tag: 1,
            divisor: 3,
            offset: 13,
            multiplier: -2,
            precision: 0,
        };
        let default = ConversionCell {
            start: 0,
            items: &[(10001, row)],
        };
        let bad = ConversionCell {
            start: 0,
            items: &[(0, ConversionRow { divisor: 0, ..row })],
        };
        let held = std::collections::VecDeque::from([[0, 99, 0, 0]]);
        let bonus = std::collections::BTreeMap::from([(0, [0; 4])]);
        let from_stores = |cell, fallback, extra: fn() -> (u8, u64)| {
            vault_amount_from_stores(
                cell,
                fallback,
                &[3, 5],
                None,
                HeldStore::Deque(&held),
                BonusStore::Tree(&bonus),
                extra,
            )
        };
        assert_eq!(from_stores(None, default, || (2, 101)).unwrap().0.value, 5);
        assert_eq!(
            from_stores(Some(bad), default, || panic!(
                "extra called before conversion"
            )),
            Err(ConversionStop::DivideByZeroHalt)
        );
        let run =
            |cell, fallback| vault_amount_from_rows(cell, fallback, &[3, 5], 99, Some((2, 101)));
        assert_eq!(run(None, default).unwrap().0.value, 5);
        assert_eq!(run(Some(default), bad), run(None, default));
        assert_eq!(
            run(Some(bad), default),
            Err(ConversionStop::DivideByZeroHalt)
        );
    }

    #[test]
    fn conversion_reads_dword_tags_and_divisors_and_byte_caps() {
        let row = ConversionRow {
            tag: 0x101,
            divisor: (1 << 32) + 13,
            offset: 7,
            multiplier: -3,
            precision: 0,
        };
        let entry = |mode, cap| base_entry_amount(row, 101, mode, cap, |_, _, _| unreachable!());
        let direct = entry(ConversionMode::DirectDivisor, 0).unwrap();
        assert!(!direct.carries_offset);
        assert_eq!((direct.first, direct.second), (-303, 23));
        assert_eq!(
            entry(ConversionMode::CappedDivisor, 259).unwrap().second,
            101
        );
        assert_eq!(
            entry(ConversionMode::CappedDivisor, 256),
            Err(ConversionStop::DivideByZeroHalt)
        );
        let skipped = accumulate_base_conversion(
            5,
            false,
            &[(0, ConversionRow { tag: 256, ..row })],
            &[],
            ConversionMode::DirectDivisor,
            0,
            |_, _, _| unreachable!(),
        );
        assert_eq!(skipped.unwrap().signed_total, 5);
    }
}

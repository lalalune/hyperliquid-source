//! Store selection inside the positive weight prepass amount call (0x44a9430).
use std::collections::{BTreeMap, VecDeque};

/// Logical view after address lookup. Keys are unique and sorted.
/// N counts the payload words following each ring key.
pub enum AmountStore<const N: usize> {
    Tree(BTreeMap<u64, [u64; N]>),
    Ring(VecDeque<(u64, [u64; N])>),
}

#[inline(never)]
fn search<const N: usize>(ring: &VecDeque<(u64, [u64; N])>, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|entry| entry.0.cmp(key))
}

impl<const N: usize> AmountStore<N> {
    fn zero(&self) -> Option<&[u64; N]> {
        self.entry(0)
    }

    fn entry(&self, key: u64) -> Option<&[u64; N]> {
        match self {
            Self::Tree(tree) => tree.get(&key),
            Self::Ring(ring) => ring.get(search(ring, &key).ok()?).map(|entry| &entry.1),
        }
    }
}

impl AmountStore<3> {
    /// Second address lookup, after selecting the fallback store on a miss.
    pub fn held(&self) -> u64 {
        self.zero().map_or(0, |words| words[0])
    }
}

/// Error byte on the returning paths of 0x3694920.
#[derive(Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtraError {
    Overflow = 3,
    MissingFactor = 9,
}

impl AmountStore<4> {
    /// The weight caller passes key 0 and round_up=false. The factor store
    /// starts at +0x58 in the third address index, outside the user row.
    pub fn convert(
        &self,
        factors: &AmountStore<22>,
        key: u64,
        round_up: bool,
    ) -> Result<u64, ExtraError> {
        let factor = factors.entry(key).ok_or(ExtraError::MissingFactor)?;
        let Some(row) = self.entry(key) else {
            return Ok(0);
        };
        let lane = usize::from(!round_up);
        let product = u128::from(row[1 + 2 * lane]) * u128::from(factor[11 + 4 * lane]);
        const SCALE: u128 = 100_000_000_000_000;
        let amount = if round_up {
            product.div_ceil(SCALE)
        } else {
            product / SCALE
        };
        u64::try_from(amount).map_err(|_| ExtraError::Overflow)
    }

    /// Third address lookup. Invoke the extra conversion only on a zero-key hit.
    pub fn extra(&self, convert: impl FnOnce(&Self) -> (u8, u64)) -> u64 {
        if self.zero().is_none() {
            return 0;
        }
        let (tag, amount) = convert(self);
        if tag & 1 == 0 {
            amount
        } else {
            0
        }
    }
}

/// Returning diagnostic calls in the amount helper, distinct from child addition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AmountOverflow {
    UnsignedSum,
    SignedTotal,
}

/// Boundaries of the three address lookups in #115 0x44a9430.
/// Each default accessor must check its lazy state even on a lookup hit.
/// Use shared references for stable stores throughout a single call.
pub trait AmountContext {
    type Cell;

    fn cell(&self, key: &[u8; 20]) -> Option<&Self::Cell>;
    fn default_cell(&self) -> &Self::Cell;
    /// Base conversion in the mode with both selector arguments set to one.
    fn convert_base(&self, cell: &Self::Cell) -> i64;
    fn balances(&self, key: &[u8; 20]) -> Option<&AmountStore<3>>;
    fn default_balances(&self) -> &AmountStore<3>;
    fn third(&self, key: &[u8; 20]) -> &AmountStore<4>;
    /// Extra conversion with both selector arguments set to zero.
    fn convert_extra(&self, store: &AmountStore<4>) -> (u8, u64);
    fn report(&self, site: AmountOverflow);
}

/// Supply as the amount callback to [`crate::WeightChange::prepare_with_lookups`].
pub fn lookup_amount(context: &impl AmountContext, key: [u8; 20]) -> i64 {
    let cell = context.cell(&key).unwrap_or(context.default_cell());
    let base = context.convert_base(cell);
    let held = context
        .balances(&key)
        .unwrap_or(context.default_balances())
        .held();
    let extra = context
        .third(&key)
        .extra(|store| context.convert_extra(store));
    finish_amount(base, held, extra, |site| context.report(site))
}

/// Third context fields used by the amount caller after base and held
/// have been resolved. The fallback is shared across address indices.
pub struct ThirdAmounts<'a> {
    pub factors: &'a AmountStore<22>,
    pub addresses: &'a ThirdIndex,
    pub fallback: &'a std::sync::OnceLock<ThirdValue>,
}

impl ThirdAmounts<'_> {
    /// Finish 0x44a9430 from the two preceding amounts. Conversion errors
    /// contribute zero and do not trigger the addition diagnostics.
    pub fn finish(
        &self,
        key: &[u8; 20],
        base: i64,
        held: u64,
        report: impl FnMut(AmountOverflow),
    ) -> i64 {
        let store = &self.addresses.lookup(key, self.fallback).store;
        let extra = if store.zero().is_some() {
            store.convert(self.factors, 0, false).unwrap_or(0)
        } else {
            0
        };
        finish_amount(base, held, extra, report)
    }
}

fn finish_amount(base: i64, held: u64, extra: u64, mut report: impl FnMut(AmountOverflow)) -> i64 {
    let total = held.checked_add(extra).unwrap_or_else(|| {
        report(AmountOverflow::UnsignedSum);
        u64::MAX
    });
    // The quotient fits i64 even after unsigned saturation.
    base.checked_add((total / 100) as i64).unwrap_or_else(|| {
        report(AmountOverflow::SignedTotal);
        i64::MAX
    })
}

/// Third address value. The trailing fields are opaque to membership tests.
/// Only their initializer writes are established (ELF VA 0x3714110).
pub struct ThirdValue {
    pub field_20: u64,
    pub field_28: u64,
    pub field_30: u32,
    pub store: AmountStore<4>,
}

impl Default for ThirdValue {
    #[inline(never)]
    fn default() -> Self {
        // The default words agree with packed 1970-01-01 at midnight.
        // Day one of a common year starting after Wednesday (flag 2).
        const EPOCH_DATE: u64 = (1970 << 13) | (1 << 4) | (1 << 3) | 2;
        Self {
            store: AmountStore::Ring(VecDeque::new()),
            field_20: 0,
            field_28: EPOCH_DATE,
            field_30: 0,
        }
    }
}

#[cfg(test)]
mod third_tests {
    #[test]
    fn first_hit_initializes_shared_fallback() {
        let empty = std::sync::OnceLock::new();
        let mut value = ThirdValue::default();
        value.field_20 = 7;
        let index = ThirdIndex::Ring([([1; 20], value)].into());
        assert_eq!(index.lookup(&[1; 20], &empty).field_20, 7);
        let fallback = empty.get().unwrap();
        let tree = ThirdIndex::Tree(BTreeMap::new());
        assert!(std::ptr::eq(tree.lookup(&[1; 20], &empty), fallback));
    }
    use super::*;

    #[test]
    fn initial_value_layout_and_absent_zero_key() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<ThirdValue>(), 56);
        assert_eq!(offset_of!(ThirdValue, store), 0);
        assert_eq!(offset_of!(ThirdValue, field_20), 32);
        assert_eq!(offset_of!(ThirdValue, field_28), 40);
        assert_eq!(offset_of!(ThirdValue, field_30), 48);
        let value = ThirdValue::default();
        assert_eq!(value.store.extra(|_| unreachable!()), 0);
        assert_eq!(
            (value.field_20, value.field_28, value.field_30),
            (0, 0xf6401a, 0)
        );
    }
}

/// Address index at +0x88 in the third context object. Ring keys must be
/// unique and sorted in logical order, including across the physical wrap.
pub enum ThirdIndex {
    Tree(BTreeMap<[u8; 20], ThirdValue>),
    Ring(VecDeque<([u8; 20], ThirdValue)>),
}

impl ThirdIndex {
    /// Use the returned store for AmountContext::third. Share one empty
    /// fallback across indices. The target forces it even on a first hit.
    pub fn lookup<'a>(
        &'a self,
        key: &[u8; 20],
        fallback: &'a std::sync::OnceLock<ThirdValue>,
    ) -> &'a ThirdValue {
        let found = match self {
            Self::Tree(tree) => tree.get(key),
            Self::Ring(ring) => ring
                .binary_search_by(|entry| entry.0.cmp(key))
                .ok()
                .and_then(|index| ring.get(index))
                .map(|entry| &entry.1),
        };
        found.unwrap_or(fallback.get_or_init(ThirdValue::default))
    }
}

/// Second address fallback at 0x64fd958. Only the leading store has an
/// established role here. The second empty header and tail are opaque.
pub struct HeldFallback {
    pub balances: AmountStore<3>,
    _header: AmountStore<0>,
    _field_40: u64,
    _field_48: u64,
}

impl Default for HeldFallback {
    #[inline(never)]
    fn default() -> Self {
        Self {
            balances: AmountStore::Ring(VecDeque::new()),
            _header: AmountStore::Ring(VecDeque::new()),
            _field_40: 0,
            _field_48: 0,
        }
    }
}

#[test]
fn held_fallback_is_empty() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<HeldFallback>(), 80);
    assert_eq!(offset_of!(HeldFallback, balances), 0);
    assert_eq!(offset_of!(HeldFallback, _header), 32);
    let fallback = HeldFallback::default();
    assert_eq!(fallback.balances.held(), 0);
    assert!(matches!(fallback._header, AmountStore::Ring(r) if r.is_empty()));
}

/// Leading store in the first address fallback. The base loop consumes
/// 64-byte payloads, with an eight-byte key in each ring entry.
pub struct BaseRows {
    pub rows: AmountStore<8>,
    _field_20: u64,
}

/// First address fallback at 0x64fda80. Only the leading row store and
/// signed start are interpreted. The other fields model initial layout.
pub struct BaseFallback {
    pub start: i64,
    pub entries: BaseRows,
    _header: AmountStore<0>,
    _field_68: [u32; 3],
    _field_50: u64,
    _field_58: u64,
    _field_60: u64,
}

impl Default for BaseFallback {
    #[inline(never)]
    fn default() -> Self {
        Self {
            start: 0,
            entries: BaseRows {
                rows: AmountStore::Ring(VecDeque::new()),
                _field_20: 0,
            },
            _header: AmountStore::Ring(VecDeque::new()),
            _field_68: [0xf6401a, 0, 0],
            _field_50: 0,
            _field_58: 0,
            _field_60: 0,
        }
    }
}

#[test]
fn base_fallback_starts_at_zero_without_rows() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<BaseFallback>(), 120);
    assert_eq!(offset_of!(BaseFallback, entries.rows), 0);
    assert_eq!(offset_of!(BaseFallback, _header), 40);
    assert_eq!(offset_of!(BaseFallback, start), 72);
    assert_eq!(offset_of!(BaseFallback, _field_68), 104);
    let cell = BaseFallback::default();
    assert_eq!(cell.start, 0);
    assert!(matches!(cell.entries.rows, AmountStore::Ring(r) if r.is_empty()));
}

/// Read-only projection of the entries at 0x4716be0 and 0x4716cc0.
/// The cached hash is skipped by these lookups.
#[repr(C)]
pub struct AddressRow<T> {
    pub value: T,
    pub cached_hash: u64,
    pub key: [u8; 20],
}

/// Logical view of the two amount indices. Supply buckets in increasing
/// control-byte order (bucket i lives i+1 words before the controls).
/// Controls include the 16-byte suffix used for unaligned group loads.
/// Multi-row tables must have a power-of-two bucket count and an empty lane.
pub struct AddressIndex<'a, T> {
    pub rows: &'a [AddressRow<T>],
    pub buckets: &'a [usize],
    pub controls: &'a [u8],
}

impl<T> AddressIndex<'_, T> {
    /// Only hash multi-entry queries. A matching tag with a corrupt row
    /// index reaches the bounds check even if the key would not match.
    pub fn find(&self, key: &[u8; 20], hash: impl FnOnce(&[u8; 20]) -> u64) -> Option<&T> {
        match self.rows {
            [] => return None,
            [row] => return (row.key == *key).then_some(&row.value),
            _ => {}
        }
        let hash = hash(key);
        let tag = (hash >> 57) as u8;
        let count = self.buckets.len();
        assert!(count.is_power_of_two());
        let mask = count - 1;
        let mut start = hash as usize & mask;
        // A well-formed table reaches an empty lane within one traversal.
        for step in (16..=count.max(16)).step_by(16) {
            let group = &self.controls[start..start + 16];
            for (lane, &byte) in group.iter().enumerate() {
                if byte == tag {
                    let row = &self.rows[self.buckets[(start + lane) & mask]];
                    if row.key == *key {
                        return Some(&row.value);
                    }
                }
            }
            if group.contains(&0xff) {
                return None;
            }
            start = (start + step) & mask;
        }
        panic!("address table has no empty control byte")
    }
}

#[test]
fn address_row_offsets_and_shortcuts() {
    use std::mem::{offset_of, size_of};
    type Base = AddressRow<BaseFallback>;
    type Held = AddressRow<HeldFallback>;
    assert_eq!((size_of::<Base>(), offset_of!(Base, key)), (152, 128));
    assert_eq!((size_of::<Held>(), offset_of!(Held, key)), (112, 88));
    let rows = [AddressRow {
        value: 7,
        cached_hash: 0,
        key: [0; 20],
    }];
    let mut index = AddressIndex {
        rows: &[],
        buckets: &[],
        controls: &[],
    };
    assert_eq!(index.find(&[0; 20], |_| unreachable!()), None);
    index.rows = &rows;
    assert_eq!(index.find(&[0; 20], |_| unreachable!()), Some(&7));
    assert_eq!(index.find(&[1; 20], |_| unreachable!()), None);
}

/// SipHash-1-3 of exactly the twenty address bytes, without a length
/// prefix (0x4717440). The two seeds belong to the individual index.
pub(crate) fn address_hash([k0, k1]: [u64; 2], key: &[u8; 20]) -> u64 {
    fn round([a, b, c, d]: &mut [u64; 4]) {
        *a = a.wrapping_add(*b);
        *c = c.wrapping_add(*d);
        *b = b.rotate_left(13) ^ *a;
        *d = d.rotate_left(16) ^ *c;
        *a = a.rotate_left(32).wrapping_add(*d);
        *c = c.wrapping_add(*b);
        *d = d.rotate_left(21) ^ *a;
        *b = b.rotate_left(17) ^ *c;
        *c = c.rotate_left(32);
    }
    let mut state = [
        k0 ^ 0x736f6d6570736575,
        k1 ^ 0x646f72616e646f6d,
        k0 ^ 0x6c7967656e657261,
        k1 ^ 0x7465646279746573,
    ];
    let mut block = [0; 24];
    block[..20].copy_from_slice(key);
    block[23] = 20;
    for chunk in block.chunks_exact(8) {
        let word = u64::from_le_bytes(chunk.try_into().unwrap());
        state[3] ^= word;
        round(&mut state);
        state[0] ^= word;
    }
    state[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut state);
    }
    state.into_iter().reduce(|a, b| a ^ b).unwrap()
}

/// Each address index forces its shared default before selecting the value,
/// even on the first successful lookup. Seeds are the words at +56 and +64.
pub struct AmountIndex<'a, T> {
    pub index: AddressIndex<'a, T>,
    pub seeds: [u64; 2],
    pub fallback: &'a std::sync::OnceLock<T>,
}

impl<T: Default> AmountIndex<'_, T> {
    pub fn lookup(&self, key: &[u8; 20]) -> &T {
        self.index
            .find(key, |k| address_hash(self.seeds, k))
            .unwrap_or(self.fallback.get_or_init(T::default))
    }
}

/// Joined address inputs to 0x44a9430.
pub struct IndexedAmounts<'a> {
    pub base: AmountIndex<'a, BaseFallback>,
    pub held: AmountIndex<'a, HeldFallback>,
    pub third: ThirdAmounts<'a>,
}

impl IndexedAmounts<'_> {
    /// Pass as the amount callback of WeightChange::prepare_with_lookups.
    /// Nonempty base conversion still requires the caller's parameter rows
    /// and context. Empty stores contribute only the signed start.
    pub fn amount(
        &self,
        key: [u8; 20],
        convert_nonempty: impl FnOnce(&BaseFallback) -> i64,
        report: impl FnMut(AmountOverflow),
    ) -> i64 {
        let cell = self.base.lookup(&key);
        let empty = match &cell.entries.rows {
            AmountStore::Ring(rows) => rows.is_empty(),
            AmountStore::Tree(rows) => rows.is_empty(),
        };
        let base = if empty {
            cell.start
        } else {
            convert_nonempty(cell)
        };
        let held = self.held.lookup(&key).balances.held();
        self.third.finish(&key, base, held, report)
    }
}

#[test]
fn address_hash_uses_both_index_seeds() {
    // Complete RAX values from the static 0x4717440 replay.
    let key = std::array::from_fn(|i| (i * 13) as u8);
    for (seeds, expected) in [
        ([0x0123456789abcdef, 0x0fedcba987654321], 0xcd1540e9780c6b65),
        ([0x1111222233334444, 0x5555666677778888], 0x51e1193b4da2a90d),
    ] {
        assert_eq!(address_hash(seeds, &key), expected);
    }
}

/// Four words returned by 0x3beb980, also written before a bounds trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseTotals {
    pub total: i64,
    pub reserve: u64,
    pub magnitude: u64,
    pub adjusted_start: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseStop {
    Bounds { index: usize, partial: BaseTotals },
    InvalidProduct,
    ZeroDivisor,
}

/// Distinct diagnostic locations. Both signed lanes share one location,
/// and both unsigned lanes share another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseOverflow {
    Row,
    Signed,
    Unsigned,
}

impl BaseFallback {
    /// The 0x44a949d call includes every tag and selects mode 1 (uncapped).
    /// Each parameter is a 96-byte row. Stops model nonreturning edges.
    pub fn convert_rows(
        &self,
        parameters: &[[u64; 12]],
        report: impl FnMut(BaseOverflow),
    ) -> Result<BaseTotals, BaseStop> {
        self.fold_rows(parameters, None, report)
    }

    /// 0x446be39 selects flag zero and mode four. The cap applies only
    /// to the requirement, never to the magnitude or signed product.
    pub fn source_rows(
        &self,
        parameters: &[[u64; 12]],
        cap: u8,
        report: impl FnMut(BaseOverflow),
    ) -> Result<BaseTotals, BaseStop> {
        self.fold_rows(parameters, Some(cap), report)
    }

    fn fold_rows(
        &self,
        parameters: &[[u64; 12]],
        source_cap: Option<u8>,
        mut report: impl FnMut(BaseOverflow),
    ) -> Result<BaseTotals, BaseStop> {
        let mut sums = BaseTotals {
            total: self.start,
            reserve: 0,
            magnitude: 0,
            adjusted_start: self.start,
        };
        let mut visit = |key: u64, row: &[u64; 8]| {
            if source_cap.is_some() && row[0] as u32 != 0 {
                return Ok(());
            }
            let index = (key % 10_000) as usize;
            let value = parameters.get(index).ok_or(BaseStop::Bounds {
                index,
                partial: sums,
            })?[4];
            let product = i64::try_from(value)
                .ok()
                .and_then(|n| n.checked_mul(row[2] as i64))
                .ok_or(BaseStop::InvalidProduct)?;
            let magnitude = product.unsigned_abs();
            let divisor = row[0] >> 32;
            let divisor = source_cap.map_or(divisor, |cap| divisor.min(u64::from(cap)));
            let quotient = magnitude
                .checked_div(divisor)
                .ok_or(BaseStop::ZeroDivisor)?;
            let (total, reserve, offset) = if row[0] as u32 == 1 {
                let offset = row[1] as i64;
                let adjusted = product.checked_add(offset).unwrap_or_else(|| {
                    report(BaseOverflow::Row);
                    product.saturating_add(offset)
                });
                (adjusted, adjusted.max(0) as u64, offset)
            } else {
                (product, quotient, 0)
            };
            sums.total = sums.total.checked_add(total).unwrap_or_else(|| {
                report(BaseOverflow::Signed);
                sums.total.saturating_add(total)
            });
            sums.reserve = sums.reserve.checked_add(reserve).unwrap_or_else(|| {
                report(BaseOverflow::Unsigned);
                u64::MAX
            });
            sums.magnitude = sums.magnitude.checked_add(magnitude).unwrap_or_else(|| {
                report(BaseOverflow::Unsigned);
                u64::MAX
            });
            sums.adjusted_start = sums.adjusted_start.checked_add(offset).unwrap_or_else(|| {
                report(BaseOverflow::Signed);
                sums.adjusted_start.saturating_add(offset)
            });
            Ok(())
        };
        match &self.entries.rows {
            AmountStore::Ring(rows) => rows.iter().try_for_each(|(k, r)| visit(*k, r))?,
            AmountStore::Tree(rows) => rows.iter().try_for_each(|(k, r)| visit(*k, r))?,
        }
        Ok(sums)
    }
}

/// Diagnostic order across base conversion and final amount arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexedOverflow {
    Base(BaseOverflow),
    Amount(AmountOverflow),
}

impl IndexedAmounts<'_> {
    /// Follow 0x44a9430 through the mode-1 base loop. A failed conversion
    /// precedes even the lazy initialization of the held and third stores.
    pub fn amount_with_parameters(
        &self,
        key: [u8; 20],
        parameters: &[[u64; 12]],
        mut report: impl FnMut(IndexedOverflow),
    ) -> Result<i64, BaseStop> {
        let cell = self.base.lookup(&key);
        let totals = cell.convert_rows(parameters, |e| report(IndexedOverflow::Base(e)))?;
        let held = self.held.lookup(&key).balances.held();
        Ok(self.third.finish(&key, totals.total, held, |e| {
            report(IndexedOverflow::Amount(e))
        }))
    }
}

/// Value prefix of the 0x70-byte entries returned by #115 0x47171f0.
/// The availability caller reads only the final word at +0x48.
#[repr(C)]
#[derive(Default)]
pub struct ReserveValue {
    pub opaque: [u64; 9],
    pub withheld: u64,
}

/// Owner+0xa8. Unlike the held index, a miss needs no lazy default.
pub struct ReserveIndex<'a> {
    pub index: AddressIndex<'a, ReserveValue>,
    pub seeds: [u64; 2],
}

impl ReserveIndex<'_> {
    pub fn lookup(&self, key: &[u8; 20]) -> Option<u64> {
        self.index
            .find(key, |k| address_hash(self.seeds, k))
            .map(|row| row.withheld)
    }
}

#[test]
fn reserve_entry_layout() {
    use std::mem::{offset_of, size_of};
    type Row = AddressRow<ReserveValue>;
    assert_eq!(size_of::<Row>(), 0x70);
    assert_eq!(offset_of!(Row, key), 0x58);
    assert_eq!(offset_of!(Row, value.withheld), 0x48);
}

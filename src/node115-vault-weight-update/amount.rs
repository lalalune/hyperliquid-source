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
        match self {
            Self::Tree(tree) => tree.get(&0),
            Self::Ring(ring) => ring.get(search(ring, &0).ok()?).map(|entry| &entry.1),
        }
    }
}

impl AmountStore<3> {
    /// Second address lookup, after selecting the fallback store on a miss.
    pub fn held(&self) -> u64 {
        self.zero().map_or(0, |words| words[0])
    }
}

impl AmountStore<4> {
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
    let total = held.checked_add(extra).unwrap_or_else(|| {
        context.report(AmountOverflow::UnsignedSum);
        u64::MAX
    });
    // The quotient fits i64 even after unsigned saturation.
    base.checked_add((total / 100) as i64).unwrap_or_else(|| {
        context.report(AmountOverflow::SignedTotal);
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
        Self {
            store: AmountStore::Ring(VecDeque::new()),
            field_20: 0,
            field_28: 0xf6401a,
            field_30: 0,
        }
    }
}

#[cfg(test)]
mod third_tests {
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

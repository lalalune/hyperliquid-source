//! #115 0x4485840. A borrowed view of the observed sizes and oracle fields.
//! The unobserved ranges carry no inferred field names or semantics.
use std::collections::{BTreeMap, VecDeque};

/// Flat entries must have unique, increasing full asset keys.
pub enum Sizes {
    Flat(VecDeque<(u64, i64)>),
    Tree(BTreeMap<u64, i64>),
}

#[repr(C)]
pub struct OracleRow {
    pub prefix: [u64; 4],
    pub mark: i64,
    pub suffix: [u64; 7],
}

#[repr(C)]
pub struct State {
    pub prefix: [u64; 30],
    pub sizes: Sizes,
    pub middle: [u64; 7],
    pub oracle: Vec<OracleRow>,
}

/// Logical index in a potentially wrapped, sorted ring.
#[inline(never)]
pub fn lookup(rows: &VecDeque<(u64, i64)>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|(asset, _)| asset.cmp(key))
}

#[inline(always)]
fn get<'a>(s: &'a State, key: &u64) -> Option<&'a i64> {
    let k = *key;
    match &s.sizes {
        Sizes::Tree(tree) => tree.get(&k),
        Sizes::Flat(rows) => lookup(rows, &k)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|(_, size)| size),
    }
}

/// Price lookup uses the local index, size lookup the complete asset key.
/// Missing sizes count as zero. A negative mark invalidates even a zero size.
/// Panics if the local index falls outside the oracle vector.
pub fn notional(s: &State, asset: u64) -> Option<i64> {
    let price = s.oracle[(asset % 10_000) as usize].mark;
    let size = get(s, &asset).copied().unwrap_or_default();
    if price < 0 {
        None
    } else {
        size.checked_mul(price)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(sizes: Sizes, mark: i64) -> State {
        State {
            prefix: [0; 30],
            sizes,
            middle: [0; 7],
            oracle: vec![OracleRow {
                prefix: [0; 4],
                mark,
                suffix: [0; 7],
            }],
        }
    }

    #[test]
    fn address_calculations() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, sizes), 0xf0);
        assert_eq!(offset_of!(State, oracle), 0x148);
        assert_eq!(offset_of!(OracleRow, mark), 0x20);
        assert_eq!(size_of::<OracleRow>(), 96);
    }

    #[test]
    fn full_keys_share_price_only() {
        let entries = [(0, 7), (10_000, -9), (20_000, i64::MAX), (30_000, i64::MIN)];
        let mut ring = VecDeque::with_capacity(4);
        ring.push_back(entries[1]);
        ring.push_front(entries[0]);
        ring.extend(&entries[2..]);
        assert!(!ring.as_slices().1.is_empty());
        for sizes in [Sizes::Flat(ring), Sizes::Tree(entries.into())] {
            let mut s = state(sizes, 2);
            assert_eq!(notional(&s, 0), Some(14));
            assert_eq!(notional(&s, 10_000), Some(-18));
            assert_eq!(notional(&s, 20_000), None);
            assert_eq!(notional(&s, 30_000), None);
            assert_eq!(notional(&s, 40_000), Some(0));
            s.oracle[0].mark = 1;
            assert_eq!(notional(&s, 30_000), Some(i64::MIN));
            s.oracle[0].mark = 0;
            assert_eq!(notional(&s, 20_000), Some(0));
            s.oracle[0].mark = -1;
            assert_eq!(notional(&s, 10_000), None);
            assert_eq!(notional(&s, 40_000), None);
        }
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn missing_key_does_not_skip_oracle_bounds_check() {
        notional(&state(Sizes::Tree(BTreeMap::new()), 1), 10_001);
    }
}

// MIT. Compile with --cfg owner. The import uses the same base source as the probes.
#[path = "rows.rs"]
mod rows;
use rows::L1Map;
use rows::{OracleKind, ReferenceOracleKey, Special};
use std::collections::VecDeque;
use std::num::NonZeroU32;

#[test]
fn owner_transition_on_hit_and_miss() {
    for n in [0u8, 1, 31, 32, 33] {
        for key in [0, 15, 32, 255] {
            let mut expected = (0..n)
                .map(|i| (format!("key{i:03}"), [i; 20]))
                .collect::<std::collections::BTreeMap<_, _>>();
            let mut m = L1Map::Large(expected.clone());
            let name = format!("key{key:03}");
            let result = expected.remove(&name);
            assert_eq!(m.remove(&name), result);
            assert_eq!(matches!(m, L1Map::Small(_)), expected.len() < 32);
            assert!(m.iter().eq(expected.iter()));
        }
    }
}

#[test]
fn wrapped_nonzero_and_both_shift_directions() {
    for key in [9, 10, 11, 15, 16, 20, 21, 22] {
        let mut rows = VecDeque::with_capacity(16);
        let row = |i: u8| ([i; 20], (i as u64, NonZeroU32::MAX, u64::MAX));
        rows.extend((0..12).map(row));
        rows.drain(..10);
        rows.extend((12..22).map(row));
        assert_eq!(rows.as_slices().1.len(), 6);
        let mut map = L1Map::Small(rows);
        let expect = (10..22).contains(&key).then(|| row(key).1);
        assert_eq!(map.remove(&[key; 20]), expect);
        assert!(map.iter().map(|(k, v)| (*k, *v)).eq((10..22).filter(|i| *i != key).map(row)));
    }
}

#[test]
fn tagged_key_variants_do_not_alias() {
    use ReferenceOracleKey::{Perp, Special as Named};
    let mut m = L1Map::Large(std::collections::BTreeMap::from([
        (Named(Special::NativePx), [0u64; 4]),
        (Perp(0, OracleKind::Spot), [1; 4]),
        (Perp(0, OracleKind::Mark), [2; 4]),
    ]));
    assert_eq!(m.remove(&Perp(0, OracleKind::ExternalPerp)), None);
    assert!(matches!(m, L1Map::Small(_)));
    assert_eq!(m.remove(&Perp(0, OracleKind::Spot)), Some([1; 4]));
    assert_eq!(m.remove(&Named(Special::NativePx)), Some([0; 4]));
    assert_eq!(m.remove(&Perp(0, OracleKind::Mark)), Some([2; 4]));
}

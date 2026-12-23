use serde::__private229::ser::content::ContentSerializer;
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque};
use std::hint::black_box;
#[cfg_attr(not(test), allow(dead_code))]
enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
#[inline(never)]
fn next_tree<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => next_tree(it),
        }
    }
    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}
#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct PerpCoin(String);
#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct DecimalString(String);
#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct Unvalidated<T>(T);
type K = Unvalidated<PerpCoin>;
type V = Unvalidated<DecimalString>;
type Writer = ContentSerializer<rmp_serde::encode::Error>;
pub fn probe() {
    black_box(
        ContentSerializer::<serde_json::Error>::collect_seq::<
            Iter<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>,
        > as *const (),
    );

    black_box(Writer::collect_seq::<Iter<K, V>> as *const ());
    // RE-002-i11389-p10: the PerpCoin / config-change pair writer of 0x257fb20, 0x46225d0 and 0x4ffd740.
    black_box(ContentSerializer::<serde_json::Error>::collect_seq::<Iter<K, UnvalidatedReferenceOracleConfigChange>> as *const ());
}

#[test]
fn compare_storage_forms() {
    use std::collections::{BTreeMap, VecDeque};
    for n in [0, 1, 2, 63, 64, 65, 128] {
        let row = |i| {
            (
                Unvalidated(PerpCoin(format!("coin{i:03}"))),
                Unvalidated(DecimalString(format!("{i}.05"))),
            )
        };
        let mut ring = VecDeque::with_capacity(n + 1);
        for _ in 0..ring.capacity() / 2 {
            ring.push_back(row(0));
        }
        let extra = ring.len();
        for i in 0..n {
            if i < extra {
                ring.pop_front();
            }
            ring.push_back(row(i));
        }
        for _ in n..extra {
            ring.pop_front();
        }
        if n >= 63 {
            assert!(!ring.as_slices().1.is_empty());
        }
        let tree: BTreeMap<_, _> = (0..n).rev().map(row).collect();
        let plain: Vec<_> = (0..n)
            .map(|i| (format!("coin{i:03}"), format!("{i}.05")))
            .collect();
        for it in [Iter::Small(ring.iter()), Iter::Large(tree.iter())] {
            assert_eq!(it.size_hint(), (n, Some(n)));
            let encoded = Writer::new().collect_seq(it).unwrap();
            assert_eq!(
                rmp_serde::to_vec(&encoded).unwrap(),
                rmp_serde::to_vec(&plain).unwrap()
            );
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum ReferenceOracleScalar {
    UsdtUsdcPx,
    NativePx,
}
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum ReferenceOracleMode {
    E,
    A,
    D,
}
#[derive(Serialize)]
struct UnvalidatedReferenceOracleConfigChange {
    m: Option<ReferenceOracleMode>,
    n: Option<Unvalidated<u64>>,
    r: Option<Unvalidated<DecimalString>>,
    k: Option<bool>,
    c: Option<bool>,
}

#[test]
fn scalar_variants() {
    use ReferenceOracleMode::*;
    use ReferenceOracleScalar::*;
    use serde::__private229::ser::content::Content;
    use std::collections::VecDeque;
    let mut rows = VecDeque::new();
    for (key, mode) in [
        (UsdtUsdcPx, None),
        (NativePx, Some(E)),
        (NativePx, Some(A)),
        (NativePx, Some(D)),
    ] {
        rows.push_back((
            key,
            UnvalidatedReferenceOracleConfigChange {
                m: mode,
                n: Some(Unvalidated(u64::MAX)),
                r: None,
                k: None,
                c: Some(false),
            },
        ));
    }
    let encoded = ContentSerializer::<serde_json::Error>::new()
        .collect_seq(Iter::Small(rows.iter()))
        .unwrap();
    assert_eq!(
        serde_json::to_value(&encoded).unwrap(),
        serde_json::to_value(&rows).unwrap()
    );
    let Content::Seq(items) = encoded else {
        panic!()
    };
    for (item, (index, name)) in items.iter().zip([
        (0, "usdtUsdcPx"),
        (1, "nativePx"),
        (1, "nativePx"),
        (1, "nativePx"),
    ]) {
        let Content::Tuple(pair) = item else { panic!() };
        let Content::UnitVariant(ty, i, variant) = &pair[0] else {
            panic!()
        };
        assert_eq!((*ty, *i, *variant), ("ReferenceOracleScalar", index, name));
    }
}

use crate::margin_resolver::{Resolved, StoredTable};
use crate::margin_tiers::{TierRow, TierStorage};
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;

fn row(i: u64) -> TierRow {
    TierRow {
        prefix: [i & 1, u64::MAX - i],
        deduction: i.wrapping_mul(137),
        leverage: NonZeroU8::new((i % 255 + 1) as u8).unwrap(),
    }
}
fn entries(t: &TierStorage) -> Vec<(u64, [u64; 2], u64, u8)> {
    match t {
        TierStorage::Flat(d) => d
            .iter()
            .map(|(k, r)| (*k, r.prefix, r.deduction, r.leverage.get()))
            .collect(),
        TierStorage::Tree(d) => d
            .iter()
            .map(|(k, r)| (*k, r.prefix, r.deduction, r.leverage.get()))
            .collect(),
    }
}
fn own(t: &TierStorage, name: &str) -> StoredTable {
    Resolved {
        name,
        tiers: t,
        metadata: u64::MAX,
    }
    .into_owned()
}
#[test]
fn all_wrapped_splits_and_independent_lifetimes() {
    for n in [0, 1, 2, 11, 64, 65] {
        for rotate in 0..=n {
            let mut d = VecDeque::with_capacity(n);
            d.extend((0..n as u64).map(|i| (i, row(i))));
            for _ in 0..rotate {
                if let Some(v) = d.pop_front() {
                    d.push_back(v)
                }
            }
            let original = TierStorage::Flat(d);
            let expected = entries(&original);
            let name = String::from("maintenance λ tier");
            let mut copy = own(&original, &name);
            assert_ne!(copy.name.as_ptr(), name.as_ptr());
            assert_eq!(copy.metadata, u64::MAX);
            assert_eq!(entries(&copy.tiers), expected);
            let (TierStorage::Flat(a), TierStorage::Flat(b)) = (&original, &copy.tiers) else {
                panic!("representation changed")
            };
            for ((_, a), (_, b)) in a.iter().zip(b.iter()) {
                assert!(!std::ptr::eq(a, b));
            }
            drop(original);
            drop(name);
            assert_eq!(entries(&copy.tiers), expected);
            copy.name.push('!');
            if let TierStorage::Flat(d) = &mut copy.tiers {
                d.push_back((u64::MAX, row(u64::MAX)));
            }
        }
    }
}
#[test]
fn empty_leaf_and_multilevel_tree_preserve_every_field() {
    for n in [0, 1, 11, 12, 64, 512, 4096] {
        let tree: BTreeMap<_, _> = (0..n)
            .map(|i| (i * 1024, row(i)))
            .chain([(u64::MAX, row(u64::MAX))])
            .collect();
        let source = TierStorage::Tree(tree);
        let before = entries(&source);
        let mut result = own(&source, "");
        assert!(result.name.is_empty());
        assert_eq!(entries(&result.tiers), before);
        let (TierStorage::Tree(a), TierStorage::Tree(b)) = (&source, &result.tiers) else {
            panic!("representation changed")
        };
        for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
            assert_eq!(ka, kb);
            assert!(!std::ptr::eq(va, vb));
        }
        if let TierStorage::Tree(t) = &mut result.tiers {
            t.get_mut(&u64::MAX).unwrap().deduction = 42;
        }
        assert_eq!(entries(&source), before);
        drop(source);
        if let TierStorage::Tree(t) = &result.tiers {
            assert_eq!(t[&u64::MAX].deduction, 42);
        }
    }
    let empty = TierStorage::Tree(BTreeMap::new());
    assert!(entries(&own(&empty, "").tiers).is_empty());
}
#[test]
fn precise_native_offsets_and_nonzero_boundary() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<TierRow>(), 32);
    assert_eq!(size_of::<(u64, TierRow)>(), 40);
    assert_eq!(offset_of!(TierRow, leverage), 24);
    assert_eq!(offset_of!(StoredTable, tiers), 24);
    assert_eq!(offset_of!(StoredTable, metadata), 56);
    assert_eq!(size_of::<StoredTable>(), 64);
    assert_eq!(size_of::<Resolved>(), 32);
    for lev in [1, 50, 255] {
        let t = TierStorage::Flat(
            [(
                u64::MAX,
                TierRow {
                    prefix: [1, u64::MAX],
                    deduction: u64::MAX,
                    leverage: NonZeroU8::new(lev).unwrap(),
                },
            )]
            .into(),
        );
        assert_eq!(entries(&own(&t, "").tiers), entries(&t));
    }
    assert!(NonZeroU8::new(0).is_none());
}

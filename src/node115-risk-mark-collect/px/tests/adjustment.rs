// MIT. The original px ABI harness is pinned by the mark-collect evidence manifest.
#[path = "../src/pricing.rs"]
mod pricing;
use pricing::{Adjustment, Pricing};
use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};

#[test]
fn fold_reads_second_word_for_presence() {
    assert_eq!(size_of::<Option<Adjustment>>(), 24);
    assert_eq!(offset_of!(Adjustment, first), 8);
    assert_eq!(offset_of!(Adjustment, second), 16);
    let set = BTreeSet::from([10_000]);
    let mut p = Pricing {
        group: 1,
        decimals: &[6],
        directional: false,
        attenuated: &set,
    };
    assert_eq!(p.adjustment(10_000, 0, || unreachable!()), None);
    assert_eq!(p.adjustment(10_000, 1, || (0, 2)), None);
    assert_eq!(p.adjustment(10_000, 1, || (2, 0)), None);
    let sample = |p: &Pricing| p.adjustment(10_000, 100, || (200, 250)).unwrap().fraction;
    assert_eq!(sample(&p), 0.0125);
    p.directional = true;
    assert_eq!(sample(&p), 0.01);
    let other = BTreeSet::from([0]);
    p.attenuated = &other;
    assert_eq!(sample(&p), 0.5);
}

#[test]
fn metadata_guards_precede_zero_oracle() {
    for (asset, rows) in [
        (9_999, vec![6; 10_000]),
        (10_001, vec![6]),
        (10_000, vec![7]),
    ] {
        let p = Pricing {
            group: 1,
            decimals: &rows,
            directional: false,
            attenuated: &BTreeSet::new(),
        };
        assert!(std::panic::catch_unwind(|| p.adjustment(asset, 0, || (1, 1))).is_err());
    }
}

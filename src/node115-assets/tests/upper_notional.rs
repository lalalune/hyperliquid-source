use node115_assets::perp_notional::{NotionalFailure, NotionalRow};

fn row(worst: u64, effective: u64, lots: u64) -> NotionalRow {
    NotionalRow {
        worst,
        effective,
        asset: 10004,
        lots,
        factor: 10,
        owner: [7; 20],
    }
}

#[test]
fn exposure_boundary_precedes_lookup() {
    let max = u64::MAX / 10;
    row(max, 400, 1)
        .check(|owner, asset, factor| {
            assert_eq!((owner, asset, factor), (&Some([7; 20]), 10004, 10));
            400
        })
        .unwrap();
    for input in [row(max + 1, 1, 1), row(u64::MAX, 1, 2)] {
        assert!(matches!(
            input.check(|_, _, _| panic!("unexpected cap lookup")),
            Err(NotionalFailure::Exposure)
        ));
    }
}

#[test]
fn tier_limit_and_overflow() {
    let max = i64::MAX as u64;
    row(1, max - 1, 1).check(|_, _, _| u64::MAX).unwrap();
    for (input, limit) in [
        (row(1, max, 1), u64::MAX),
        (row(1, u64::MAX, 2), 2_500_000),
        (row(1, 1000001, 1), 1_000_000),
    ] {
        let mut calls = 0;
        let Err(NotionalFailure::TierLimit(v)) = input.check(|_, _, _| {
            calls += 1;
            limit
        }) else {
            panic!("missing limit error")
        };
        assert_eq!(calls, 1);
        assert_eq!(v, limit as f64 / 1_000_000.0);
    }
}

#[test]
fn projected_abi() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(NotionalRow, owner), 40);
    assert_eq!(size_of::<NotionalRow>(), 64);
    assert_eq!(size_of::<Result<(), NotionalFailure>>(), 112);
}

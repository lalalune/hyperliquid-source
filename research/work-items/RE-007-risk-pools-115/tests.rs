//! Synthetic fixtures for the rebuilt code only.
use super::*;
use std::mem::{align_of, offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn token(lot: u8, wei: u8) -> Token {
    Token {
        pad: [0; 6],
        asset: Asset {
            pad: [0; 24],
            lot,
            wei,
        },
        tail: [0; 270],
    }
}
fn fill(
    p: &mut Pools,
    index: usize,
    ask: bool,
    price: u64,
    f: &Fees,
    tokens: &[Token],
) -> (Option<u64>, Option<u64>) {
    accumulate(
        p,
        &index,
        ask,
        NonZeroU64::new(price).unwrap(),
        f,
        &Meta {
            pad: [0; 4],
            tokens,
        },
    )
}
fn row(id: u8, weight: u64) -> Row {
    Row(User([id; 20]), weight)
}
fn allocate_case(
    weights: &[u64],
    target: u64,
    denom: u64,
    min: u64,
    sum: &mut wei::Wei,
    err: &mut Option<RiskError>,
) -> Vec<Row> {
    let mut rows = Vec::with_capacity(weights.len() + 5);
    rows.extend(weights.iter().enumerate().map(|(i, w)| row(i as u8, *w)));
    let initial = (rows.as_ptr(), rows.capacity());
    let out = allocate(rows, target, denom, min, sum, err);
    assert_eq!(initial, (out.as_ptr(), out.capacity()));
    out
}
#[test]
fn layout() {
    assert_eq!(
        (
            size_of::<RiskError>(),
            align_of::<RiskError>(),
            size_of::<Option<RiskError>>()
        ),
        (112, 16, 112)
    );
    assert_eq!(
        (size_of::<Row>(), offset_of!(Row, 1), align_of::<Row>()),
        (32, 24, 8)
    );
    assert_eq!(
        [
            offset_of!(Owned, buf),
            offset_of!(Owned, ptr),
            offset_of!(Owned, cap),
            offset_of!(Owned, end)
        ],
        [0, 8, 16, 24]
    );
    assert_eq!(
        [
            offset_of!(Input, target),
            offset_of!(Input, denom),
            offset_of!(Input, min),
            offset_of!(Input, total),
            offset_of!(Input, err),
            size_of::<Input>()
        ],
        [32, 40, 48, 56, 64, 72]
    );
    assert_eq!(
        (
            size_of::<Token>(),
            offset_of!(Token, asset),
            offset_of!(Meta, tokens),
            offset_of!(Asset, lot),
            offset_of!(Asset, wei)
        ),
        (344, 48, 32, 24, 25)
    );
    assert_eq!(
        [
            offset_of!(Fees, referral),
            offset_of!(Referral, amount),
            offset_of!(Fees, builder),
            offset_of!(Fees, payment),
            offset_of!(Fees, fee),
            offset_of!(Fees, rebate),
            offset_of!(Fees, trial)
        ],
        [0, 8, 40, 64, 96, 104, 112]
    );
    assert_eq!(
        (
            size_of::<Pools>(),
            offset_of!(Pools, rebates),
            size_of::<(Option<u64>, Option<u64>)>()
        ),
        (32, 16, 32)
    );
    let err = RiskError::Distribution(String::from("test"), 7);
    if let RiskError::Distribution(ref msg, ref word) = err {
        let addr = &err as *const _ as usize;
        assert_eq!(
            (
                msg as *const _ as usize - addr,
                word as *const _ as usize - addr
            ),
            (8, 32)
        );
    }
}
#[test]
fn fee_and_rebate_use_opposite_sides_and_nonzero_input_flags() {
    let mut p = Pools::default();
    let f = Fees {
        fee: 11,
        rebate: 1,
        trial: 9,
        referral: Referral { tag: 3, amount: 5 },
        payment: 7,
        ..Fees::default()
    };
    let tokens = [token(9, 1), token(2, 3)];
    assert_eq!(fill(&mut p, 1, false, 12, &f, &tokens), (Some(9), Some(1)));
    assert_eq!((p.fees, p.rebates), ([9, 0], [21, 1]));
    assert_eq!(fill(&mut p, 1, true, 12, &f, &tokens), (Some(11), Some(0)));
    assert_eq!((p.fees, p.rebates), ([9, 11], [21, 22]));
    let mut z = Pools::default();
    let tiny = Fees {
        fee: 1,
        ..Fees::default()
    };
    assert_eq!(
        fill(&mut z, 0, false, 2, &tiny, &[token(0, 0)]),
        (Some(0), None)
    );
    assert_eq!(
        fill(&mut z, usize::MAX, true, 1, &tiny, &[]),
        (Some(1), None)
    );
    assert_eq!(
        fill(&mut z, usize::MAX, false, 1, &Fees::default(), &[]),
        (None, None)
    );
}
#[test]
fn signed_minimum_and_only_referral_low_bit() {
    for ask in [false, true] {
        for (builder, tag, expected) in [
            (i64::MIN, 2, 0),
            (i64::MIN, 3, 5),
            (i64::MIN + 1, 0, 7),
            (-1, 1, 12),
            (0, u64::MAX, 12),
            (i64::MAX, 4, 7),
        ] {
            let f = Fees {
                builder,
                payment: 7,
                referral: Referral { tag, amount: 5 },
                ..Fees::default()
            };
            let mut p = Pools::default();
            assert_eq!(fill(&mut p, 0, ask, 1, &f, &[]), (None, None));
            assert_eq!(p.rebates[ask as usize], expected);
            assert_eq!(p.rebates[!ask as usize], 0);
        }
    }
}
#[test]
fn scale_underflow_power_and_full_product() {
    let mut p = Pools::default();
    let f = Fees {
        fee: u64::MAX,
        ..Fees::default()
    };
    for t in [token(2, 1), token(0, 20), token(0, 255), token(0, 1)] {
        assert!(catch_unwind(AssertUnwindSafe(|| fill(&mut p, 0, false, 1, &f, &[t]))).is_err());
        assert_eq!(p.fees, [0; 2]);
    }
    assert_eq!(
        fill(&mut p, 0, false, 10u64.pow(19), &f, &[token(0, 19)]),
        (Some(u64::MAX), None)
    );
    assert!(NonZeroU64::new(0).is_none());
}
#[test]
fn second_conversion_failure_preserves_first_store() {
    for tokens in [&[][..], &[token(0, 20)][..], &[token(0, 1)][..]] {
        let mut p = Pools::default();
        let f = Fees {
            fee: 3,
            rebate: u64::MAX,
            trial: 5,
            ..Fees::default()
        };
        assert!(catch_unwind(AssertUnwindSafe(|| fill(&mut p, 0, true, 1, &f, tokens))).is_err());
        assert_eq!((p.fees, p.rebates), ([0, 3], [0, 0]));
    }
}
#[test]
fn carry_at_each_of_five_writes_in_both_directions() {
    for ask in [false, true] {
        let side = ask as usize;
        for op in 0..5 {
            let mut p = Pools::default();
            let f = Fees {
                fee: 1,
                rebate: 1,
                referral: Referral { tag: 1, amount: 1 },
                payment: 1,
                trial: 1,
                ..Fees::default()
            };
            match op {
                0 => p.fees[side] = u64::MAX,
                1 => p.rebates[1 - side] = u64::MAX,
                _ => p.rebates[side] = u64::MAX - (op - 2),
            }
            let panic = catch_unwind(AssertUnwindSafe(|| {
                fill(&mut p, 0, ask, 1, &f, &[token(0, 0)])
            }))
            .unwrap_err();
            assert_eq!(
                panic.downcast_ref::<String>().unwrap(),
                "called `Result::unwrap()` on an `Err` value: Add result error"
            );
            assert_eq!(p.fees[side], if op == 0 { u64::MAX } else { 1 });
            assert_eq!(p.fees[1 - side], 0);
            assert_eq!(
                p.rebates[1 - side],
                match op {
                    0 => 0,
                    1 => u64::MAX,
                    _ => 1,
                }
            );
            assert_eq!(p.rebates[side], if op < 2 { 0 } else { u64::MAX });
        }
    }
}
#[test]
fn empty_and_prefix_threshold() {
    let mut total = wei::Wei(4);
    let mut error = None;
    assert!(allocate_case(&[], 5, 0, 1, &mut total, &mut error).is_empty());
    assert!(allocate(vec![], 5, 0, 1, &mut total, &mut error).is_empty());
    assert_eq!(
        allocate_case(&[1, 2, 1, 3], 7, 7, 2, &mut total, &mut error),
        [row(1, 2), row(3, 3)]
    );
    assert_eq!(total.0, 9);
    assert!(error.is_none());
    assert_eq!(
        allocate_case(&[0, 1, 2], 5, 2, 0, &mut wei::Wei(0), &mut None),
        [row(0, 0), row(1, 2), row(2, 5)]
    );
}
#[test]
fn unsigned_binary64_saturation_and_rounding() {
    for (weight, target, denom, want) in [
        (101, 100, 100, 101),
        (101, u64::MAX, 100, u64::MAX),
        (1, 1u64 << 63, 1, 1u64 << 63),
        (1, u64::MAX - 2047, 1, u64::MAX - 2047),
        (1, u64::MAX - 1024, 1, u64::MAX - 2047),
        (1, u64::MAX - 1023, 1, u64::MAX),
        (1, (1u64 << 53) + 1, 1, 1u64 << 53),
        (1, (1u64 << 53) + 3, 1, (1u64 << 53) + 4),
        (1u64 << 63, 17, u64::MAX, 8),
        (u64::MAX, 19, u64::MAX, 19),
    ] {
        let mut sum = wei::Wei(0);
        assert_eq!(
            allocate_case(&[weight], target, denom, 0, &mut sum, &mut None),
            [row(0, want)]
        );
        assert_eq!(sum.0, want);
    }
}
#[test]
fn invalid_ratio_unwinds_after_prior_store() {
    for (weights, denom, expected) in [
        (&[0][..], 0, 0),
        (&[1][..], 0, 0),
        (&[100, 102][..], 100, 10),
    ] {
        let mut sum = wei::Wei(0);
        let mut err = None;
        let panic = catch_unwind(AssertUnwindSafe(|| {
            allocate_case(weights, 10, denom, 0, &mut sum, &mut err)
        }))
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"called `Option::unwrap()` on a `None` value")
        );
        assert_eq!(sum.0, expected);
        assert!(err.is_none());
    }
}
#[test]
fn carry_stops_before_invalid_tail_and_replaces_old_error() {
    let mut err = Some(RiskError::Distribution(String::from("previous"), 9));
    let mut sum = wei::Wei(u64::MAX - 1);
    assert_eq!(
        allocate_case(&[0, 1, 2, 9], 3, 3, 1, &mut sum, &mut err),
        [row(1, 1)]
    );
    assert_eq!(sum.0, u64::MAX);
    let error = err.unwrap();
    assert_eq!(
        format!("{error:?}"),
        "Could not evenly distribute token balances"
    );
    match error {
        RiskError::Distribution(msg, 2) => assert_eq!(
            msg,
            concat!(
                "error while computing existing token balances ",
                "total_wei=Wei(18446744073709551615) marginal_wei=Wei(2)"
            )
        ),
        _ => panic!("wrong error"),
    }
}
#[test]
fn caller_discards_failed_prefix() {
    let unit = NonZeroU64::new(1).unwrap();
    assert_eq!(
        distribute_checked(vec![row(7, 1)], 4, unit, 4).unwrap(),
        (vec![row(7, 4)], 4)
    );
    // Deliberately inconsistent input exercises the helper's carry arm.
    assert!(matches!(
        distribute_checked(vec![row(2, 1), row(3, 1)], u64::MAX, unit, 1),
        Err(RiskError::Distribution(_, u64::MAX))
    ));
}

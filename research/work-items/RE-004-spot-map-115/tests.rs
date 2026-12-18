use super::*;
use base::{Fields, Meta, Token};
use std::cell::Cell;

thread_local!(static REPORTS: Cell<u32> = const { Cell::new(0) });

// Only collect calls in the test build. The target report body is unresolved.
pub unsafe fn overflow_event(code: u8) {
    assert_eq!(code, 0);
    REPORTS.set(REPORTS.get() + 1);
}

fn run(side: u8, pair: &mut [u64; 2], size: u64, price: u64, places: u8) -> [Result<Rec, u8>; 2] {
    REPORTS.set(0);
    let tokens = [Token {
        prefix: [0; 9],
        size_decimals: 0,
        wei_decimals: places,
        rest: [0; 270],
    }];
    let meta = Meta {
        prefix: [0; 4],
        tokens: &tokens,
    };
    let mut c = Context {
        side: &side,
        balance: pair,
        inverted: &(side == 0),
        meta: &meta,
        token: &0,
        size: &size,
        price: &price,
        other: &0,
    };
    let input = [1, 2].map(|x| Rec {
        balance: None,
        start: [x; 4],
        end: [0; 10],
        fields: Fields {
            first: Some(vec![[x; 4]]),
            extra: Some(base::Sub::A([0; 4], Some(vec![[0; 4]]), [0; 9])),
        },
    });
    let out = convert(input, &mut c);
    let peer = &out[1 - side as usize].as_ref().ok().unwrap();
    assert_eq!(peer.start[0], 2 - side as u64);
    assert_eq!(peer.balance, None);
    out
}

#[test]
fn strides_and_niches() {
    assert_eq!(size_of::<Rec>(), 296);
    assert_eq!(size_of::<Result<Rec, u8>>(), 296);
    assert_eq!(size_of::<Token>(), 344);
    assert_eq!(std::mem::offset_of!(Meta, tokens), 32);
    assert_eq!(std::mem::offset_of!(Context, price), 48);
}

#[test]
fn snapshot_precedes_both_updates() {
    for (side, expected) in [(0, [0, 111]), (1, [60, 69])] {
        let mut pair = [30, 90];
        let out = run(side, &mut pair, 3, 7, 1);
        let row = out[side as usize].as_ref().ok().unwrap();
        assert_eq!(row.balance, Some([30, 90]));
        assert_eq!(row.start[0], side as u64 + 1);
        assert_eq!(pair, expected);
    }
}

#[test]
fn underflow_skips_just_one_store() {
    for (side, expected) in [(0, [29, 41]), (1, [59, 20])] {
        let mut pair = [29, 20];
        assert!(run(side, &mut pair, 3, 7, 1).iter().all(Result::is_ok));
        assert_eq!(pair, expected);
        assert_eq!(REPORTS.get(), 0);
    }
}

#[test]
fn overflow_reports_then_clamps() {
    for (side, expected) in [(0, [u64::MAX - 2, u64::MAX]), (1, [u64::MAX, u64::MAX - 2])] {
        let mut pair = [u64::MAX - 1; 2];
        assert!(run(side, &mut pair, 1, 1, 0).iter().all(Result::is_ok));
        assert_eq!(pair, expected);
        assert_eq!(REPORTS.get(), 0);
        pair = [u64::MAX; 2];
        assert!(run(side, &mut pair, 2, 1, 0).iter().all(Result::is_ok));
        assert_eq!(pair, expected);
        assert_eq!(REPORTS.get(), 1);
    }
}

#[test]
fn conversion_error_precedes_all_writes() {
    for side in [0, 1] {
        let mut pair = [91, 92];
        let out = run(side, &mut pair, u64::MAX / 10 + 1, u64::MAX, 1);
        assert_eq!(out[side as usize].as_ref().err(), Some(&11));
        assert_eq!(pair, [91, 92]);
        assert_eq!(REPORTS.get(), 0);
    }
}

#[test]
fn product_error_retains_first_write() {
    for side in [0, 1] {
        for (size, price) in [
            (1, i64::MAX as u64 - 1),
            (1, i64::MAX as u64),
            (2, 1 << 63),
            (0, u64::MAX),
        ] {
            let mut pair = [10, u64::MAX / 2];
            let out = run(side, &mut pair, size, price, 0);
            let wide = size as u128 * price as u128;
            assert_eq!(pair[0], if side == 0 { 10 - size } else { 10 + size });
            if wide >= i64::MAX as u128 {
                assert_eq!(out[side as usize].as_ref().err(), Some(&12));
                assert_eq!(pair[1], u64::MAX / 2);
            } else {
                assert!(out[side as usize].is_ok());
                assert_eq!(
                    pair[1],
                    if side == 0 {
                        u64::MAX / 2 + wide as u64
                    } else {
                        u64::MAX / 2 - wide as u64
                    }
                );
            }
        }
    }
}

#[test]
fn invalid_scale_unwinds_even_for_zero() {
    assert!(std::panic::catch_unwind(|| run(1, &mut [1, 2], 0, 0, 20)).is_err());
    assert_eq!(run(0, &mut [1, 2], 0, 0, 19)[0].as_ref().err(), None);
}

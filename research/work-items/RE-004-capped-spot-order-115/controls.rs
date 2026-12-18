use super::*;
use std::mem::offset_of;
use std::num::NonZeroU64;

fn rows() -> [Rec; 2] {
    [1, 2].map(|v| Rec {
        kind: if v == 1 { Kind::A } else { Kind::B },
        start: [v; 6],
        fields: Fields {
            first: Some(vec![[v; 4]]),
            extra: Some(Sub::B([0; 4], Some(vec![[v; 4]; 2]), [0; 9])),
        },
        end: [v; 10],
    })
}
fn meta(lo: u8, hi: u8) -> Meta {
    let token = |size_places, wei_places| Token {
        prefix: [0; 9],
        size_places,
        wei_places,
        tail: [0; 270],
    };
    Meta {
        pairs: vec![[0; 4], [1, 0, 0, 0]],
        tokens: vec![token(0, 0), token(lo, hi)],
    }
}
fn build(factor: u64, wei: u64, meta: &Meta) -> Both {
    order(
        1,
        [7, 8, 9],
        true,
        NonZeroU64::new(factor).unwrap(),
        wei,
        rows(),
        meta,
    )
    .unwrap()
}
#[test]
fn offsets() {
    assert_eq!(size_of::<Rec>(), 296);
    assert_eq!(size_of::<Token>(), 344);
    assert_eq!(offset_of!(Token, wei_places), 73);
    assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, first), 192);
    assert_eq!(offset_of!(Rec, fields) + offset_of!(Fields, extra), 56);
    assert_eq!(size_of::<Option<Both>>(), 648);
    assert_eq!(
        [
            offset_of!(Both, factor),
            offset_of!(Both, index),
            offset_of!(Both, capped),
            offset_of!(Both, product),
            offset_of!(Both, reserved),
            offset_of!(Both, stamp),
            offset_of!(Both, side)
        ],
        [592, 600, 608, 616, 624, 632, 644]
    );
}
#[test]
fn first_token_truncates_and_pair_survives() {
    let out = build(7, 399, &meta(2, 4));
    assert_eq!(
        (out.capped, out.product, out.index, out.factor, out.reserved),
        (3, 21, 1, 7, 0)
    );
    assert_eq!((out.stamp, out.side), ([7, 8, 9], true));
    assert_eq!(out.pair[0].fields.first.as_ref().unwrap()[0], [1; 4]);
    assert_eq!(out.pair[1].end, [2; 10]);
}
#[test]
fn quotient_boundaries() {
    const N: u64 = 1_000_000_000_000_000_000;
    for f in [1, 3, N - 1, N, N + 1, u64::MAX] {
        let cap = N / f;
        for wei in [0, cap.saturating_sub(1), cap, cap + 1, u64::MAX] {
            let out = build(f, wei, &meta(0, 0));
            let expected = (wei as u128 * f as u128).min(N as u128);
            assert_eq!(out.capped as u128, expected / f as u128);
            assert_eq!(out.product as u128, (out.capped as u128) * f as u128);
            assert!(out.product <= N);
        }
    }
    assert_eq!(build(1, u64::MAX, &meta(0, 19)).capped, 1);
    assert!(NonZeroU64::new(0).is_none());
}
#[test]
#[should_panic(expected = "index out of bounds")]
fn pair_missing() {
    order(2, [0; 3], false, NonZeroU64::MIN, 0, rows(), &meta(0, 1));
}
#[test]
#[should_panic]
fn token_missing() {
    let mut m = meta(0, 0);
    m.tokens.pop();
    build(1, 0, &m);
}
#[test]
#[should_panic]
fn inverted_places() {
    build(1, 0, &meta(1, 0));
}
#[test]
#[should_panic]
fn scale_overflow() {
    build(1, 0, &meta(0, 20));
}

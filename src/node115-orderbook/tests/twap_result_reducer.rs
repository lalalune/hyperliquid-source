use node115_orderbook::twap::result_reducer::{Continuation::*, Overflow::*, Row, apply, fold};
fn row(key: u64, first: u64, second: u64) -> Row {
    Row { key, first, second }
}
#[test]
fn aggregate_validation_and_key_rejection() {
    assert_eq!(fold(&[], |_| panic!()), (0, 0));
    for (a, b, want) in [
        (0, 0, (0, 0)),
        (0, 9, (0, 0)),
        (1, 0, (0, 0)),
        (1, 1, (1, 1)),
        (2, 1, (0, 0)),
        (1, u64::MAX, (1, u64::MAX)),
        (u64::MAX, u64::MAX, (u64::MAX, u64::MAX)),
    ] {
        assert_eq!(fold(&[row(7, a, b)], |_| panic!()), want);
    }
    assert_eq!(
        fold(&[row(7, 10, 0), row(7, 0, 11)], |_| panic!()),
        (10, 11)
    );
    assert_eq!(fold(&[row(7, 10, 0), row(8, 0, 11)], |_| panic!()), (0, 0));
    assert_eq!(
        fold(
            &[row(7, 1, 1), row(8, 0, 0), row(7, u64::MAX, u64::MAX)],
            |_| panic!()
        ),
        (0, 0)
    );
}
#[test]
fn overflow_precedes_key_rejection_and_stores() {
    let mut log = Vec::new();
    assert_eq!(
        fold(&[row(7, u64::MAX, u64::MAX), row(8, 1, 1)], |s| log.push(s)),
        (0, 0)
    );
    assert_eq!(log, [FoldFirst, FoldSecond]);
    log.clear();
    let mut totals = (1, 2);
    assert_eq!(
        apply(
            &mut totals,
            0x1a2,
            0,
            &[row(7, u64::MAX, u64::MAX), row(7, 1, 1)],
            |s| log.push(s)
        ),
        Advance
    );
    assert_eq!(totals, (u64::MAX, u64::MAX));
    assert_eq!(log, [FoldFirst, FoldSecond, TotalFirst, TotalSecond]);
}
#[test]
fn complete_error_bit_gate_and_non_success_tags() {
    let set = [0, 3, 4, 5, 6, 7, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26];
    for index in 0..256_u64 {
        let mut totals = (17, 19);
        let want = if set.contains(&(index % 64)) {
            EmitFailureThenRemove
        } else {
            Advance
        };
        assert_eq!(
            apply(&mut totals, 200, (1 << 63) | index, &[], |_| panic!()),
            want
        );
        assert_eq!(totals, (17, 19));
    }
    for word in [0, 1, 2, 63, u64::MAX >> 1] {
        assert_eq!(apply(&mut (0, 0), 200, word, &[], |_| panic!()), Advance);
    }
    for tag in [0, 199, 201, 417, 419, u16::MAX] {
        let mut totals = (17, 19);
        assert_eq!(
            apply(&mut totals, tag, 0, &[row(7, 1, 1)], |_| panic!()),
            EmitFailureThenRemove
        );
        assert_eq!(totals, (17, 19));
    }
}
#[test]
fn wide_integer_reference_boundaries() {
    let values = [0, 1, 2, 7, u64::MAX / 2, u64::MAX - 1, u64::MAX];
    for a in values {
        for b in values {
            for c in values {
                for d in values {
                    let x = (a as u128 + c as u128).min(u64::MAX as u128) as u64;
                    let y = (b as u128 + d as u128).min(u64::MAX as u128) as u64;
                    let want = if x != 0 && x <= y { (x, y) } else { (0, 0) };
                    assert_eq!(fold(&[row(7, a, b), row(7, c, d)], |_| {}), want);
                }
            }
        }
    }
}

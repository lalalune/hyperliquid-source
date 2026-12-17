//! RE-007 #3916. Synthetic evaluation results at the caller 0x469b990.
use clearinghouse::position_risk::{
    evaluate_margin_test, MarginTestInput,
    MarginTestOutcome::{self, Fail, Pass, Rejected},
};

fn probe(tag: u8, rest: i64, third: i64, second: i64) -> MarginTestOutcome {
    evaluate_margin_test(MarginTestInput {
        route_a: 0,
        route_b: 0,
        account_acc: 0,
        eval_tag: tag,
        extra: rest,
        unit: 1,
        delta: 0,
        third,
        second,
    })
    .unwrap()
}

#[test]
fn odd_tag_checks_the_floor_but_only_one_adds_second() {
    assert_eq!(probe(3, 0, -101, 0), Fail);
    assert_eq!(probe(3, 0, -100, 0), Pass);
    assert_eq!(probe(3, 0, -101, 1), Fail);
    assert_eq!(probe(1, 0, -101, 1), Pass);
    assert_eq!(probe(0, 0, -101, 0), Pass);
    assert_eq!(probe(2, 0, -101, 0), Rejected);
}

#[test]
fn all_byte_tags_at_both_margin_floors() {
    // One row per tag from the static #115 interpreter, in rest-major order.
    let matrix = include_str!(
        "../../../research/work-items/risk-position-family-115/margin-tag-3916/matrix.tsv"
    );
    let mut rows = matrix.lines();
    let mut mismatches = 0;
    for tag in 0..=u8::MAX {
        let (key, expected) = rows.next().unwrap().split_once('\t').unwrap();
        assert_eq!(key.parse::<u8>().unwrap(), tag);
        assert_eq!(expected.len(), 9);
        let mut expected = expected.bytes();
        for rest in -101..=-99 {
            for third in -101..=-99 {
                let got = probe(tag, rest, third, 0) as u8;
                mismatches += usize::from(expected.next().unwrap() != b'0' + got);
            }
        }
    }
    assert!(rows.next().is_none());
    assert_eq!(mismatches, 0);
}

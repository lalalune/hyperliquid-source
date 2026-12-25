use super::*;
use std::mem::offset_of;
#[path = "../../../src/node115-packed-millis/lib.rs"]
mod reference;

fn state() -> State {
    State {
        amount: Some(25),
        period: NonZeroU64::new(1000).unwrap(),
        last: 0,
        multiplier: 4,
        value: 33,
        asset: 0,
        default: 42,
        pending: Some([1, 2, 3, 4]),
        previous: None,
    }
}
fn call(s: &mut State, second: u32, p: u8) -> Option<Row> {
    let mut record = [0; 344];
    record[73] = p;
    restart(
        &&Context(&Meta([0; 3], vec![record]), &[(1970 << 13) + 16, second, 0]),
        91,
        s,
    )
}
#[test]
fn layout() {
    assert_eq!(size_of::<State>(), 80);
    assert_eq!(
        (offset_of!(State, pending), offset_of!(State, previous)),
        (64, 69)
    );
    assert_eq!(size_of::<Option<Row>>(), 32);
    assert_eq!(offset_of!(Row, 2), 16);
    assert_eq!(offset_of!(Decision, 3), 32);
}
#[test]
fn raw_dates() {
    for year in [
        -262144, -400, -1, 0, 1, 400, 1969, 1970, 2000, 2100, 261999, 262143,
    ] {
        for ordinal in [0, 1, 365, 366, 511] {
            for n in [0, 999999, 1000000, u32::MAX] {
                let packed = ((year as u32) << 13) | (ordinal << 4);
                assert_eq!(
                    ms([packed, 86399, n]),
                    reference::convert(packed, 86399, n).raw
                );
            }
        }
    }
}
#[test]
fn equal_older_and_new() {
    let mut s = state();
    s.last = 2;
    assert!(call(&mut s, 2, 1).is_none());
    assert!(call(&mut s, 1, 1).is_none());
    assert_eq!(s.amount, Some(25));
    let r = call(&mut s, 3, 1).unwrap();
    assert_eq!((r.0, r.1, r.2), (91, Some([1, 2, 3, 4]), Some(2.5)));
    assert_eq!(
        (s.value, s.last, s.amount, s.pending, s.previous),
        (100, 3, None, None, r.1)
    );
    let r = call(&mut s, 4, 1).unwrap();
    assert_eq!((s.value, r.1, r.2), (42, None, None));
}
#[test]
fn overflow_and_large_bucket() {
    let mut s = state();
    s.period = NonZeroU64::MIN;
    s.amount = Some(u64::MAX);
    let r = call(&mut s, u32::MAX, 255).unwrap();
    assert_eq!(s.value, 33);
    assert_eq!(s.amount, None);
    assert_eq!(s.last, 1000 * u32::MAX as u64);
    assert_eq!(r.2, Some(u64::MAX as f64 / POW[255]));
}
#[test]
#[should_panic(expected = "unwrap")]
fn lookup_before_skip() {
    let mut s = state();
    s.asset = 1;
    call(&mut s, 0, 0);
}

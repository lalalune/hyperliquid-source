use node115_timespec_difference::Timestamp;
use std::time::Duration;
// RE-012-timespec-difference-115, 0x5c84210.
#[test]
fn borrow_across_zero_and_unsigned_full_span() {
    let time = |s, n| Timestamp::new(s, n).unwrap();
    let a = time(-1, 999_999_999);
    let b = time(0, 0);
    assert_eq!(a.difference(b), Err(Duration::from_nanos(1)));
    assert_eq!(b.difference(a), Ok(Duration::from_nanos(1)));
    assert_eq!(a.difference(a), Ok(Duration::ZERO));
    assert_eq!(
        time(i64::MAX, 999_999_999).difference(time(i64::MIN, 0)),
        Ok(Duration::MAX)
    );
    assert!(Timestamp::new(0, 1_000_000_000).is_none());
}

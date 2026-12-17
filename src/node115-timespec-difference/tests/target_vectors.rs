//! Target-grounded boundary and adversarial tests for node #115
//! normalized Timespec difference (`RE-012-timespec-difference-115`, `#3906`).

use core::time::Duration;
use node115_timespec_difference::Timestamp;

#[test]
fn rejects_unnormalized_nanoseconds() {
    assert!(Timestamp::new(0, 1_000_000_000).is_none());
    assert!(Timestamp::new(-1, u32::MAX).is_none());
    assert!(Timestamp::new(0, 999_999_999).is_some());
}

#[test]
fn equality_forward_borrow_and_negative_ordering() {
    let a = Timestamp::new(100, 250_000_000).unwrap();
    assert_eq!(a.difference(a), Ok(Duration::ZERO));

    // Borrow across nanosecond boundary: (101, 100) - (100, 300) = 0s + 999_999_800ns
    let b = Timestamp::new(101, 100).unwrap();
    let c = Timestamp::new(100, 300).unwrap();
    assert_eq!(b.difference(c), Ok(Duration::new(0, 999_999_800)));
    assert_eq!(c.difference(b), Err(Duration::new(0, 999_999_800)));

    // Negative timestamps
    let neg_early = Timestamp::new(-10, 900_000_000).unwrap();
    let neg_late = Timestamp::new(-9, 100_000_000).unwrap();
    assert_eq!(
        neg_late.difference(neg_early),
        Ok(Duration::new(0, 200_000_000))
    );
    assert_eq!(
        neg_early.difference(neg_late),
        Err(Duration::new(0, 200_000_000))
    );
}

#[test]
fn extreme_i64_span_without_signed_overflow() {
    let min = Timestamp::new(i64::MIN, 0).unwrap();
    let max = Timestamp::new(i64::MAX, 999_999_999).unwrap();
    assert_eq!(
        max.difference(min),
        Ok(Duration::new(u64::MAX, 999_999_999))
    );
    assert_eq!(
        min.difference(max),
        Err(Duration::new(u64::MAX, 999_999_999))
    );
}

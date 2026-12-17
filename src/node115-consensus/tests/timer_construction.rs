use node115_consensus::timeout_flow::timer::{Schedule, Timer};
use node115_consensus_timer_conversion::convert_seconds;
use std::{cell::Cell, marker::PhantomPinned, time::Duration};

thread_local! {
    static CREATED: Cell<usize> = const { Cell::new(0) };
    static RELEASED: Cell<usize> = const { Cell::new(0) };
}

struct Sleep(Duration, PhantomPinned);
impl Schedule for Sleep {
    fn sleep(duration: Duration) -> Self {
        CREATED.set(CREATED.get() + 1);
        Self(duration, PhantomPinned)
    }
}
impl Drop for Sleep {
    fn drop(&mut self) {
        RELEASED.set(RELEASED.get() + 1);
    }
}

#[test]
fn two_timeout_records_keep_distinct_pinned_sleeps() {
    // Constructor calls at 0x2e1c74c and 0x2e1c762 in the #115 state builder.
    let pair = [0x3fd3333333333333, 0x3fb9999999999999]
        .map(|bits| Timer::<Sleep>::new(f64::from_bits(bits)));
    assert_eq!(CREATED.get(), 2);
    let first = std::ptr::from_ref(&*pair[0].sleep);
    let [a, b] = pair;
    assert_eq!(first, std::ptr::from_ref(&*a.sleep));
    assert_ne!(first, std::ptr::from_ref(&*b.sleep));
    assert_eq!(a.duration, Duration::from_millis(300));
    assert_eq!(b.duration, Duration::from_millis(100));
    assert_eq!((a.sleep.0, b.sleep.0), (a.duration, b.duration));
    assert!(!a.flag && !b.flag);
    drop(a);
    assert_eq!(RELEASED.get(), 1);
    drop(b);
    assert_eq!(RELEASED.get(), 2);
}

#[test]
fn conversion_precedes_scheduling() {
    for seconds in [
        -0.0,
        0.0,
        1.0 / 1024.0,
        3.0 / 1024.0,
        0.9999999999,
        f64::from_bits(0x43efffffffffffff),
    ] {
        let expected = convert_seconds(seconds).unwrap();
        let timer = Timer::<Sleep>::new(seconds);
        assert_eq!(
            timer.duration,
            Duration::new(expected.seconds, expected.nanoseconds)
        );
    }
    let count = CREATED.get();
    for seconds in [
        -1.0,
        f64::NEG_INFINITY,
        f64::INFINITY,
        f64::NAN,
        f64::from_bits(0x43f0000000000000),
    ] {
        assert!(convert_seconds(seconds).is_err());
        assert!(std::panic::catch_unwind(|| Timer::<Sleep>::new(seconds)).is_err());
        assert_eq!(CREATED.get(), count);
    }
}

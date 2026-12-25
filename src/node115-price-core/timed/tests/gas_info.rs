use node115_base::{bucket_guard::BucketGuard, time::from_unix_millis};
use node115_timed_price::{gas_info, Auction};

fn slot() -> Auction {
    Auction {
        occupied: 0,
        reserved_08: 125,
        guard: BucketGuard {
            bucket_millis: 1500,
            last_bucket: 3,
        },
        reserved_20: u64::MAX,
        start: 108,
        reserved_30: 1,
        floor: 100,
    }
}

#[test]
fn four_tags_and_token_selection() {
    let mut a = slot();
    let now = from_unix_millis(5250).unwrap();
    let read = |a: &Auction| gas_info(a, &now, &[0, 2]);
    let info = read(&a);
    assert_eq!((info.start_seconds, info.duration_seconds), (4, 1));
    assert_eq!(
        (info.start, info.current, info.end),
        (1.08, Some(1.04), None)
    );
    let early = gas_info(&a, &from_unix_millis(4499).unwrap(), &[0, 2]);
    assert_eq!((early.current, early.end), (None, None));
    a.start = 99;
    let below = read(&a);
    assert_eq!((below.start, below.current, below.end), (0.99, None, None));
    a.occupied = 1;
    let occupied = read(&a);
    assert_eq!((occupied.current, occupied.end), (None, Some(1.25)));
    a.reserved_08 = 0;
    assert_eq!(read(&a).end, Some(0.0));
}

#[test]
fn binary64_divisors_and_unsigned_conversion() {
    let mut a = slot();
    let now = from_unix_millis(4500).unwrap();
    for (d, bits) in [(25, 0x3b2a1ce04f705a30), (255, 0x0b69567e9a2ddd59)] {
        let info = gas_info(&a, &now, &[0, d]);
        assert_eq!(info.current.unwrap().to_bits(), bits);
        assert_eq!(info.start.to_bits(), bits);
    }
    a.start = u64::MAX;
    let info = gas_info(&a, &now, &[0, 0]);
    assert_eq!(info.start.to_bits(), 0x43f0000000000000);
    assert_eq!(info.current, Some(100.0)); // floor on checked-add carry
}

#[test]
fn occupied_still_requires_bucket_then_metadata() {
    let mut a = slot();
    a.occupied = 1;
    let now = from_unix_millis(0).unwrap();
    assert!(std::panic::catch_unwind(|| gas_info(&a, &now, &[0])).is_err());
    a.guard.last_bucket = u64::MAX;
    assert!(std::panic::catch_unwind(|| gas_info(&a, &now, &[0, 2])).is_err());
}

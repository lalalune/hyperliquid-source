use node115_base::{
    bucket_guard::BucketGuard,
    time::{from_unix_millis, NaiveDateTime},
};
use node115_price_core::quote_from_rounded_word;
use node115_timed_price::{quote, Auction, Quote, Tag};

fn auction(period: u64, index: u64) -> Auction {
    Auction {
        occupied: 0,
        reserved_08: 0,
        guard: BucketGuard {
            bucket_millis: period,
            last_bucket: index,
        },
        reserved_20: 0,
        start: 108,
        reserved_30: 0,
        floor: 100,
    }
}

fn check(slot: &Auction, now: NaiveDateTime, tag: Tag, price: u64) {
    let mut out = Quote {
        tag: Tag::Price,
        price: 77,
    };
    let addr = std::ptr::addr_of!(out);
    let got = quote(&mut out, slot, &now);
    assert!(std::ptr::eq(addr, got));
    assert_eq!((&got.tag, got.price), (&tag, price));
}

#[test]
fn priority_and_payload() {
    let mut slot = auction(u64::MAX, 2);
    slot.occupied = 255;
    slot.start = 99;
    let epoch = from_unix_millis(0).unwrap();
    check(&slot, epoch, Tag::Occupied, 77);
    slot.occupied = 0;
    slot.guard = BucketGuard {
        bucket_millis: 8,
        last_bucket: 1,
    };
    for now in ["1969-12-31T23:59:59", "1970-01-01T00:00:00.007999999"] {
        check(&slot, now.parse().unwrap(), Tag::TooEarly, 77);
    }
    check(&slot, from_unix_millis(8).unwrap(), Tag::BelowFloor, 77);
}

#[test]
fn half_millisecond_edges_across_midnight() {
    let slot = auction(8, 10_799_999);
    for (time, ms, price) in [
        ("1970-01-01T23:59:59.992", 0, 108),
        ("1970-01-01T23:59:59.992499999", 0, 108),
        ("1970-01-01T23:59:59.992500000", 1, 107),
        ("1970-01-01T23:59:59.992500001", 1, 107),
        ("1970-01-01T23:59:59.999499999", 7, 101),
        ("1970-01-01T23:59:59.999500000", 8, 100),
        ("1970-01-02T00:00:00", 8, 100),
    ] {
        check(&slot, time.parse().unwrap(), Tag::Price, price);
        assert_eq!(
            quote_from_rounded_word((ms as f64).to_bits(), 8, 108, 100),
            Ok(price)
        );
    }
}

#[test]
fn zero_period_and_add_carry() {
    let epoch = from_unix_millis(0).unwrap();
    check(&auction(0, 1), epoch, Tag::Price, 100);
    let mut slot = auction(8, 0);
    slot.start = u64::MAX;
    check(&slot, epoch, Tag::Price, 100);
}

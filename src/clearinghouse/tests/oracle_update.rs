//! #115 0x2d35a80, RE-007-oracle-update-dispatch-115/rust-bounds/rows.log.
//! A call to validation is success for this prefix, regardless of its reply.
use clearinghouse::oracle_update::check_update_bounds;

#[test]
fn classification_rejects_before_counting_even_at_zero_limit() {
    for (class, limit) in [(10, 0), (u64::MAX, 1)] {
        assert_eq!(
            check_update_bounds(class, 0, limit, || panic!("unexpected ring count")),
            Err(0xd2)
        );
    }
}

#[test]
fn count_must_stay_strictly_below_limit() {
    let max = u64::MAX;
    let high = 1 << 63;
    for (class, book, count, limit, expected) in [
        (9, 0, 0, 0, Err(0xdd)),
        (9, 2, 3, 6, Ok(())),
        (9, 2, 3, 5, Err(0xdd)),
        (0, 2, 3, 4, Err(0xdd)),
        (0, max - 2, 1, max, Ok(())),
        (0, max - 2, 2, max, Err(0xdd)),
        (0, max - 2, 3, max, Err(0xdd)),
        (0, 1, max, 2, Err(0xdd)),
        (0, 0, high, max, Ok(())),
        (0, 0, high, 1, Err(0xdd)),
    ] {
        let mut counted = false;
        let result = check_update_bounds(class, book, limit, || {
            counted = true;
            count
        });
        assert!(counted);
        assert_eq!(
            result, expected,
            "class={class}, {book} + {count}, limit={limit}"
        );
    }
}

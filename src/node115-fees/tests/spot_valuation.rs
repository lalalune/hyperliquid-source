use node115_fees::vlm::SpotQuote;

#[test]
fn quotient_vectors() {
    let mut rows = [[0; 344]; 3];
    rows[2][72] = 4;
    for digits in 0..=19 {
        rows[2][73] = 4 + digits;
        for amount in [
            0,
            1,
            99,
            100,
            101,
            u64::MAX / 100 - 1,
            u64::MAX / 100,
            u64::MAX / 100 + 1,
            u64::MAX - 1,
            u64::MAX,
        ] {
            for price in [1, 99, 100, 101, 10_000_000_000_000_000_000, u64::MAX] {
                let SpotQuote::Converted(v) = SpotQuote::from_price(2, amount, price, &rows) else {
                    panic!()
                };
                println!("V {digits} {amount} {price} {}", v.map_or(-1, i128::from));
            }
        }
    }
}
#[test]
fn invalid_metadata() {
    assert!(matches!(
        SpotQuote::from_price(9, 1, 0, &[]),
        SpotQuote::Missing
    ));
    assert!(std::panic::catch_unwind(|| SpotQuote::from_price(9, 1, 1, &[])).is_err());
    for (a, b) in [(1, 0), (0, 20), (0, 32), (0, 255)] {
        let mut rows = [[0; 344]; 2];
        rows[1][72] = a;
        rows[1][73] = b;
        assert!(std::panic::catch_unwind(|| SpotQuote::from_price(1, 0, 1, &rows)).is_err());
    }
}

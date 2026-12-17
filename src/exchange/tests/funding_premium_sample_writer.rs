use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use exchange::funding_premium::{self, Book, Level, Market, Slot};
use exchange::funding_rate::Config;
use exchange::funding_read_reset::{
    CollectedPremium, Row, SampleInterval, read_rates, reset_after_normal_helper,
};

fn row() -> Row {
    Row {
        group_word: 1,
        item_count: 2,
        samples: BTreeMap::new(),
    }
}

#[test]
fn book_to_premium_to_stored_rate_and_reset() {
    let mut row = row();
    let key = 10_000;
    let config = funding_premium::Config {
        default_notional: 200,
        notional_overrides: &BTreeMap::new(),
        divide_by_hundred: &BTreeSet::new(),
        impact_mode: false,
    };
    let market = Market {
        dex: 1,
        decimals: &[6, 6],
    };
    let slots = [Slot::Order {
        quantity: 4000,
        next: None,
    }];
    let level = [Level {
        signed_price: 101,
        head: Some(0),
    }];
    let book = Book {
        levels: &level,
        orders: &slots,
    };
    let calc = |id, oracle| {
        funding_premium::premium(id, oracle, market, config, book, book)
            .unwrap()
            .map(|p| p.value)
    };
    let mut auxiliary = BTreeMap::new();
    let mut interval = SampleInterval {
        milliseconds: NonZeroU64::new(250).unwrap(),
        last_bucket: 8,
    };
    for stamp in [-1, 1999, 2000, 2249] {
        assert!(!interval.begin(stamp));
    }
    assert!(interval.begin(2250));
    let data = [
        CollectedPremium::from_result(key, 100, calc(key, 100)),
        CollectedPremium::from_result(key + 1, 0, calc(key + 1, 0)),
        CollectedPremium::from_result(key, 101, calc(key, 101)),
    ];
    row.apply_premiums(&data, Some(&mut auxiliary));
    assert_eq!(row.samples[&key], vec![101.0 / 100.0 - 1.0, 0.0]);
    assert_eq!(auxiliary.get(&(key + 1)), Some(&0));
    let empty = BTreeMap::new();
    let rate_config = Config {
        baselines: &empty,
        correction_bounds: &empty,
        default_correction_bound: 0.0,
        multipliers: &empty,
    };
    let reads = read_rates(
        std::slice::from_ref(&row),
        std::slice::from_ref(&rate_config),
    )
    .unwrap();
    assert_eq!(reads[0].value, Some((101.0 / 100.0 - 1.0) / 16.0));
    assert_eq!(reads[1].value, None);
    assert!(!interval.begin(2251));
    reset_after_normal_helper(&mut row);
    assert!(row.samples[&key].is_empty());
    assert!(interval.begin(30_000));
    assert_eq!(interval.last_bucket, 120);
    row.apply_premiums(&data[..1], None);
    assert_eq!(row.samples[&key].len(), 1);
}

#[test]
fn sample_order_raw_bits_and_auxiliary_gate() {
    let mut row = row();
    let mut extra = BTreeMap::new();
    let values = [
        (10_000, 0, 0x8000_0000_0000_0000),
        (10_001, 1, 0x11),
        (10_001, 7, 0x22),
        (10_000, 0, 0x7ff0_dead_beef_0001),
        (10_001, 0, 3),
        (10_000, 2, 0),
        (10_000, 0, 99),
    ]
    .map(|(key, tag, word)| CollectedPremium { key, tag, word });
    row.apply_premiums(&values, Some(&mut extra));
    let bits: Vec<_> = row.samples[&10_000].iter().map(|v| v.to_bits()).collect();
    assert_eq!(bits, [0x8000_0000_0000_0000, 0x7ff0_dead_beef_0001]);
    assert_eq!(row.samples[&10_001][0].to_bits(), 3);
    assert_eq!(extra[&10_001], 0x22);
    row.apply_premiums(&values[1..3], None);
    assert_eq!(row.samples[&10_001].len(), 1);
    let mut wide = SampleInterval {
        milliseconds: NonZeroU64::new(1 << 32).unwrap(),
        last_bucket: 0,
    };
    assert!(wide.begin(1_i64 << 40));
    assert_eq!(wide.last_bucket, 256);
}

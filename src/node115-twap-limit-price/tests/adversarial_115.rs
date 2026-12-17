use node115_twap_limit_price::{limit_price, MarketFamily, PriceInputs};

#[test]
fn zero_tick_or_missing_reference_returns_none() {
    assert_eq!(
        limit_price(PriceInputs {
            family: MarketFamily::Perp,
            side: 0,
            top_bid: 100,
            top_ask: 102,
            spot_mid: 101,
            tick: 0,
        }),
        None
    );
    assert_eq!(
        limit_price(PriceInputs {
            family: MarketFamily::Perp,
            side: 0,
            top_bid: 0,
            top_ask: 102,
            spot_mid: 101,
            tick: 1,
        }),
        None
    );
    assert_eq!(
        limit_price(PriceInputs {
            family: MarketFamily::Perp,
            side: 1,
            top_bid: 100,
            top_ask: 0,
            spot_mid: 101,
            tick: 1,
        }),
        None
    );
    assert_eq!(
        limit_price(PriceInputs {
            family: MarketFamily::Spot,
            side: 0,
            top_bid: 100,
            top_ask: 102,
            spot_mid: 0,
            tick: 1,
        }),
        None
    );
}

#[test]
fn u64_max_midpoint_and_tick_multiplication_saturate_cleanly() {
    let buy = limit_price(PriceInputs {
        family: MarketFamily::Perp,
        side: 0,
        top_bid: u64::MAX,
        top_ask: u64::MAX - 1,
        spot_mid: 0,
        tick: 10,
    });
    let sell = limit_price(PriceInputs {
        family: MarketFamily::Perp,
        side: 1,
        top_bid: u64::MAX,
        top_ask: u64::MAX,
        spot_mid: 0,
        tick: u64::MAX,
    });
    assert!(buy.unwrap() >= 1);
    assert_eq!(sell, Some(u64::MAX));
}

#[test]
fn buy_vs_sell_slippage_and_side_nonzero_equivalence() {
    let buy = limit_price(PriceInputs {
        family: MarketFamily::Spot,
        side: 0,
        top_bid: 0,
        top_ask: 0,
        spot_mid: 10_000,
        tick: 10,
    })
    .unwrap();
    let sell_1 = limit_price(PriceInputs {
        family: MarketFamily::Spot,
        side: 1,
        top_bid: 0,
        top_ask: 0,
        spot_mid: 10_000,
        tick: 10,
    })
    .unwrap();
    let sell_255 = limit_price(PriceInputs {
        family: MarketFamily::Spot,
        side: 255,
        top_bid: 0,
        top_ask: 0,
        spot_mid: 10_000,
        tick: 10,
    })
    .unwrap();
    assert_eq!(buy, 10_300);
    assert_eq!(sell_1, 9_710); // (9700/10 + 1) * 10
    assert_eq!(sell_1, sell_255);
}

#[test]
fn tiny_reference_floors_to_one_when_tick_exceeds_price() {
    let p = limit_price(PriceInputs {
        family: MarketFamily::Spot,
        side: 0,
        top_bid: 999_999,
        top_ask: 999_999,
        spot_mid: 1,
        tick: 100,
    });
    assert_eq!(p, Some(1));
}

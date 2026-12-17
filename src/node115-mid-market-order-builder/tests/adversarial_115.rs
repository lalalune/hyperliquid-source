use node115_mid_market_order_builder::{
    build, tick_size, tick_size_with_cap, BuildError, Inputs, Outcome, PackedTime, Stop,
    RECORD_SIZE, TARGET_SHA256,
};

fn valid_inputs() -> Inputs {
    Inputs {
        copy: 0,
        bid: 100_000,
        ask: 100_200,
        side: 0,
        size: 500,
        asset: 10_002,
        decimals: 2,
        markets: 3,
        market_dex: 1,
        assets: 10,
        time: PackedTime {
            year_ordinal: 2025 * 512 + 100,
            seconds: 12_345,
            nanos: 678_000_000,
        },
    }
}

#[test]
fn target_digest_and_invalid_copy_rejected() {
    assert_eq!(
        TARGET_SHA256,
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    );
    for bad_copy in [6usize, 7, 100, usize::MAX] {
        let mut inp = valid_inputs();
        inp.copy = bad_copy;
        assert_eq!(build(inp), Err(BuildError::InvalidCopy));
    }
}

#[test]
fn early_exit_precedence_matches_node115_guards() {
    let mut inp = valid_inputs();
    inp.markets = 1; // dex=1 >= markets=1
    inp.bid = 0;
    inp.market_dex = 99;
    inp.assets = 0;
    inp.decimals = 9;
    assert_eq!(build(inp), Err(BuildError::Stop(Stop::MarketUnwrap)));

    inp.markets = 3;
    assert_eq!(
        build(inp),
        Ok(Outcome::NoPrice {
            tag: 1 << 63,
            value: 0x8000_0000_0000_000a,
        })
    );

    inp.bid = 100;
    inp.ask = 0;
    assert!(matches!(build(inp), Ok(Outcome::NoPrice { .. })));

    inp.ask = 100;
    assert_eq!(build(inp), Err(BuildError::Stop(Stop::MarketMismatch)));

    inp.market_dex = 1;
    assert_eq!(build(inp), Err(BuildError::Stop(Stop::AssetOutOfRange)));

    inp.assets = 10;
    assert_eq!(build(inp), Err(BuildError::Stop(Stop::DecimalsOutOfRange)));
}

#[test]
fn extreme_prices_use_overflow_free_midpoint_and_saturation() {
    for copy in 0..6 {
        for side in [0u64, 1u64, 255u64] {
            let mut inp = valid_inputs();
            inp.copy = copy;
            inp.side = side;
            inp.bid = u64::MAX;
            inp.ask = u64::MAX - 1;
            let out = build(inp).expect("should saturate without panic");
            match out {
                Outcome::Insert { limit, record, .. } => {
                    assert!(limit >= 1);
                    assert_eq!(record.len(), RECORD_SIZE);
                }
                Outcome::NoPrice { .. } => panic!("expected insert"),
            }
        }
    }
}

#[test]
fn tick_size_five_sig_fig_and_decimal_cap_boundaries() {
    assert_eq!(tick_size(12_345, 7), None);
    assert_eq!(tick_size(12_345, 255), None);
    assert_eq!(tick_size(99_999, 0), Some(1));
    assert_eq!(tick_size(100_000, 0), Some(10));
    assert_eq!(tick_size(1_000_000, 6), Some(1));
    assert_eq!(tick_size_with_cap(0, 0), 1);
    assert_eq!(tick_size_with_cap(10_000_000, 100), 100);
}

#[test]
fn record_layout_and_tight_vs_wide_copy_families() {
    let mut tight_buy = valid_inputs();
    tight_buy.copy = 0;
    let mut wide_buy = valid_inputs();
    wide_buy.copy = 2;
    let mut tight_sell = valid_inputs();
    tight_sell.copy = 4;
    tight_sell.side = 1;
    let mut wide_sell = valid_inputs();
    wide_sell.copy = 5;
    wide_sell.side = 1;

    let (Outcome::Insert { limit: tb, record: r_tb, .. }, Outcome::Insert { limit: wb, record: r_wb, .. }) =
        (build(tight_buy).unwrap(), build(wide_buy).unwrap())
    else {
        panic!("expected inserts");
    };
    let (Outcome::Insert { limit: ts, .. }, Outcome::Insert { limit: ws, .. }) =
        (build(tight_sell).unwrap(), build(wide_sell).unwrap())
    else {
        panic!("expected inserts");
    };
    assert!(wb > tb && tb > ts && ts > ws);
    assert_eq!(u64::from_le_bytes(r_tb[0x48..0x50].try_into().unwrap()), 6);
    assert_eq!(r_tb[0xdc], 1);
    assert_eq!(u64::from_le_bytes(r_wb[0x48..0x50].try_into().unwrap()), 1);
    assert_eq!(r_wb[0xdc], 4);
    assert_eq!(r_tb[0x18], 0xa5); // unwritten sentinel preserved
    assert_eq!(&r_tb[0xc8..0xdc], &(1u8..=20).collect::<Vec<_>>()[..]);
}

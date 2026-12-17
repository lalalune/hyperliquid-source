use l1_shared::decimal_scaler::{
    decimal_from_binary_exp, decimal_from_f64, scale_decimal_to_u64, scale_nonzero_w2,
    scale_perp_w4, scale_spot_w3, scale_usdc_w1, Decimal96, ScalerMode, MAX_MANTISSA_96,
    MAX_SCALE, MAX_SCALED_U64, TAG_F64_PARSE_REFUSED, TAG_SCALER_REFUSED, TAG_WRAPPER_REFUSED,
};
use l1_shared::hyperliquidity::{
    funding_cost, generate_ladder, market_cap_in_band, price_tick, validate_hyperliquidity_seed,
    SeedCheckInput, CONFIG_PRODUCT_CAP, END_MARKET_CAP_BAND, MAX_COST_PRODUCT, MAX_LADDER_PRICE,
    MAX_LEVELS, MIN_LEVELS, SPECIAL_TOKEN_TICK, START_MARKET_CAP_BAND,
};
use l1_shared::state_guards::{
    check_simulate_panic_gate, classify_bole_user_lookup, raw_signature_bucket_in_bounds,
    BoleUserLookupOutcome, BOLE_USER_ERR_MISSING_RESERVE, BOLE_USER_STATUS_EMPTY,
    BOLE_USER_STATUS_ERROR, EXPLICIT_PANIC_MESSAGE, RAW_SIGNATURE_MAX_BUCKET_INDEX,
};
use l1_shared::TARGET_SHA256;

#[test]
fn target_sha256_and_state_guard_exact_boundaries() {
    assert_eq!(
        TARGET_SHA256,
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    );
    assert_eq!(check_simulate_panic_gate(true), Ok(()));
    assert_eq!(check_simulate_panic_gate(false), Err(EXPLICIT_PANIC_MESSAGE));
    assert_eq!(EXPLICIT_PANIC_MESSAGE, "explicit panic");

    // raw_signature_tracker bucket cap 0x897 (2,199)
    assert!(raw_signature_bucket_in_bounds(0));
    assert!(raw_signature_bucket_in_bounds(RAW_SIGNATURE_MAX_BUCKET_INDEX));
    assert!(!raw_signature_bucket_in_bounds(RAW_SIGNATURE_MAX_BUCKET_INDEX + 1));
    assert!(!raw_signature_bucket_in_bounds(u64::MAX));

    // BOLE user_state lookup: amount == 0 takes priority over missing/invalid reserve
    assert_eq!(
        classify_bole_user_lookup(0, None, false),
        BoleUserLookupOutcome::ZeroAmount {
            status: BOLE_USER_STATUS_EMPTY,
        }
    );
    assert_eq!(
        classify_bole_user_lookup(1, None, true),
        BoleUserLookupOutcome::MissingReserve {
            status: BOLE_USER_STATUS_ERROR,
            err_code: BOLE_USER_ERR_MISSING_RESERVE,
        }
    );
    assert_eq!(
        classify_bole_user_lookup(1, Some(7), false),
        BoleUserLookupOutcome::MissingReserve {
            status: BOLE_USER_STATUS_ERROR,
            err_code: BOLE_USER_ERR_MISSING_RESERVE,
        }
    );
    assert_eq!(
        classify_bole_user_lookup(1, Some(7), true),
        BoleUserLookupOutcome::Resolved { reserve_index: 7 }
    );
}

#[test]
fn decimal_scaler_modes_tolerant_threshold_and_bounds() {
    assert!(Decimal96::new(false, MAX_SCALE + 1, 0).is_none());
    assert!(Decimal96::new(false, 0, MAX_MANTISSA_96 + 1).is_none());
    let neg = Decimal96::new(true, 6, 123).unwrap();
    assert_eq!(neg.flags(), (6u32 << 16) | 0x8000_0000);

    // Exact mode rejects any non-zero fractional remainder; Tolerant accepts |diff| < 0.001 and sets lazy flag
    let near_int = Decimal96::new(false, 4, 10_009).unwrap(); // 1.0009 -> diff 0.0009 < 0.001
    assert_eq!(
        scale_decimal_to_u64(near_int, ScalerMode::Exact, 0),
        Err(TAG_SCALER_REFUSED)
    );
    let tol_ok = scale_decimal_to_u64(near_int, ScalerMode::Tolerant, 0).unwrap();
    assert_eq!(tol_ok.value, 1);
    assert!(tol_ok.touched_lazy_global);

    // Exactly 0.001 is NOT strictly below 0.001 -> refused in Tolerant mode
    let at_tol = Decimal96::new(false, 3, 1_001).unwrap(); // 1.001
    assert_eq!(
        scale_decimal_to_u64(at_tol, ScalerMode::Tolerant, 0),
        Err(TAG_SCALER_REFUSED)
    );
    // Exact integer in Tolerant mode does NOT touch lazy global
    let exact_int = Decimal96::new(false, 2, 500).unwrap();
    let tol_exact = scale_decimal_to_u64(exact_int, ScalerMode::Tolerant, 0).unwrap();
    assert_eq!(tol_exact.value, 5);
    assert!(!tol_exact.touched_lazy_global);

    // Half-to-even rounding: 2.5 -> 2, 3.5 -> 4
    let two_half = Decimal96::new(false, 1, 25).unwrap();
    let three_half = Decimal96::new(false, 1, 35).unwrap();
    assert_eq!(
        scale_decimal_to_u64(two_half, ScalerMode::RoundHalfEven, 0)
            .unwrap()
            .value,
        2
    );
    assert_eq!(
        scale_decimal_to_u64(three_half, ScalerMode::RoundHalfEven, 0)
            .unwrap()
            .value,
        4
    );

    // MAX_SCALED_U64 accepted, MAX_SCALED_U64 + 1 refused, negative nonzero refused, digits > 19 refused
    let max_ok = Decimal96::new(false, 0, u128::from(MAX_SCALED_U64)).unwrap();
    assert_eq!(
        scale_decimal_to_u64(max_ok, ScalerMode::Exact, 0)
            .unwrap()
            .value,
        MAX_SCALED_U64
    );
    let over_max = Decimal96::new(false, 0, u128::from(MAX_SCALED_U64) + 1).unwrap();
    assert_eq!(
        scale_decimal_to_u64(over_max, ScalerMode::Exact, 0),
        Err(TAG_SCALER_REFUSED)
    );
    assert_eq!(
        scale_decimal_to_u64(neg, ScalerMode::RoundHalfEven, 6),
        Err(TAG_SCALER_REFUSED)
    );
    assert_eq!(
        scale_decimal_to_u64(Decimal96::ZERO, ScalerMode::Exact, 20),
        Err(TAG_SCALER_REFUSED)
    );
}

#[test]
fn decimal_wrappers_w1_w2_w3_w4_and_f64_edge_cases() {
    assert_eq!(scale_usdc_w1(Decimal96::ZERO), Ok(0));
    assert_eq!(scale_nonzero_w2(Decimal96::ZERO, 6), Err(TAG_WRAPPER_REFUSED));
    assert_eq!(
        scale_perp_w4(Decimal96::new(false, 0, 1).unwrap(), 6),
        Some(Ok(1))
    );
    assert_eq!(scale_perp_w4(Decimal96::new(false, 0, 1).unwrap(), 7), None);
    assert_eq!(
        scale_spot_w3(Decimal96::new(false, 0, 1).unwrap(), 8, 8),
        Some(Ok(1))
    );
    assert_eq!(
        scale_spot_w3(Decimal96::new(false, 0, 1).unwrap(), 9, 8),
        None
    );

    // Non-finite f64 refused with TAG_F64_PARSE_REFUSED (0xb0)
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(decimal_from_f64(bad), Err(TAG_F64_PARSE_REFUSED));
    }
    // +0.0 vs -0.0 sign preservation
    assert!(!decimal_from_f64(0.0).unwrap().negative);
    assert!(decimal_from_f64(-0.0).unwrap().negative);
    // Out-of-range mantissa rejected
    assert_eq!(decimal_from_binary_exp(MAX_MANTISSA_96 + 1, 0, true, true, true), None);
}

#[test]
fn hyperliquidity_tick_ladder_cost_and_band_boundaries() {
    // Special token always returns SPECIAL_TOKEN_TICK = 1000
    assert_eq!(price_tick(1, 0, true), SPECIAL_TOKEN_TICK);
    assert_eq!(price_tick(u64::MAX, 25, true), SPECIAL_TOKEN_TICK);
    // Normal tick boundaries & decimals_diff clamping
    assert_eq!(price_tick(99_999, 10, false), 1);
    assert_eq!(price_tick(100_000, 10, false), 10);
    assert_eq!(price_tick(1_000_000, 1, false), 10); // clamped by 10^1
    assert_eq!(price_tick(u64::MAX, 20, false), 1_000_000_000_000_000);

    assert!(generate_ladder(100_000, 0, 6, false).is_empty());
    let ladder = generate_ladder(100_000, 10, 6, false);
    assert_eq!(ladder.len(), 10);
    assert!(ladder.windows(2).all(|w| w[1] > w[0]));

    // funding_cost partial sum returned on overflow / MAX_COST_PRODUCT breach
    assert_eq!(funding_cost(&[10, 20, 30], 2, 5), Ok(150));
    assert_eq!(funding_cost(&[10, u64::MAX], 2, 2), Err(20));
    assert_eq!(funding_cost(&[10, MAX_COST_PRODUCT + 1], 2, 1), Err(10));

    // market_cap_in_band exact inclusive endpoints & overflow guard
    let lo = 1_000u64;
    let hi = 2_000u64;
    assert!(market_cap_in_band(lo * 70_000_000, lo, hi));
    assert!(!market_cap_in_band(lo * 70_000_000 - 1, lo, hi));
    assert!(market_cap_in_band(hi * 130_000_000, lo, hi));
    assert!(!market_cap_in_band(hi * 130_000_000 + 1, lo, hi));
    assert!(!market_cap_in_band(0, u64::MAX, u64::MAX));
}

#[test]
fn hyperliquidity_seed_validation_order_and_hype_exemption() {
    let base = || SeedCheckInput {
        start_price: 100_000,
        order_size: 100,
        levels: MIN_LEVELS,
        seeded_levels: 2,
        funding_cap: 100_000_000,
        already_exists: false,
        held_balance: 100 * (MIN_LEVELS - 2),
        has_token_hold: false,
        quote_is_usdc: true,
        has_max_supply: true,
        base_wei_per_sz: 1,
        decimals_diff: 6,
        is_special_token: false,
        token_name: "TEST",
    };

    // Empty fast path when held_balance == 0 && levels == 0
    let mut empty = base();
    empty.held_balance = 0;
    empty.levels = 0;
    empty.seeded_levels = 0;
    assert_eq!(validate_hyperliquidity_seed(&empty, |_| None).unwrap().levels.len(), 0);

    // Ordered refusals
    let mut over_levels = base();
    over_levels.levels = MAX_LEVELS + 1;
    assert_eq!(
        validate_hyperliquidity_seed(&over_levels, |_| None),
        Err("too many Hyperliquidity orders")
    );
    let mut bad_seed = base();
    bad_seed.seeded_levels = bad_seed.levels + 1;
    assert_eq!(
        validate_hyperliquidity_seed(&bad_seed, |_| None),
        Err("cannot seed more levels than exist")
    );
    let mut bad_cfg = base();
    bad_cfg.order_size = CONFIG_PRODUCT_CAP;
    assert_eq!(
        validate_hyperliquidity_seed(&bad_cfg, |_| None),
        Err("Hyperliquidity configuration invalid")
    );
    let mut bad_px = base();
    bad_px.start_price = MAX_LADDER_PRICE + 1_000_000_000_000;
    bad_px.order_size = 1;
    bad_px.held_balance = MIN_LEVELS - 2;
    // Rejects invalid price or config cap
    assert!(validate_hyperliquidity_seed(&bad_px, |_| Some(100_000_000_000_000_000)).is_err());

    // Band failure for non-HYPE vs exemption for "HYPE"
    let ok_in = base();
    assert!(validate_hyperliquidity_seed(&ok_in, |_| Some(0)).is_err());
    let mut hype = base();
    hype.token_name = "HYPE";
    let res = validate_hyperliquidity_seed(&hype, |_| Some(0)).unwrap();
    assert_eq!(res.levels.len(), MIN_LEVELS as usize);
    assert!(res.cost > 0 && res.cost <= hype.funding_cap);

    // One unseeded level. At 10^16 wei per size unit, 1844 fits and 1845
    // overflows. Even a held word matching the low half must fail (0x3c4b1d7).
    let mut scaled = hype.clone();
    scaled.seeded_levels = scaled.levels - 1;
    scaled.funding_cap = u64::MAX;
    scaled.base_wei_per_sz = 10_000_000_000_000_000;
    scaled.order_size = 1844;
    scaled.held_balance = 18_440_000_000_000_000_000;
    assert!(validate_hyperliquidity_seed(&scaled, |_| None).is_ok());
    scaled.order_size = 1845;
    scaled.held_balance = 3_255_926_290_448_384;
    assert_eq!(
        validate_hyperliquidity_seed(&scaled, |_| panic!("balance check must run first")),
        Err("Hyperliquidity has incorrect balance")
    );

    // Valid market cap for non-HYPE passes
    let (end_lo, _) = END_MARKET_CAP_BAND;
    let (_, start_hi) = START_MARKET_CAP_BAND;
    let ok = validate_hyperliquidity_seed(&ok_in, |px| {
        if px == 100_000 {
            Some(start_hi * 70_000_000)
        } else {
            Some(end_lo * 100_000_000)
        }
    })
    .unwrap();
    assert_eq!(ok.levels.len(), MIN_LEVELS as usize);
}

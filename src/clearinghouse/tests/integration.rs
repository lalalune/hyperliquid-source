use clearinghouse::{
    borrow_lend_codec::Operation as BoleOp,
    margin_mode_codec::MarginMode,
    oracle_outcome_kind::OracleOutcomeKind,
    position_risk::{
        asset_decimal_scale, check_isolated_position, compute_position_ratio, evaluate_margin_test,
        fold_account_positions, IsolatedCheckOutcome, MarginTestInput, MarginTestOutcome,
        PositionRiskError, PositionRiskRecord, RATIO_FLOOR, TAG_INVALID_FRACTION, TAG_OK,
        TAG_UNSUPPORTED_ASSET_MODE,
    },
};

#[test]
fn position_fold_0x3bebd70_handles_cross_isolated_and_bounds() {
    let oracle_rows = [100_000, 2_000];
    let positions = [
        // Cross position (tag=0): product = 100_000 * 10 = 1_000_000, divisor = 10 -> quot = 100_000.
        // acc: 0 + 1_000_000 - 100_000 = 900_000.
        (
            0,
            PositionRiskRecord {
                tag: 0,
                divisor: 10,
                stored_balance: 0,
                signed_size: 10,
                entry_ntl: 0,
            },
        ),
        // Isolated position (tag=1): product = 2_000 * (-50) = -100_000, stored = 50_000 -> extra = -50_000.
        // divisor = 5 -> quot = 20_000. extra (-50_000) < quot (20_000) -> acc += -50_000 - 20_000 = 830_000.
        (
            10_001,
            PositionRiskRecord {
                tag: 1,
                divisor: 5,
                stored_balance: 50_000,
                signed_size: -50,
                entry_ntl: 0,
            },
        ),
    ];
    let res = fold_account_positions(0, &positions, &oracle_rows).unwrap();
    assert_eq!(res.raw_accumulator, 830_000);
    assert_eq!(res.required_equity, 0);

    // Negative accumulator yields positive required_equity = -acc.
    let deficit = fold_account_positions(-1_000_000, &positions, &oracle_rows).unwrap();
    assert_eq!(deficit.raw_accumulator, -170_000);
    assert_eq!(deficit.required_equity, 170_000);

    // Zero divisor rejected.
    let zero_div = [(
        0,
        PositionRiskRecord {
            tag: 0,
            divisor: 0,
            stored_balance: 0,
            signed_size: 1,
            entry_ntl: 0,
        },
    )];
    assert_eq!(
        fold_account_positions(0, &zero_div, &oracle_rows),
        Err(PositionRiskError::ZeroDivisor)
    );
}

#[test]
fn isolated_check_0x447e810_enforces_fraction_mode_and_shortfall_emit() {
    let modes = [1, 2];
    let oracles = [100, 1_000];
    let rec = PositionRiskRecord {
        tag: 1,
        divisor: 10,
        stored_balance: 500,
        signed_size: 10,
        entry_ntl: 0,
    };

    // Fraction outside [0.5, 1.0] -> 0x46.
    assert_eq!(
        check_isolated_position(0, 1, 0.49, &modes, &oracles, Some(rec)).unwrap(),
        IsolatedCheckOutcome::Status(TAG_INVALID_FRACTION)
    );
    // Asset mode != 2 -> 0x14e.
    assert_eq!(
        check_isolated_position(0, 0, 0.5, &modes, &oracles, Some(rec)).unwrap(),
        IsolatedCheckOutcome::Status(TAG_UNSUPPORTED_ASSET_MODE)
    );
    // Shortfall: product = 10_000, total = 10_500; scaled = 10_000 / 0.5 = 20_000 -> diff = 9_500 > 0.
    assert_eq!(
        check_isolated_position(0, 1, 0.5, &modes, &oracles, Some(rec)).unwrap(),
        IsolatedCheckOutcome::EmitRequired { diff: 9_500 }
    );
    // No shortfall at fraction 1.0 (10_000 - 10_500 = -500 <= 0) -> Ok(0x1a2).
    assert_eq!(
        check_isolated_position(0, 1, 1.0, &modes, &oracles, Some(rec)).unwrap(),
        IsolatedCheckOutcome::Status(TAG_OK)
    );
}

#[test]
fn position_ratio_0x446b840_and_margin_test_0x469b990_match_rules() {
    let oracles = [1_000];
    // Long position: signed_size = 100 > 0, is_long = true.
    let long_pos = PositionRiskRecord {
        tag: 0,
        divisor: 10,
        stored_balance: 0,
        signed_size: 100,
        entry_ntl: 50_000,
    };
    // product = 100_000, cross_figure = 200_000 -> ratio1 = 0.5.
    // diff = 100_000 - 50_000 = 50_000 -> ratio2 = 50_000 / 50_000 = 1.0.
    let r = compute_position_ratio(0, true, Some(long_pos), &oracles, 200_000)
        .unwrap()
        .unwrap();
    assert!((r - 0.5).abs() < 1e-12);

    // Opposite side test returns None.
    assert_eq!(
        compute_position_ratio(0, false, Some(long_pos), &oracles, 200_000).unwrap(),
        None
    );

    // Zero cross figure falls back to RATIO_FLOOR = 1e-8.
    let r_floor = compute_position_ratio(0, true, Some(long_pos), &oracles, 0)
        .unwrap()
        .unwrap();
    assert_eq!(r_floor, RATIO_FLOOR * 1.0);

    // Margin test 0x469b990 passes at -100 floor and fails at -101.
    let mut m = MarginTestInput {
        route_a: 100,
        route_b: 50,
        account_acc: 200,
        eval_tag: 1,
        extra: 0,
        unit: 1,
        delta: 0,
        third: -100,
        second: 0,
    };
    assert_eq!(evaluate_margin_test(m), Some(MarginTestOutcome::Pass));
    m.third = -101;
    assert_eq!(evaluate_margin_test(m), Some(MarginTestOutcome::Fail));

    // Asset decimal scale.
    assert_eq!(asset_decimal_scale(8, 2), Some(1_000_000));
    assert_eq!(asset_decimal_scale(2, 8), None);
    assert_eq!(asset_decimal_scale(25, 0), None);
}

#[test]
fn clearinghouse_micro_crates_compose_cleanly() {
    assert_eq!(MarginMode::from_name("strictIsolated"), Some(MarginMode::StrictIsolated));
    assert_eq!(BoleOp::from_name("supply"), Some(BoleOp::Supply));
    assert_eq!(
        OracleOutcomeKind::from_name("Question"),
        Ok(OracleOutcomeKind::Question)
    );
}

#[test]
fn margin_table_maintenance_and_backstop_match_node115_0x38b54b0_and_0x38b5300() {
    use clearinghouse::margin_user_state::{
        MarginTable, MarginTableStore, MarginTier, MarginStateError, BUILTIN_MARGIN_TABLE_ID_LIMIT,
    };

    // Tiered table: [0, 1_000_000) @ 50x ded=0; [1_000_000, inf) @ 20x ded=15_000.
    // Note continuity at 1_000_000: 1_000_000 / 100 = 10_000 == 1_000_000 / 40 - 15_000.
    let tiered = MarginTable::from_tiers([
        MarginTier {
            lower_bound: 0,
            max_leverage: 50,
            maintenance_deduction: 0,
        },
        MarginTier {
            lower_bound: 1_000_000,
            max_leverage: 20,
            maintenance_deduction: 15_000,
        },
    ])
    .unwrap();

    assert_eq!(tiered.first_tier().unwrap().max_leverage, 50);

    // Lower tier: ntl = 500_000 -> maint = 500_000 / 100 = 5_000;
    // backstop = (1_000_000 - 0) / 300 = 3_333 (= floor(2/3 * 5_000)).
    assert_eq!(tiered.maintenance_margin(500_000).unwrap(), (5_000, false));
    assert_eq!(tiered.backstop_margin(500_000).unwrap(), (3_333, false));

    // Upper tier: ntl = 2_000_000 -> maint = 2_000_000 / 40 - 15_000 = 35_000;
    // backstop = (4_000_000 - 4*20*15_000) / (6*20) = 2_800_000 / 120 = 23_333.
    assert_eq!(tiered.maintenance_margin(2_000_000).unwrap(), (35_000, false));
    assert_eq!(tiered.backstop_margin(2_000_000).unwrap(), (23_333, false));

    // Underflow saturation (deduction exceeds raw margin -> 0 with saturated=true).
    let huge_ded = MarginTable::from_tiers([MarginTier {
        lower_bound: 0,
        max_leverage: 10,
        maintenance_deduction: 1_000_000,
    }])
    .unwrap();
    assert_eq!(huge_ded.maintenance_margin(100).unwrap(), (0, true));
    assert_eq!(huge_ded.backstop_margin(100).unwrap(), (0, true));

    // Built-in (< 50) vs custom (>= 50) store resolution (0x3c43150).
    let mut store = MarginTableStore::new();
    store.insert_custom(BUILTIN_MARGIN_TABLE_ID_LIMIT, tiered.clone());
    assert_eq!(store.resolve(20).unwrap().first_tier().unwrap().max_leverage, 20);
    assert_eq!(store.resolve(50).unwrap(), tiered);
    assert_eq!(store.resolve(51), Err(MarginStateError::UnknownMarginTableId(51)));
    assert_eq!(store.resolve(0), Err(MarginStateError::ZeroLeverage));
}

#[test]
fn position_margin_summary_0x448b800_and_available_margin_0x3beb700_match_rules() {
    use clearinghouse::margin_user_state::{
        available_margin_cross, available_margin_isolated, position_margin_summary,
        MarginRequirement, MarginStateError, MarginTableStore, PositionMarginInput,
        PositionMarginSummary, HIP3_PERP_ASSET_STRIDE,
    };

    let store = MarginTableStore::new();
    let pos = PositionMarginInput {
        is_isolated: true,
        leverage: 20,
        raw_usd: 50_000,
        szi: 100,
        margin_table_id: 20,
    };

    // Mark px = 1_000 -> ntli = 100_000, ntl = 100_000.
    // Initial (arm 1): 100_000 / 20 = 5_000; account_value = 150_000.
    assert_eq!(
        position_margin_summary(&pos, 1_000, MarginRequirement::Initial, 10, &store).unwrap(),
        PositionMarginSummary::Isolated {
            account_value: 150_000,
            margin_used: 150_000,
            ntl: 100_000,
            raw_usd: 50_000,
            margin_required: 5_000,
            saturated_account_value: false,
        }
    );
    // InitialCapped (arm 4): min(20, 10) = 10 -> margin_required = 10_000.
    assert_eq!(
        position_margin_summary(&pos, 1_000, MarginRequirement::InitialCapped, 10, &store).unwrap(),
        PositionMarginSummary::Isolated {
            account_value: 150_000,
            margin_used: 150_000,
            ntl: 100_000,
            raw_usd: 50_000,
            margin_required: 10_000,
            saturated_account_value: false,
        }
    );
    // Maintenance (arm 2, id=20): 100_000 / 40 = 2_500.
    // Backstop (arm 3, id=20): 200_000 / 120 = 1_666.
    // Zero (arm 0): 0.
    assert_eq!(
        available_margin_isolated(
            HIP3_PERP_ASSET_STRIDE + 1,
            Some(&pos),
            &[500, 1_000],
            MarginRequirement::Maintenance,
            10,
            &store
        )
        .unwrap(),
        (147_500, false)
    );
    assert_eq!(
        available_margin_isolated(
            HIP3_PERP_ASSET_STRIDE + 1,
            Some(&pos),
            &[500, 1_000],
            MarginRequirement::Backstop,
            10,
            &store
        )
        .unwrap(),
        (148_334, false)
    );
    assert_eq!(
        available_margin_isolated(
            0,
            Some(&pos),
            &[1_000],
            MarginRequirement::Zero,
            10,
            &store
        )
        .unwrap(),
        (150_000, false)
    );

    // Cross saturating subtraction and negative margin_used guard.
    assert_eq!(available_margin_cross(i64::MIN, 5).unwrap(), (i64::MIN, true));
    assert_eq!(
        available_margin_cross(100, -1),
        Err(MarginStateError::NegativeMarginUsed(-1))
    );
    // Negative mark price rejected (position.rs:204:57).
    assert_eq!(
        position_margin_summary(&pos, -1, MarginRequirement::Initial, 10, &store),
        Err(MarginStateError::InvalidMarkOrNotionalOverflow)
    );
}

#[test]
fn spot_existing_token_balances_0x3d5e540_enforces_ratio_filter_and_overflow() {
    use clearinghouse::margin_user_state::{
        compute_existing_token_balances, ExistingTokenBalanceError, TokenBalanceAllocation,
        TAG_EXISTING_TOKEN_BALANCE_OVERFLOW,
    };

    let u1 = [0x11; 20];
    let u2 = [0x22; 20];
    let mut total = 0u64;
    let res = compute_existing_token_balances(
        &[(u1, 750), (u2, 250)],
        1_000,
        10_000,
        3_000,
        &mut total,
    )
    .unwrap();
    // u1 gets 7_500 (>= 3_000), u2 gets 2_500 (< 3_000 filtered out).
    assert_eq!(res, vec![TokenBalanceAllocation { user: u1, wei: 7_500 }]);
    assert_eq!(total, 7_500);

    // Ratio > 1.01 rejected (0x4590b8).
    let mut t2 = 0u64;
    assert!(matches!(
        compute_existing_token_balances(&[(u1, 1_020)], 1_000, 10_000, 0, &mut t2),
        Err(ExistingTokenBalanceError::RatioOutOfBounds { .. })
    ));

    // Ratio == 1.01 passes.
    let mut t3 = 0u64;
    let ok = compute_existing_token_balances(&[(u1, 1_010)], 1_000, 10_000, 0, &mut t3).unwrap();
    assert_eq!(ok[0].wei, 10_100);

    // u64 total_wei overflow produces tag 0x109 + exact #115 error template.
    let mut near_max = u64::MAX - 5;
    let err = compute_existing_token_balances(&[(u1, 1_000)], 1_000, 100, 0, &mut near_max)
        .unwrap_err();
    match err {
        ExistingTokenBalanceError::TotalWeiOverflow {
            tag,
            total_wei,
            marginal_wei,
            message,
        } => {
            assert_eq!(tag, TAG_EXISTING_TOKEN_BALANCE_OVERFLOW);
            assert_eq!(total_wei, u64::MAX - 5);
            assert_eq!(marginal_wei, 100);
            assert!(message.starts_with(
                "error while computing existing token balances total_wei="
            ));
        }
        other => panic!("expected TotalWeiOverflow, got {other:?}"),
    }
}

#[test]
fn reference_oracle_0x366f900_and_oracle_kind_0x3db4e40_match_rules() {
    use clearinghouse::reference_oracle::{
        evaluate_reference_oracle, reference_price_deviation, OracleKind, ReferenceOracleEval,
        ReferenceOraclePolicy, ReferenceOracleTracker,
    };

    assert_eq!(OracleKind::ALL.len(), 3);
    assert!((reference_price_deviation(100, 105).unwrap() - 0.05).abs() < 1e-12);
    assert_eq!(reference_price_deviation(0, 100), None);

    let mut tracker = ReferenceOracleTracker::new(60.0);
    let policy = ReferenceOraclePolicy::Active {
        max_diff: 0.02,
        alert_enabled: true,
    };

    // Deviation 5% > 2% at t=100s -> flagged, within 60s grace window (no alert yet).
    assert_eq!(
        evaluate_reference_oracle(policy, Some(100), Some(105), 100_000_000_000, &mut tracker),
        ReferenceOracleEval {
            flagged: true,
            alert_fired: false,
            tracker_cleared: false,
        }
    );
    // Still violating at t=161s (elapsed 61s > 60s) -> alert fires!
    assert_eq!(
        evaluate_reference_oracle(policy, Some(100), Some(105), 161_000_000_000, &mut tracker),
        ReferenceOracleEval {
            flagged: true,
            alert_fired: true,
            tracker_cleared: false,
        }
    );
    // Back within tolerance (1% < 2%) -> tracker cleared.
    assert_eq!(
        evaluate_reference_oracle(policy, Some(100), Some(101), 162_000_000_000, &mut tracker),
        ReferenceOracleEval {
            flagged: false,
            alert_fired: false,
            tracker_cleared: true,
        }
    );
    assert_eq!(tracker.first_violation_ns, None);

    // Disabled policy exits immediately without touching tracker.
    assert_eq!(
        evaluate_reference_oracle(
            ReferenceOraclePolicy::Disabled,
            None,
            None,
            200_000_000_000,
            &mut tracker
        ),
        ReferenceOracleEval {
            flagged: false,
            alert_fired: false,
            tracker_cleared: false,
        }
    );
}

#[test]
fn liquidation_backstop_allocation_0x44dcf80_and_adl_classification_match_rules() {
    use clearinghouse::liquidation::{
        backstop_liquidate_position_allocation, classify_liquidation,
        evaluate_isolated_position_liquidation, LiquidationAction,
        ERR_LIQUIDATOR_MUST_USE_CROSS_MARGIN,
    };
    use clearinghouse::margin_user_state::{
        MarginTableStore, PositionMarginInput, HIP3_PERP_ASSET_STRIDE,
    };

    assert_eq!(
        ERR_LIQUIDATOR_MUST_USE_CROSS_MARGIN,
        "Liquidator must use cross margin for asset "
    );

    // Pro-rata cross backstop allocation across two positions (25% / 75% of total_abs_ntl = 400_000).
    let oracles = [1_000, 2_000];
    let mut remaining = 20_000i64;
    let a1 = backstop_liquidate_position_allocation(
        HIP3_PERP_ASSET_STRIDE,
        100, // ntli = 100_000 (25%) -> allocated_margin = 5_000
        &oracles,
        400_000,
        20_000,
        &mut remaining,
    )
    .unwrap()
    .unwrap();
    assert_eq!(a1.ntli, 100_000);
    assert_eq!(a1.allocated_margin, 5_000);
    assert_eq!(a1.liquidation_pnl, -95_000);
    assert_eq!(remaining, 15_000);

    let a2 = backstop_liquidate_position_allocation(
        HIP3_PERP_ASSET_STRIDE + 1,
        -150, // ntli = -300_000 (75%) -> allocated_margin = 15_000
        &oracles,
        400_000,
        20_000,
        &mut remaining,
    )
    .unwrap()
    .unwrap();
    assert_eq!(a2.ntli, -300_000);
    assert_eq!(a2.allocated_margin, 15_000);
    assert_eq!(a2.liquidation_pnl, 315_000);
    assert_eq!(remaining, 0);

    // Zero total_abs_ntl returns Ok(None).
    assert_eq!(
        backstop_liquidate_position_allocation(0, 10, &oracles, 0, 100, &mut remaining).unwrap(),
        None
    );

    // Maintenance (2_500) vs 2/3 backstop (1_666) vs underwater ADL classification.
    let store = MarginTableStore::new();
    let mut iso = PositionMarginInput {
        is_isolated: true,
        leverage: 20,
        raw_usd: -97_500, // account_value = -97_500 + 100_000 = 2_500 == maint
        szi: 100,
        margin_table_id: 20,
    };
    assert_eq!(
        evaluate_isolated_position_liquidation(&iso, 1_000, 20, &store).unwrap(),
        LiquidationAction::Healthy
    );
    iso.raw_usd = -98_000; // account_value = 2_000 in [1_666, 2_500) -> MarketLiquidate
    assert_eq!(
        evaluate_isolated_position_liquidation(&iso, 1_000, 20, &store).unwrap(),
        LiquidationAction::MarketLiquidate {
            shortfall_to_maintenance: 500
        }
    );
    iso.raw_usd = -99_000; // account_value = 1_000 < 1_666 -> BackstopLiquidate
    assert_eq!(
        evaluate_isolated_position_liquidation(&iso, 1_000, 20, &store).unwrap(),
        LiquidationAction::BackstopLiquidate {
            shortfall_to_backstop: 666
        }
    );
    iso.raw_usd = -100_250; // account_value = -250 < 0 -> AdlDeficit
    assert_eq!(
        evaluate_isolated_position_liquidation(&iso, 1_000, 20, &store).unwrap(),
        LiquidationAction::AdlDeficit { deficit_usd: 250 }
    );
    assert_eq!(classify_liquidation(500, 500, 333), LiquidationAction::Healthy);
}

#[test]
fn spot_clearinghouse_genesis_validation_and_hyperliquidity_rules_match_node115() {
    use clearinghouse::spot_clearinghouse::{
        SpotClearinghouse, SpotClearinghouseError, SpotTokenSpec, TokenGenesis,
        ERR_BLACKLISTED_USER_BALANCE_UPDATE, ERR_BLACKLIST_EXCEEDS_1000,
        ERR_BLACKLIST_WITH_BALANCES, ERR_GENESIS_ALREADY_HAPPENED,
        ERR_GENESIS_MAX_SUPPLY_INCORRECT, ERR_HYPERLIQUIDITY_MIN_1PCT,
        ERR_HYPERLIQUIDITY_NONZERO_WHEN_DISABLED, ERR_MAX_SUPPLY_MIN_100M_LOTS,
        ERR_MISSING_TOKEN_GENESIS_INFO, HYPERLIQUIDITY_ADDRESS,
        MAX_GENESIS_BLACKLIST_UPDATE_LEN,
    };

    let mut ch = SpotClearinghouse::new();
    ch.tokens.push(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 8,
        wei_decimals: 8,
    });
    ch.tokens.push(SpotTokenSpec {
        name: "PURR".into(),
        sz_decimals: 0,
        wei_decimals: 5, // 10^5 wei per lot -> min 100M lots = 10^13 wei
    });
    ch.tokens.push(SpotTokenSpec {
        name: "HYPE".into(),
        sz_decimals: 2,
        wei_decimals: 8, // 10^6 wei per lot -> min 100M lots = 10^14 wei
    });

    // #66500 (0x3bfa810): USDC (0) rejected, out-of-range rejected, fresh token accepted.
    assert_eq!(
        ch.validate_token_before_genesis(0),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_GENESIS_ALREADY_HAPPENED
        ))
    );
    assert_eq!(
        ch.validate_token_before_genesis(99),
        Err(SpotClearinghouseError::InvalidToken(99))
    );
    assert_eq!(ch.validate_token_before_genesis(1), Ok(1));

    // #66499 (0x3bfa400): > 1000 blacklist update rejected; blacklist + balances rejected.
    let too_many: Vec<([u8; 20], bool)> = (0..=MAX_GENESIS_BLACKLIST_UPDATE_LEN)
        .map(|i| {
            let mut addr = [0u8; 20];
            addr[0..2].copy_from_slice(&(i as u16).to_le_bytes());
            (addr, true)
        })
        .collect();
    assert_eq!(
        ch.validate_token_genesis_update(1, &[], &[], Some(&too_many)),
        Err(SpotClearinghouseError::GenesisUpdateRejected(
            ERR_BLACKLIST_EXCEEDS_1000
        ))
    );
    assert_eq!(
        ch.validate_token_genesis_update(1, &[([1u8; 20], 10)], &[], Some(&[([2u8; 20], true)])),
        Err(SpotClearinghouseError::GenesisUpdateRejected(
            ERR_BLACKLIST_WITH_BALANCES
        ))
    );
    assert_eq!(
        ch.validate_token_genesis_update(1, &[], &[], Some(&[([2u8; 20], true)])),
        Ok(())
    );

    // Blacklisted user in user_and_wei rejected.
    let alice = [0x11; 20];
    let bob = [0x22; 20];
    let mut purr_genesis = TokenGenesis::default();
    purr_genesis.blacklist_users.insert(bob);
    ch.token_to_genesis.insert(1, purr_genesis);
    assert_eq!(
        ch.validate_token_genesis_update(1, &[(bob, 500)], &[], None),
        Err(SpotClearinghouseError::GenesisUpdateRejected(
            ERR_BLACKLISTED_USER_BALANCE_UPDATE
        ))
    );
    assert_eq!(
        ch.validate_token_genesis_update(1, &[(alice, 500)], &[], None),
        Ok(())
    );

    // #66488 (0x3bf5120): min 100M lots, missing genesis, 1% HL rule, HYPE exemption, exact sum.
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(1, 9_999_999_999_999, false, true),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_MAX_SUPPLY_MIN_100M_LOTS
        ))
    );
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(2, 100_000_000_000_000, false, true),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_MISSING_TOKEN_GENESIS_INFO
        ))
    );

    let max_sup = 10_000_000_000_000u64; // exactly 100M lots at 10^5 wei/lot
    ch.token_to_genesis
        .get_mut(&1)
        .unwrap()
        .user_balances
        .insert(alice, max_sup - 50_000_000_000);
    ch.token_to_genesis
        .get_mut(&1)
        .unwrap()
        .user_balances
        .insert(HYPERLIQUIDITY_ADDRESS, 50_000_000_000); // 0.5% < 1%
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(1, max_sup, false, true),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_HYPERLIQUIDITY_MIN_1PCT
        ))
    );
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(1, max_sup, true, true),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_HYPERLIQUIDITY_NONZERO_WHEN_DISABLED
        ))
    );

    // Raise Hyperliquidity to exact 1% (100B wei) -> passes.
    ch.token_to_genesis
        .get_mut(&1)
        .unwrap()
        .user_balances
        .insert(alice, max_sup - 100_000_000_000);
    ch.token_to_genesis
        .get_mut(&1)
        .unwrap()
        .user_balances
        .insert(HYPERLIQUIDITY_ADDRESS, 100_000_000_000);
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(1, max_sup, false, true),
        Ok(())
    );
    // Supply mismatch rejected.
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(1, max_sup + 1, false, true),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_GENESIS_MAX_SUPPLY_INCORRECT
        ))
    );

    // HYPE exemption: 0 Hyperliquidity passes even when no_hyperliquidity=false & enforce=true!
    let hype_max = 100_000_000_000_000u64;
    let mut hype_genesis = TokenGenesis::default();
    hype_genesis.user_balances.insert(alice, hype_max);
    ch.token_to_genesis.insert(2, hype_genesis);
    assert_eq!(
        ch.validate_genesis_supply_and_hyperliquidity(2, hype_max, false, true),
        Ok(())
    );
}

#[test]
fn spot_clearinghouse_pro_rata_distribution_balance_and_fill_deltas_match_node115() {
    use clearinghouse::spot_clearinghouse::{
        reconcile_pro_rata_distribution, SpotBalance, SpotClearinghouse, SpotClearinghouseError,
        SpotFillDeltaAccumulator, SpotFillDeltaInput, SpotFillRecordFlags, SpotTokenSpec,
        TokenGenesis, DEFAULT_GENESIS_MAX_CLAWBACK_FRACTION,
        ERR_EXISTING_TOKEN_MISSING_MAX_SUPPLY,
    };

    // #66504 (0x3bfb650) + #66512 (0x3bfd3c0) + #69259 (0x3d5e540):
    // Dust filter (1e-6 * existing_max_supply), blacklist skip, shortfall top-up to largest holder.
    let mut ch = SpotClearinghouse::new();
    ch.tokens.push(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 8,
        wei_decimals: 8,
    });
    ch.tokens.push(SpotTokenSpec {
        name: "OLD".into(),
        sz_decimals: 0,
        wei_decimals: 6,
    });
    ch.tokens.push(SpotTokenSpec {
        name: "NEW".into(),
        sz_decimals: 0,
        wei_decimals: 6,
    });

    assert_eq!(
        ch.distribute_to_existing_token_holders(2, 1, 1000, 1),
        Err(SpotClearinghouseError::GenesisFailed(
            ERR_EXISTING_TOKEN_MISSING_MAX_SUPPLY
        ))
    );

    ch.token_to_max_supply.insert(1, 1_000_000_000); // dust threshold = 1_000 wei
    let u1 = [0x01; 20];
    let u2 = [0x02; 20];
    let u3 = [0x03; 20];
    let dust_user = [0x04; 20];
    let blacklisted = [0x05; 20];
    for (u, amt) in [
        (u1, 100_000u64),
        (u2, 100_000),
        (u3, 100_000),
        (dust_user, 999), // below 1e-6 * 1e9 = 1000 -> filtered out!
        (blacklisted, 500_000),
    ] {
        ch.user_states.entry(u).or_default().insert(
            1,
            SpotBalance {
                total: amt,
                hold: 0,
                entry_ntl: 0,
            },
        );
    }
    let mut new_gen = TokenGenesis::default();
    new_gen.blacklist_users.insert(blacklisted);
    ch.token_to_genesis.insert(2, new_gen);

    // Target 100 across 3 equal eligible holders: floor(33.33)=33 each = 99 -> deficit 1 goes to index 0!
    let dist = ch
        .distribute_to_existing_token_holders(2, 1, 100, 1)
        .unwrap();
    assert_eq!(dist.len(), 3);
    assert_eq!(dist.iter().map(|(_, w)| *w).sum::<u64>(), 100);
    assert_eq!(dist[0], (u1, 34));
    assert_eq!(dist[1], (u2, 33));
    assert_eq!(dist[2], (u3, 33));

    // Direct zero-balance rejection.
    assert!(reconcile_pro_rata_distribution(
        vec![(u1, 0)],
        100,
        1,
        DEFAULT_GENESIS_MAX_CLAWBACK_FRACTION
    )
    .is_err());

    // #66501 (0x3bfa910): SpotBalance credit/debit + proportional entry_ntl + hold clamp.
    let mut bal = SpotBalance {
        total: 1_000,
        hold: 200,
        entry_ntl: 5_000,
    };
    let debit_out = bal
        .apply_delta(1, true, 250, true, |w| Some(w * 5))
        .unwrap();
    assert!(debit_out.hold_underflow_clamped);
    assert_eq!(bal.total, 750);
    assert_eq!(bal.hold, 0);
    assert_eq!(bal.entry_ntl, 3_750); // 5000 * (750 / 1000)

    let credit_out = bal
        .apply_delta(1, false, 250, true, |w| Some(w * 6))
        .unwrap();
    assert!(!credit_out.total_overflow_saturated);
    assert_eq!(bal.total, 1_000);
    assert_eq!(bal.entry_ntl, 5_250); // 3750 + 250 * 6

    // Debit > total returns InsufficientBalance (types.rs:159:50 panic site).
    assert_eq!(
        bal.apply_delta(1, true, 1_001, true, |_| None),
        Err(SpotClearinghouseError::InsufficientBalance {
            total: 1_000,
            debit: 1_001,
        })
    );

    // #69050 (0x3d4e560): SpotFillDeltaAccumulator bid/ask scaling + fees.
    let mut acc = SpotFillDeltaAccumulator::default();
    let f_bid = acc
        .record_fill(&SpotFillDeltaInput {
            is_bid: true,
            credit_raw: 500,
            debit_raw: 2_000,
            mul_scale: 3,
            div_scale: 2, // 2000 * 3 / 2 = 3000 -> base_debit
            primary_fee: Some(10),
            secondary_fee: Some(5),
            builder_fee: 2, // fees -> quote_debit on bid
        })
        .unwrap();
    assert_eq!(
        f_bid,
        SpotFillRecordFlags {
            credited: true,
            debited: true
        }
    );
    assert_eq!(acc.quote_credit, 500);
    assert_eq!(acc.base_debit, 3_000);
    assert_eq!(acc.quote_debit, 17);

    let f_ask = acc
        .record_fill(&SpotFillDeltaInput {
            is_bid: false,
            credit_raw: 400,
            debit_raw: 1_000,
            mul_scale: 5,
            div_scale: 4, // 400 * 5 / 4 = 500 -> base_credit
            primary_fee: Some(7),
            secondary_fee: None,
            builder_fee: 3, // fees -> base_debit on ask
        })
        .unwrap();
    assert_eq!(
        f_ask,
        SpotFillRecordFlags {
            credited: true,
            debited: true
        }
    );
    assert_eq!(acc.base_credit, 500);
    assert_eq!(acc.quote_debit, 1_017);
    assert_eq!(acc.base_debit, 3_010);
}

// Regression test for the round-11 clamp-boundary fix in
// src/clearinghouse/src/liquidation.rs::finite_clamp_i64.
//
// RE-007: only values ABOVE 0x43dfffffffffffff (2^63 - 1024) saturate to
// i64::MAX; the boundary value itself truncates (cf. node115-assets
// scale_nonneg_i64_by_f64_clamped, which uses strict `>`, and
// node115-clearinghouse-ntl-ratio ratio_to_i64).
// Before the fix this test fails: allocated_margin is i64::MAX,
// liquidation_pnl is 9_223_372_036_853_775_807, remaining is 0.
// After the fix it passes: allocated_margin is 2^63 - 1024,
// liquidation_pnl is 2^63 - 1024 - 1_000_000, remaining is 1_023.
#[test]
fn liquidation_clamp_boundary_2_pow_63_minus_1024_truncates_not_saturates() {
    use clearinghouse::liquidation::backstop_liquidate_position_allocation;

    let oracles = [1_000_000i64];
    let mut remaining = i64::MAX;
    let a = backstop_liquidate_position_allocation(
        0,
        1,
        &oracles,
        1_000_000,
        9_223_372_036_854_774_784,
        &mut remaining,
    )
    .unwrap()
    .unwrap();
    assert_eq!(a.allocated_margin, 9_223_372_036_854_774_784);
    assert_eq!(a.liquidation_pnl, 9_223_372_036_853_774_784);
    assert_eq!(remaining, 1_023);
    assert!(!a.saturated);
}

#[test]
fn existing_holder_weight_uses_only_wei_above_dust() {
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse};

    let mut ch = SpotClearinghouse::new();
    let small = [1; 20];
    let large = [2; 20];
    for (user, total) in [(small, 1_001), (large, 1_003), ([3; 20], 999)] {
        ch.user_states.entry(user).or_default().insert(
            1,
            SpotBalance {
                total,
                ..Default::default()
            },
        );
    }

    // #115 0x38db1a0 subtracts floor(supply * 1e-6). Weights 3 and 1
    // yield 7.5 and 2.5 wei, then 0x3bfd848 gives the first row the spare wei.
    ch.token_to_max_supply.insert(1, 1_000_999_999);
    let distribute = |ch: &SpotClearinghouse| ch.distribute_to_existing_token_holders(2, 1, 10, 0);
    assert_eq!(distribute(&ch), Ok(vec![(large, 8), (small, 2)]));

    // One more supply wei raises the cutoff to 1,001. Equality skips the row.
    ch.token_to_max_supply.insert(1, 1_001_000_000);
    assert_eq!(distribute(&ch), Ok(vec![(large, 10)]));
}

#[test]
fn existing_holder_weight_skips_only_the_exact_system_address() {
    use clearinghouse::spot_clearinghouse::{
        SpotBalance, SpotClearinghouse, HYPERLIQUIDITY_ADDRESS,
    };

    let mut ch = SpotClearinghouse::new();
    ch.token_to_max_supply.insert(1, 100_000_000);
    let mut near = HYPERLIQUIDITY_ADDRESS;
    near[19] -= 1;
    for user in [HYPERLIQUIDITY_ADDRESS, near] {
        ch.user_states.entry(user).or_default().insert(
            1,
            SpotBalance {
                total: 101,
                ..Default::default()
            },
        );
    }
    assert_eq!(
        ch.distribute_to_existing_token_holders(2, 1, 10, 1),
        Ok(vec![(near, 10)])
    );
}

#[test]
fn reconciliation_credits_the_first_tied_holder_in_either_input_order() {
    use clearinghouse::spot_clearinghouse::reconcile_pro_rata_distribution;

    let low = [1; 20];
    let high = [2; 20];
    for (first, second) in [(high, low), (low, high)] {
        // Both allocations truncate to zero. With a zero minimum they survive,
        // and #115 0x3bfd848 credits only the first retained row.
        assert_eq!(
            reconcile_pro_rata_distribution(vec![(first, 1), (second, 1)], 1, 0, 0.01),
            Ok(vec![(first, 1), (second, 0)])
        );
    }
}

#[test]
fn reconciliation_inserts_past_smaller_weights_but_stops_at_a_tie() {
    use clearinghouse::spot_clearinghouse::reconcile_pro_rata_distribution;

    let first = [3; 20];
    let smaller = [2; 20];
    let last = [1; 20];
    // #115 0x4370e69 shifts the smaller middle row, leaving the first
    // weight-2 holder ahead of the other one. Floors 2, 2, 1 leave two wei.
    let holders = vec![(first, 2), (smaller, 1), (last, 2)];
    assert_eq!(
        reconcile_pro_rata_distribution(holders, 7, 1, 0.01),
        Ok(vec![(first, 4), (last, 2), (smaller, 1)])
    );
}

#[test]
fn existing_holder_weight_rounds_supply_and_ratio_in_binary64() {
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse};

    let mut ch = SpotClearinghouse::new();
    // #115 0x3bfba80 multiplies after conversion to f64. This supply
    // rounds up to 10^16 before scaling, so the dust is 10^10.
    ch.token_to_max_supply.insert(1, 9_999_999_999_999_999);
    let larger = [1; 20];
    let smaller = [2; 20];
    for (user, weight) in [(larger, 71), (smaller, 29)] {
        ch.user_states.entry(user).or_default().insert(
            1,
            SpotBalance {
                total: 10_000_000_000 + weight,
                ..Default::default()
            },
        );
    }
    // (29.0 / 100.0) * 100.0 is just under 29. The deficit goes to row 0.
    assert_eq!(
        ch.distribute_to_existing_token_holders(2, 1, 100, 0),
        Ok(vec![(larger, 72), (smaller, 28)])
    );
}

#[test]
fn reconciliation_keeps_equal_runs_across_the_sort_cutoff() {
    use clearinghouse::spot_clearinghouse::reconcile_pro_rata_distribution;

    for len in [20u8, 21] {
        // #115 0x3bfda1f selects a different sort at 21. Equal weights
        // form one unreversed run at 0x3e9ebe0..0x3e9ecb2.
        let holders: Vec<_> = (1..=len).rev().map(|key| ([key; 20], 1)).collect();
        let mut expected = holders.clone();
        expected[0].1 += 1;
        assert_eq!(
            reconcile_pro_rata_distribution(holders, u64::from(len) + 1, 1, 0.01),
            Ok(expected)
        );
    }
}

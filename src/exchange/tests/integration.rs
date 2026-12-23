use exchange::{
    action_dispatch::display_name_state::{set_name, Status as DisplayStatus},
    dex_registry::{registry::Pdi, schema::DexMetadata},
    orchestrator::{Exchange, PerpDexClearinghouse},
    spot_deploy::{
        ceil_div_100, evaluate_spot_deploy_charge, scale_deploy_rate, SpotDeployChargeOutcome,
        SpotDeployLedgerRow, ERR_TEXT_PERP_TO_SPOT, RATE_SCALER_PASSTHROUGH,
        SPOT_DEPLOY_COUNTER_LIMIT, TAG_REFUSAL_TEXT,
    },
    token_scaling::{
        scaled_mul_div, scaled_percent_div, signed_exponent_scale_u256, ScalingError,
        TokenDecimals, PERCENT_DIV_BOUND, SIGNED_SCALER_BOUND, U256,
    },
};

#[test]
fn token_decimal_scaling_matches_0x434f660_0x434f790_0x434f910() {
    let tokens = [
        TokenDecimals {
            sz_decimals: 2,
            wei_decimals: 8,
        },
        TokenDecimals {
            sz_decimals: 0,
            wei_decimals: 6,
        },
    ];

    // 0x434f660: token 0 skips lookup entirely (works even on empty slice!).
    assert_eq!(scaled_mul_div(123, 0, 456, &[]), Ok(Some(123 * 456)));
    // Token 1 divides by 10^6.
    assert_eq!(
        scaled_mul_div(5_000_000, 1, 3, &tokens),
        Ok(Some(15))
    );
    // Overflow fallback: (a / scale) * b when a * b overflows u64.
    let big = u64::MAX / 2;
    assert_eq!(
        scaled_mul_div(big, 1, 4, &tokens),
        Ok(Some((big / 1_000_000) * 4))
    );

    // 0x434f790: DOES bounds-check token 0, divides by scale * 100, optional round-up.
    assert_eq!(
        scaled_percent_div(100, 0, 1, false, &[]),
        Err(ScalingError::TokenIndexOutOfBounds { index: 0, len: 0 })
    );
    assert_eq!(
        scaled_percent_div(100_000_001, 1, 1, false, &tokens),
        Ok(Some(1))
    );
    assert_eq!(
        scaled_percent_div(100_000_001, 1, 1, true, &tokens),
        Ok(Some(2))
    );
    const { assert!(PERCENT_DIV_BOUND == u64::MAX / 100) };

    // 0x434f910 divides in place but multiplies a copy.
    let mut v = U256([5_000, 0, 0, 0]);
    assert_eq!(signed_exponent_scale_u256(2, &mut v), Some(50));
    assert_eq!(v.0[0], 50);

    let mut v2 = U256([50, 0, 0, 0]);
    assert_eq!(signed_exponent_scale_u256(-2, &mut v2), Some(5_000));
    assert_eq!(v2, U256([50, 0, 0, 0]));

    // Multiplication may succeed while the final bound rejects its result.
    for original in [
        U256([SIGNED_SCALER_BOUND, 0, 0, 0]),
        U256([9, 1, 2, 3]),
        U256([u64::MAX; 4]),
    ] {
        let mut value = original;
        assert_eq!(signed_exponent_scale_u256(-1, &mut value), None);
        assert_eq!(value, original);
    }

    // Bound refusal (>= 2^63 / 10) still updates in place on divide path.
    let mut huge = U256([SIGNED_SCALER_BOUND * 10 + 9, 0, 0, 0]);
    assert_eq!(signed_exponent_scale_u256(1, &mut huge), None);
    assert_eq!(huge, U256([SIGNED_SCALER_BOUND, 0, 0, 0]));
    assert_eq!(signed_exponent_scale_u256(0, &mut huge), None);
    assert_eq!(huge.0[0], SIGNED_SCALER_BOUND);

    // Exponent magnitude >= 20 refused.
    assert_eq!(signed_exponent_scale_u256(20, &mut huge), None);
    assert_eq!(signed_exponent_scale_u256(-128, &mut huge), None);
}

#[test]
fn spot_deploy_charge_and_rate_scaler_match_0x2c57090_and_0x44811d0() {
    assert_eq!(ceil_div_100(0), 0);
    assert_eq!(ceil_div_100(1), 1);
    assert_eq!(ceil_div_100(100), 1);
    assert_eq!(ceil_div_100(101), 2);

    // Passthrough above RATE_SCALER_PASSTHROUGH.
    assert_eq!(
        scale_deploy_rate(RATE_SCALER_PASSTHROUGH + 1, 0.5),
        Some(RATE_SCALER_PASSTHROUGH + 1)
    );
    // Verified against live #115 0x44811d0 emulation (RE-010-node115-exchange-behavior-emulation):
    // positive rate scales and clamps to [0, RATE_SCALER_CLAMP_MAX]; negative rate clamps to 0.
    assert_eq!(scale_deploy_rate(1_000, 0.25), Some(250));
    assert_eq!(scale_deploy_rate(1_000, -0.25), Some(0));

    // Counter above limit refuses with exact 35-byte text.
    let mut row = SpotDeployLedgerRow::default();
    assert_eq!(
        evaluate_spot_deploy_charge(SPOT_DEPLOY_COUNTER_LIMIT + 1, 500, &mut row),
        SpotDeployChargeOutcome::Refused {
            tag: TAG_REFUSAL_TEXT,
            message: ERR_TEXT_PERP_TO_SPOT,
        }
    );
    assert!(!row.marked);

    // Zero fee marks ledger and skips debits.
    assert_eq!(
        evaluate_spot_deploy_charge(SPOT_DEPLOY_COUNTER_LIMIT, 0, &mut row),
        SpotDeployChargeOutcome::ZeroChargeNoDebit
    );
    assert!(row.marked);
    assert_eq!(row.charge, 0);

    // Non-zero fee charges ceil(fee/100) and keeps previously marked row unchanged.
    assert_eq!(
        evaluate_spot_deploy_charge(10, 250, &mut row),
        SpotDeployChargeOutcome::Charged {
            charge: 3,
            event_amount_usd: -3.0 / 1_000_000.0,
        }
    );
    assert_eq!(row.charge, 0);
}

#[test]
fn exchange_orchestrator_runs_block_nonce_dispatch_and_funding_lifecycle() {
    let mut ex = Exchange::new();
    let main_meta = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    let mut ch = PerpDexClearinghouse::default();
    ch.funding_samples.insert(0, vec![0.0002, 0.0004]);
    let pdi = ex.dex_registry.register_main(main_meta, ch).unwrap();
    assert_eq!(pdi, Pdi::MAIN);

    let now_ms = 1_767_225_600_000u64;
    use exchange::begin_block::{Bucket, FundingRow};
    let mut bucket = Bucket {
        interval_ms: 1_000.try_into().unwrap(),
        last_bucket: 0,
    };
    let empty = Default::default();
    let row = FundingRow {
        group: exchange::assets::Pdi(0),
        item_count: 1,
        config: exchange::funding_rate::Config {
            baselines: &empty,
            correction_bounds: &empty,
            default_correction_bound: 0.0005,
            multipliers: &empty,
        },
        exclusions: &Default::default(),
    };
    ex.begin_block_with_funding(1, now_ms, &mut bucket, &[row], |pdi, ch, rates| {
        assert_eq!(pdi, Pdi::MAIN);
        assert_eq!(ch.funding_samples[&0].len(), 2);
        // 0x44d8590 adds the rounded correction back to the mean.
        assert_eq!(rates[&0].to_bits(), 0x3eea_36e2_eb1c_432c);
        Ok::<_, ()>(())
    })
    .unwrap();

    let trader = [0x42; 20];
    ex.admit_nonce(&trader, now_ms).unwrap();

    // Dispatch SetDisplayName (tag 0x99, index 19) through central 92-arm router.
    let (arm, status) = ex
        .dispatch_tag(0x99, |ex, _| {
            set_name(&mut ex.display_names, trader, "HyperTrader".to_string())
        })
        .unwrap();
    assert_eq!(arm.variant().wire_name, "setDisplayName");
    assert_eq!(status, DisplayStatus::Accepted);
    assert_eq!(
        ex.display_names.get(&trader).map(String::as_str),
        Some("HyperTrader")
    );

    // Samples from this block survive the end hook.
    let samples = &mut ex
        .dex_registry
        .get_mut(pdi)
        .unwrap()
        .clearinghouse
        .funding_samples;
    assert!(samples[&0].is_empty());
    samples.get_mut(&0).unwrap().push(0.002);
    let summary = ex.end_block();
    assert_eq!(summary.height, 1);
    assert_eq!(summary.updated_funding_rates, 1);
    let slot = ex.dex_registry.get(Pdi::MAIN).unwrap();
    assert_eq!(slot.clearinghouse.funding_samples[&0], [0.002]);
    assert!(slot.clearinghouse.last_funding_rates.contains_key(&0));
}

#[test]
fn stake_requirement_table_cooldown_and_gates_match_node115_0x2c59480() {
    use exchange::stake_requirement::{
        check_stake_requirement, compute_total_required_stake, stake_unit_amount, Chain,
        Hip3DexStakeEntry, Hip3StakeStateTag, SpotQuoteTokenStakeEntry, StakeCheckOutcome,
        StakeRequirement, UserStakeSnapshot, PRE_DEPLOY_ACCOUNT_CAP, STAKE_COOLDOWN_SECONDS,
        TAG_ACCOUNT_CAP_EXCEEDED, TAG_DISALLOWED_ACCOUNT, TAG_INSUFFICIENT_STAKE, TAG_OK,
    };

    // Exact Mainnet stake amounts from 0x602d1c -> 0x457d00 / 0x457b00 / 0x457f00.
    assert_eq!(
        stake_unit_amount(StakeRequirement::Hip3PerpDex, Chain::Mainnet),
        50_000_000_000_000
    );
    assert_eq!(
        stake_unit_amount(StakeRequirement::SpotQuoteToken, Chain::Mainnet),
        20_000_000_000_000
    );
    assert_eq!(
        stake_unit_amount(StakeRequirement::UserSetMembership, Chain::Mainnet),
        50_000_000_000_000
    );
    assert_eq!(
        stake_unit_amount(StakeRequirement::OutcomeDeployer, Chain::Mainnet),
        50_000_000_000_000
    );
    assert_eq!(STAKE_COOLDOWN_SECONDS, 183 * 86_400);

    let deployer = [0xaa; 20];
    let other = [0xbb; 20];
    let base_time = 1_700_000_000u64;

    let mut snap = UserStakeSnapshot {
        user: deployer,
        now_secs: base_time + STAKE_COOLDOWN_SECONDS,
        account_disallowed_for_deploy: false,
        account_and_sub_account_values: vec![1_000_000_000, 1_000_000_000],
        perp_dexs: vec![
            // Active HIP-3 DEX owned by deployer -> counts (1).
            Hip3DexStakeEntry {
                is_hip3: true,
                deployer,
                state_tag: Hip3StakeStateTag::Active0,
                disabled_at_secs: None,
            },
            // DisabledPendingCooldown right at exact boundary `now == disabled_at + 183d` -> still counts (1).
            Hip3DexStakeEntry {
                is_hip3: true,
                deployer,
                state_tag: Hip3StakeStateTag::DisabledPendingCooldown,
                disabled_at_secs: Some(base_time),
            },
            // Permanently Disabled -> skipped (0).
            Hip3DexStakeEntry {
                is_hip3: true,
                deployer,
                state_tag: Hip3StakeStateTag::Disabled,
                disabled_at_secs: None,
            },
            // Main DEX or other deployer -> skipped (0).
            Hip3DexStakeEntry {
                is_hip3: false,
                deployer,
                state_tag: Hip3StakeStateTag::Active0,
                disabled_at_secs: None,
            },
            Hip3DexStakeEntry {
                is_hip3: true,
                deployer: other,
                state_tag: Hip3StakeStateTag::Active0,
                disabled_at_secs: None,
            },
        ],
        spot_quote_tokens: vec![
            // Disabled past cooldown (`now > disabled_at + 183d`) -> skipped (0).
            SpotQuoteTokenStakeEntry {
                is_disabled: true,
                disabled_at_secs: Some(base_time - 1),
            },
            // Active quote token -> counts (1).
            SpotQuoteTokenStakeEntry {
                is_disabled: false,
                disabled_at_secs: None,
            },
        ],
        in_special_user_set: true,
        is_active_outcome_deployer: true,
        active_stake: Some(220_000_000_000_000),
    };

    // Required = 2 * 500k + 1 * 200k + 1 * 500k + 1 * 500k = 2_200_000 HYPE = 220_000_000_000_000 wei.
    assert_eq!(
        compute_total_required_stake(Chain::Mainnet, &snap, None, false),
        Ok(220_000_000_000_000)
    );
    // With `is_override = true` (unstake check 0x2bebe20), DisabledPendingCooldown drops out -> 1_700_000 HYPE.
    assert_eq!(
        compute_total_required_stake(Chain::Mainnet, &snap, None, true),
        Ok(170_000_000_000_000)
    );

    // Exact match passes with tag 0x1a2.
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &snap, None),
        StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required: 220_000_000_000_000,
        }
    );

    // Adding one more SpotQuoteToken (+200k HYPE) fails with 0x11a (InsufficientStake).
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &snap, Some(StakeRequirement::SpotQuoteToken)),
        StakeCheckOutcome::Rejected {
            tag: TAG_INSUFFICIENT_STAKE,
            total_required: Some(240_000_000_000_000),
        }
    );

    // Account cap exceeded (> 0x77359400 = 2_000_000_000) fails with 0x119 when additional is Some.
    snap.account_and_sub_account_values = vec![PRE_DEPLOY_ACCOUNT_CAP, 1];
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &snap, Some(StakeRequirement::Hip3PerpDex)),
        StakeCheckOutcome::Rejected {
            tag: TAG_ACCOUNT_CAP_EXCEEDED,
            total_required: None,
        }
    );

    // Disallowed account flag fails first with 0x118.
    snap.account_disallowed_for_deploy = true;
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &snap, Some(StakeRequirement::Hip3PerpDex)),
        StakeCheckOutcome::Rejected {
            tag: TAG_DISALLOWED_ACCOUNT,
            total_required: None,
        }
    );
}

#[test]
fn bole_liquidation_0x2c80670_and_begin_block_7_phase_schedule_match_node115() {
    use exchange::bole_liquidation::{
        build_bole_liquidation_spot_order, compute_bole_liquidation_limit_px, BeginBlockPhase,
        SpotPairMeta, BOLE_LIQUIDATOR_ADDRESS,
    };

    // Selected begin_block guards and diagnostic constants from 0x2bdf8f0.
    let names: Vec<&str> = BeginBlockPhase::SCHEDULE_ORDER
        .iter()
        .map(|p| p.name())
        .collect();
    assert_eq!(
        names,
        vec![
            "distribute_funding",
            "update_funding_rates",
            "cancel_aggressive_orders_at_oi_cap",
            "prune_book_empty_user_states",
            "refresh_main_perp_dex_stale_oracle",
            "refresh_hip3_stale_mark_pxs",
            "apply_bole_liquidations",
        ]
    );
    assert_eq!(BeginBlockPhase::DistributeFunding.bucket_guard(), (0.35, 0.05));
    assert_eq!(BeginBlockPhase::PruneBookEmptyUserStates.bucket_guard(), (0.05, 0.05));
    assert_eq!(BeginBlockPhase::ApplyBoleLiquidations.bucket_guard(), (0.01, 0.05));
    assert_eq!(BOLE_LIQUIDATOR_ADDRESS, [0xbb; 20]);

    let spots = [
        SpotPairMeta {
            spot_id: 7,
            base_token: 3,
            quote_token: 1, // non-USDC quote skipped
        },
        SpotPairMeta {
            spot_id: 12,
            base_token: 3,
            quote_token: 0, // USDC quote selected
        },
    ];
    let user = [0x44; 20];
    let mut next_oid = 500u64;

    // Token 0 (USDC) rejected.
    assert_eq!(
        build_bole_liquidation_spot_order(0, 100, 0.95, user, &spots, Some(10_000), &mut next_oid),
        None
    );
    assert_eq!(next_oid, 500);

    // Token 3 picks spot_id 12 (quote=0), rounds limit_px, increments oid, uses 0xbb*20 liquidator & IOC tif=1.
    let order = build_bole_liquidation_spot_order(
        3,
        250,
        0.95,
        user,
        &spots,
        Some(1_001),
        &mut next_oid,
    )
    .unwrap();
    assert_eq!(order.oid, 500);
    assert_eq!(next_oid, 501);
    assert_eq!(order.spot_id, 12);
    assert_eq!(order.liquidator, BOLE_LIQUIDATOR_ADDRESS);
    assert_eq!(order.liquidated_user, user);
    assert_eq!(order.limit_px, 951); // round(1001 * 0.95) = round(950.95) = 951
    assert_eq!(order.tif, 1);

    // Zero or negative rounded price floors to 1 (`cmpq $1, %r8; adcq $0, %r8`).
    assert_eq!(compute_bole_liquidation_limit_px(10, 0.0), 1);
    assert_eq!(compute_bole_liquidation_limit_px(10, -0.5), 1);
}

#[test]
fn bole_reserve_utilization_curve_interest_accrual_and_limits_match_node115() {
    use exchange::bole_reserve::{
        check_user_leg_min_wei, shares_to_wei_ceil, shares_to_wei_floor, BoleMathError,
        BoleReserve, YearlyRateCurve, BOLE_MIN_LEG_NTL, BOLE_SCALE, BOLE_YEAR_MS,
    };

    assert_eq!(BOLE_SCALE, 100_000_000_000_000);
    assert_eq!(BOLE_YEAR_MS, 31_557_600_000);
    assert_eq!(BOLE_MIN_LEG_NTL, 100_000_000);

    // Borrow rounds UP, supply rounds DOWN on fractional index conversion.
    assert_eq!(shares_to_wei_ceil(1, BOLE_SCALE + 1), Ok(2));
    assert_eq!(shares_to_wei_floor(1, BOLE_SCALE + 1), Ok(1));

    // Kinked yearly rate curve: 2% base -> 10% at 80% kink -> 90% at 100% util.
    let curve = YearlyRateCurve {
        base_rate: 2_000_000_000_000,            // 2%
        max_rate: 90_000_000_000_000,            // 90%
        kink_rate: 10_000_000_000_000,           // 10%
        optimal_utilization: 80_000_000_000_000, // 80%
    };
    assert_eq!(curve.evaluate_scaled(0), 2_000_000_000_000);
    assert_eq!(curve.evaluate_scaled(40_000_000_000_000), 6_000_000_000_000); // 6%
    assert_eq!(curve.evaluate_scaled(80_000_000_000_000), 10_000_000_000_000); // 10%
    assert_eq!(curve.evaluate_scaled(90_000_000_000_000), 50_000_000_000_000); // 50%
    assert_eq!(curve.evaluate_scaled(BOLE_SCALE), 90_000_000_000_000); // 90%

    let mut reserve = BoleReserve {
        oracle_px: 1_000_000,
        pool_cash_wei: 500_000,
        realized_protocol_fee_wei: 1_000,
        pending_protocol_fee_wei: 0,
        total_borrow_shares: 500_000,
        borrow_index: BOLE_SCALE,
        total_supply_shares: 1_000_000,
        supply_index: BOLE_SCALE,
        rate_curve: curve,
        last_accrual_ms: 1_700_000_000_000,
    };

    // 50% utilization across all three views (0x369ff10 / 0x36a08b0 / 0x36a09f0).
    assert_eq!(reserve.utilization_scaled(), Ok(50_000_000_000_000));
    assert_eq!(reserve.utilization_bps(), Ok(5_000));
    assert!((reserve.utilization_f64().unwrap() - 0.5).abs() < 1e-12);
    // At 50% util, rate = 2% + (50/80)*8% = 7% = 700 bps (0x36a0b30 / 0x36a0d80).
    assert_eq!(reserve.yearly_borrow_rate_bps(), 700);
    assert!((reserve.yearly_borrow_rate_f64() - 0.07).abs() < 1e-12);

    // Solvency check passes with 1_000 total equity (0x36a0040).
    assert_eq!(reserve.protocol_equity_and_solvency_check(), Ok(1_000));

    // Max borrowable to reach 80% util = 300_000; max withdrawable at 80% util = 375_000 (0x36a0fe0).
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(true, 80_000_000_000_000),
        Ok(300_000)
    );
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(false, 80_000_000_000_000),
        Ok(375_000)
    );
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(false, 0),
        Err(BoleMathError::DivisionByZero)
    );

    // Accrue 1 full Julian year (31_557_600_000 ms) with 10% protocol fee (0x36a0200).
    let protocol_fee_rate = 10_000_000_000_000; // 10%
    assert!(reserve.accrue_interest(reserve.last_accrual_ms + BOLE_YEAR_MS, protocol_fee_rate));
    // Borrow index increases by +7% -> 1.07 * 1e14.
    assert_eq!(reserve.borrow_index, 107_000_000_000_000);
    // Gross supply index delta = 7% * 0.5 = 3.5%, 10% protocol fee = 0.35%, net supply delta = 3.15%.
    assert_eq!(reserve.supply_index, 103_150_000_000_000);
    // Protocol fee wei = 0.35% * 1_000_000 = 3_500, swept immediately from pool_cash into realized_protocol_fee_wei.
    assert_eq!(reserve.pending_protocol_fee_wei, 0);
    assert_eq!(reserve.pool_cash_wei, 500_000 - 3_500);
    assert_eq!(reserve.realized_protocol_fee_wei, 1_000 + 3_500);
    // Assets (496_500 + 535_000 = 1_031_500) == Liabilities (1_031_500), equity = 4_500.
    assert_eq!(reserve.protocol_equity_and_solvency_check(), Ok(4_500));

    // Rejects elapsed time > 1 Julian year and detects insolvency (tag 0x10).
    assert!(!reserve.accrue_interest(reserve.last_accrual_ms + BOLE_YEAR_MS + 1, protocol_fee_rate));
    reserve.pool_cash_wei = 0;
    assert_eq!(
        reserve.protocol_equity_and_solvency_check(),
        Err(BoleMathError::Insolvency)
    );

    // User leg minimum-notional dust check (0x36939f0): 0 allowed, non-zero < min rejected (0x07).
    assert_eq!(check_user_leg_min_wei(0, BOLE_SCALE, true, 100), Ok(()));
    assert_eq!(
        check_user_leg_min_wei(99, BOLE_SCALE, false, 100),
        Err(BoleMathError::BelowMinNotional)
    );
    assert_eq!(check_user_leg_min_wei(100, BOLE_SCALE, true, 100), Ok(()));
}

#[test]
fn stake_requirement_zero_required_passes_without_staking_record() {
    use exchange::stake_requirement::{
        check_stake_requirement, Chain, StakeCheckOutcome, StakeRequirement, UserStakeSnapshot,
        TAG_INSUFFICIENT_STAKE, TAG_OK,
    };

    // Default snapshot: no deployments/memberships and no staking record,
    // so total_required is 0 and there is nothing to be insufficient for.
    let snap = UserStakeSnapshot::default();
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &snap, None),
        StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required: 0,
        }
    );

    // A real additional requirement still rejects a missing staking record.
    assert!(matches!(
        check_stake_requirement(
            Chain::Mainnet,
            &snap,
            Some(StakeRequirement::Hip3PerpDex)
        ),
        StakeCheckOutcome::Rejected {
            tag: TAG_INSUFFICIENT_STAKE,
            total_required: Some(50_000_000_000_000),
        }
    ));
}

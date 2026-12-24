//! Integration tests verifying all 32 extended `InfoRequestKind` ABCI state reads
//! and `#115` `0x2f00c30` JSON serializers, zero placeholder arms across all 55 variants,
//! `user_ip` header extraction, `handle_request_rate_limiter` weighted per-IP limiting,
//! and `InfoHttpRouter` HTTP routing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoHttpResponse, InfoStateSnapshot, PerpMetaEntry};
use info_api::request::{InfoRequestKind, ALL_INFO_REQUEST_KINDS};
use info_api::response::spot::{BalanceReply, SpotStateReply};
use info_api::response::extended::{
    aqav2_interest_rows, ActiveAssetDataSnapshot, ActiveLeverage, Aqav2InterestDay, AssetAnnotationSnapshot,
    BorrowLendAmount, BorrowLendHealth, BorrowLendReserveStateSnapshot, BorrowLendTokenState,
    BorrowLendUserStateSnapshot, ClearinghouseStateReply, DailyUserVlmEntry, DelegationEntry, DeployAuctionStatusSnapshot,
    FeeScheduleSnapshot, FeeTrialSnapshot, GossipPriorityAuctionStatusSnapshot, GovernanceVoteEntry,
    MarginSummaryReply, MarginTableSnapshot, MarginTierEntry, MultiSigSignersSnapshot,
    OutcomeDeployerEntry, OutcomeDeployerLimitsSnapshot, OutcomeMetaSnapshot,
    OutcomeQuestionEntry, OutcomeSideSpec, OutcomeSpecEntry, OutcomeSubDeployerVariant,
    OutcomeTemplateEntry, OutcomeTemplateHint, OutcomeTemplateRole,
    PerpDexLimitsSnapshot, PerpDexStatusSnapshot, SettledOutcomeQuestionId,
    SettledOutcomeQuestionRef, SettledOutcomeSnapshot, SettledOutcomeSpec, SettledQuestionSnapshot,
    SpotDeployStateSnapshot, SpotDeployTokenState,
    StakingDiscountTier, StakingLinkStatus, SubAccount2Entry, SubAccountAbstraction, SubAccountEntry, UserFeesSnapshot, UserRateLimitSnapshot,
    UserStarDexState, UserStarStateSnapshot, UserVaultEquityEntry, ValidatorL1VoteAction,
    ValidatorL1VoteEntry, VoteChoice,
};
use info_api::router::{
    request_weight, InfoHttpRouter, InfoRequestRateLimiter, UserIp, HANDLE_REQUEST_RATE_LIMITER,
    HTTP_STATUS_METHOD_NOT_ALLOWED, HTTP_STATUS_NOT_FOUND, HTTP_STATUS_OK,
    HTTP_STATUS_TOO_MANY_REQUESTS, INFO_HTTP_PATH, INFO_REQUEST_WEIGHTS,
};

fn user_addr(byte: u8) -> [u8; 20] {
    [byte; 20]
}

fn hex_addr(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(20))
}

fn populated_extended_server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 900_000, 1_710_000_000_000);
    let u = user_addr(0x11);
    let sub = user_addr(0x22);
    let val = user_addr(0x33);
    let vault = user_addr(0x44);
    let signer = user_addr(0x55);

    snap.outcome_meta = OutcomeMetaSnapshot {
        outcomes: vec![OutcomeSpecEntry {
            outcome: 10,
            name: "ETH>5k".into(),
            description: "ETH above 5000".into(),
            side_specs: [
                OutcomeSideSpec { name: "YES".into() },
                OutcomeSideSpec { name: "NO".into() },
            ],
            quote_token: "USDC".into(),
            venue: Some("hl".into()),
            deployer_fee_scale: 0.5,
        }],
        questions: vec![OutcomeQuestionEntry {
            question: 7,
            name: "Q7".into(),
            description: "Q7 desc".into(),
            fallback_outcome: 10,
            named_outcomes: [10].into_iter().collect(),
            settled_named_outcomes: [10].into_iter().collect(),
        }],
        deployers: vec![OutcomeDeployerEntry {
            deployer: signer,
            venue: "hl".into(),
            deactivated: false,
            sub_deployers: vec![(
                OutcomeSubDeployerVariant::SettleOutcome,
                [sub].into_iter().collect(),
            )],
        }],
        fee_scale: 1.0,
    };

    snap.outcome_deployer_limits.insert(
        "hl".into(),
        OutcomeDeployerLimitsSnapshot {
            n_daily_outcomes_remaining: 4,
            n_active_outcomes_remaining: 12,
        },
    );

    snap.active_asset_data.insert(
        (u, "BTC".into()),
        ActiveAssetDataSnapshot {
            leverage: ActiveLeverage::Isolated {
                value: 20,
                raw_usd: "500.0".into(),
            },
            max_trade_szs: ["1.5".into(), "1.2".into()],
            available_to_trade: ["2500.0".into(), "2400.0".into()],
            mark_px: "95000.0".into(),
        },
    );

    snap.user_vault_equities.insert(
        u,
        vec![UserVaultEquityEntry {
            vault_address: vault,
            equity: "4200.5".into(),
            locked_until_timestamp: 1_710_086_400_000,
        }],
    );

    let margin = MarginSummaryReply {
        account_value: "1000.0".into(),
        total_ntl_pos: "200.0".into(),
        total_raw_usd: "1000.0".into(),
        total_margin_used: "20.0".into(),
    };
    let ch = ClearinghouseStateReply {
        margin_summary: margin.clone(),
        cross_margin_summary: margin,
        cross_maintenance_margin_used: "5.0".into(),
        withdrawable: "800.0".into(),
        asset_positions: Vec::new(),
        time: 1_710_000_000_000,
    };
    let spot = SpotStateReply {
        balances: vec![BalanceReply {
            coin: "USDC".into(),
            token: Some(0),
            total: "250.0".into(),
            hold: "0.0".into(),
            entry_ntl: "0.0".into(),
            ..Default::default()
        }],
        ..Default::default()
    };

    snap.sub_accounts.insert(
        u,
        vec![SubAccountEntry {
            name: "mm-1".into(),
            sub_account_user: sub,
            master: u,
            clearinghouse_state: ch.clone(),
            spot_state: spot.clone(),
        }],
    );

    snap.sub_accounts_2.insert(
        u,
        vec![SubAccount2Entry {
            name: "mm-2".into(),
            sub_account_user: sub,
            master: u,
            dex_to_clearinghouse_state: vec![("".into(), ch)],
            spot_state: spot,
            abstraction: SubAccountAbstraction::UnifiedAccount,
        }],
    );

    snap.user_fees.insert(
        u,
        UserFeesSnapshot {
            daily_user_vlm: vec![DailyUserVlmEntry {
                date: "2026-12-17".into(),
                user_cross: "10000.0".into(),
                user_add: "5000.0".into(),
                exchange: "999999.0".into(),
            }],
            fee_schedule: FeeScheduleSnapshot::default(),
            user_cross_rate: "0.00035".into(),
            user_add_rate: "0.0001".into(),
            user_spot_cross_rate: "0.0006".into(),
            user_spot_add_rate: "0.0003".into(),
            active_referral_discount: "0.04".into(),
            trial: Some(FeeTrialSnapshot {
                perp_cross_base_rate: "0.0003".into(),
                perp_add_base_rate: "0.0001".into(),
                spot_cross_base_rate: "0.0005".into(),
                spot_add_base_rate: "0.0002".into(),
                end_timestamp: 1_716_000_000_000,
            }),
            fee_trial_escrow: "100.0".into(),
            next_trial_available_timestamp: Some(1_715_000_000_000),
            staking_link: Some(StakingLinkStatus::TradingUser { staking_user: val }),
            active_staking_discount: StakingDiscountTier {
                bps_of_max_supply: "0.5".into(),
                discount: "0.1".into(),
            },
        },
    );

    snap.user_rate_limits.insert(
        u,
        UserRateLimitSnapshot {
            cum_vlm: "250000.5".into(),
            n_requests_used: 42,
            n_requests_cap: 260_000,
            n_requests_surplus: 100,
        },
    );

    let auction = DeployAuctionStatusSnapshot {
        start_time_seconds: 1_710_000_000,
        duration_seconds: 111_600,
        start_gas: "500.0".into(),
        current_gas: Some("250.0".into()),
        end_gas: None,
    };

    snap.spot_deploy_states.insert(
        u,
        SpotDeployStateSnapshot {
            states: vec![SpotDeployTokenState {
                token: 42,
                spec_name: "TEST".into(),
                sz_decimals: 2,
                wei_decimals: 8,
                full_name: Some("Test Token".into()),
                deployer_trading_fee_share: "0.5".into(),
                spots: vec![],
                max_supply: Some("1000000.0".into()),
                hyperliquidity_genesis_balance: "10000.0".into(),
                total_genesis_balance_wei: "100000000000000".into(),
                user_genesis_balances: vec![],
                existing_token_genesis_balances: vec![],
                blacklist_users: vec![],
            }],
            gas_auction: Some(auction.clone()),
        },
    );
    snap.spot_pair_deploy_auction_status = Some(auction.clone());
    snap.perp_deploy_auction_status = Some(auction.clone());

    snap.user_votes.insert(
        u,
        vec![GovernanceVoteEntry {
            id: [0x11; 32],
            choice: VoteChoice::Yes,
            amount: 500,
        }],
    );

    snap.user_delegations.insert(
        u,
        vec![DelegationEntry {
            validator: val,
            amount: "1250.0".into(),
            locked_until_timestamp: 1_710_086_400_000,
        }],
    );

    snap.user_to_multisig_signers.insert(
        u,
        MultiSigSignersSnapshot {
            authorized_users: [signer, sub].into(),
            threshold: 2,
        },
    );

    snap.perp_dexs = vec![String::new(), "hip3".into()];
    snap.perp_dex_limits.insert(
        "hip3".into(),
        PerpDexLimitsSnapshot {
            total_oi_cap: "50000000.0".into(),
            oi_sz_cap_per_perp: "10000000.0".into(),
            max_transfer_ntl: "5000000.0".into(),
            coin_to_oi_cap: vec![("hip3:ABC".into(), "2000000.0".into())],
        },
    );

    snap.validator_l1_votes.push(ValidatorL1VoteEntry {
        expire_time: 1_710_500_000_000,
        // #115 writes the action as its tagged enum and the voters as an
        // address set (RE-015-i3921-info-reply-bytes-115).
        action: ValidatorL1VoteAction::DisablePerpDex("hip3".into(), true),
        votes: Some([val].into_iter().collect()),
        quorum_reached: true,
    });

    snap.margin_tables.insert(
        ("".into(), 57),
        MarginTableSnapshot {
            description: "tier-50x".into(),
            margin_tiers: vec![
                MarginTierEntry {
                    lower_bound: "0.0".into(),
                    max_leverage: 50,
                },
                MarginTierEntry {
                    lower_bound: "10000000.0".into(),
                    max_leverage: 25,
                },
            ],
        },
    );

    snap.perp_dex_statuses.insert(
        "hip3".into(),
        PerpDexStatusSnapshot {
            total_net_deposit: "123456.78".into(),
        },
    );

    snap.borrow_lend_user_states.insert(
        u,
        BorrowLendUserStateSnapshot {
            token_to_state: vec![(
                0,
                BorrowLendTokenState {
                    borrow: Some(BorrowLendAmount {
                        basis: 100.0,
                        value: 101.2,
                    }),
                    supply: Some(BorrowLendAmount {
                        basis: 500.0,
                        value: 505.5,
                    }),
                },
            )],
            health: Some(BorrowLendHealth::Healthy),
            health_factor: Some(4.99),
        },
    );

    snap.borrow_lend_reserve_states.insert(
        0,
        Some(BorrowLendReserveStateSnapshot {
            borrow_yearly_rate: "0.08".into(),
            supply_yearly_rate: "0.05".into(),
            balance: "1000000.0".into(),
            utilization: Some("0.65".into()),
            oracle_px: Some("1.0".into()),
            ltv: "0.8".into(),
            total_supplied: Some("2000000.0".into()),
            total_borrowed: Some("1300000.0".into()),
        }),
    );

    // #115 answers perpAnnotation only for a registered coin (RE-015-i3921-perp-annotation-115).
    for name in ["BTC", "ETH"] {
        snap.perp_universe.push(PerpMetaEntry {
            name: name.into(),
            sz_decimals: 5,
            max_leverage: 40,
            margin_table_id: 40,
            only_isolated: false,
            is_delisted: false,
            ..PerpMetaEntry::default()
        });
    }
    snap.perp_annotations.insert(
        "BTC".into(),
        AssetAnnotationSnapshot {
            category: "crypto".into(),
            description: "Bitcoin perpetual".into(),
            display_name: Some("Bitcoin".into()),
            keywords: vec!["btc".into(), "l1".into()],
        },
    );

    snap.token_annotations.insert(
        0,
        AssetAnnotationSnapshot {
            category: "stablecoin".into(),
            description: "USD Coin".into(),
            display_name: None,
            keywords: Vec::new(),
        },
    );

    snap.settled_outcomes.insert(
        10,
        SettledOutcomeSnapshot {
            spec: SettledOutcomeSpec {
                outcome: 10,
                name: "ETH>5k".into(),
                description: "ETH above 5000".into(),
                side_specs: [
                    OutcomeSideSpec { name: "YES".into() },
                    OutcomeSideSpec { name: "NO".into() },
                ],
                quote_token: "USDC".into(),
                venue: Some("hl".into()),
                deployer_fee_scale: 0.5,
            },
            settle_fraction: 1.0,
            details: "settled yes".into(),
            question: Some(SettledOutcomeQuestionRef {
                question: SettledOutcomeQuestionId::Active(7),
                name: "Q7".into(),
                description: "Q7 desc".into(),
            }),
        },
    );
    snap.settled_outcomes.insert(
        11,
        SettledOutcomeSnapshot {
            spec: SettledOutcomeSpec {
                outcome: 11,
                name: "Standalone".into(),
                description: "No question".into(),
                side_specs: [
                    OutcomeSideSpec { name: "Up".into() },
                    OutcomeSideSpec { name: "Down".into() },
                ],
                quote_token: "USDC".into(),
                venue: None,
                deployer_fee_scale: 0.0,
            },
            settle_fraction: -0.0,
            details: "standalone".into(),
            question: None,
        },
    );
    snap.settled_outcomes.insert(
        (1u64 << 32) + 9,
        SettledOutcomeSnapshot {
            spec: SettledOutcomeSpec {
                outcome: (1u64 << 32) + 9,
                name: "Wide".into(),
                description: "Wide id".into(),
                side_specs: [
                    OutcomeSideSpec { name: "A".into() },
                    OutcomeSideSpec { name: "B".into() },
                ],
                quote_token: "USDC".into(),
                venue: Some(String::new()),
                deployer_fee_scale: -0.0,
            },
            settle_fraction: 0.5,
            details: "settled q".into(),
            question: Some(SettledOutcomeQuestionRef {
                question: SettledOutcomeQuestionId::Settled(u64::MAX),
                name: "Qmax".into(),
                description: "max id".into(),
            }),
        },
    );

    snap.settled_questions.insert(
        7,
        SettledQuestionSnapshot {
            question: Some(7),
            name: "Q7".into(),
            description: "Q7 desc".into(),
            fallback_outcome: 10,
            named_outcomes: [10].into_iter().collect(),
        },
    );
    // Node #115 `0x29738e0` rule: a record with `question: None` reports `null`.
    snap.settled_questions.insert(
        8,
        SettledQuestionSnapshot {
            question: None,
            name: "empty".into(),
            description: "empty".into(),
            fallback_outcome: 0,
            named_outcomes: std::collections::BTreeSet::new(),
        },
    );
    snap.settled_questions.insert(
        u64::MAX,
        SettledQuestionSnapshot {
            question: Some(u64::MAX),
            name: "Qmax".into(),
            description: "wide".into(),
            fallback_outcome: (1u64 << 32) + 5,
            named_outcomes: [u64::MAX, 2, (1u64 << 32) + 5, 2].into_iter().collect(),
        },
    );

    snap.gossip_priority_auction_status = Some(GossipPriorityAuctionStatusSnapshot {
        priority_slots: vec![Some(Ipv4Addr::new(10, 20, 30, 40)), None],
        auctions: vec![auction],
    });

    snap.outcome_templates.push(OutcomeTemplateEntry {
        id: "price".into(),
        role: OutcomeTemplateRole::StandaloneOutcome {
            side_names: ["Yes".into(), "No".into()],
        },
        name: "Price Above".into(),
        description: "Binary price threshold".into(),
        keywords: vec![("price".into(), OutcomeTemplateHint::UDecimal)],
    });

    snap.aqav2_interest_history.insert(
        0,
        aqav2_interest_rows(
            6,
            &[Aqav2InterestDay {
                date: node115_date_time_display::Date::new(2024, 69).unwrap(),
                usdc_supply_wei: 5_000_000_000_000,
                effective_rate: 0.045,
                interest_wei: 616_430_000,
                active: true,
            }],
        ),
    );

    snap.user_star_states.insert(
        u,
        UserStarStateSnapshot {
            dex_to_state: vec![
                (
                    "".into(),
                    Some(UserStarDexState {
                        is_reduce_only: true,
                        is_backstop_liquidator_deposit_allowed: false,
                    }),
                ),
                ("xyz".into(), None),
            ],
        },
    );

    InfoApiServer::new(snap)
}

#[test]
fn zero_placeholder_type_chain_height_responses_across_all_55_variants() {
    let mut srv = InfoApiServer::new(InfoStateSnapshot::new(
        ChainName::Mainnet,
        777_777,
        1_700_000_000_000,
    ));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let u = hex_addr(0x11);
    let b = hex_addr(0x22);
    // Carry every variant's required fields: the pre-handler deserialize
    // checks (eb7ff263b0, f147a3ea15) answer 422 without venue, coin,
    // request, dex or outPath.
    for &kind in &ALL_INFO_REQUEST_KINDS {
        let req = format!(
            r#"{{"type":"{}","user":"{}","builder":"{}","id":0,"token":0,"outcome":0,"question":0,"dex":"","venue":"x","coin":"BTC","request":{{"type":"referrerStates"}},"includeHeightInOutput":false,"outPath":"x"}}"#,
            kind.as_wire_name(),
            u,
            b
        );
        let resp = srv.handle_post(loopback, req.as_bytes(), 0.001);
        use info_api::request::InfoRequestKind::{
            ActiveAssetData, BorrowLendReserveState, FileSnapshot, PerpAnnotation, WebData2, WebData3,
        };
        // An empty state registers no coin and no reserve: #115 refuses
        // perpAnnotation and activeAssetData for "BTC" (0x68) and
        // borrowLendReserveState for token 0 (0xf1/0xfa,
        // RE-012-i11361-empty-reserve-replies).
        let status = if matches!(
            kind,
            FileSnapshot
                | WebData2
                | WebData3
                | PerpAnnotation
                | ActiveAssetData
                | BorrowLendReserveState
        ) {
            500
        } else {
            200
        };
        assert_eq!(resp.status, status, "variant {:?}", kind);
        assert!(
            !resp.body.contains(r#""chain":"Mainnet","height":777777"#),
            "placeholder response detected for {:?}: {}",
            kind,
            resp.body
        );
    }
}

#[test]
fn all_32_extended_variants_emit_node115_wire_schemas() {
    let mut srv = populated_extended_server();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let u = hex_addr(0x11);
    let sub = hex_addr(0x22);
    let val = hex_addr(0x33);
    let vault = hex_addr(0x44);
    let signer = hex_addr(0x55);

    let mut post = |body: &str| {
        let r = srv.handle_post(peer, body.as_bytes(), 0.002);
        assert_eq!(r.status, 200, "req={body} body={}", r.body);
        r.body
    };

    // 1. outcomeMeta
    let om = post(r#"{"type":"outcomeMeta"}"#);
    assert_eq!(
        om,
        format!(
            r#"{{"outcomes":[{{"outcome":10,"name":"ETH>5k","description":"ETH above 5000","sideSpecs":[{{"name":"YES"}},{{"name":"NO"}}],"quoteToken":"USDC","venue":"hl","deployerFeeScale":"0.5"}}],"questions":[{{"question":7,"name":"Q7","description":"Q7 desc","fallbackOutcome":10,"namedOutcomes":[10],"settledNamedOutcomes":[10]}}],"deployers":[{{"deployer":"{signer}","venue":"hl","subDeployers":[["settleOutcome",["{sub}"]]]}}],"feeScale":"1.0"}}"#
        )
    );

    // 2. outcomeDeployerLimits
    assert_eq!(
        post(r#"{"type":"outcomeDeployerLimits","venue":"hl"}"#),
        r#"{"nDailyOutcomesRemaining":4,"nActiveOutcomesRemaining":12}"#
    );

    // 3. activeAssetData
    assert_eq!(
        post(&format!(
            r#"{{"type":"activeAssetData","user":"{u}","coin":"BTC"}}"#
        )),
        format!(
            r#"{{"user":"{u}","coin":"BTC","leverage":{{"type":"isolated","value":20,"rawUsd":"500.0"}},"maxTradeSzs":["1.5","1.2"],"availableToTrade":["2500.0","2400.0"],"markPx":"95000.0"}}"#
        )
    );

    // 4. userVaultEquities
    assert_eq!(
        post(&format!(r#"{{"type":"userVaultEquities","user":"{u}"}}"#)),
        format!(r#"[{{"vaultAddress":"{vault}","equity":"4200.5","lockedUntilTimestamp":1710086400000}}]"#)
    );

    // 5. subAccounts (populated + null when absent)
    let sa = post(&format!(r#"{{"type":"subAccounts","user":"{u}"}}"#));
    assert!(sa.contains(r#""name":"mm-1""#));
    assert!(sa.contains(&format!(r#""subAccountUser":"{sub}","master":"{u}""#)));
    assert!(sa.contains(r#""clearinghouseState":{"#));
    assert!(sa.contains(r#""spotState":{"balances":["#));
    assert_eq!(
        post(&format!(
            r#"{{"type":"subAccounts","user":"{}"}}"#,
            hex_addr(0x99)
        )),
        "null"
    );

    // 6. subAccounts2
    let sa2 = post(&format!(r#"{{"type":"subAccounts2","user":"{u}"}}"#));
    assert!(sa2.contains(r#""dexToClearinghouseState":[["",{"#));
    assert!(sa2.contains(r#""abstraction":"unifiedAccount""#));
    assert_eq!(
        post(&format!(
            r#"{{"type":"subAccounts2","user":"{}"}}"#,
            hex_addr(0x99)
        )),
        "null"
    );

    // 7. userFees
    let uf = post(&format!(r#"{{"type":"userFees","user":"{u}"}}"#));
    assert!(uf.starts_with(r#"{"dailyUserVlm":[{"date":"2026-12-17""#));
    assert!(uf.contains(r#""feeSchedule":{"cross":"0.00045""#));
    assert!(uf.contains(r#""userCrossRate":"0.00035""#));
    // #115 writes the trial as an object and the staking discount as {bpsOfMaxSupply, discount}
    // (RE-012-i11361-user-fees-reply).
    assert!(uf.contains(
        r#""trial":{"perpCrossBaseRate":"0.0003","perpAddBaseRate":"0.0001","spotCrossBaseRate":"0.0005","spotAddBaseRate":"0.0002","endTimestamp":1716000000000}"#
    ));
    assert!(uf.ends_with(
        r#""activeStakingDiscount":{"bpsOfMaxSupply":"0.5","discount":"0.1"}}"#
    ));
    assert!(uf.contains(&format!(
        r#""stakingLink":{{"type":"tradingUser","stakingUser":"{val}"}}"#
    )));

    // 8. userRateLimit
    assert_eq!(
        post(&format!(r#"{{"type":"userRateLimit","user":"{u}"}}"#)),
        r#"{"cumVlm":"250000.5","nRequestsUsed":42,"nRequestsCap":260000,"nRequestsSurplus":100}"#
    );

    // 9. spotDeployState
    let sds = post(&format!(r#"{{"type":"spotDeployState","user":"{u}"}}"#));
    assert_eq!(
        sds,
        concat!(
            r#"{"states":[{"token":42,"spec":{"name":"TEST","szDecimals":2,"weiDecimals":8},"#,
            r#""fullName":"Test Token","deployerTradingFeeShare":"0.5","spots":[],"#,
            r#""maxSupply":"1000000.0","hyperliquidityGenesisBalance":"10000.0","#,
            r#""totalGenesisBalanceWei":"100000000000000","userGenesisBalances":[],"#,
            r#""existingTokenGenesisBalances":[],"blacklistUsers":[]}],"#,
            r#""gasAuction":{"startTimeSeconds":1710000000,"durationSeconds":111600,"#,
            r#""startGas":"500.0","currentGas":"250.0","endGas":null}}"#
        )
    );

    // 10 & 11. spotPairDeployAuctionStatus & perpDeployAuctionStatus
    let expected_auction = r#"{"startTimeSeconds":1710000000,"durationSeconds":111600,"startGas":"500.0","currentGas":"250.0","endGas":null}"#;
    assert_eq!(
        post(r#"{"type":"spotPairDeployAuctionStatus"}"#),
        expected_auction
    );
    assert_eq!(
        post(r#"{"type":"perpDeployAuctionStatus"}"#),
        expected_auction
    );

    // 12. votes
    assert_eq!(
        post(&format!(r#"{{"type":"votes","user":"{u}"}}"#)),
        r#"[{"id":"0x1111111111111111111111111111111111111111111111111111111111111111","choice":"yes","amount":500}]"#
    );

    // 13. delegations
    assert_eq!(
        post(&format!(r#"{{"type":"delegations","user":"{u}"}}"#)),
        format!(r#"[{{"validator":"{val}","amount":"1250.0","lockedUntilTimestamp":1710086400000}}]"#)
    );

    // 14. userToMultiSigSigners
    assert_eq!(
        post(&format!(r#"{{"type":"userToMultiSigSigners","user":"{u}"}}"#)),
        // A set in #115: sorted, so 0x22.. (sub) precedes 0x55.. (signer).
        format!(r#"{{"authorizedUsers":["{sub}","{signer}"],"threshold":2}}"#)
    );
    assert_eq!(
        post(&format!(
            r#"{{"type":"userToMultiSigSigners","user":"{}"}}"#,
            hex_addr(0x99)
        )),
        "null"
    );

    // 15. perpDexLimits
    assert_eq!(
        post(r#"{"type":"perpDexLimits","dex":"hip3"}"#),
        r#"{"totalOiCap":"50000000.0","oiSzCapPerPerp":"10000000.0","maxTransferNtl":"5000000.0","coinToOiCap":[["hip3:ABC","2000000.0"]]}"#
    );
    // The main DEX has no stored limits: absent limits serialize as `null`.
    assert_eq!(post(r#"{"type":"perpDexLimits","dex":""}"#), "null");

    // 16. validatorL1Votes
    assert_eq!(
        post(r#"{"type":"validatorL1Votes"}"#),
        format!(
            r#"[{{"expireTime":1710500000000,"action":{{"P":["hip3",true]}},"votes":["{val}"],"quorumReached":true}}]"#
        )
    );

    // 17. marginTable
    assert_eq!(
        post(r#"{"type":"marginTable","dex":"","id":57}"#),
        r#"{"description":"tier-50x","marginTiers":[{"lowerBound":"0.0","maxLeverage":50},{"lowerBound":"10000000.0","maxLeverage":25}]}"#
    );

    // 18. perpDexStatus
    assert_eq!(
        post(r#"{"type":"perpDexStatus","dex":"hip3"}"#),
        r#"{"totalNetDeposit":"123456.78"}"#
    );

    // 19. borrowLendUserState
    assert_eq!(
        post(&format!(r#"{{"type":"borrowLendUserState","user":"{u}"}}"#)),
        r#"{"tokenToState":[[0,{"borrow":{"basis":"100.0","value":"101.2"},"supply":{"basis":"500.0","value":"505.5"}}]],"health":"healthy","healthFactor":"4.99"}"#
    );

    // 20 & 21. borrowLendReserveState & allBorrowLendReserveStates
    let expected_reserve = r#"{"borrowYearlyRate":"0.08","supplyYearlyRate":"0.05","balance":"1000000.0","utilization":"0.65","oraclePx":"1.0","ltv":"0.8","totalSupplied":"2000000.0","totalBorrowed":"1300000.0"}"#;
    assert_eq!(
        post(r#"{"type":"borrowLendReserveState","token":0}"#),
        expected_reserve
    );
    assert_eq!(
        post(r#"{"type":"allBorrowLendReserveStates"}"#),
        format!("[[0,{expected_reserve}]]")
    );

    // 22..26. perpAnnotation, perpCategories, perpConciseAnnotations, tokenAnnotation, tokenConciseAnnotations
    assert_eq!(
        post(r#"{"type":"perpAnnotation","coin":"BTC"}"#),
        r#"{"category":"crypto","description":"Bitcoin perpetual","displayName":"Bitcoin","keywords":["btc","l1"]}"#
    );
    assert_eq!(post(r#"{"type":"perpAnnotation","coin":"ETH"}"#), "null");
    assert_eq!(
        post(r#"{"type":"perpCategories"}"#),
        // Categories are the stored annotations' categories (#115 0x2cf9fd0): ETH has none.
        r#"[["BTC","crypto"]]"#
    );
    assert_eq!(
        post(r#"{"type":"perpConciseAnnotations"}"#),
        r#"[["BTC",{"category":"crypto","displayName":"Bitcoin","keywords":["btc","l1"]}]]"#
    );
    // Token 0 has displayName=None and keywords=[] -> both omitted per #115 skip_serializing_if!
    assert_eq!(
        post(r#"{"type":"tokenAnnotation","token":0}"#),
        r#"{"category":"stablecoin","description":"USD Coin"}"#
    );
    assert_eq!(
        post(r#"{"type":"tokenConciseAnnotations"}"#),
        r#"[[0,{"category":"stablecoin"}]]"#
    );

    // 27 & 28. settledOutcome & settledQuestion (incl. empty-question -> null rule)
    assert_eq!(
        post(r#"{"type":"settledOutcome","outcome":999}"#),
        "null"
    );
    assert_eq!(
        post(r#"{"type":"settledOutcome","outcome":10}"#),
        r#"{"spec":{"outcome":10,"name":"ETH>5k","description":"ETH above 5000","sideSpecs":[{"name":"YES"},{"name":"NO"}],"quoteToken":"USDC","venue":"hl","deployerFeeScale":"0.5"},"settleFraction":"1.0","details":"settled yes","question":{"question":{"active":7},"name":"Q7","description":"Q7 desc"}}"#
    );
    assert_eq!(
        post(r#"{"type":"settledOutcome","outcome":11}"#),
        r#"{"spec":{"outcome":11,"name":"Standalone","description":"No question","sideSpecs":[{"name":"Up"},{"name":"Down"}],"quoteToken":"USDC"},"settleFraction":"0.0","details":"standalone"}"#
    );
    assert_eq!(
        post(r#"{"type":"settledOutcome","outcome":4294967305}"#),
        r#"{"spec":{"outcome":4294967305,"name":"Wide","description":"Wide id","sideSpecs":[{"name":"A"},{"name":"B"}],"quoteToken":"USDC","venue":"","deployerFeeScale":"0.0"},"settleFraction":"0.5","details":"settled q","question":{"question":{"settled":18446744073709551615},"name":"Qmax","description":"max id"}}"#
    );
    assert_eq!(
        post(r#"{"type":"settledQuestion","question":999}"#),
        "null"
    );
    assert_eq!(
        post(r#"{"type":"settledQuestion","question":7}"#),
        r#"{"question":7,"name":"Q7","description":"Q7 desc","fallbackOutcome":10,"namedOutcomes":[10]}"#
    );
    assert_eq!(post(r#"{"type":"settledQuestion","question":8}"#), "null");
    assert_eq!(
        post(r#"{"type":"settledQuestion","question":18446744073709551615}"#),
        r#"{"question":18446744073709551615,"name":"Qmax","description":"wide","fallbackOutcome":4294967301,"namedOutcomes":[2,4294967301,18446744073709551615]}"#
    );

    // 29. gossipPriorityAuctionStatus
    let mut empty_srv = InfoApiServer::new(InfoStateSnapshot::new(
        ChainName::Mainnet,
        900_000,
        1_710_000_000_000,
    ));
    let absent_gossip =
        empty_srv.handle_post(peer, br#"{"type":"gossipPriorityAuctionStatus"}"#, 0.002);
    assert_eq!(absent_gossip.status, HTTP_STATUS_OK);
    assert_eq!(absent_gossip.body, "null");
    assert_eq!(
        post(r#"{"type":"gossipPriorityAuctionStatus"}"#),
        format!(r#"[["10.20.30.40",null],[{expected_auction}]]"#)
    );

    // 30. outcomeTemplates
    assert_eq!(
        post(r#"{"type":"outcomeTemplates"}"#),
        r#"[{"id":"price","role":{"standaloneOutcome":{"sideNames":["Yes","No"]}},"name":"Price Above","description":"Binary price threshold","keywords":[["price","uDecimal"]]}]"#
    );

    // 31. aqav2InterestHistory
    assert_eq!(
        post(r#"{"type":"aqav2InterestHistory","token":0}"#),
        r#"[["2024-03-09",{"usdcSupply":"5000000.0","effectiveRate":"0.045","interest":"616.43","active":true}]]"#
    );
    assert_eq!(
        post(r#"{"type":"aqav2InterestHistory","token":999}"#),
        "null"
    );

    // 32. userStarState
    assert_eq!(
        post(&format!(r#"{{"type":"userStarState","user":"{u}"}}"#)),
        r#"{"dexToState":[["",{"isReduceOnly":true,"isBackstopLiquidatorDepositAllowed":false}],["xyz",null]]}"#
    );

    // A token without a reserve is a #115 query error (0xf1/0xfa):
    // 500 `null`, not a 200 `null` (RE-012-i11361-empty-reserve-replies).
    let no_reserve = srv.handle_post(
        peer,
        br#"{"type":"borrowLendReserveState","token":999}"#,
        0.002,
    );
    assert_eq!(no_reserve, InfoHttpResponse::service_error());

    // An unregistered coin fails the #115 query (0x68) and is answered 500 null.
    let refused = srv.handle_post(peer, br#"{"type":"perpAnnotation","coin":"NOPE"}"#, 0.002);
    assert_eq!(refused, InfoHttpResponse::service_error());

    // activeAssetData resolves its coin the same way: an unknown coin, a coin
    // on an unregistered DEX, and an over-long coin are 500 null, not a
    // default 200 reply (the listed "BTC" reply is asserted above).
    for coin in ["NOPE", "xyz:BTC"] {
        let req = format!(r#"{{"type":"activeAssetData","user":"{u}","coin":"{coin}"}}"#);
        assert_eq!(
            srv.handle_post(peer, req.as_bytes(), 0.002),
            InfoHttpResponse::service_error(),
            "coin {coin}"
        );
    }
    let long_coin = "A".repeat(101);
    let req = format!(r#"{{"type":"activeAssetData","user":"{u}","coin":"{long_coin}"}}"#);
    assert_eq!(
        srv.handle_post(peer, req.as_bytes(), 0.002),
        InfoHttpResponse::service_error()
    );
}

#[test]
fn user_ip_rate_limiter_and_http_router_enforce_node115_weights_and_isolation() {
    assert_eq!(INFO_REQUEST_WEIGHTS.len(), 55);
    assert_eq!(request_weight(InfoRequestKind::ExchangeStatus), 2);
    assert_eq!(request_weight(InfoRequestKind::ClearinghouseState), 2);
    assert_eq!(request_weight(InfoRequestKind::Meta), 20);
    assert_eq!(request_weight(InfoRequestKind::FileSnapshot), 60);
    assert_eq!(request_weight(InfoRequestKind::PerpDexs), 60);
    assert_eq!(request_weight(InfoRequestKind::AllBorrowLendReserveStates), 60);

    // UserIp is the socket peer; request headers never name the client.
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert_eq!(UserIp::from_peer(peer).ip(), peer);
    assert!(UserIp::from_peer(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_localhost());
    assert!(!UserIp::from_peer(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))).is_localhost());

    // InfoHttpRouter: 404, 405, 429 per-IP isolation, window refill, metric sanitization
    let mut router = InfoHttpRouter::new(
        populated_extended_server(),
        InfoRequestRateLimiter::new(100, 60_000),
    );
    assert_eq!(
        router
            .route("POST", "/unknown", peer, br#"{"type":"meta"}"#, 1_000, 0.01)
            .status,
        HTTP_STATUS_NOT_FOUND
    );
    assert_eq!(
        router
            .route("GET", INFO_HTTP_PATH, peer, b"", 1_000, 0.01)
            .status,
        HTTP_STATUS_METHOD_NOT_ALLOWED
    );

    // Weight 60 (`perpDexs`): first succeeds (used=60), second exceeds budget 100 -> 429
    let r1 = router.route(
        "POST",
        INFO_HTTP_PATH,
        "198.51.100.1".parse::<IpAddr>().unwrap(),
        br#"{"type":"perpDexs"}"#,
        1_000,
        f64::NAN,
    );
    assert_eq!(r1.status, HTTP_STATUS_OK);
    let m = router.rate_limiter.last_metric().expect("metric");
    assert_eq!(m.metric_label, HANDLE_REQUEST_RATE_LIMITER);
    assert_eq!(m.sanitized_elapsed_secs, 0.0);

    let r2 = router.route(
        "POST",
        INFO_HTTP_PATH,
        "198.51.100.1".parse::<IpAddr>().unwrap(),
        br#"{"type":"perpDexs"}"#,
        2_000,
        0.004,
    );
    assert_eq!(r2.status, HTTP_STATUS_TOO_MANY_REQUESTS);
    assert!(r2.body.contains(HANDLE_REQUEST_RATE_LIMITER));

    // Different client IP is unaffected
    let r_other = router.route(
        "POST",
        INFO_HTTP_PATH,
        "198.51.100.2".parse::<IpAddr>().unwrap(),
        br#"{"type":"perpDexs"}"#,
        2_000,
        0.004,
    );
    assert_eq!(r_other.status, HTTP_STATUS_OK);

    // After sliding window expires (now_ms >= 61_001), first IP is admitted again
    let r_refilled = router.route(
        "POST",
        INFO_HTTP_PATH,
        "198.51.100.1".parse::<IpAddr>().unwrap(),
        br#"{"type":"perpDexs"}"#,
        61_001,
        0.003,
    );
    assert_eq!(r_refilled.status, HTTP_STATUS_OK);
}

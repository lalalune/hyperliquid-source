use exchange::{
    action_dispatch::{
        accounts::AccountState,
        schedule_cancel::{Volume, Volumes},
    },
    action_wire::user::Aqav2Role,
    aqav2::Aqav2Authorization,
    assets::{MetaError, SpotPairMeta, Token},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    outcome::{OutcomeDeployerRecord, OutcomeDeployers},
    stake_requirement::{
        Chain, SpotStakeToken, StakeCheckOutcome, StakeInputs, StakeRequirement,
        PRE_DEPLOY_ACCOUNT_CAP, TAG_ACCOUNT_CAP_EXCEEDED, TAG_DISALLOWED_ACCOUNT,
        TAG_INSUFFICIENT_STAKE, TAG_OK,
    },
};
use node115_staking::{link_staking_state::Link, SnapshotStore};

const USER: [u8; 20] = [1; 20];

fn stamp(ordinal: u16, ns: u32) -> Timestamp {
    Timestamp {
        date: Date::new(2024, ordinal).unwrap(),
        time: Time::new(60, ns).unwrap(),
    }
}

fn exchange_with_dex(disabled_state: DisabledState) -> Exchange {
    let mut exchange = Exchange::new();
    exchange
        .dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            Default::default(),
        )
        .unwrap();
    exchange
        .dex_registry
        .register_hip3(
            DexMetadata::Hip3 {
                schema: Box::new(Hip3Schema {
                    name: "abc".into(),
                    full_name: String::new(),
                    deployer: USER,
                    oracle_updater: None,
                    fee_recipient: None,
                    asset_to_oi_cap: Default::default(),
                    sub_deployers: Default::default(),
                }),
                state: Hip3State {
                    last_settlement_time: stamp(184, 500),
                    deploy_time: stamp(1, 500),
                    n_reserve_deployments_used: 0,
                    disabled_state,
                    m: true,
                },
                limits: Hip3Limits {
                    total_oi_cap2: 0,
                    oi_sz_cap_per_perp: 0,
                    max_transfer_ntl2: 0,
                    max_under_initial_margin_transfer_ntl2: 0,
                    daily_px_range: std::num::NonZeroU64::MIN,
                    max_n_users_with_positions: 0,
                },
                backstop_liquidator_state: None,
                ss: None,
                df: None,
            },
            Default::default(),
        )
        .unwrap();
    exchange
}

#[test]
fn hip3_uses_the_deployment_clock_and_all_four_registry_tags() {
    let deadline: ExchangeTime = stamp(184, 500).into();
    let later = stamp(184, 501).into();
    for (tag, expected) in [
        (DisabledState::Na, [1, 1, 1]),
        (DisabledState::UserDisabled, [1, 0, 0]),
        (DisabledState::ValidatorDisabled, [1, 1, 1]),
        (DisabledState::M, [0, 0, 0]),
    ] {
        let exchange = exchange_with_dex(tag);
        assert_eq!(
            [
                exchange.hip3_stake_units(USER, deadline, false),
                exchange.hip3_stake_units(USER, deadline, true),
                exchange.hip3_stake_units(USER, later, false),
            ],
            expected
        );
        let mut other = USER;
        other[19] ^= 1;
        assert_eq!(exchange.hip3_stake_units(other, deadline, false), 0);
    }
}

#[test]
fn all_four_categories_use_the_same_account_and_balance() {
    let mut exchange = exchange_with_dex(DisabledState::UserDisabled);
    exchange.aqav2_roles.insert(
        USER,
        Aqav2Authorization {
            token: Token(0),
            role: Aqav2Role::Technical,
        },
    );
    exchange.spot_meta.universe = [2, 3]
        .map(|base| SpotPairMeta {
            base: Token(base),
            quote: Token(1),
        })
        .into();
    let mut accounts = AccountState::default();
    let mut deployers = OutcomeDeployers::Small(Default::default());
    deployers.insert(USER, OutcomeDeployerRecord([1; 0x50]));
    let tokens = [SpotStakeToken {
        name: "ABC",
        deployer: Some(USER),
        disabled: None,
        disabled_at_secs: None,
    }; 2];
    let required = 170_000_000_000_000;
    accounts.staking.user_balances.insert(USER, required);
    let inputs = StakeInputs {
        now: stamp(184, 500).into(),
        chain: Chain::Mainnet,
        accounts: &accounts,
        volumes: &Volumes::default(),
        subaccounts: &[],
        tokens: &tokens,
        validators: &SnapshotStore::default(),
        outcome_deployers: &deployers,
    };
    assert_eq!(
        exchange.check_stake_requirement(USER, None, &inputs),
        Ok(StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required: required
        })
    );
    assert_eq!(
        exchange.check_stake_requirement(USER, Some(StakeRequirement::SpotQuoteToken), &inputs),
        Ok(StakeCheckOutcome::Rejected {
            tag: TAG_INSUFFICIENT_STAKE,
            total_required: Some(required + 20_000_000_000_000)
        })
    );
}

#[test]
fn pre_deploy_checks_stop_before_bad_market_metadata() {
    let mut exchange = Exchange::new();
    exchange.spot_meta.universe.push(SpotPairMeta {
        base: Token(2),
        quote: Token(1),
    });
    let mut blocked = AccountState::default();
    blocked.staking_links.insert(
        USER,
        Link {
            tag: 1,
            peer: [8; 20],
        },
    );
    let mut volumes = Volumes::default();
    let child = [9; 20];
    volumes.spot.insert(
        child,
        Volume {
            scaled: PRE_DEPLOY_ACCOUNT_CAP + 1,
            raw: 0,
        },
    );
    let mut inputs = StakeInputs {
        now: stamp(184, 501).into(),
        chain: Chain::Local,
        accounts: &blocked,
        volumes: &volumes,
        subaccounts: &[child],
        tokens: &[],
        validators: &SnapshotStore::default(),
        outcome_deployers: &OutcomeDeployers::Small(Default::default()),
    };
    let extra = Some(StakeRequirement::Hip3PerpDex);
    assert_eq!(
        exchange.check_stake_requirement(USER, extra, &inputs),
        Ok(StakeCheckOutcome::Rejected {
            tag: TAG_DISALLOWED_ACCOUNT,
            total_required: None
        })
    );
    assert_eq!(
        exchange.check_stake_requirement(USER, None, &inputs),
        Err(MetaError::SpotTokenOutOfBounds { token: 1, len: 0 })
    );
    let allowed = AccountState::default();
    inputs.accounts = &allowed;
    assert_eq!(
        exchange.check_stake_requirement(USER, extra, &inputs),
        Ok(StakeCheckOutcome::Rejected {
            tag: TAG_ACCOUNT_CAP_EXCEEDED,
            total_required: None
        })
    );
}

#[test]
fn hip3_guard_bypasses_only_the_zero_address_and_requests_no_extra_units() {
    let mut exchange = Exchange::new();
    let inputs = StakeInputs {
        now: stamp(184, 501).into(),
        chain: Chain::Mainnet,
        accounts: &AccountState::default(),
        volumes: &Volumes::default(),
        subaccounts: &[],
        tokens: &[],
        validators: &SnapshotStore::default(),
        outcome_deployers: &OutcomeDeployers::Small(Default::default()),
    };
    let mut user = [0; 20];
    user[19] = 1;
    assert_eq!(exchange.check_hip3_stake(user, &inputs), Ok(TAG_OK));
    for address in [user, [0; 20]] {
        exchange.aqav2_roles.insert(
            address,
            Aqav2Authorization {
                token: Token(0),
                role: Aqav2Role::Technical,
            },
        );
    }
    assert_eq!(
        exchange.check_hip3_stake(user, &inputs),
        Ok(TAG_INSUFFICIENT_STAKE)
    );
    assert_eq!(exchange.check_hip3_stake([0; 20], &inputs), Ok(TAG_OK));
    exchange.spot_meta.universe.push(SpotPairMeta {
        base: Token(2),
        quote: Token(1),
    });
    assert_eq!(exchange.check_hip3_stake([0; 20], &inputs), Ok(TAG_OK));
    for index in 0..20 {
        let mut single = [0; 20];
        single[index] = 1;
        assert_eq!(
            exchange.check_hip3_stake(single, &inputs),
            Err(MetaError::SpotTokenOutOfBounds { token: 1, len: 0 })
        );
    }
}

mod perp_deploy {
    use super::*;
    use exchange::{
        action_wire::user::nested::perp::HaltTrading,
        assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta},
        dex_registry::registry::{Pdi as Slot, RegistryError},
        halt::{
            HaltError, HaltOutcome, TAG_COIN_TOO_LONG, TAG_DEX_DISABLED, TAG_RECENT_SETTLEMENT,
            TAG_UNKNOWN_DEX,
        },
    };

    const COIN: &str = "abc:A";
    const ASSET: PerpAsset = PerpAsset(10001);

    fn markets(state: DisabledState) -> Exchange {
        let mut exchange = exchange_with_dex(state);
        for (i, names) in [[COIN, ":A", "A"], ["abc:B", COIN, COIN]]
            .iter()
            .enumerate()
        {
            let ch = &mut exchange
                .dex_registry
                .get_mut(Slot(i))
                .unwrap()
                .clearinghouse;
            ch.perp_meta = PerpMeta::new(
                Pdi(i as u64),
                names
                    .iter()
                    .map(|name| PerpAssetMeta {
                        name: name.to_string(),
                        sz_decimals: 1,
                        max_leverage: 1,
                    })
                    .collect(),
            );
        }
        exchange
    }

    #[test]
    fn prefix_selects_the_dex_but_the_full_name_must_match() {
        let mut ex = markets(DisabledState::Na);
        assert_eq!(ex.resolve_perp_coin(COIN), Ok(ASSET));
        assert_eq!(ex.resolve_perp_coin("A"), Ok(PerpAsset(2)));
        assert_eq!(ex.resolve_perp_coin(":A"), Ok(PerpAsset(1)));
        assert_eq!(
            ex.resolve_perp_coin("ABC:A"),
            Err(HaltError::Rejected(TAG_UNKNOWN_DEX))
        );
        for coin in ["abc:a", "abc:A:B", &"é".repeat(50)] {
            assert_eq!(
                ex.resolve_perp_coin(coin),
                Err(HaltError::UnknownCoin(coin.into()))
            );
        }
        assert_eq!(
            ex.resolve_perp_coin(&"é".repeat(51)),
            Err(HaltError::Rejected(TAG_COIN_TOO_LONG))
        );
        ex.dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse
            .perp_meta
            .pdi = Pdi(u64::MAX);
        assert_eq!(ex.resolve_perp_coin(COIN), Err(HaltError::IndexOverflow));
        assert_eq!(
            Exchange::new().resolve_perp_coin("A"),
            Err(HaltError::Registry(RegistryError::UnknownPdi {
                pdi: Slot(0),
                len: 0
            }))
        );
    }

    #[test]
    fn check_settlement_before_membership_and_run_cleanup_only_once() {
        for (chain, delay) in [
            (Chain::Local, 3600),
            (Chain::Sandbox, 300),
            (Chain::Testnet, 300),
            (Chain::Mainnet, 3600),
        ] {
            let mut ex = markets(DisabledState::ValidatorDisabled);
            // A malformed stake input would fail a resume. The true arm never reads it.
            ex.spot_meta.universe.push(SpotPairMeta {
                base: Token(0),
                quote: Token(1400),
            });
            let action = HaltTrading {
                coin: COIN,
                is_halted: true,
            };
            let mut count = 0;
            for (elapsed, ns, expected) in [
                (delay, 499, Err(HaltError::Rejected(TAG_RECENT_SETTLEMENT))),
                (delay, 500, Ok(HaltOutcome::Halted)),
                (delay, 501, Err(HaltError::Rejected(TAG_RECENT_SETTLEMENT))),
                (
                    2 * delay,
                    499,
                    Err(HaltError::Rejected(TAG_RECENT_SETTLEMENT)),
                ),
                (2 * delay, 500, Ok(HaltOutcome::Unchanged)),
                (2 * delay, 501, Ok(HaltOutcome::Unchanged)),
            ] {
                let inputs = StakeInputs {
                    now: Timestamp {
                        time: Time::new(60 + elapsed, ns).unwrap(),
                        ..stamp(184, ns)
                    }
                    .into(),
                    chain,
                    accounts: &AccountState::default(),
                    volumes: &Volumes::default(),
                    subaccounts: &[],
                    tokens: &[],
                    validators: &SnapshotStore::default(),
                    outcome_deployers: &OutcomeDeployers::Small(Default::default()),
                };
                let result = ex.halt_trading_after_admission(
                    &action,
                    USER,
                    &inputs,
                    |exchange, k| {
                        assert_eq!(k, ASSET);
                        assert!(exchange
                            .dex_registry
                            .get(Slot(1))
                            .unwrap()
                            .clearinghouse
                            .halted_perps
                            .contains(&k));
                        let DexMetadata::Hip3 { state, .. } =
                            &exchange.dex_registry.get(Slot(1)).unwrap().metadata
                        else {
                            unreachable!()
                        };
                        assert_eq!(
                            ExchangeTime::from(state.last_settlement_time),
                            ExchangeTime::from(stamp(184, 500))
                        );
                        k
                    },
                    |exchange, k, collected| {
                        assert_eq!(k, collected);
                        let DexMetadata::Hip3 { state, .. } =
                            &exchange.dex_registry.get(Slot(1)).unwrap().metadata
                        else {
                            unreachable!()
                        };
                        assert_eq!(ExchangeTime::from(state.last_settlement_time), inputs.now);
                        count += 1;
                    },
                );
                assert_eq!(result, expected);
            }
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn resume_checks_stake_before_disabled_state_and_removes_only_the_global_key() {
        let action = HaltTrading {
            coin: COIN,
            is_halted: false,
        };
        for disabled in [DisabledState::Na, DisabledState::ValidatorDisabled] {
            let mut ex = markets(disabled);
            let keys = [PerpAsset(10000), ASSET, PerpAsset(10002)];
            ex.dex_registry
                .get_mut(Slot(1))
                .unwrap()
                .clearinghouse
                .halted_perps
                .extend(keys);
            let inputs = StakeInputs {
                now: stamp(184, 500).into(),
                chain: Chain::Mainnet,
                accounts: &AccountState::default(),
                volumes: &Volumes::default(),
                subaccounts: &[],
                tokens: &[],
                validators: &SnapshotStore::default(),
                outcome_deployers: &OutcomeDeployers::Small(Default::default()),
            };
            let mut resume = |address| {
                ex.halt_trading_after_admission::<()>(
                    &action,
                    address,
                    &inputs,
                    |_, _| panic!("unexpected cleanup"),
                    |_, _, _| panic!("unexpected processing"),
                )
            };
            assert_eq!(
                resume(USER),
                Err(HaltError::Rejected(TAG_INSUFFICIENT_STAKE))
            );
            let remaining: std::collections::BTreeSet<PerpAsset> = if disabled == DisabledState::Na
            {
                assert_eq!(resume([0; 20]), Ok(HaltOutcome::Resumed));
                assert_eq!(resume([0; 20]), Ok(HaltOutcome::Unchanged));
                [keys[0], keys[2]].into()
            } else {
                assert_eq!(resume([0; 20]), Err(HaltError::Rejected(TAG_DEX_DISABLED)));
                keys.into()
            };
            assert_eq!(
                ex.dex_registry
                    .get(Slot(1))
                    .unwrap()
                    .clearinghouse
                    .halted_perps,
                remaining
            );
        }
    }
    #[test]
    fn admission_orders_name_state_and_permission_then_charges_the_owner() {
        use exchange::{dex_registry::sub_deployers::Hip3DeployAction, halt::TAG_UNAUTHORIZED};
        let mut ex = markets(DisabledState::ValidatorDisabled);
        let mut delegate = USER;
        delegate[19] ^= 1;
        let resume = |ex: &mut Exchange, coin: &str, balance: u64| {
            let mut accounts = AccountState::default();
            accounts.staking.user_balances.insert(USER, balance);
            let inputs = StakeInputs {
                now: stamp(184, 500).into(),
                chain: Chain::Local,
                accounts: &accounts,
                volumes: &Volumes::default(),
                subaccounts: &[],
                tokens: &[],
                validators: &SnapshotStore::default(),
                outcome_deployers: &OutcomeDeployers::Small(Default::default()),
            };
            ex.halt_trading::<()>(
                &HaltTrading {
                    coin,
                    is_halted: false,
                },
                delegate,
                &inputs,
                |_, _| panic!("unexpected cleanup"),
                |_, _, _| panic!("unexpected processing"),
            )
        };
        assert_eq!(
            resume(&mut ex, "abc:missing", 0),
            Err(HaltError::UnknownCoin("abc:missing".into()))
        );
        assert_eq!(
            resume(&mut ex, "A", 0),
            Err(HaltError::Rejected(TAG_UNAUTHORIZED))
        );
        assert_eq!(
            resume(&mut ex, COIN, 0),
            Err(HaltError::Rejected(TAG_DEX_DISABLED))
        );
        let slot = ex.dex_registry.get_mut(Slot(1)).unwrap();
        slot.clearinghouse.halted_perps.insert(ASSET);
        let DexMetadata::Hip3 { state, schema, .. } = &mut slot.metadata else {
            unreachable!()
        };
        state.disabled_state = DisabledState::Na;
        schema
            .sub_deployers
            .grant(Hip3DeployAction::SetFeeRecipient, delegate);
        assert_eq!(
            resume(&mut ex, COIN, 0),
            Err(HaltError::Rejected(TAG_UNAUTHORIZED))
        );
        let DexMetadata::Hip3 { schema, .. } =
            &mut ex.dex_registry.get_mut(Slot(1)).unwrap().metadata
        else {
            unreachable!()
        };
        schema
            .sub_deployers
            .grant(Hip3DeployAction::HaltTrading, delegate);
        assert_eq!(
            resume(&mut ex, COIN, 99999),
            Err(HaltError::Rejected(TAG_INSUFFICIENT_STAKE))
        );
        assert_eq!(resume(&mut ex, COIN, 100000), Ok(HaltOutcome::Resumed));
    }
    #[test]
    fn disable_requires_all_global_keys_and_preserves_the_deployment_clock() {
        use exchange::{
            dex_registry::sub_deployers::Hip3DeployAction,
            halt::{HALT_REQUIRED, TAG_UNAUTHORIZED},
        };
        let mut ex = markets(DisabledState::Na);
        let delegate = [2; 20];
        let slot = ex.dex_registry.get_mut(Slot(1)).unwrap();
        let DexMetadata::Hip3 { schema, .. } = &mut slot.metadata else {
            unreachable!()
        };
        schema
            .sub_deployers
            .grant(Hip3DeployAction::DisableDex, delegate);
        let keys = [PerpAsset(10000), ASSET, PerpAsset(10003)];
        slot.clearinghouse.halted_perps.extend(keys);
        assert_eq!(
            ex.disable_dex("abc", [3; 20]),
            Err(HaltError::Rejected(TAG_UNAUTHORIZED))
        );
        assert_eq!(
            ex.disable_dex("abc", delegate),
            Err(HaltError::Message(HALT_REQUIRED))
        );
        assert_eq!(ex.hip3_stake_units(USER, stamp(184, 501).into(), false), 1);

        let slot = ex.dex_registry.get_mut(Slot(1)).unwrap();
        slot.clearinghouse.halted_perps.insert(PerpAsset(10002));
        assert_eq!(ex.disable_dex("abc", delegate), Ok(()));
        assert_eq!(
            ex.disable_dex("abc", USER),
            Err(HaltError::Rejected(TAG_DEX_DISABLED))
        );
        assert_eq!(
            ex.disable_dex("abc", [3; 20]),
            Err(HaltError::Rejected(TAG_DEX_DISABLED))
        );
        let slot = ex.dex_registry.get(Slot(1)).unwrap();
        let DexMetadata::Hip3 { state, .. } = &slot.metadata else {
            unreachable!()
        };
        assert_eq!(state.disabled_state, DisabledState::UserDisabled);
        assert!(state.m);
        assert_eq!(slot.clearinghouse.halted_perps.len(), 4);
        assert_eq!(ex.hip3_stake_units(USER, stamp(184, 500).into(), false), 1);
        assert_eq!(ex.hip3_stake_units(USER, stamp(184, 501).into(), false), 0);
        assert_eq!(ex.hip3_stake_units(USER, stamp(184, 500).into(), true), 0);
    }

    #[test]
    fn disable_uses_the_short_name_and_skips_key_arithmetic_for_an_empty_universe() {
        use exchange::halt::TAG_UNAUTHORIZED;
        let mut ex = markets(DisabledState::Na);
        for (name, tag) in [
            ("", TAG_UNAUTHORIZED),
            ("abc:A", TAG_UNKNOWN_DEX),
            ("ABC", TAG_UNKNOWN_DEX),
            (&"é".repeat(51), TAG_COIN_TOO_LONG),
        ] {
            assert_eq!(ex.disable_dex(name, USER), Err(HaltError::Rejected(tag)));
        }
        ex.dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse
            .perp_meta
            .pdi = Pdi(u64::MAX);
        assert_eq!(ex.disable_dex("abc", USER), Err(HaltError::IndexOverflow));
        ex.dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse
            .perp_meta
            .universe
            .clear();
        assert_eq!(ex.disable_dex("abc", USER), Ok(()));
    }

    #[test]
    fn annotation_validation_precedes_rolling_day_and_preserves_old_data() {
        use exchange::{
            action_wire::user::nested::perp::PerpAnnotation, annotation::DAILY_LIMIT,
            halt::PerpDeployError,
        };
        let mut ex = markets(DisabledState::Na);
        let mut action = PerpAnnotation {
            coin: COIN,
            category: "金金金金金",
            description: &"é".repeat(200),
            display_name: Some("金金金"),
            keywords: vec!["1234567890", "1234567890"],
        };
        ex.set_perp_annotation(&action, USER, stamp(1, 500).into())
            .unwrap();
        let previous = ex
            .dex_registry
            .get(Slot(1))
            .unwrap()
            .clearinghouse
            .annotations
            .clone();
        assert_eq!(previous[&ASSET].keywords.len(), 2);
        action.keywords[1] = "12345678901";
        assert_eq!(
            ex.set_perp_annotation(&action, USER, stamp(2, 499).into()),
            Err(PerpDeployError::Rejected(0x158))
        );
        action.keywords.clear();
        action.display_name = None;
        assert_eq!(
            ex.set_perp_annotation(&action, USER, stamp(2, 499).into()),
            Err(PerpDeployError::Message(DAILY_LIMIT))
        );
        assert_eq!(
            ex.dex_registry
                .get(Slot(1))
                .unwrap()
                .clearinghouse
                .annotations,
            previous
        );
        ex.set_perp_annotation(&action, USER, stamp(2, 500).into())
            .unwrap();
        let next = &ex
            .dex_registry
            .get(Slot(1))
            .unwrap()
            .clearinghouse
            .annotations[&ASSET];
        assert_eq!(next.updated_at, stamp(2, 500).into());
        assert_eq!(next.display_name, None);
        assert!(next.keywords.is_empty());
    }

    #[test]
    fn annotation_permission_and_clocks_are_scoped_to_their_keys() {
        use exchange::{
            action_wire::user::nested::perp::PerpAnnotation,
            dex_registry::sub_deployers::Hip3DeployAction,
            halt::{PerpDeployError, TAG_UNAUTHORIZED},
        };
        let mut ex = markets(DisabledState::Na);
        let delegate = [2; 20];
        let mut action = PerpAnnotation {
            coin: COIN,
            category: "",
            description: "",
            display_name: Some(""),
            keywords: vec![],
        };
        let now = stamp(1, 0).into();
        let grant = |ex: &mut Exchange, permission| {
            let DexMetadata::Hip3 { schema, .. } =
                &mut ex.dex_registry.get_mut(Slot(1)).unwrap().metadata
            else {
                unreachable!()
            };
            schema.sub_deployers.grant(permission, delegate);
        };
        grant(&mut ex, Hip3DeployAction::HaltTrading);
        assert_eq!(
            ex.set_perp_annotation(&action, delegate, now),
            Err(PerpDeployError::Rejected(TAG_UNAUTHORIZED))
        );
        grant(&mut ex, Hip3DeployAction::SetPerpAnnotation);
        ex.set_perp_annotation(&action, delegate, now).unwrap();
        action.coin = "abc:B";
        ex.set_perp_annotation(&action, delegate, now).unwrap();
        let dex = ex.dex_registry.get(Slot(1)).unwrap();
        assert_eq!(
            dex.clearinghouse
                .annotations
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [PerpAsset(10000), ASSET]
        );
        assert_eq!(
            dex.clearinghouse.annotations[&ASSET]
                .display_name
                .as_deref(),
            Some("")
        );
    }
}

#[test]
fn a_late_bad_product_prevents_any_stake_sum_or_further_count() {
    use exchange::stake_requirement::{stake_total_with_report, TAG_STAKE_MULTIPLY_OVERFLOW};
    let full = u64::MAX / 100_000;
    let mut visited = Vec::new();
    let result = stake_total_with_report(
        Chain::Local,
        Some(StakeRequirement::UserSetMembership),
        |req| {
            visited.push(req);
            [full, 2, u64::MAX / 200_000, 0][req as usize]
        },
        || panic!("sum started despite a failed third product"),
    );
    assert_eq!(result, Err(TAG_STAKE_MULTIPLY_OVERFLOW));
    assert_eq!(visited, StakeRequirement::ALL[..3]);
}

#[test]
fn saturation_reports_each_carry_after_complete_collection() {
    use exchange::stake_requirement::stake_total_with_report;
    use std::cell::Cell;
    let counts = [u64::MAX / 100_000, 2, 0, 1];
    let next = Cell::new(0);
    let mut reports = 0;
    let total = stake_total_with_report(
        Chain::Local,
        None,
        |req| {
            assert_eq!(req as usize, next.get());
            next.set(next.get() + 1);
            counts[req as usize]
        },
        || {
            assert_eq!(next.get(), 4);
            reports += 1;
        },
    );
    assert_eq!(total, Ok(u64::MAX));
    assert_eq!(reports, 2);
}

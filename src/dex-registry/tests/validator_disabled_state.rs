// SPDX-License-Identifier: MIT
// #115 0x2913979..0x2914021 and 0x22b3160..0x22b3298.
use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState as D,
    registry::{DexRegistry, Pdi, RegistryError as E},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn registry(name: &str, old: D, m: bool, count: u64) -> DexRegistry<u64> {
    let mut r = DexRegistry::new();
    r.register_main(
        DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        },
        0,
    )
    .unwrap();
    let time = Timestamp {
        date: Date::new(2026, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    r.register_hip3(
        DexMetadata::Hip3 {
            limits: Hip3Limits {
                total_oi_cap2: 1,
                oi_sz_cap_per_perp: 2,
                max_transfer_ntl2: 3,
                max_under_initial_margin_transfer_ntl2: 4,
                daily_px_range: 5.try_into().unwrap(),
                max_n_users_with_positions: 6,
            },
            schema: Box::new(Hip3Schema {
                name: name.into(),
                full_name: "Full".into(),
                deployer: [7; 20],
                oracle_updater: None,
                fee_recipient: None,
                asset_to_oi_cap: Default::default(),
                sub_deployers: Default::default(),
            }),
            state: Hip3State {
                last_settlement_time: time,
                deploy_time: time,
                n_reserve_deployments_used: 37,
                disabled_state: old,
                m,
            },
            backstop_liquidator_state: None,
            ss: None,
            df: None,
        },
        count,
    )
    .unwrap();
    r
}
fn state(r: &DexRegistry<u64>) -> &Hip3State {
    match &r.get(Pdi(1)).unwrap().metadata {
        DexMetadata::Hip3 { state, .. } => state,
        _ => panic!(),
    }
}

#[test]
fn selected_arm_overwrites_all_states_and_keeps_m_separate() {
    // 48 target-derived combinations, including zero-count disable and enable.
    for old in [D::Na, D::UserDisabled, D::ValidatorDisabled, D::M] {
        for m in [false, true] {
            for disabled in [false, true] {
                for count in [0, 1, 3] {
                    let mut r = registry("abc", old, m, count);
                    // Stored PDI, not vector index, supplies the arithmetic.
                    r.get_mut(Pdi(1)).unwrap().pdi = Pdi(7);
                    let mut calls = vec![];
                    r.apply_validator_disabled(
                        "abc",
                        disabled,
                        |n| {
                            assert!(disabled);
                            *n
                        },
                        |r, asset| {
                            assert_eq!(state(r).disabled_state, D::ValidatorDisabled);
                            assert_eq!(state(r).m, m);
                            calls.push(asset);
                            // IDs are already collected when downstream work runs.
                            r.get_mut(Pdi(1)).unwrap().pdi = Pdi(99);
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        calls,
                        if disabled {
                            (70_000..70_000 + count).collect::<Vec<_>>()
                        } else {
                            vec![]
                        }
                    );
                    assert_eq!(
                        state(&r).disabled_state,
                        if disabled {
                            D::ValidatorDisabled
                        } else {
                            D::Na
                        }
                    );
                    assert_eq!(state(&r).m, m);
                    assert_eq!(state(&r).n_reserve_deployments_used, 37);
                }
            }
        }
    }
}

#[test]
fn length_lookup_and_main_guards_precede_any_write_or_callback() {
    for name in ["a".repeat(100), "é".repeat(50)] {
        let mut r = registry(&name, D::M, true, 0);
        r.apply_validator_disabled(&name, false, |_| panic!(), |_, _| panic!())
            .unwrap();
        assert_eq!(state(&r).disabled_state, D::Na);
    }
    for (name, error) in [
        ("a".repeat(101), E::DexNameTooLong),
        ("é".repeat(51), E::DexNameTooLong),
        ("missing".into(), E::DexRegistrationMismatch),
        ("".into(), E::DexRegistrationMismatch),
    ] {
        let mut r = registry("abc", D::M, true, 0);
        assert_eq!(
            r.apply_validator_disabled(&name, true, |_| panic!(), |_, _| panic!()),
            Err(error)
        );
        assert_eq!(state(&r).disabled_state, D::M);
    }
}

#[test]
fn collect_before_halt_and_checked_asset_arithmetic() {
    for (pdi, count) in [
        (usize::MAX, 1),
        ((u64::MAX / 10_000) as usize, u64::MAX % 10_000 + 2),
    ] {
        let mut r = registry("abc", D::Na, false, count);
        r.get_mut(Pdi(1)).unwrap().pdi = Pdi(pdi);
        let mut halted = 0;
        assert!(catch_unwind(AssertUnwindSafe(|| {
            r.apply_validator_disabled("abc", true, |n| *n, |_, _| halted += 1)
                .unwrap();
        }))
        .is_err());
        assert_eq!(halted, 0);
        assert_eq!(state(&r).disabled_state, D::ValidatorDisabled);
    }
    let mut r = registry("abc", D::UserDisabled, false, 0);
    r.get_mut(Pdi(1)).unwrap().pdi = Pdi(usize::MAX);
    r.apply_validator_disabled("abc", true, |n| *n, |_, _| panic!())
        .unwrap();
    let count = u64::MAX % 10_000 + 1;
    let mut r = registry("abc", D::Na, false, count);
    r.get_mut(Pdi(1)).unwrap().pdi = Pdi((u64::MAX / 10_000) as usize);
    let mut last = 0;
    r.apply_validator_disabled("abc", true, |n| *n, |_, asset| last = asset)
        .unwrap();
    assert_eq!(last, u64::MAX);
}

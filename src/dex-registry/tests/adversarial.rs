// SPDX-License-Identifier: MIT
// Target-grounded boundary and adversarial tests for dex-registry (#3920,
// node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        AssetRegistration, AssetRegistrationRoute, DexRegistry, OBSERVED_CLEARINGHOUSE_STRIDE,
        OBSERVED_PERP_DEX_STRIDE, Pdi, RegistryError,
    },
    schema::{DexKind, DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    }
}

fn sample_main() -> DexMetadata {
    DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    }
}

fn sample_hip3(name: &str, deployer: [u8; 20], sub_deployers: SubDeployers) -> DexMetadata {
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 2,
            max_transfer_ntl2: 3,
            max_under_initial_margin_transfer_ntl2: 4,
            daily_px_range: std::num::NonZeroU64::new(5).unwrap(),
            max_n_users_with_positions: 6,
        },
        schema: Box::new(Hip3Schema {
            name: name.to_string(),
            full_name: format!("{name} Full"),
            deployer,
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers,
        }),
        state: Hip3State {
            last_settlement_time: ts(),
            deploy_time: ts(),
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

#[test]
fn observed_node115_strides_and_pdi_bounds() {
    assert_eq!(OBSERVED_PERP_DEX_STRIDE, 0x200);
    assert_eq!(OBSERVED_CLEARINGHOUSE_STRIDE, 0x510);
    assert!(Pdi::MAIN.is_main());
    assert!(!Pdi(1).is_main());

    let reg: DexRegistry<()> = DexRegistry::new();
    assert_eq!(
        reg.get(Pdi::MAIN).unwrap_err(),
        RegistryError::UnknownPdi {
            pdi: Pdi::MAIN,
            len: 0
        }
    );
    assert_eq!(
        reg.get(Pdi(usize::MAX)).unwrap_err(),
        RegistryError::UnknownPdi {
            pdi: Pdi(usize::MAX),
            len: 0
        }
    );
}

#[test]
fn register_asset_helper_prefix_stake_and_creation_class_gates() {
    let deployer = [0x11; 20];
    let caller = [0x22; 20];
    let new_reg = AssetRegistration {
        route: AssetRegistrationRoute::PrepareNew,
        caller,
        deployer,
    };

    // Exact node #115 word_98 bound 0x0ccc_cccc_cccc_cccb when word_90 bit 0 is set.
    assert!(new_reg
        .check_helper_prefix(1, 0x0ccc_cccc_cccc_cccb, 0)
        .is_ok());
    assert_eq!(
        new_reg.check_helper_prefix(1, 0x0ccc_cccc_cccc_cccc, 0),
        Err(RegistryError::RegistrationValueTooLarge)
    );
    // When bit 0 of word_90 is clear, word_98 is not capped.
    assert!(new_reg.check_helper_prefix(2, u64::MAX, 0).is_ok());

    // exchange_tag == 2 rejects PrepareNew for non-zero caller, but not Existing or zero caller.
    assert_eq!(
        new_reg.check_helper_prefix(0, 0, 2),
        Err(RegistryError::RegistrationContextAbsent)
    );
    let zero_caller = AssetRegistration {
        caller: [0; 20],
        ..new_reg
    };
    assert!(zero_caller.check_helper_prefix(0, 0, 2).is_ok());
    let existing = AssetRegistration {
        route: AssetRegistrationRoute::Existing(Pdi(1)),
        ..new_reg
    };
    assert!(existing.check_helper_prefix(0, 0, 2).is_ok());

    // Stake gate selectors: 0 for PrepareNew, 4 for Existing; zero deployer skips callback.
    let mut seen_sel = None;
    let ok_rec = {
        let mut r = [0u8; 112];
        r[0..2].copy_from_slice(&0x01a2_u16.to_le_bytes());
        r
    };
    assert!(new_reg
        .check_registration_stake(|addr, sel| {
            assert_eq!(addr, &deployer);
            seen_sel = Some(sel);
            ok_rec
        })
        .is_ok());
    assert_eq!(seen_sel, Some(0));

    let err_rec = [0x55; 112];
    assert_eq!(
        existing.check_registration_stake(|_, sel| {
            assert_eq!(sel, 4);
            err_rec
        }),
        Err(err_rec)
    );
    let zero_dep = AssetRegistration {
        deployer: [0; 20],
        ..new_reg
    };
    assert!(zero_dep
        .check_registration_stake(|_, _| panic!("zero deployer must skip stake check"))
        .is_ok());

    // Creation class gate: 0|1 always allowed; 4 requires flag_7b8 != 0; others require flag_7b9 != 0.
    assert!(new_reg.check_creation_class(0, 0, |_| 0).is_ok());
    assert!(new_reg.check_creation_class(0, 0, |_| 1).is_ok());
    assert_eq!(
        new_reg.check_creation_class(0, 1, |_| 4),
        Err(RegistryError::RegistrationClassDenied)
    );
    assert!(new_reg.check_creation_class(1, 0, |_| 4).is_ok());
    assert_eq!(
        new_reg.check_creation_class(1, 0, |_| 2),
        Err(RegistryError::RegistrationClassDenied)
    );
    assert!(new_reg.check_creation_class(0, 1, |_| 2).is_ok());
    assert!(existing
        .check_creation_class(0, 0, |_| panic!("existing route must skip class gate"))
        .is_ok());
}

#[test]
fn duplicate_names_and_disabled_state_transitions_enforced() {
    let deployer = [0xaa; 20];
    let sub = [0xbb; 20];
    let outsider = [0xcc; 20];

    let mut reg = DexRegistry::new();
    reg.register_main(sample_main(), ()).unwrap();

    let mut sd = SubDeployers::default();
    sd.grant(Hip3DeployAction::DisableDex, sub);
    let pdi = reg
        .register_hip3(sample_hip3("xyz", deployer, sd), ())
        .unwrap();

    // Duplicate HIP-3 name rejected.
    assert_eq!(
        reg.register_hip3(sample_hip3("xyz", deployer, SubDeployers::default()), ()),
        Err(RegistryError::DuplicateDexName("xyz".to_string()))
    );
    // Main DEX cannot be disabled even by validator override.
    assert_eq!(
        reg.set_disabled_state(Pdi::MAIN, &deployer, DisabledState::UserDisabled, true),
        Err(RegistryError::UnauthorizedDeployer)
    );
    // Sub-deployer with DisableDex can disable once; validator override can escalate and later restore Na.
    assert_eq!(
        reg.set_disabled_state(pdi, &sub, DisabledState::UserDisabled, false),
        Ok(DisabledState::Na)
    );
    assert_eq!(
        reg.set_disabled_state(pdi, &outsider, DisabledState::ValidatorDisabled, true),
        Ok(DisabledState::UserDisabled)
    );
    assert_eq!(
        reg.set_disabled_state(pdi, &outsider, DisabledState::Na, true),
        Ok(DisabledState::ValidatorDisabled)
    );
}

#[test]
fn sub_deployers_grant_revoke_and_dex_kind_rejections() {
    assert_eq!(DexKind::from_name("main"), None);
    assert_eq!(DexKind::from_name("hip3"), None);
    assert_eq!(DexKind::from_name(""), None);

    let deployer = [1; 20];
    let sub = [2; 20];
    let mut sd = SubDeployers::default();
    assert!(sd.is_authorized(&deployer, Hip3DeployAction::SetOracle, &deployer));
    assert!(!sd.is_authorized(&deployer, Hip3DeployAction::SetOracle, &sub));

    sd.grant(Hip3DeployAction::SetOracle, sub);
    assert!(sd.is_authorized(&deployer, Hip3DeployAction::SetOracle, &sub));
    assert!(!sd.is_authorized(&deployer, Hip3DeployAction::HaltTrading, &sub));

    assert!(sd.revoke(Hip3DeployAction::SetOracle, &sub));
    assert!(!sd.revoke(Hip3DeployAction::SetOracle, &sub));
    assert!(sd.permissions.is_empty());
}

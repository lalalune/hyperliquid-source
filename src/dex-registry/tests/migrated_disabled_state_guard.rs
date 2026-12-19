#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, Pdi, RegistryError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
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

fn sample_hip3(
    name: &str,
    deployer: [u8; 20],
    sub_deployers: SubDeployers,
    disabled_state: DisabledState,
) -> DexMetadata {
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
            disabled_state,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

fn disabled_state_of(reg: &DexRegistry<()>, pdi: Pdi) -> DisabledState {
    match &reg.get(pdi).unwrap().metadata {
        DexMetadata::Hip3 { state, .. } => state.disabled_state,
        DexMetadata::Main { .. } => unreachable!(),
    }
}

#[test]
fn deployer_cannot_forge_migrated_state_via_set_disabled_state() {
    let deployer = [0x11; 20];
    let sub = [0x22; 20];
    let mut sd = SubDeployers::default();
    sd.grant(Hip3DeployAction::DisableDex, sub);

    for initial in [DisabledState::Na, DisabledState::UserDisabled] {
        let mut reg = DexRegistry::new();
        reg.register_main(sample_main(), ()).unwrap();
        let pdi = reg
            .register_hip3(sample_hip3("xyz", deployer, sd.clone(), initial), ())
            .unwrap();

        for caller in [deployer, sub] {
            assert_eq!(
                reg.set_disabled_state(pdi, &caller, DisabledState::M, false),
                Err(RegistryError::UnauthorizedDeployer),
                "initial={initial:?}, caller={caller:?}"
            );
            assert_eq!(disabled_state_of(&reg, pdi), initial);
        }
    }
}

#[test]
fn deployer_cannot_undo_migrated_state_via_set_disabled_state() {
    let deployer = [0x11; 20];
    let sub = [0x22; 20];
    let outsider = [0x33; 20];
    let mut sd = SubDeployers::default();
    sd.grant(Hip3DeployAction::DisableDex, sub);

    let mut reg = DexRegistry::new();
    reg.register_main(sample_main(), ()).unwrap();
    let pdi = reg
        .register_hip3(sample_hip3("xyz", deployer, sd, DisabledState::M), ())
        .unwrap();

    for caller in [deployer, sub] {
        assert_eq!(
            reg.set_disabled_state(pdi, &caller, DisabledState::Na, false),
            Err(RegistryError::UnauthorizedDeployer),
            "caller={caller:?}"
        );
        assert_eq!(disabled_state_of(&reg, pdi), DisabledState::M);
    }

    // Validator override can still adjust the state explicitly.
    assert_eq!(
        reg.set_disabled_state(pdi, &outsider, DisabledState::Na, true),
        Ok(DisabledState::M)
    );
    assert_eq!(disabled_state_of(&reg, pdi), DisabledState::Na);
}

use std::collections::BTreeMap;

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{CreationInputs, DexRegistry, Pdi, RegistryError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    sub_deployers::SubDeployers,
};

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}
fn main() {
    let mut reg: DexRegistry<u64> = DexRegistry::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    assert_eq!(reg.register_main(main, 100).unwrap(), Pdi::MAIN);

    let hip3 = DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 2,
            max_transfer_ntl2: 3,
            max_under_initial_margin_transfer_ntl2: 4,
            daily_px_range: std::num::NonZeroU64::new(5).unwrap(),
            max_n_users_with_positions: 6,
        },
        schema: Box::new(Hip3Schema {
            name: "abc".to_string(),
            full_name: "ABC".to_string(),
            deployer: [0; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers: SubDeployers::default(),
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
    };
    reg.register_hip3(hip3.clone(), 200).unwrap();
    use RegistryError::*;
    let mut counts = std::collections::BTreeMap::new();
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        let [n, duplicate, len, id, count, flag, mode, member, expected]: [u64; 9] =
            v.try_into().unwrap();
        let owner = [1 - duplicate as u8; 20];
        let route = reg.route_asset_registration("xyz", 0, &owner).unwrap();
        let full = "é".repeat(len as usize / 2) + if len % 2 == 1 { "x" } else { "" };
        let assets = [!id, id, id];
        let result = reg.after_registration_stake(&route, "xyz", || CreationInputs {
            perp_count: n as usize,
            full_name: &full,
            collateral: id,
            asset_count: count,
            flag_4d: flag as u8,
            exchange_b9a: mode as u8,
            supported_collateral: &assets[..if member == 0 { 1 } else { 3 }],
        });
        let actual = match result {
            Ok(dex_registry::registry::AssetRegistrationRoute::PrepareNew) => 0,
            Err(TooManyPerpDexes) => 1,
            Err(DeployerAlreadyRegistered) => 2,
            Err(DexNameTooLong) => 0x158,
            Err(UnknownCollateral) => 0xfa,
            Err(RegistrationModeDenied) => 0x91,
            Err(NonzeroCollateralDenied) => 0x101,
            Err(UnsupportedCollateral) => 3,
            _ => panic!(),
        };
        assert_eq!(actual, expected, "{line}");
        *counts.entry(actual).or_insert(0usize) += 1;
    }
    println!("matched {counts:?}");
}

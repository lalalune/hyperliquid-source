use std::collections::BTreeMap;

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, Pdi, RegistryError},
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
    use dex_registry::registry::{check_dex_short_name, CreationInputs, CreationNames};
    let new = reg.route_asset_registration("xyz", 0, &[1; 20]).unwrap();
    let mut counts = [0usize; 7];
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.splitn(3, ' ');
        let expected: usize = fields.next().unwrap().parse().unwrap();
        let len: i32 = fields.next().unwrap().parse().unwrap();
        let name = fields.next().unwrap();
        let actual = if len < 0 {
            check_dex_short_name(name) as usize
        } else {
            let full = "x".repeat(len as usize);
            let result = reg.check_registration_metadata(&new, name, || {
                (
                    CreationInputs {
                        perp_count: 2,
                        full_name: &full,
                        collateral: 0,
                        asset_count: 2,
                        flag_4d: 0,
                        exchange_b9a: 3,
                        supported_collateral: &[0],
                    },
                    CreationNames {
                        rows_68: &["abx", "bar"],
                        rows_38: &["abcd", "foo"],
                    },
                )
            });
            match result {
                Err(RegistryError::InvalidDexName(status)) => status as usize,
                Ok(dex_registry::registry::AssetRegistrationRoute::PrepareNew) => 3,
                Err(RegistryError::InvalidDexFullNameLength) => 4,
                Err(RegistryError::DuplicateDexName(n)) if n == name => 5,
                Err(RegistryError::DexNameTooLong) => 6,
                _ => panic!("{result:?}"),
            }
        };
        assert_eq!(actual, expected, "{line}");
        counts[actual] += 1;
    }
    println!("matched {counts:?}");
}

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
    let mut counts = [0usize; 2];
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let expected: u16 = fields.next().unwrap().parse().unwrap();
        let key = [fields.next().unwrap().parse().unwrap(); 20];
        let mut rows = reg.clone();
        for (i, field) in fields.enumerate() {
            let mut item = hip3.clone();
            let DexMetadata::Hip3 { schema, state, .. } = &mut item else {
                unreachable!()
            };
            schema.name = i.to_string();
            state.disabled_state = match &field[..1] {
                "0" => DisabledState::Na,
                "1" => DisabledState::UserDisabled,
                "2" => DisabledState::ValidatorDisabled,
                "3" => DisabledState::M,
                _ => unreachable!(),
            };
            let hex = &field[1..];
            schema.deployer =
                std::array::from_fn(|j| u8::from_str_radix(&hex[j * 2..j * 2 + 2], 16).unwrap());
            rows.register_hip3(item, 200).unwrap();
        }
        let route = rows.route_asset_registration("new", 0, &key).unwrap();
        let actual = match rows.check_creation_deployer(&route, 0, 0, |_| 0) {
            Ok(()) => 0x1a2,
            Err(RegistryError::DeployerAlreadyRegistered) => 0xf0,
            e => panic!("{e:?}"),
        };
        assert_eq!(actual, expected, "{line}");
        counts[usize::from(actual == 0xf0)] += 1;
    }
    assert_eq!(counts.iter().sum::<usize>(), 2 * (1 + 84 + 84 * 84));
    println!("matched [continue, duplicate] {counts:?}");
}

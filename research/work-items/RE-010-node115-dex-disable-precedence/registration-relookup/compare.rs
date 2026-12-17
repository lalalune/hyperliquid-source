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
    let mut second = hip3;
    let DexMetadata::Hip3 { schema, .. } = &mut second else {
        unreachable!()
    };
    schema.name = "def".into();
    reg.register_hip3(second, 300).unwrap();
    let mut counts = [0; 3];
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let tag: u16 = fields.next().unwrap().parse().unwrap();
        let pdi: usize = fields.next().unwrap().parse().unwrap();
        let name = fields.next().unwrap().trim_start_matches('-');
        let key = std::array::from_fn(|i| i as u8);
        for i in 1..=2 {
            let slot = reg.get_mut(Pdi(i)).unwrap();
            slot.pdi = Pdi(i + 10);
            let DexMetadata::Hip3 { schema, state, .. } = &mut slot.metadata else {
                unreachable!()
            };
            schema.name = fields.next().unwrap().into();
            state.disabled_state = DisabledState::M;
            schema.deployer = key;
            let lane: usize = fields.next().unwrap().parse().unwrap();
            if lane < 20 {
                schema.deployer[lane] ^= 128;
            }
        }
        let actual = match reg.resolve_registration_owner(name, &key) {
            Ok(Pdi(n)) => {
                counts[0] += 1;
                (0x1a2, n)
            }
            Err(RegistryError::DexRegistrationMismatch) => {
                counts[1] += 1;
                (0x156, 0)
            }
            Err(RegistryError::RegistrationOwnerMismatch) => {
                counts[2] += 1;
                (0xf4, 0)
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(actual, (tag, pdi), "{line}");
    }
    println!("success/miss/wrong-owner {counts:?}");
}

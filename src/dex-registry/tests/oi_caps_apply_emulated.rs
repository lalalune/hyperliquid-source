//! Replays node #115 `setOpenInterestCaps` apply records against
//! `DexRegistry::apply_open_interest_caps`.
//!
//! `oracle.tsv` is re-derived by running `0x2c44900` with the map insert
//! `0x2dc3ef0` and remove `0x2dcd2b0` from their own bytes in the offline
//! interpreter (packet `research/work-items/RE-010-node115-set-oi-caps-apply`).

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, Pdi, RegistryError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::SubDeployers,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-set-oi-caps-apply/oracle.tsv");

/// `main`, or `ring:` / `tree:` followed by `key:value;...` (`-` when empty).
fn map_of(spec: &str) -> Option<Vec<(u64, u64)>> {
    let (_form, pairs) = spec.split_once(':')?;
    Some(if pairs == "-" {
        Vec::new()
    } else {
        pairs
            .split(';')
            .map(|pair| {
                let (key, value) = pair.split_once(':').unwrap();
                (key.parse().unwrap(), value.parse().unwrap())
            })
            .collect()
    })
}

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}

fn registry(rows: &[Option<Vec<(u64, u64)>>]) -> DexRegistry<u64> {
    let mut reg = DexRegistry::new();
    assert!(rows[0].is_none());
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    };
    reg.register_main(main, 0).unwrap();
    for (i, row) in rows.iter().enumerate().skip(1) {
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
                name: format!("dex{i}"),
                full_name: format!("Dex {i}"),
                deployer: [0x11; 20],
                oracle_updater: None,
                fee_recipient: None,
                asset_to_oi_cap: row.clone().unwrap().into_iter().collect(),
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
        assert_eq!(reg.register_hip3(hip3, i as u64).unwrap(), Pdi(i));
    }
    reg
}

#[test]
fn apply_matches_node115_records() {
    let mut checked = 0;
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, before, caps, outcome, after, _stores, _allocator] = fields[..] else {
            panic!("malformed record {line}");
        };
        let rows: Vec<_> = before.split(' ').map(map_of).collect();
        let caps: Vec<(u64, Option<u64>)> = caps
            .split(';')
            .map(|entry| {
                let (asset, cap) = entry.split_once(':').unwrap();
                (asset.parse().unwrap(), (cap != "-").then(|| cap.parse().unwrap()))
            })
            .collect();
        let mut reg = registry(&rows);
        let result = reg.apply_open_interest_caps(&caps);
        match outcome {
            "ok" => assert_eq!(result, Ok(()), "{name}"),
            "panic:0x156" => assert!(
                matches!(result, Err(RegistryError::UnknownPdi { .. })),
                "{name}: {result:?}"
            ),
            other => panic!("unmapped #115 outcome {other}"),
        }
        for (i, spec) in after.split(' ').enumerate() {
            let pairs = map_of(spec).unwrap();
            // The #115 inserter keeps every ring in ascending key order.
            assert!(pairs.windows(2).all(|w| w[0].0 < w[1].0), "{name} row {i}");
            match &reg.get(Pdi(i)).unwrap().metadata {
                DexMetadata::Main { .. } => assert_eq!(spec, "ring:7:7", "{name}: Main row written"),
                DexMetadata::Hip3 { schema, .. } => {
                    let got: Vec<_> = schema.asset_to_oi_cap.iter().map(|(&k, &v)| (k, v)).collect();
                    assert_eq!(got, pairs, "{name} row {i}");
                }
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 10);
}

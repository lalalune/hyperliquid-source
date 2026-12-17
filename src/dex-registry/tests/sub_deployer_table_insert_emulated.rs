//! Replays node #115 `setSubDeployers` apply records against
//! `DexMetadata::set_sub_deployers` and `SubDeployers::apply_changes`.
//!
//! `oracle.tsv` is re-derived by running the apply step `0x448cad0` (raw 11
//! body, GOT `0x64e7c68`), the change loop `0x469e2e0`, the map entry
//! `0x3cc80a0` with the rank binary search `0x4552d70`, `or_default`
//! `0x3f195e0` with the VecDeque insert `0x4547e30`, the address-set insert
//! and remove, and the empty-set retain `0x3ce9710`, from their own bytes in
//! the offline interpreter (packet
//! `research/work-items/RE-010-node115-sub-deployer-table-insert`). Each
//! record's map is a rank-ordered ring whose address sets are real B-trees.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::{
        encode_sub_deployer_element, Hip3DeployAction, SetSubDeployersError, SubDeployerChange,
        SubDeployers,
    },
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-sub-deployer-table-insert/oracle.tsv");

type Address = [u8; 20];
type Users = BTreeMap<String, Address>;

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}

fn users() -> (Users, Address) {
    let mut table = Users::new();
    let mut deployer = None;
    for line in ORACLE.lines() {
        if let Some(rest) = line.strip_prefix("# user\t") {
            let (name, hex) = rest.split_once('\t').unwrap();
            let bytes: Vec<u8> = (0..40)
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            table.insert(name.to_owned(), bytes.try_into().unwrap());
        } else if let Some(rest) = line.strip_prefix("# deployer (schema+0x70)\t") {
            deployer = Some(rest.to_owned());
        }
    }
    let deployer = table[&deployer.unwrap()];
    (table, deployer)
}

/// `empty` or `action:{u,v} ...` in ring order.
fn map_of(text: &str, table: &Users) -> Vec<(u8, Vec<Address>)> {
    if text == "empty" {
        return Vec::new();
    }
    text.split(' ')
        .map(|entry| {
            let (action, rest) = entry.split_once(':').unwrap();
            let inner = rest.trim_start_matches('{').trim_end_matches('}');
            let set = inner
                .split(',')
                .filter(|u| !u.is_empty())
                .map(|u| table[u])
                .collect();
            (action.parse().unwrap(), set)
        })
        .collect()
}

/// `-` or `+action:user -action:user ...`.
fn changes_of(text: &str, table: &Users) -> Vec<SubDeployerChange> {
    if text == "-" {
        return Vec::new();
    }
    text.split(' ')
        .map(|item| {
            let allowed = item.starts_with('+');
            let (action, user) = item[1..].split_once(':').unwrap();
            SubDeployerChange {
                action: Hip3DeployAction::from_tag(action.parse().unwrap()).unwrap(),
                user: table[user],
                allowed,
            }
        })
        .collect()
}

fn listed(table: &SubDeployers) -> Vec<(u8, Vec<Address>)> {
    table
        .permissions
        .iter()
        .map(|(&action, users)| (action as u8, users.iter().copied().collect()))
        .collect()
}

fn metadata(row: &str, sub_deployers: SubDeployers, deployer: Address) -> DexMetadata {
    if row == "main" {
        return DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
            assets_at_open_interest_cap: BTreeSet::new(),
        };
    }
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 2,
            max_transfer_ntl2: 3,
            max_under_initial_margin_transfer_ntl2: 4,
            daily_px_range: NonZeroU64::new(5).unwrap(),
            max_n_users_with_positions: 6,
        },
        schema: Box::new(Hip3Schema {
            name: "abc".to_owned(),
            full_name: "Dex abc".to_owned(),
            deployer,
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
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

fn table_of(meta: &DexMetadata) -> Option<&SubDeployers> {
    match meta {
        DexMetadata::Hip3 { schema, .. } => Some(&schema.sub_deployers),
        DexMetadata::Main { .. } => None,
    }
}

#[test]
fn set_sub_deployers_matches_node115_records() {
    let (table, deployer) = users();
    let mut checked = 0;
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, row, _ring, before, items, outcome, after] = fields[..] else {
            panic!("malformed record {line}");
        };
        let before = map_of(before, &table);
        let decoded = SubDeployers::from_entries(before.iter().map(|(action, users)| {
            (
                Hip3DeployAction::from_tag(*action).unwrap(),
                users.iter().copied().collect(),
            )
        }))
        .unwrap();
        // The record's ring is in the rank order the binary search needs.
        assert_eq!(listed(&decoded), before, "{name}: ring order");
        let changes = changes_of(items, &table);
        let mut meta = metadata(row, decoded.clone(), deployer);
        let result = meta.set_sub_deployers(&changes);
        match outcome {
            "0x1a2" => {
                assert_eq!(result, Ok(()), "{name}");
                let got = table_of(&meta).unwrap();
                let want = map_of(after, &table);
                assert_eq!(listed(got), want, "{name}");
                // The serializer walks the new table in the same order.
                let mut expected = Vec::new();
                dex_registry::msgpack::write_array_len(&mut expected, want.len());
                for (action, users) in &want {
                    encode_sub_deployer_element(
                        &mut expected,
                        Hip3DeployAction::from_tag(*action).unwrap(),
                        &users.iter().copied().collect::<BTreeSet<_>>(),
                    );
                }
                let mut bytes = Vec::new();
                got.encode_msgpack(&mut bytes);
                assert_eq!(bytes, expected, "{name}");
                // The pure form gives the same table.
                assert_eq!(decoded.apply_changes(&deployer, &changes).as_ref(), Ok(got), "{name}");
            }
            _ => {
                let err = result.expect_err(name);
                let (tag, message) = outcome
                    .split_once(':')
                    .map_or((outcome, None), |(t, m)| (t, Some(m)));
                assert_eq!(format!("{:#x}", err.tag()), tag, "{name}: {err:?}");
                assert_eq!(err.message(), message, "{name}");
                assert_eq!(after, "unchanged", "{name}");
                if err == SetSubDeployersError::MainDex {
                    assert!(table_of(&meta).is_none(), "{name}");
                } else {
                    assert_eq!(table_of(&meta), Some(&decoded), "{name}: table changed");
                }
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 38);
}

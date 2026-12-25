//! Replays the #115 runs of raw 12 (`setMarginModes`) against
//! `DexRegistry::set_margin_modes`. Each record of `oracle.tsv` comes from the
//! deploy dispatcher `0x2c47660` run from its entry to its return (packet
//! `research/work-items/RE-007-i3920-set-margin-modes`).

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        asset::{AssetMetadata, AssetRecord},
        DexRegistry, MarginModeError, Pdi, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-margin-modes/oracle.tsv");

type Address = [u8; 20];

fn users() -> BTreeMap<&'static str, Address> {
    ORACLE
        .lines()
        .filter_map(|line| line.strip_prefix("# user\t")?.split_once('\t'))
        .map(|(name, hex)| {
            let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            (name, std::array::from_fn(byte))
        })
        .collect()
}

/// `abc:Y*96` is `abc:` and 96 times `Y`.
fn coin_of(spec: &str) -> String {
    match spec.split_once('*') {
        Some((head, count)) => {
            let (head, last) = head.split_at(head.len() - 1);
            head.to_owned() + &last.repeat(count.parse().unwrap())
        }
        None => spec.to_owned(),
    }
}

fn hip3(users: &BTreeMap<&str, Address>, name: &str, state: &str, grants: &str) -> DexMetadata {
    use DisabledState::{Na, UserDisabled, ValidatorDisabled, M};
    let time = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    };
    let grants = grants.split('+').filter(|g| *g != "-").map(|grant| {
        let (action, user) = grant.split_once(':').unwrap();
        let action = Hip3DeployAction::from_tag(action.parse().unwrap()).unwrap();
        (action, BTreeSet::from([users[user]]))
    });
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
            full_name: "Test".into(),
            deployer: users["Z"],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: SubDeployers::from_entries(grants).unwrap(),
        }),
        state: Hip3State {
            last_settlement_time: time,
            deploy_time: time,
            n_reserve_deployments_used: 0,
            disabled_state: [Na, UserDisabled, ValidatorDisabled, M]
                [state.parse::<usize>().unwrap()],
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

fn status(error: &MarginModeError) -> &'static str {
    use MarginModeError::*;
    match error {
        TooManyEntries | CoinTooLong => "0x158",
        UnknownDex => "0x156",
        UnknownCoin(_) => "0x68",
        NotOneDex => "0xf8",
        CrossNotSupported | NormalModeFixed => "0xf0",
        Registry(RegistryError::DexDisabled(_)) => "0x178",
        Registry(RegistryError::UnauthorizedDeployer) => "0xf4",
        Registry(other) => panic!("{other:?}"),
    }
}

/// Everything but the modes, and the modes of every row.
fn state(registry: &DexRegistry<AssetMetadata>) -> (Vec<Vec<u8>>, String) {
    let rest = registry
        .iter()
        .map(|slot| {
            let mut out = Vec::new();
            slot.metadata.encode_msgpack(WireMode::Map, &mut out);
            for record in &slot.clearinghouse.records {
                out.extend(&record.name);
                out.extend(record.key.to_le_bytes());
                out.push(record.decimals);
            }
            out
        })
        .collect();
    let modes: Vec<String> = registry
        .iter()
        .map(|slot| {
            let records = &slot.clearinghouse.records;
            let modes: Vec<_> = records.iter().map(|r| r.flag.to_string()).collect();
            modes.join(",")
        })
        .collect();
    (rest, modes.join(" "))
}

#[test]
fn set_margin_modes_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [label, rows, caller, entries, _, no_cross, result, after] = fields[..] else {
            panic!("malformed record {line}");
        };
        let mut registry = DexRegistry::new();
        for (index, row) in rows.split("; ").enumerate() {
            let fields: Vec<&str> = row.split(',').collect();
            let [name, kind, disabled, assets, grants] = fields[..] else {
                panic!("{label}: row {row}");
            };
            let records = assets.split('+').enumerate().map(|(key, asset)| {
                let (coin, mode) = asset.rsplit_once(':').unwrap();
                AssetRecord {
                    name: coin_of(coin).into_bytes(),
                    key: key as u32,
                    flag: mode.parse().unwrap(),
                    decimals: 2,
                }
            });
            let assets = AssetMetadata {
                pdi: Pdi(index),
                records: records.collect(),
            };
            if index == 0 {
                assert_eq!(kind, "main", "{label}");
                let main = DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                };
                registry.register_main(main, assets).unwrap();
            } else {
                let metadata = hip3(&users, name, disabled, grants);
                registry.register_hip3(metadata, assets).unwrap();
            }
        }
        let mut entries: Vec<(String, u8)> = entries
            .split(' ')
            .filter_map(|entry| entry.split_once('='))
            .map(|(coin, mode)| (coin_of(coin), mode.parse().unwrap()))
            .collect();
        entries.sort();
        let entries: Vec<_> = entries.iter().map(|(c, m)| (c.as_str(), *m)).collect();
        let before = state(&registry);
        let got = registry.set_margin_modes(&users[caller], &entries, no_cross == "1", |a| a);
        let got = match &got {
            Ok(()) => "0xe".to_owned(),
            Err(error) => match error.message() {
                Some(text) => format!("0xf:{} {text}", status(error)),
                None => format!("0xf:{}", status(error)),
            },
        };
        assert_eq!(got, result, "{label}");
        let now = state(&registry);
        assert_eq!(now.0, before.0, "{label}");
        assert_eq!(now.1, after, "{label}");
        if got != "0xe" {
            assert_eq!(now.1, before.1, "{label}: a refusal changed a mode");
        }
        *results.entry(result[..result.len().min(9)].into()).or_default() += 1;
    }
    let want = [
        ("0xe", 20),
        ("0xf:0x156", 1),
        ("0xf:0x158", 2),
        ("0xf:0x178", 4),
        ("0xf:0x68", 5),
        ("0xf:0xf0 ", 13),
        ("0xf:0xf4", 6),
        ("0xf:0xf8", 6),
    ];
    let want = want.map(|(result, count)| (result.to_owned(), count));
    assert_eq!(results.into_iter().collect::<Vec<_>>(), want);
}

#[test]
fn entry_bound_comes_first() {
    let mut registry = DexRegistry::<AssetMetadata>::new();
    let mut run = |n| registry.set_margin_modes(&[0; 20], &vec![("qqq:X", 1); n], false, |a| a);
    assert_eq!(run(10_001), Err(MarginModeError::TooManyEntries));
    assert_eq!(run(10_000), Err(MarginModeError::UnknownDex));
}

//! Replays the #115 runs of raw 6 (`setMarginTableIds`) against
//! `DexRegistry::set_margin_table_ids`. Each record of `oracle.tsv` comes from
//! the deploy dispatcher `0x2c47660` run from its entry until it returns or
//! panics (packet `research/work-items/RE-007-i3920-set-margin-table-ids`).

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        asset::{AssetMetadata, AssetRecord},
        margin_table_ids::MarginTableIdError,
        tables::{IndexedMetadata, MarginTables},
        DexRegistry, Pdi, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-margin-table-ids/oracle.tsv");

type Address = [u8; 20];
type Row = IndexedMetadata<()>;

fn users() -> BTreeMap<&'static str, Address> {
    let hex = |hex: &str| {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    };
    let user = |line: &'static str| line.strip_prefix("# user\t")?.split_once('\t');
    ORACLE
        .lines()
        .filter_map(user)
        .map(|(name, text)| (name, hex(text)))
        .collect()
}

/// `abc:Y*96` is `abc:` and 96 times `Y`.
fn expand(spec: &str) -> String {
    let Some((head, count)) = spec.split_once('*') else {
        return spec.into();
    };
    let (head, last) = head.split_at(head.len() - 1);
    head.to_owned() + &last.repeat(count.parse().unwrap())
}

fn list(text: &str) -> impl Iterator<Item = &str> {
    text.split('+').filter(|item| *item != "-")
}

fn hip3(users: &BTreeMap<&str, Address>, name: &str, state: &str, grants: &str) -> DexMetadata {
    use DisabledState::{Na, UserDisabled, ValidatorDisabled, M};
    let date = Date::new(2026, 104).unwrap();
    let time = Timestamp {
        date,
        time: Time::new(12 * 3600, 0).unwrap(),
    };
    let grants = list(grants).map(|grant| {
        let (action, user) = grant.split_once(':').unwrap();
        (
            Hip3DeployAction::from_tag(action.parse().unwrap()).unwrap(),
            BTreeSet::from([users[user]]),
        )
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

fn registry(users: &BTreeMap<&str, Address>, rows: &str, tree: bool) -> DexRegistry<Row> {
    let mut registry = DexRegistry::new();
    for (index, row) in rows.split("; ").enumerate() {
        let [name, kind, disabled, assets, grants, tables] = row.split(',').collect::<Vec<_>>()[..]
        else {
            panic!("row {row}");
        };
        let record = |text: &str| {
            let (coin, id) = text.rsplit_once(':').unwrap();
            AssetRecord {
                name: expand(coin).into_bytes(),
                key: id.parse().unwrap(),
                flag: 1,
                decimals: 2,
            }
        };
        let ids = list(tables).map(|table| (table.split_once('=').unwrap().0.parse().unwrap(), ()));
        let row = IndexedMetadata {
            assets: AssetMetadata {
                pdi: Pdi(index),
                records: list(assets).map(record).collect(),
            },
            tables: if tree {
                MarginTables::Tree(ids.collect())
            } else {
                MarginTables::Flat(ids.collect())
            },
        };
        if index == 0 {
            assert_eq!(kind, "main");
            let main = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            };
            registry.register_main(main, row).unwrap();
        } else {
            registry
                .register_hip3(hip3(users, name, disabled, grants), row)
                .unwrap();
        }
    }
    registry
}

fn status(error: &MarginTableIdError) -> String {
    use MarginTableIdError::*;
    match error {
        Coins(error) => format!("0xf:{:#x}", error.tag()),
        UnknownTable(None) => "0xf:0x16a -".into(),
        UnknownTable(Some(id)) => format!("0xf:0x16a {id}"),
        EmptyTable => "panic".into(),
        Registry(RegistryError::DexDisabled(_)) => "0xf:0x178".into(),
        Registry(RegistryError::UnauthorizedDeployer) => "0xf:0xf4".into(),
        Registry(other) => panic!("{other:?}"),
    }
}

fn ids(registry: &DexRegistry<Row>) -> String {
    let row = |row: &Row| {
        row.assets
            .records
            .iter()
            .map(|r| r.key.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    registry
        .iter()
        .map(|slot| row(&slot.clearinghouse))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Everything but the IDs.
fn rest(registry: &DexRegistry<Row>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for slot in registry.iter() {
        let mut row = Vec::new();
        slot.metadata.encode_msgpack(WireMode::Map, &mut row);
        for record in &slot.clearinghouse.assets.records {
            row.extend(&record.name);
            row.extend([record.flag, record.decimals]);
        }
        out.push(row);
    }
    out
}

#[test]
fn set_margin_table_ids_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, rows, caller, entries, map, want, after] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed record {line}");
        };
        let mut registry = registry(&users, rows, map == "tree");
        let (kept, before) = (rest(&registry), ids(&registry));
        let entry = |entry: &str| {
            let (coin, id) = entry.rsplit_once('=')?;
            Some((expand(coin), id.parse::<u32>().unwrap()))
        };
        let mut entries: Vec<_> = entries.split(' ').filter_map(entry).collect();
        entries.sort();
        let entries: Vec<_> = entries
            .iter()
            .map(|(coin, id)| (coin.as_str(), *id))
            .collect();
        let result = registry.set_margin_table_ids(&users[caller], &entries, |row| row);
        let got = result.as_ref().map_or_else(status, |()| "0xe".into());
        assert_eq!(got, want, "{label}");
        // The target stores the ID that makes it panic; nothing survives that.
        assert_eq!(
            ids(&registry),
            if got == "0xe" { after.into() } else { before },
            "{label}"
        );
        assert_eq!(rest(&registry), kept, "{label}");
        *results
            .entry(got.split(' ').next().unwrap().into())
            .or_default() += 1;
    }
    let results: Vec<_> = results
        .iter()
        .map(|(result, count)| (result.as_str(), *count))
        .collect();
    assert_eq!(
        results,
        [
            ("0xe", 28),
            ("0xf:0x156", 1),
            ("0xf:0x158", 1),
            ("0xf:0x16a", 19),
            ("0xf:0x178", 4),
            ("0xf:0x68", 3),
            ("0xf:0xf4", 6),
            ("0xf:0xf8", 5),
            ("panic", 12),
        ]
    );
}

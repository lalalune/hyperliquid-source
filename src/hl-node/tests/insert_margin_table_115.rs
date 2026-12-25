//! Replays the #115 runs of raw 4 (`insertMarginTable`) against
//! `DexRegistry::insert_margin_table` and the table store of the node. Each
//! record of `oracle.tsv` comes from the deploy dispatcher `0x2c47660` run from
//! its entry to its return (packet
//! `research/work-items/RE-007-i3920-insert-margin-table`).

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::margin_table_registration::{RawMarginTable, RawMarginTier, RegistrationError};
use clearinghouse::margin_tiers::{TierRow, TierStorage};
use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, RegistryError, margin_table_ids::InsertTableError, tables::MarginTables},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3StarState, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

#[allow(dead_code)]
#[path = "../src/perp_deploy/margin_tables.rs"]
mod margin_tables;
use margin_tables::{Table, Tables, insert};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-insert-margin-table/oracle.tsv");
/// The word +0x58 of row 0 in the image; each row has its own.
const WORD: u64 = 700;

type Address = [u8; 20];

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

/// `d*96` is 96 times `d`, and `""` is empty.
fn expand(spec: &str) -> String {
    match spec.split_once('*') {
        Some((byte, count)) => byte.repeat(count.parse().unwrap()),
        None if spec == "\"\"" => String::new(),
        None => spec.into(),
    }
}

fn raw_tiers(spec: &str) -> Vec<RawMarginTier> {
    let tier = |tier: &str| {
        let (lower, leverage) = tier.split_once(':').unwrap();
        RawMarginTier {
            lower_bound: lower.parse().unwrap(),
            max_leverage: leverage.parse().unwrap(),
        }
    };
    spec.split([',', '/']).filter(|t| !t.is_empty()).map(tier).collect()
}

/// The tables that the image starts with. Their names, deductions and words
/// are never read. More than ten of them are written `first..last=tiers`.
fn tables(spec: &str) -> Tables {
    let table = |tiers: &str| {
        let raw = RawMarginTable {
            description: String::new(),
            margin_tiers: raw_tiers(tiers),
        };
        Table(clearinghouse::margin_table_registration::validate_margin_table(raw, 0).unwrap())
    };
    let mut rows = std::collections::VecDeque::new();
    for part in spec.split('+').filter(|part| *part != "-") {
        let (ids, tiers) = part.split_once('=').unwrap();
        let (first, last) = ids.split_once("..").unwrap_or((ids, ids));
        for id in first.parse::<u32>().unwrap()..=last.parse().unwrap() {
            rows.push_back((id, table(tiers)));
        }
    }
    MarginTables::Flat(rows)
}

fn metadata(users: &BTreeMap<&str, Address>, row: [&str; 4]) -> DexMetadata {
    use DisabledState::{M, Na, UserDisabled, ValidatorDisabled};
    let [name, kind, state, grants] = row;
    let time = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    };
    let grants = grants.split('+').filter(|g| *g != "-").map(|grant| {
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
            name: expand(name),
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
        ss: (kind == "star").then(|| {
            let mut out = Vec::new();
            Hip3StarState::default().encode_msgpack(WireMode::Map, &mut out);
            out
        }),
        df: None,
    }
}

fn result(error: &InsertTableError<RegistrationError>) -> String {
    let status = match error {
        InsertTableError::Table(error) => {
            if let RegistrationError::InvalidNewMarginTable(reason) = error {
                return format!("0xf:0x16b {reason}");
            }
            error.tag()
        }
        InsertTableError::Registry(error) => match error {
            RegistryError::DexNameTooLong => 0x158,
            RegistryError::DexRegistrationMismatch => 0x156,
            RegistryError::DexDisabled(_) => 0x178,
            RegistryError::UnauthorizedDeployer => 0xf4,
            other => panic!("{other:?}"),
        },
    };
    format!("0xf:{status:#x}")
}

/// The store of each row in the form of the records.
fn stores(registry: &DexRegistry<Tables>, known: &[BTreeSet<u32>]) -> String {
    let table = |id: &u32, Table(table): &Table| {
        let tier = |(lower, row): (&u64, &TierRow)| {
            let upper = if row.prefix[0] == 0 {
                String::new()
            } else {
                format!(":{}", row.prefix[1])
            };
            format!("{lower}:{}:{}{upper}", row.leverage, row.deduction)
        };
        let TierStorage::Flat(rows) = &table.tiers else {
            panic!("a tier tree")
        };
        let tiers: Vec<_> = rows.iter().map(|(lower, row)| tier((lower, row))).collect();
        let name = match table.name.len() {
            0 => "\"\"".into(),
            1..=10 => table.name.clone(),
            n => format!("{}*{n}", &table.name[..1]),
        };
        format!(" {id}={name}|{}|{}", tiers.join(","), table.metadata)
    };
    let store = |(tables, known): (&Tables, &BTreeSet<u32>)| {
        let kind = match tables {
            MarginTables::Flat(_) => "",
            MarginTables::Tree(_) => "tree ",
        };
        let rows = margin_tables::rows(tables);
        let new = rows.iter().filter(|(id, _)| !known.contains(id));
        let new: String = new.map(|(id, t)| table(id, t)).collect();
        format!("{kind}{}{new}", rows.len())
    };
    let rows = registry.iter().map(|slot| &slot.clearinghouse).zip(known);
    rows.map(store).collect::<Vec<_>>().join(" / ")
}

/// The rows without their stores.
fn rest(registry: &DexRegistry<Tables>) -> Vec<Vec<u8>> {
    let row = |slot: &dex_registry::registry::PerpDexSlot<Tables>| {
        let mut out = Vec::new();
        slot.metadata.encode_msgpack(WireMode::Map, &mut out);
        out
    };
    registry.iter().map(row).collect()
}

#[test]
fn insert_margin_table_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, rows, caller, dex, actions, want] = line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed record {line}");
        };
        let mut registry = DexRegistry::new();
        let mut known = Vec::new();
        for (index, row) in rows.split("; ").enumerate() {
            let [name, kind, state, grants, spec] = row.split(',').collect::<Vec<_>>()[..] else {
                panic!("row {row}");
            };
            let tables = tables(spec);
            let MarginTables::Flat(ids) = &tables else {
                unreachable!()
            };
            known.push(ids.iter().map(|(id, _)| *id).collect());
            if index == 0 {
                let main = DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                };
                registry.register_main(main, tables).unwrap();
            } else {
                let metadata = metadata(&users, [name, kind, state, grants]);
                registry.register_hip3(metadata, tables).unwrap();
            }
        }
        let kept = rest(&registry);
        let dex = expand(dex);
        let word = registry.pdi_by_name(&dex).map_or(0, |pdi| WORD + pdi.0 as u64);
        let mut want = want.split("; ");
        for action in actions.split("; ") {
            let (description, tiers) = action.split_once(' ').unwrap();
            let raw = RawMarginTable {
                description: expand(description),
                margin_tiers: raw_tiers(tiers),
            };
            let before = stores(&registry, &known);
            let got = registry.insert_margin_table(&users[caller], &dex, |tables| {
                insert(tables, raw, word)
            });
            let got = got.as_ref().map_or_else(result, |()| "0xe".to_owned());
            let after = stores(&registry, &known);
            let after = if after == before { "=" } else { &after };
            assert!(got == "0xe" || after == "=", "{label}: {action}");
            assert_eq!(
                format!("{got} -> {after}"),
                want.next().unwrap(),
                "{label}: {action}"
            );
            let code = got.split(' ').next().unwrap();
            *results.entry(code.to_owned()).or_default() += 1;
        }
        assert_eq!(want.next(), None, "{label}");
        assert_eq!(rest(&registry), kept, "{label}");
    }
    let count = |code: &str| results.get(code).copied().unwrap_or(0);
    let codes = [
        "0xe",
        "0xf:0x42",
        "0xf:0x154",
        "0xf:0x156",
        "0xf:0x158",
        "0xf:0x16b",
        "0xf:0x16c",
        "0xf:0x16d",
        "0xf:0x178",
        "0xf:0x17b",
        "0xf:0xf4",
    ];
    assert_eq!(codes.map(count), [50, 8, 5, 2, 4, 21, 3, 9, 3, 3, 4]);
    assert_eq!(results.values().sum::<usize>(), 112);
}

//! Replays the #115 runs of raw 8, 9 and 10 (`setFundingMultipliers`,
//! `setFundingInterestRates`, `setFundingClamps`) against
//! `DexRegistry::set_funding_values`. Each record of `oracle.tsv` comes from
//! the deploy dispatcher `0x2c47660` run from its entry to its return (packet
//! `research/work-items/RE-007-i3920-set-funding-values`).

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::accounts::decimal_f64;
use action_dispatch::selection::DispatchError;
use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        DexRegistry, Pdi, RegistryError,
        asset::{AssetMetadata, AssetRecord},
        funding::{FundingSetting, FundingValueError, FundingValues},
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-funding-values/oracle.tsv");

type Address = [u8; 20];

struct Row {
    assets: AssetMetadata,
    funding: FundingValues,
}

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

fn metadata(users: &BTreeMap<&str, Address>, name: &str, state: &str, grants: &str) -> DexMetadata {
    use DisabledState::{M, Na, UserDisabled, ValidatorDisabled};
    let date = Date::new(2026, 104).unwrap();
    let time = Timestamp {
        date,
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

fn number(text: &str) -> Result<f64, u16> {
    decimal_f64(text).map_err(|error| match error {
        DispatchError::Rejected(tag) => tag,
        other => panic!("{other:?}"),
    })
}

fn status(error: &FundingValueError) -> u16 {
    use FundingValueError::*;
    match error {
        Coins(error) => error.tag(),
        TextTooLong => 0x158,
        BadNumber(tag) => *tag,
        OutOfRange(_) => 0xf0,
        Registry(RegistryError::DexDisabled(_)) => 0x178,
        Registry(RegistryError::UnauthorizedDeployer) => 0xf4,
        Registry(other) => panic!("{other:?}"),
    }
}

/// Everything but the funding values.
fn rest(registry: &DexRegistry<Row>) -> Vec<Vec<u8>> {
    let row = |slot: &dex_registry::registry::PerpDexSlot<Row>| {
        let mut out = Vec::new();
        slot.metadata.encode_msgpack(WireMode::Map, &mut out);
        for record in &slot.clearinghouse.assets.records {
            out.extend(&record.name);
            out.extend(record.key.to_le_bytes());
            out.extend([record.flag, record.decimals]);
        }
        out
    };
    registry.iter().map(row).collect()
}

fn values(registry: &DexRegistry<Row>) -> String {
    let map = |funding: &FundingValues, setting| {
        let entries = funding.entries(setting).iter();
        let entries: Vec<_> = entries
            .map(|(k, v)| format!("{k}={:016x}", v.to_bits()))
            .collect();
        if entries.is_empty() {
            "-".into()
        } else {
            entries.join(" ")
        }
    };
    let row = |funding| {
        FundingSetting::ALL
            .map(|setting| map(funding, setting))
            .join("|")
    };
    registry
        .iter()
        .map(|slot| row(&slot.clearinghouse.funding))
        .collect::<Vec<_>>()
        .join("; ")
}

fn registry(users: &BTreeMap<&str, Address>, rows: &str) -> DexRegistry<Row> {
    let mut registry = DexRegistry::new();
    for (index, row) in rows.split("; ").enumerate() {
        let [name, kind, disabled, assets, grants] = row.split(',').collect::<Vec<_>>()[..] else {
            panic!("row {row}");
        };
        let record = |(key, coin)| AssetRecord {
            name: expand(coin).into_bytes(),
            key: key as u32,
            flag: 1,
            decimals: 2,
        };
        let records = assets.split('+').enumerate().map(record).collect();
        let row = Row {
            assets: AssetMetadata {
                pdi: Pdi(index),
                records,
            },
            funding: FundingValues::default(),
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
                .register_hip3(metadata(users, name, disabled, grants), row)
                .unwrap();
        }
    }
    registry
}

#[test]
fn set_funding_values_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, rows, caller, actions, _, want, after] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed record {line}");
        };
        let mut registry = registry(&users, rows);
        let before = rest(&registry);
        let mut got = Vec::new();
        for action in actions.split("; ") {
            let (raw, entries) = action.split_once(' ').unwrap();
            let setting = FundingSetting::ALL[raw.parse::<usize>().unwrap() - 8];
            let entries = entries.split(' ').filter_map(|entry| entry.split_once('='));
            let mut entries: Vec<_> = entries
                .map(|(coin, text)| (expand(coin), expand(text)))
                .collect();
            entries.sort();
            let entries: Vec<_> = entries
                .iter()
                .map(|(c, t)| (c.as_str(), t.as_str()))
                .collect();
            let kept = values(&registry);
            let result = registry.set_funding_values(
                &users[caller],
                setting,
                &entries,
                number,
                |row| &mut row.assets,
                |row| &mut row.funding,
            );
            let text = match &result {
                Ok(()) => "0xe".to_owned(),
                Err(error) => {
                    assert_eq!(
                        values(&registry),
                        kept,
                        "{label}: a refusal changed a value"
                    );
                    let message = error
                        .message()
                        .map_or(String::new(), |text| format!(" {text}"));
                    format!("0xf:{:#x}{message}", status(error))
                }
            };
            *results.entry(text.clone()).or_default() += 1;
            got.push(text);
        }
        assert_eq!(got.join("; "), want, "{label}: {actions}");
        assert_eq!(values(&registry), after, "{label}: {actions}");
        assert_eq!(rest(&registry), before, "{label}: {actions}");
    }
    let count = |result: &str| results.get(result).copied().unwrap_or(0);
    assert_eq!(
        [
            "0xe",
            "0xf:0x68",
            "0xf:0x156",
            "0xf:0x158",
            "0xf:0x178",
            "0xf:0xb0",
            "0xf:0xf4",
            "0xf:0xf8"
        ]
        .map(count),
        [93, 3, 1, 3, 4, 20, 7, 4]
    );
    assert_eq!(results.values().sum::<usize>(), 152);
}

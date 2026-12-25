//! Replays the #115 runs of raw 5 (`setFeeRecipient`) against
//! `DexRegistry::set_fee_recipient`. Each record of `oracle.tsv` comes from the
//! deploy dispatcher `0x2c47660` run from its entry to its return (packet
//! `research/work-items/RE-007-i3920-set-fee-recipient`).

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, FeeRecipientAccount, RegistryError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-fee-recipient/oracle.tsv");

type Address = [u8; 20];
type Users = BTreeMap<&'static str, Address>;

fn users() -> Users {
    ORACLE
        .lines()
        .filter_map(|line| line.strip_prefix("# user\t")?.split_once('\t'))
        .map(|(name, hex)| {
            let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            (name, std::array::from_fn(byte))
        })
        .collect()
}

/// `""`, `N*100` (100 bytes of `N`) or the name itself.
fn name_of(spec: &str) -> String {
    match spec.split_once('*') {
        _ if spec == "\"\"" => String::new(),
        Some((byte, count)) => byte.repeat(count.parse().unwrap()),
        None => spec.to_owned(),
    }
}

fn hip3(users: &Users, fields: &[&str]) -> DexMetadata {
    use DisabledState::{Na, UserDisabled, ValidatorDisabled, M};
    let [name, "hip3", state, _, grants, fee] = *fields else {
        panic!("row {fields:?}");
    };
    let time = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    };
    let mut entries: BTreeMap<u8, BTreeSet<Address>> = BTreeMap::new();
    for grant in grants.split('+').filter(|g| *g != "-") {
        let (action, user) = grant.split_once(':').unwrap();
        entries
            .entry(action.parse().unwrap())
            .or_default()
            .insert(users[user]);
    }
    let entries = entries
        .into_iter()
        .map(|(action, set)| (Hip3DeployAction::from_tag(action).unwrap(), set));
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
            name: name_of(name),
            full_name: "Test".into(),
            deployer: users["Z"],
            oracle_updater: None,
            fee_recipient: (fee != "-").then(|| users[fee]),
            asset_to_oi_cap: Default::default(),
            sub_deployers: SubDeployers::from_entries(entries).unwrap(),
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

/// Every row as the checkpoint writes it.
fn encoded(registry: &DexRegistry<()>) -> Vec<Vec<u8>> {
    registry
        .iter()
        .map(|slot| {
            let mut out = Vec::new();
            slot.metadata.encode_msgpack(WireMode::Map, &mut out);
            out
        })
        .collect()
}

fn status(error: &RegistryError) -> &'static str {
    match error {
        RegistryError::DexNameTooLong => "0x158",
        RegistryError::DexRegistrationMismatch => "0x156",
        RegistryError::DexDisabled(_) => "0x178",
        RegistryError::UnauthorizedDeployer => "0xf4",
        RegistryError::InvalidFeeRecipient => "0x179",
        RegistryError::RegistrationClassDenied => "0x180",
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_fee_recipient_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<&str, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [label, rows, caller, dex, to, spot, vaults, _, classes, flags, result, after] =
            fields[..]
        else {
            panic!("malformed record {line}");
        };
        let mut registry = DexRegistry::new();
        // A user state in any row counts, whichever DEX the action names.
        let mut has_state = spot.split(' ').any(|user| user == to);
        let mut fees = Vec::new();
        for (index, row) in rows.split("; ").enumerate() {
            let fields: Vec<&str> = row.split(',').collect();
            has_state |= fields[3].split('+').any(|user| user == to);
            if index == 0 {
                assert_eq!(fields[1], "main", "{label}");
                let main = DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                };
                registry.register_main(main, ()).unwrap();
            } else {
                registry.register_hip3(hip3(&users, &fields), ()).unwrap();
                fees.push(fields[5]);
            }
        }
        let class = classes
            .split(' ')
            .filter_map(|record| record.split_once(':'))
            .find(|(user, _)| *user == to)
            .map_or(0, |(_, class)| class.parse().unwrap());
        let (flag_7b8, flag_7b9) = flags.split_once(' ').unwrap();
        let account = FeeRecipientAccount {
            has_state,
            is_vault: vaults.split(' ').any(|user| user == to),
            class,
            flag_7b8: flag_7b8.parse().unwrap(),
            flag_7b9: flag_7b9.parse().unwrap(),
        };
        let mut want = registry.clone();
        let got =
            registry.set_fee_recipient(&users[caller], &name_of(dex), users[to], account);
        let got = match &got {
            Ok(()) => "0xe".to_owned(),
            Err(error) => format!("0xf:{}", status(error)),
        };
        assert_eq!(got, result, "{label}");
        let now: Vec<&str> = after.split(' ').collect();
        assert_eq!(now.len(), fees.len(), "{label}");
        if got != "0xe" {
            assert_eq!(now, fees, "{label}: a refusal changed a row");
        }
        for (index, fee) in now.iter().enumerate() {
            let slot = want.get_mut(dex_registry::registry::Pdi(index + 1)).unwrap();
            let DexMetadata::Hip3 { schema, .. } = &mut slot.metadata else {
                panic!("{label}")
            };
            schema.fee_recipient = (*fee != "-").then(|| users[fee]);
        }
        assert_eq!(encoded(&registry), encoded(&want), "{label}");
        *results.entry(result).or_default() += 1;
    }
    let want = [
        ("0xe", 42),
        ("0xf:0x156", 2),
        ("0xf:0x158", 2),
        ("0xf:0x178", 4),
        ("0xf:0x179", 18),
        ("0xf:0x180", 11),
        ("0xf:0xf4", 5),
    ];
    assert_eq!(results.into_iter().collect::<Vec<_>>(), want);
}

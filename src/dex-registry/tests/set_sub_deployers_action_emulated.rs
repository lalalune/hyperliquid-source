//! Replays node #115 raw 11 (`setSubDeployers`) records against
//! `DexRegistry::set_sub_deployers`.
//!
//! `oracle.tsv` is re-derived by running the deploy dispatcher `0x2c47660`
//! from its real entry to its return in the offline interpreter, with both row
//! lookups by name and the apply step `0x448cad0` running from their own bytes
//! (packet `research/work-items/RE-010-node115-set-sub-deployers-action`).
//! A record holds the rows (Main first, then HIP-3 rows with their name, the
//! disabled byte at row +0x468 and their sub-deployer map), the caller, the
//! DEX name and the items, the dispatcher's result and the HIP-3 maps after.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, Pdi, SetSubDeployersActionError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::{Hip3DeployAction, SubDeployerChange, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-set-sub-deployers-action/oracle.tsv");

/// Text of every error record, from the #115 message wrapper `0x25f77a0` run
/// on the dispatcher's result (packet
/// `research/work-items/RE-010-node115-set-sub-deployers-status-text`).
const MESSAGES: &str = include_str!(
    "../../../research/work-items/RE-010-node115-set-sub-deployers-status-text/messages.tsv"
);

/// Vector name to (status, text) from `MESSAGES`.
fn messages() -> BTreeMap<&'static str, (&'static str, &'static str)> {
    MESSAGES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            (fields[0], (fields[1], fields[3]))
        })
        .collect()
}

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
        } else if let Some(rest) = line.strip_prefix("# deployer of every row (schema+0x70)\t") {
            deployer = Some(rest.to_owned());
        }
    }
    let deployer = table[&deployer.unwrap()];
    (table, deployer)
}

/// `""`, `N*100` (100 bytes of `N`) or the name itself.
fn name_of(spec: &str) -> String {
    match spec.split_once('*') {
        _ if spec == "\"\"" => String::new(),
        Some((byte, count)) => byte.repeat(count.parse().unwrap()),
        None => spec.to_owned(),
    }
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

/// `-` (no items) or space-separated tokens, in item order: `refuse*N` (N
/// items; item k of the token refuses user u(k / 23) for action k % 23),
/// `+action:user` or `-action:user`.
fn changes_of(text: &str, table: &Users) -> Vec<SubDeployerChange> {
    let change = |allowed: bool, action: u8, user: &str| SubDeployerChange {
        action: Hip3DeployAction::from_tag(action).unwrap(),
        user: table[user],
        allowed,
    };
    if text == "-" {
        return Vec::new();
    }
    text.split(' ')
        .flat_map(|token| match token.strip_prefix("refuse*") {
            Some(count) => (0..count.parse::<usize>().unwrap())
                .map(|k| change(false, (k % 23) as u8, &format!("u{}", k / 23)))
                .collect::<Vec<_>>(),
            None => {
                let (action, user) = token[1..].split_once(':').unwrap();
                vec![change(
                    token.starts_with('+'),
                    action.parse().unwrap(),
                    user,
                )]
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

fn hip3(
    name: String,
    state: DisabledState,
    sub_deployers: SubDeployers,
    deployer: Address,
) -> DexMetadata {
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
            full_name: format!("Dex {name}"),
            name,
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
            disabled_state: state,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

/// The registry of a record and the maps of its HIP-3 rows (`Pdi(1)..`).
fn registry(rows: &str, table: &Users, deployer: Address) -> (DexRegistry<u64>, usize) {
    use DisabledState::{Na, UserDisabled, ValidatorDisabled, M};
    let mut reg = DexRegistry::new();
    let mut hip3_rows = 0;
    for (i, row) in rows.split("; ").enumerate() {
        if row == "main" {
            assert_eq!(i, 0, "Main is row 0");
            let main = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
                assets_at_open_interest_cap: BTreeSet::new(),
            };
            reg.register_main(main, 0).unwrap();
            continue;
        }
        let (name, rest) = row.split_once(' ').unwrap();
        let (state, map) = rest.split_once(' ').unwrap();
        let state = [Na, UserDisabled, ValidatorDisabled, M][state
            .strip_prefix("state=")
            .unwrap()
            .parse::<usize>()
            .unwrap()];
        let entries = map_of(map, table).into_iter().map(|(action, users)| {
            (
                Hip3DeployAction::from_tag(action).unwrap(),
                users.into_iter().collect(),
            )
        });
        let sub_deployers = SubDeployers::from_entries(entries).unwrap();
        assert_eq!(
            listed(&sub_deployers),
            map_of(map, table),
            "{row}: ring order"
        );
        reg.register_hip3(hip3(name_of(name), state, sub_deployers, deployer), 0)
            .unwrap();
        hip3_rows += 1;
    }
    (reg, hip3_rows)
}

fn maps(reg: &DexRegistry<u64>, rows: usize) -> Vec<Vec<(u8, Vec<Address>)>> {
    (1..=rows)
        .map(|i| match &reg.get(Pdi(i)).unwrap().metadata {
            DexMetadata::Hip3 { schema, .. } => listed(&schema.sub_deployers),
            DexMetadata::Main { .. } => panic!("row {i} is Main"),
        })
        .collect()
}

#[test]
fn set_sub_deployers_matches_node115_dispatcher() {
    let (table, deployer) = users();
    let texts = messages();
    let (mut checked, mut texts_checked) = (0, 0);
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, rows, caller, dex, items, result, after] = fields[..] else {
            panic!("malformed record {line}");
        };
        let (mut reg, hip3_rows) = registry(rows, &table, deployer);
        let before = maps(&reg, hip3_rows);
        let changes = changes_of(items, &table);
        let got = reg.set_sub_deployers(&table[caller], &name_of(dex), &changes);
        let now = maps(&reg, hip3_rows);
        match result.split(':').collect::<Vec<_>>()[..] {
            ["0xe"] => {
                assert_eq!(got, Ok(()), "{name}");
                let want: Vec<_> = after.split("; ").map(|m| map_of(m, &table)).collect();
                assert_eq!(now, want, "{name}");
            }
            ["0xf", status, ref rest @ ..] => {
                let err = got.expect_err(name);
                assert_eq!(format!("{:#x}", err.tag()), status, "{name}: {err:?}");
                let (text_status, text) = texts[name];
                assert_eq!(text_status, status, "{name}: messages.tsv status");
                assert_eq!(err.message(), text, "{name}: message");
                texts_checked += 1;
                match (err, rest) {
                    (SetSubDeployersActionError::TooManyItems(n), [word]) => {
                        assert_eq!(n.to_string(), *word, "{name}: item count")
                    }
                    // The payload arm's shared error join stores R12 (the
                    // raw tag) in this word; it is not a length.
                    (SetSubDeployersActionError::DexNameTooLong, [word]) => {
                        assert_eq!(*word, "11", "{name}")
                    }
                    (SetSubDeployersActionError::Apply(inner), [message]) => {
                        assert_eq!(inner.message(), Some(*message), "{name}")
                    }
                    (_, []) => {}
                    (err, rest) => panic!("{name}: {err:?} against {rest:?}"),
                }
                assert_eq!(after, "unchanged", "{name}");
                assert_eq!(now, before, "{name}: a map changed");
            }
            _ => panic!("{name}: result {result}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 29);
    assert_eq!(texts_checked, texts.len());
    assert_eq!(texts_checked, 22);
}

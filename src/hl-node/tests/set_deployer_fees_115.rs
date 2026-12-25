//! Replays the #115 runs of raw 13 (`setDeployerFees`) against
//! `DexRegistry::set_deployer_fees`. Each record of `oracle.tsv` comes from the
//! deploy dispatcher `0x2c47660` run from its entry to its return (packet
//! `research/work-items/RE-007-i3920-set-deployer-fees`).

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::accounts::decimal_f64;
use action_dispatch::selection::DispatchError;
use dex_registry::{
    date_time_display::{Date, Time, render_date, render_time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    metadata_reader::GrowthMode,
    msgpack,
    registry::{
        DexRegistry, Pdi, RegistryError,
        asset::{AssetMetadata, AssetRecord},
        deployer_fees::{
            DeployerFeeChange, DeployerFeeError, deployer_fees, fee_change_interval_secs,
        },
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3StarState, Hip3State, WireMode},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-deployer-fees/oracle.tsv");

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

/// `abc:Y*96` is `abc:` and 96 times `Y`.
fn expand(spec: &str) -> String {
    let Some((head, count)) = spec.split_once('*') else {
        return spec.into();
    };
    let (head, last) = head.split_at(head.len() - 1);
    head.to_owned() + &last.repeat(count.parse().unwrap())
}

/// `year/ordinal/second.nanos`.
fn time(spec: &str) -> Timestamp {
    let [year, ordinal, rest] = spec.split('/').collect::<Vec<_>>()[..] else {
        panic!("time {spec}");
    };
    let (secs, nanos) = rest.split_once('.').unwrap();
    Timestamp {
        date: Date::new(year.parse().unwrap(), ordinal.parse().unwrap()).unwrap(),
        time: Time::new(secs.parse().unwrap(), nanos.parse().unwrap()).unwrap(),
    }
}

/// Nanoseconds since the start of year 1.
fn nanos(at: Timestamp) -> i128 {
    let (year, ordinal) = at.date.year_ordinal();
    let (secs, nanos) = at.time.seconds_nanos();
    let y = i128::from(year) - 1;
    let days = 365 * y + y / 4 - y / 100 + y / 400 + i128::from(ordinal) - 1;
    (days * 86_400 + i128::from(secs)) * 1_000_000_000 + i128::from(nanos)
}

fn too_soon(last: Timestamp, now: Timestamp, mainnet: bool) -> bool {
    let wait = i128::from(fee_change_interval_secs(mainnet)) * 1_000_000_000;
    // Later dates do not exist; 0x4679d0 holds this one for them.
    let end = nanos(time("262142/365/86399.999999999"));
    nanos(now) < (nanos(last) + wait).min(end)
}

/// The `df` value for `asset=bits:mode[@time]` entries.
fn payload(states: &str) -> Option<Vec<u8>> {
    if states == "-" {
        return None;
    }
    let states: Vec<_> = states.split(' ').collect();
    let mut out = Vec::new();
    msgpack::write_array_len(&mut out, states.len());
    for state in states {
        let (state, last) = state.split_once('@').unwrap_or((state, ""));
        let (asset, state) = state.split_once('=').unwrap();
        let (bits, mode) = state.split_once(':').unwrap();
        out.push(0x92);
        msgpack::write_u64(&mut out, asset.parse().unwrap());
        out.push(0x82);
        msgpack::write_str(&mut out, b"df");
        out.push(0x82);
        msgpack::write_str(&mut out, b"fs");
        out.push(0xcb);
        out.extend(u64::from_str_radix(bits, 16).unwrap().to_be_bytes());
        msgpack::write_str(&mut out, b"gm");
        let mode = ["enabled", "disabled", "blocked"][mode.parse::<usize>().unwrap()];
        msgpack::write_str(&mut out, mode.as_bytes());
        msgpack::write_str(&mut out, b"lct");
        if last.is_empty() {
            out.push(0xc0);
        } else {
            let last = time(last);
            let text = format!(
                "{}T{}",
                render_date(last.date).as_str(),
                render_time(last.time).as_str()
            );
            msgpack::write_str(&mut out, text.as_bytes());
        }
    }
    Some(out)
}

fn metadata(users: &BTreeMap<&str, Address>, row: [&str; 4], df: Option<Vec<u8>>) -> DexMetadata {
    use DisabledState::{M, Na, UserDisabled, ValidatorDisabled};
    let [name, kind, state, grants] = row;
    let time = time("2026/104/43200.0");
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
        ss: (kind == "star").then(|| {
            let mut out = Vec::new();
            Hip3StarState::default().encode_msgpack(WireMode::Map, &mut out);
            out
        }),
        df,
    }
}

fn number(text: &str) -> Result<f64, u16> {
    decimal_f64(text).map_err(|error| match error {
        DispatchError::Rejected(tag) => tag,
        other => panic!("{other:?}"),
    })
}

fn result(error: &DeployerFeeError) -> String {
    let status = error.tag().unwrap_or_else(|| match error {
        DeployerFeeError::Registry(RegistryError::DexDisabled(_)) => 0x178,
        DeployerFeeError::Registry(RegistryError::UnauthorizedDeployer) => 0xf4,
        other => panic!("{other:?}"),
    });
    // The numbers that the target keeps with 0xf5 and 0xf6.
    let detail = match status {
        0xf0 => format!(" {}", error.message().unwrap()),
        0xf5 => " 3.0".into(),
        0xf6 => " 10.0".into(),
        _ => String::new(),
    };
    format!("0xf:{status:#x}{detail}")
}

/// The fee states of every row, in the form of the records.
fn states(registry: &DexRegistry<AssetMetadata>) -> String {
    let row = |metadata: &DexMetadata| {
        let states = deployer_fees(metadata).unwrap();
        if states.is_empty() {
            return "-".to_owned();
        }
        let states = states.iter().map(|(asset, state)| {
            let last = state.lct.map_or(String::new(), |t| {
                format!("@{}/{}/{}.{:09}", t.year, t.ordinal, t.secs, t.nanos)
            });
            let mode = match state.gm {
                GrowthMode::Enabled => 0,
                GrowthMode::Disabled => 1,
                GrowthMode::Blocked => 2,
            };
            format!("{asset}={:016x}:{mode}{last}", state.fs.to_bits())
        });
        states.collect::<Vec<_>>().join(" ")
    };
    let rows: Vec<_> = registry.iter().map(|slot| row(&slot.metadata)).collect();
    rows.join(" / ")
}

/// Everything but the fee states.
fn rest(registry: &DexRegistry<AssetMetadata>) -> Vec<Vec<u8>> {
    let row = |slot: &dex_registry::registry::PerpDexSlot<AssetMetadata>| {
        let mut metadata = slot.metadata.clone();
        if let DexMetadata::Hip3 { df, .. } = &mut metadata {
            *df = None;
        }
        let mut out = Vec::new();
        metadata.encode_msgpack(WireMode::Map, &mut out);
        for record in &slot.clearinghouse.records {
            out.extend(&record.name);
            out.extend(record.key.to_le_bytes());
            out.extend([record.flag, record.decimals]);
        }
        out
    };
    registry.iter().map(row).collect()
}

fn registry(users: &BTreeMap<&str, Address>, rows: &str, fees: &str) -> DexRegistry<AssetMetadata> {
    let mut registry = DexRegistry::new();
    for (index, (row, fees)) in rows.split("; ").zip(fees.split(" / ")).enumerate() {
        let [name, kind, disabled, assets, grants, _] = row.split(',').collect::<Vec<_>>()[..]
        else {
            panic!("row {row}");
        };
        let record = |(key, coin)| AssetRecord {
            name: expand(coin).into_bytes(),
            key: key as u32,
            flag: 1,
            decimals: 2,
        };
        let row = AssetMetadata {
            pdi: Pdi(index),
            records: assets.split('+').enumerate().map(record).collect(),
        };
        if index == 0 {
            assert_eq!((kind, fees), ("main", "-"));
            let main = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            };
            registry.register_main(main, row).unwrap();
        } else {
            let metadata = metadata(users, [name, kind, disabled, grants], payload(fees));
            registry.register_hip3(metadata, row).unwrap();
        }
    }
    registry
}

#[test]
fn set_deployer_fees_matches_node115_dispatcher() {
    let users = users();
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, rows, caller, chain, actions, _, want] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed record {line}");
        };
        let mut want = want.split("; ");
        let first = want.next().unwrap();
        let mut registry = registry(&users, rows, first);
        assert_eq!(states(&registry), first, "{label}");
        let kept = rest(&registry);
        for action in actions.split("; ") {
            let (now, entries) = action.split_once(' ').unwrap();
            let now = time(now);
            let mut entries: Vec<_> = entries
                .split(' ')
                .filter_map(|entry| entry.split_once('='))
                .map(|(coin, rest)| {
                    let (scale, growth) = rest.rsplit_once(':').unwrap();
                    (expand(coin), expand(scale), growth == "1")
                })
                .collect();
            entries.sort();
            let changes: Vec<_> = entries
                .iter()
                .map(|(coin, scale, growth)| DeployerFeeChange {
                    coin,
                    scale,
                    growth_mode: *growth,
                })
                .collect();
            let before = states(&registry);
            let got = registry.set_deployer_fees(
                &users[caller],
                &changes,
                now,
                |last| too_soon(last, now, chain == "3"),
                number,
                |row| row,
            );
            let got = got.as_ref().map_or_else(result, |()| "0xe".to_owned());
            let after = states(&registry);
            let after = if after == before { "=" } else { &after };
            assert_eq!(
                format!("{got} -> {after}"),
                want.next().unwrap(),
                "{label}: {action}"
            );
            let code = got.split(' ').next().unwrap();
            *results.entry(code.to_owned()).or_default() += 1;
            assert!(got == "0xe" || after == "=", "{label}: {action}");
        }
        assert_eq!(want.next(), None, "{label}");
        assert_eq!(rest(&registry), kept, "{label}");
    }
    let count = |code: &str| results.get(code).copied().unwrap_or(0);
    let codes = [
        "0xe",
        "0xf:0x68",
        "0xf:0x156",
        "0xf:0x158",
        "0xf:0x178",
        "0xf:0x1a1",
        "0xf:0xb0",
        "0xf:0xf0",
        "0xf:0xf4",
        "0xf:0xf5",
        "0xf:0xf6",
        "0xf:0xf7",
        "0xf:0xf8",
    ];
    assert_eq!(codes.map(count), [100, 2, 1, 5, 3, 1, 10, 12, 5, 12, 7, 10, 4]);
    assert_eq!(results.values().sum::<usize>(), 172);
}

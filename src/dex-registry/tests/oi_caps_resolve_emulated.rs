//! Replays node #115 `setOpenInterestCaps` coin-conversion records against
//! `DexRegistry::resolve_open_interest_caps`, then the converted caps against
//! `DexRegistry::apply_open_interest_caps`.
//!
//! `oracle.tsv` is re-derived by running `0x2c4efa0` with the row lookup
//! `0x446af70`, the asset lookup `0x421a8b0`, the current-OI value `0x4485840`
//! and the result-map insert `0x2dbefa0`, then `0x2c44900`, from their own
//! bytes in the offline interpreter (packet
//! `research/work-items/RE-010-node115-set-oi-caps-resolve`).

use std::collections::BTreeSet;

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        asset::{AssetMetadata, AssetRecord},
        DexRegistry, OiCapError, Pdi, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::SubDeployers,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-set-oi-caps-resolve/oracle.tsv");

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}

/// `name@word=assets|oi|multipliers;...`. The OI map and multipliers are
/// inputs of `0x4485840`, whose results the record lists separately.
fn registry(rows: &str) -> DexRegistry<AssetMetadata> {
    let mut reg = DexRegistry::new();
    for (position, row) in rows.split(';').filter(|row| !row.is_empty()).enumerate() {
        let (name, rest) = row.split_once('@').unwrap();
        let (word, rest) = rest.split_once('=').unwrap();
        let assets = rest.split('|').next().unwrap();
        let metadata = AssetMetadata {
            pdi: Pdi(word.parse().unwrap()),
            records: assets
                .split(',')
                .map(|asset| AssetRecord {
                    name: asset.as_bytes().to_vec(),
                    key: 0,
                    flag: 0,
                    decimals: 0,
                })
                .collect(),
        };
        if name.is_empty() {
            let main = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
                assets_at_open_interest_cap: BTreeSet::new(),
            };
            reg.register_main(main, metadata).unwrap();
            continue;
        }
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
                name: name.to_owned(),
                full_name: format!("Dex {name}"),
                deployer: [0x11; 20],
                oracle_updater: None,
                fee_recipient: None,
                asset_to_oi_cap: Default::default(),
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
        assert_eq!(reg.register_hip3(hip3, metadata).unwrap(), Pdi(position));
    }
    reg
}

fn caps_of(text: &str) -> Vec<(&str, Option<u64>)> {
    text.split(' ')
        .map(|entry| {
            let (coin, cap) = entry.rsplit_once('/').unwrap();
            (coin, (cap != "-").then(|| cap.parse().unwrap()))
        })
        .collect()
}

fn oi_of(text: &str) -> Vec<(u64, Option<i64>)> {
    if text == "-" {
        return Vec::new();
    }
    text.split(' ')
        .map(|entry| {
            let (asset, value) = entry.split_once(':').unwrap();
            (
                asset.parse().unwrap(),
                (value != "none").then(|| value.parse().unwrap()),
            )
        })
        .collect()
}

fn expect_error(name: &str, outcome: &str, err: &OiCapError) {
    let rest = outcome.strip_prefix("err:").unwrap();
    let (tag, payload) = rest
        .split_once(':')
        .map_or((rest, None), |(t, p)| (t, Some(p)));
    assert_eq!(
        err.tag().map(|t| format!("{t:#x}")).as_deref(),
        Some(tag),
        "{name}: {err:?}"
    );
    match err {
        OiCapError::UnknownCoin(coin) => assert_eq!(Some(coin.as_str()), payload, "{name}"),
        _ => assert_eq!(err.message(), payload, "{name}"),
    }
}

#[test]
fn resolve_matches_node115_records() {
    let mut checked = 0;
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, rows, caps, asked, outcome, resolved, after] = fields[..] else {
            panic!("malformed record {line}");
        };
        let mut reg = registry(rows);
        let answers = oi_of(asked);
        let mut calls = Vec::new();
        let result = reg.resolve_open_interest_caps(
            caps_of(caps),
            |metadata| metadata,
            |metadata, asset| {
                calls.push((metadata.pdi, asset));
                match answers.iter().find(|(a, _)| *a == asset) {
                    Some(&(_, value)) => value,
                    None => panic!("{name}: #115 does not read the OI of {asset}"),
                }
            },
        );
        // The current OI is read only for checked caps, in entry order.
        let asked_assets: Vec<u64> = answers.iter().map(|(a, _)| *a).collect();
        let called: Vec<u64> = calls.iter().map(|(_, a)| *a).collect();
        assert_eq!(called, asked_assets, "{name}: OI reads");
        assert!(
            calls
                .iter()
                .all(|(pdi, asset)| pdi.0 as u64 == asset / 10_000),
            "{name}: OI read on another row"
        );
        let resolved_caps = match (outcome, result) {
            ("ok", Ok(map)) => {
                let text: Vec<String> = map
                    .iter()
                    .map(|(a, c)| format!("{a}/{}", c.map_or("-".to_owned(), |c| c.to_string())))
                    .collect();
                let text = if text.is_empty() {
                    "empty".to_owned()
                } else {
                    text.join(" ")
                };
                assert_eq!(text, resolved, "{name}");
                map
            }
            // #115 panics on unwrap of 0x156 when the row vector is empty.
            ("panic:unwrap:0x156", Err(err)) => {
                assert_eq!(err, OiCapError::UnknownDex, "{name}");
                checked += 1;
                continue;
            }
            (outcome, Err(err)) if outcome.starts_with("err:") => {
                expect_error(name, outcome, &err);
                assert_eq!((resolved, after), ("-", "-"), "{name}");
                checked += 1;
                continue;
            }
            (outcome, result) => panic!("{name}: #115 {outcome}, Rust {result:?}"),
        };
        let caps: Vec<(u64, Option<u64>)> = resolved_caps.into_iter().collect();
        let applied = reg.apply_open_interest_caps(&caps);
        if after == "panic:unwrap:0x156" {
            assert!(
                matches!(applied, Err(RegistryError::UnknownPdi { .. })),
                "{name}: {applied:?}"
            );
        } else {
            assert_eq!(applied, Ok(()), "{name}");
            for spec in after.split(' ') {
                let (row, pairs) = spec.split_once('=').unwrap();
                let row: usize = row.strip_prefix('r').unwrap().parse().unwrap();
                let pairs = pairs.trim_matches(|c| c == '{' || c == '}');
                let want: Vec<(u64, u64)> = pairs
                    .split(',')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (k, v) = p.split_once(':').unwrap();
                        (k.parse().unwrap(), v.parse().unwrap())
                    })
                    .collect();
                let DexMetadata::Hip3 { schema, .. } = &reg.get(Pdi(row)).unwrap().metadata else {
                    panic!("{name}: row {row} is not HIP-3");
                };
                let got: Vec<_> = schema
                    .asset_to_oi_cap
                    .iter()
                    .map(|(&k, &v)| (k, v))
                    .collect();
                assert_eq!(got, want, "{name} row {row}");
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 40);
}

/// Raw 7 checks the map count at 0x2c66ff8 and again at 0x24a4e75.
/// At the inclusive limit the first unknown coin still reaches conversion.
#[test]
fn count_before_coin_lookup() {
    let reg = registry("@0=BTC;abc@1=abc:X");
    let coins: Vec<_> = (0..10_001).map(|i| format!("abc:{i:05}")).collect();
    for count in [9_999, 10_000, 10_001] {
        let mut visited = 0;
        let caps = coins[..count].iter().map(|coin| {
            visited += 1;
            (coin.as_str(), None)
        });
        let err = reg
            .resolve_open_interest_caps(caps, |m| m, |_, _| unreachable!())
            .unwrap_err();
        if count <= 10_000 {
            assert_eq!(err, OiCapError::UnknownCoin("abc:00000".into()));
            assert_eq!(visited, 1);
        } else {
            assert_eq!(err.tag(), Some(0x158));
            assert_ne!(err, OiCapError::CoinTooLong);
            assert_eq!(visited, 0);
        }
    }
}

#[test]
fn count_is_an_unsigned_word() {
    // Synthetic header lengths only. No coin storage should be needed.
    let reg = DexRegistry::<AssetMetadata>::new();
    for count in [1usize << 32, 1usize << 63, usize::MAX] {
        let caps = (0..count).map(|_| panic!("read an oversized map"));
        assert_eq!(
            reg.resolve_open_interest_caps(caps, |m| m, |_, _| unreachable!()),
            Err(OiCapError::TooManyEntries)
        );
    }
}

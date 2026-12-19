//! Replays the node #115 new-DEX registration chain (creation `0x4469de0`,
//! asset step `0x38b3f90`, commit `0x38b4550`, composed as `0x2c46270`
//! composes them) against `DexRegistry::register_after_stake` with
//! `Clearinghouse::for_creation` and `AssetRequest::indexed_step`.
//!
//! Every row of `oracle.tsv` was produced by running the three functions and
//! all their callees from the pinned binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-dex-registration-commit`). The decimal
//! parser `0x43099f0` is not part of the model (`parse_value` takes it as a
//! closure); this test supplies a plain-decimal stand-in, documented below.

use std::collections::VecDeque;

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        admission::{Admission, AssetRequest, RegistrationFailure},
        asset::{AssetMetadata, AssetRecord},
        oracle::{AppendError, Clearinghouse},
        tables::{IndexedMetadata, MarginTables},
        CreationInputs, CreationNames, DexRegistry, NewPair, Pdi, RegistrationError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    Address,
};

type Ch = Clearinghouse<IndexedMetadata<()>>;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-dex-registration-commit/oracle.tsv");
const DEPLOYER: Address = [0x5d; 20];
/// The 12 bytes the harness places at exchange +0x60.
const STAMP: [u8; 12] = [
    0xe9, 0x1a, 0x1f, 0x00, 0x10, 0x0e, 0x00, 0x00, 0xa0, 0x86, 0x01, 0x00,
];

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    }
}

fn limits() -> Hip3Limits {
    Hip3Limits {
        total_oi_cap2: 1,
        oi_sz_cap_per_perp: 2,
        max_transfer_ntl2: 3,
        max_under_initial_margin_transfer_ntl2: 4,
        daily_px_range: std::num::NonZeroU64::new(5).unwrap(),
        max_n_users_with_positions: 6,
    }
}

fn state() -> Hip3State {
    Hip3State {
        last_settlement_time: ts(),
        deploy_time: ts(),
        n_reserve_deployments_used: 0,
        disabled_state: DisabledState::Na,
        m: false,
    }
}

fn house(pdi: usize, records: Vec<AssetRecord>, main: bool) -> Ch {
    Clearinghouse {
        metadata: IndexedMetadata {
            assets: AssetMetadata {
                pdi: Pdi(pdi),
                records,
            },
            tables: MarginTables::Flat(VecDeque::new()),
        },
        oracle: vec![],
        tracked: (!main).then(Default::default),
        overrides: None,
    }
}

fn hip3(name: &str, deployer: Address) -> DexMetadata {
    DexMetadata::Hip3 {
        limits: limits(),
        schema: Box::new(Hip3Schema {
            name: name.to_owned(),
            full_name: String::new(),
            deployer,
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: state(),
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

/// `fillers:N` (Main plus `r1..r{N-1}` owned by 0xee..) or the packets'
/// `kind:name:owner:state` list. The Main row holds `main_assets` as records
/// with zero key, flag and decimals (the harness leaves those bytes zero).
fn registry(spec: &str, main_assets: &[Vec<u8>]) -> DexRegistry<Ch> {
    let mut rows: Vec<(bool, String, Address)> = Vec::new();
    if let Some(count) = spec.strip_prefix("fillers:") {
        rows.push((true, String::new(), [0; 20]));
        for i in 1..count.parse::<usize>().unwrap() {
            rows.push((false, format!("r{i}"), [0xee; 20]));
        }
    } else {
        for row in spec.split(';') {
            let f: Vec<&str> = row.split(':').collect();
            assert_eq!(f[3], "0");
            let owner: Address = hex(f[2]).try_into().unwrap();
            rows.push((f[0] == "main", f[1].replace('-', ""), owner));
        }
    }
    let mut reg = DexRegistry::new();
    for (i, (main, name, owner)) in rows.into_iter().enumerate() {
        if main {
            let records = main_assets
                .iter()
                .map(|n| AssetRecord {
                    name: n.clone(),
                    key: 0,
                    flag: 0,
                    decimals: 0,
                })
                .collect();
            let meta = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            };
            reg.register_main(meta, house(i, records, true)).unwrap();
        } else {
            reg.register_hip3(hip3(&name, owner), house(i, vec![], false))
                .unwrap();
        }
    }
    reg
}

/// Stand-in for the exact decimal parser `0x43099f0`: an optional `-`, digits
/// and an optional fraction, returned in the native word order the model
/// documents (flags with the scale at bits 16..24 and the sign at bit 31, then
/// the 96-bit magnitude as high, low, middle). Anything else is `None`, which
/// sends `parse_value` to its `f64` fallback. Rows where this stand-in, not
/// the model, decides the result are named in `STAND_IN`.
fn decimal(text: &str) -> Option<[u8; 16]> {
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    if int.is_empty() || !(int.bytes().chain(frac.bytes())).all(|b| b.is_ascii_digit()) {
        return None;
    }
    if body.contains('.') && frac.is_empty() {
        return None;
    }
    let scale = frac.len() as u32;
    let mantissa: u128 = format!("{int}{frac}").parse().ok()?;
    if mantissa >> 96 != 0 || scale > 28 {
        return None;
    }
    let flags = scale << 16 | u32::from(negative) << 31;
    let mut out = [0; 16];
    out[..4].copy_from_slice(&flags.to_le_bytes());
    out[4..8].copy_from_slice(&((mantissa >> 64) as u32).to_le_bytes());
    out[8..].copy_from_slice(&(mantissa as u64).to_le_bytes());
    Some(out)
}

fn lanes(house: &Ch) -> String {
    let rendered: Vec<String> = house
        .oracle
        .iter()
        .map(|triple| {
            triple
                .iter()
                .map(|lane| {
                    let stamp: String = lane.stamp.iter().map(|b| format!("{b:02x}")).collect();
                    format!("{:x},{:x},{stamp}", lane.values[0], lane.values[1])
                })
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect();
    if rendered.is_empty() {
        "-".into()
    } else {
        rendered.join(";")
    }
}

#[test]
fn registration_chain_matches_node115() {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(header.len(), 28);
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (mut total, mut committed) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let get = |name: &str| f[col(name)];
        let tag = get("tag");
        let perp_count: usize = get("perp_count").parse().unwrap();
        let main_assets: Vec<Vec<u8>> = match get("main_assets") {
            "-" => vec![],
            list => list.split(',').map(|n| n.as_bytes().to_vec()).collect(),
        };
        let mut reg = registry(get("rows"), &main_assets);
        assert_eq!(reg.len(), perp_count, "{tag}");
        let flag_4d: u8 = get("flag_4d").parse().unwrap();
        let kind: u8 = get("b9a").parse().unwrap();
        let oracle =
            (get("oracle") != "-").then(|| -> Address { hex(get("oracle")).try_into().unwrap() });
        let creation = CreationInputs {
            perp_count,
            full_name: "Example DEX",
            collateral: 0,
            asset_count: 4,
            flag_4d,
            exchange_b9a: kind,
            supported_collateral: &[0],
        };
        let names = CreationNames {
            rows_68: &[],
            rows_38: &[],
        };
        let record = AssetRecord {
            name: hex(get("coin")),
            key: get("mt").parse().unwrap(),
            flag: get("iso").parse().unwrap(),
            decimals: get("szd").parse().unwrap(),
        };
        let value = String::from_utf8(hex(get("px"))).unwrap();
        let route = reg.route_asset_registration("xyz", 0, &DEPLOYER).unwrap();
        let mut step = AssetRequest {
            rules: Admission {
                prefix: "unused",
                require_flag: get("flag_42ae") != "0",
                kind,
            },
            record: &record,
            value: &value,
            stamp: STAMP,
        }
        .indexed_step(decimal, |_| panic!("{tag}: binary conversion reached"));
        let before = reg.len();
        let result = reg.register_after_stake(
            &route,
            "xyz",
            || (creation, names, oracle),
            |pdi, _, _| {
                let house = Clearinghouse::for_creation(creation);
                assert_eq!(house.metadata.assets.pdi, pdi);
                (
                    pdi,
                    NewPair {
                        clearinghouse: house,
                        limits: limits(),
                        state: state(),
                        backstop_liquidator_state: None,
                        ss: None,
                        df: None,
                    },
                )
            },
            &mut step,
        );
        total += 1;
        match result {
            Ok(pdi) => {
                committed += 1;
                assert_eq!(get("asset"), "0x1a2", "{tag}");
                assert_eq!(get("stage"), "apply", "{tag}");
                assert_eq!(get("commit"), "0x1a2", "{tag}");
                assert_eq!(get("pdi"), pdi.0.to_string(), "{tag}");
                assert_eq!(get("registry"), "append", "{tag}");
                assert_eq!(reg.len(), before + 1, "{tag}");
                let slot = reg.get(pdi).unwrap();
                let house = &slot.clearinghouse;
                let entry: Vec<String> = slot
                    .asset_entries
                    .iter()
                    .map(|e| format!("{:x},{:x},{:x}", e.word_108, e.word_110, e.word_118))
                    .collect();
                assert_eq!(get("entry"), entry.join(";"), "{tag}: state entry");
                let records: Vec<String> = house
                    .metadata
                    .assets
                    .records
                    .iter()
                    .map(|r| {
                        format!(
                            "{}/{}/{}/{}",
                            String::from_utf8_lossy(&r.name),
                            r.key,
                            r.flag,
                            r.decimals
                        )
                    })
                    .collect();
                assert_eq!(get("record"), records.join(";"), "{tag}: asset record");
                assert_eq!(get("lanes"), lanes(house), "{tag}: oracle lanes");
                let tracked = house.tracked.as_ref().unwrap();
                let keys: Vec<String> = tracked.iter().map(|k| format!("{k:x}")).collect();
                assert_eq!(
                    get("tracked"),
                    format!("{}/n={}", keys.join(","), tracked.len()),
                    "{tag}: tracked keys"
                );
                let ss = match &house.overrides {
                    None => "absent".to_string(),
                    Some(map) if map.is_empty() => "map:-".to_string(),
                    Some(map) => format!(
                        "map:{}",
                        map.iter()
                            .map(|(k, v)| format!("{k:x}:{v:x}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                };
                assert_eq!(get("ss"), ss, "{tag}: ss map");
            }
            Err(RegistrationError::Asset(AppendError::Rejected(failure))) => {
                assert_eq!(reg.len(), before, "{tag}");
                assert_eq!((get("commit"), get("registry")), ("-", "same"), "{tag}");
                let (stage, tag_word, message) = match &failure {
                    RegistrationFailure::Admission(e) => {
                        ("check", e.tag().unwrap(), e.owned_message())
                    }
                    RegistrationFailure::Metadata(e) => ("apply", e.tag(|t| *t), None),
                };
                assert_eq!(get("asset"), format!("{tag_word:#x}"), "{tag}: {failure:?}");
                assert_eq!(get("stage"), stage, "{tag}: {failure:?}");
                if let Some(message) = message {
                    assert!(
                        get("detail").starts_with(&format!("msg={message} ")),
                        "{tag}: {} vs {message}",
                        get("detail")
                    );
                }
            }
            other => panic!("{tag}: {other:?}"),
        }
    }
    assert_eq!(total, ORACLE.lines().count() - 1);
    println!("{total} chains, {committed} committed");
}

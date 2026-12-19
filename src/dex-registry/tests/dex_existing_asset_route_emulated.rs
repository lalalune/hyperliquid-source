//! Replays the node #115 Existing route of RegisterAsset (asset step
//! `0x38b3f90` and commit `0x38b4550` with selector 1, on a row committed by
//! the PrepareNew chain first) against `DexRegistry::register_after_stake`.
//!
//! Every row of `oracle.tsv` was produced by running the functions and all
//! their callees from the pinned binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-dex-existing-asset-route`). Step 0 of each
//! scenario is the PrepareNew chain; steps 1.. go through the Existing route
//! (`route_asset_registration` with schema word `1 << 63`). The decimal parser
//! `0x43099f0` is outside the model; the plain-decimal stand-in below is the
//! one the round-6 replay uses and is not a claim about `0x43099f0`.

use std::collections::{BTreeMap, VecDeque};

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
    include_str!("../../../research/work-items/RE-007-i3920-dex-existing-asset-route/oracle.tsv");
const DEPLOYER: Address = [0x5d; 20];
/// The 12 bytes the harness places at exchange +0x60.
const STAMP: [u8; 12] = [
    0xe9, 0x1a, 0x1f, 0x00, 0x10, 0x0e, 0x00, 0x00, 0xa0, 0x86, 0x01, 0x00,
];
/// Schema word of a RegisterAsset request without a new-DEX schema (0x2c46c05).
const NO_SCHEMA: u64 = 1 << 63;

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
/// `kind:name:owner:state` list; Main holds `main_assets` as records.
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

/// Plain-decimal stand-in for `0x43099f0` (see the round-6 replay,
/// `dex_registration_commit_emulated.rs`): optional `-`, digits, optional
/// fraction; anything else is `None` and takes the model's `f64` path.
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

fn lane(triple: &[dex_registry::registry::oracle::OracleLane; 3]) -> String {
    triple
        .iter()
        .map(|lane| {
            let stamp: String = lane.stamp.iter().map(|b| format!("{b:02x}")).collect();
            format!("{:x},{:x},{stamp}", lane.values[0], lane.values[1])
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn record(r: &AssetRecord) -> String {
    format!(
        "{}/{}/{}/{}",
        String::from_utf8_lossy(&r.name),
        r.key,
        r.flag,
        r.decimals
    )
}

fn ss(house: &Ch) -> String {
    match &house.overrides {
        None => "absent".to_string(),
        Some(map) if map.is_empty() => "map:-".to_string(),
        Some(map) => format!(
            "map:{}",
            map.iter()
                .map(|(k, v)| format!("{k:x}:{v:x}"))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

#[test]
fn existing_route_matches_node115() {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(header.len(), 27);
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let mut scenarios: BTreeMap<String, Vec<Vec<&str>>> = BTreeMap::new();
    let mut order = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), header.len());
        if !scenarios.contains_key(f[0]) {
            order.push(f[0].to_owned());
        }
        scenarios.entry(f[0].to_owned()).or_default().push(f);
    }
    let (mut existing, mut accepted, mut limit_hits) = (0, 0, 0);
    for tag in order {
        let rows = &scenarios[&tag];
        let first = &rows[0];
        let get0 = |name: &str| first[col(name)];
        assert_eq!((get0("step"), get0("route")), ("0", "new"), "{tag}");
        let perp_count: usize = get0("perp_count").parse().unwrap();
        let main_assets: Vec<Vec<u8>> = match get0("main_assets") {
            "-" => vec![],
            list => list.split(',').map(|n| n.as_bytes().to_vec()).collect(),
        };
        let mut reg = registry(get0("rows"), &main_assets);
        assert_eq!(reg.len(), perp_count, "{tag}");
        let flag_4d: u8 = get0("flag_4d").parse().unwrap();
        let creation = CreationInputs {
            perp_count,
            full_name: "Example DEX",
            collateral: 0,
            asset_count: 4,
            flag_4d,
            exchange_b9a: get0("kind").parse().unwrap(),
            supported_collateral: &[0],
        };
        let names = || CreationNames {
            rows_68: &[],
            rows_38: &[],
        };
        let mut pdi_of_row = None;
        for (i, f) in rows.iter().enumerate() {
            let get = |name: &str| f[col(name)];
            assert_eq!(get("step"), i.to_string(), "{tag}");
            let kind: u8 = get("kind").parse().unwrap();
            let rec = AssetRecord {
                name: hex(get("coin")),
                key: get("mt").parse().unwrap(),
                flag: get("iso").parse().unwrap(),
                decimals: get("szd").parse().unwrap(),
            };
            let value = String::from_utf8(hex(get("px"))).unwrap();
            let schema_word = if i == 0 { 0 } else { NO_SCHEMA };
            let route = reg
                .route_asset_registration("xyz", schema_word, &DEPLOYER)
                .unwrap();
            let mut step = AssetRequest {
                rules: Admission {
                    prefix: "unused",
                    require_flag: get("flag_42ae") != "0",
                    kind,
                },
                record: &rec,
                value: &value,
                stamp: STAMP,
            }
            .indexed_step(decimal, |_| panic!("{tag}: binary conversion reached"));
            let before_len = reg.len();
            let others: Vec<String> = (0..reg.len())
                .filter(|&p| Some(p) != pdi_of_row)
                .map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()))
                .collect();
            let target_before = pdi_of_row.map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()));
            let result = reg.register_after_stake(
                &route,
                "xyz",
                || (creation, names(), None),
                |pdi, _, _| {
                    assert_eq!(i, 0, "{tag}: Existing route constructed a pair");
                    let house = Clearinghouse::for_creation(creation);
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
            if i > 0 {
                existing += 1;
                // No other slot changes on the Existing route, accepted or not.
                let others_after: Vec<String> = (0..reg.len())
                    .filter(|&p| Some(p) != pdi_of_row)
                    .map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()))
                    .collect();
                assert_eq!(others, others_after, "{tag} step {i}: another slot changed");
                assert_eq!(reg.len(), before_len, "{tag} step {i}: slot count changed");
            }
            match result {
                Ok(pdi) => {
                    assert_eq!(get("asset"), "0x1a2", "{tag} step {i}");
                    assert_eq!(get("stage"), "apply", "{tag} step {i}");
                    assert_eq!(get("commit"), "0x1a2", "{tag} step {i}");
                    assert_eq!(get("index"), pdi.0.to_string(), "{tag} step {i}");
                    assert_eq!(get("pdi"), pdi.0.to_string(), "{tag} step {i}");
                    if i == 0 {
                        assert_eq!(get("effect"), "append", "{tag}");
                        assert_eq!(reg.len(), before_len + 1, "{tag}");
                        pdi_of_row = Some(pdi.0);
                    } else {
                        accepted += 1;
                        assert_eq!(Some(pdi.0), pdi_of_row, "{tag} step {i}");
                        assert_eq!(get("effect"), format!("row-{}", pdi.0), "{tag} step {i}");
                    }
                    let slot = reg.get(pdi).unwrap();
                    let house = &slot.clearinghouse;
                    let records = &house.metadata.assets.records;
                    assert_eq!(get("n"), records.len().to_string(), "{tag} step {i}");
                    assert_eq!(
                        get("record"),
                        record(records.last().unwrap()),
                        "{tag} step {i}"
                    );
                    assert_eq!(
                        get("lane"),
                        lane(house.oracle.last().unwrap()),
                        "{tag} step {i}"
                    );
                    assert_eq!(house.oracle.len(), records.len(), "{tag} step {i}");
                    let e = slot.asset_entries.last().unwrap();
                    assert_eq!(
                        get("entry"),
                        format!("{:x},{:x},{:x}", e.word_108, e.word_110, e.word_118),
                        "{tag} step {i}: state entry"
                    );
                    assert_eq!(slot.asset_entries.len(), records.len(), "{tag} step {i}");
                    let tracked = house.tracked.as_ref().unwrap();
                    assert_eq!(
                        get("tracked"),
                        format!("+{:x}/n={}", e.word_110, tracked.len()),
                        "{tag} step {i}: tracked keys"
                    );
                    assert!(tracked.contains(&e.word_110), "{tag} step {i}");
                    assert_eq!(get("ss"), ss(house), "{tag} step {i}: ss map");
                }
                Err(RegistrationError::Asset(AppendError::Rejected(failure))) => {
                    assert!(i > 0, "{tag}: PrepareNew chain rejected");
                    assert_eq!(
                        (get("commit"), get("effect")),
                        ("-", "same"),
                        "{tag} step {i}"
                    );
                    let target_after =
                        pdi_of_row.map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()));
                    assert_eq!(
                        target_before, target_after,
                        "{tag} step {i}: rejected step changed the row"
                    );
                    let (stage, tag_word, message) = match &failure {
                        RegistrationFailure::Admission(e) => {
                            ("check", e.tag().unwrap(), e.owned_message())
                        }
                        RegistrationFailure::Metadata(e) => ("apply", e.tag(|t| *t), None),
                    };
                    assert_eq!(
                        get("asset"),
                        format!("{tag_word:#x}"),
                        "{tag} step {i}: {failure:?}"
                    );
                    assert_eq!(get("stage"), stage, "{tag} step {i}: {failure:?}");
                    if let Some(message) = message {
                        assert!(
                            get("detail").starts_with(&format!("msg={message} ")),
                            "{tag} step {i}: {} vs {message}",
                            get("detail")
                        );
                        if message == "Too many assets in perp dex" {
                            limit_hits += 1;
                        }
                    }
                }
                other => panic!("{tag} step {i}: {other:?}"),
            }
        }
    }
    assert_eq!(limit_hits, 8);
    println!(
        "{existing} Existing steps, {accepted} accepted, {limit_hits} at the per-DEX asset limit"
    );
}

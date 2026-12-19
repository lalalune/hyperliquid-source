//! Replays the node #115 RegisterAsset handler `0x2c46270` through its
//! charge check `0x3bf4fa0` (packet
//! `research/work-items/RE-007-i3920-register-asset-charge`) with the
//! dex-registry model, in the handler's order: `check_helper_prefix`, the
//! name lookup, `existing_registration_fee`, `RegistrationFee::fixed_charge`
//! (gas price 0x3be5790 on a context whose first byte is nonzero),
//! `registration_charge_affordable` (0x3bf4fa0 on the payer's spot entry),
//! `check_registration_stake` (selector 4), `register_after_stake`, then the
//! transfer and `note_reserve_deployment`.
//!
//! The #115 runs executed every function from the pinned binary except the
//! transfer 0x2a80930, which a stand-in replaced (`mode`: stop there, return
//! 0x1a2, or return 0x18f); rows with `ok` / `fail` are conditional on that
//! stand-in. The stake requirement is taken from the round-8 oracle value
//! (100,000 for one kind-0 DEX) as in that replay.

use std::collections::{BTreeMap, VecDeque};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        admission::{Admission, AssetRequest, RegistrationFailure},
        asset::{AssetMetadata, AssetRecord},
        note_reserve_deployment,
        oracle::{AppendError, Clearinghouse},
        registration_charge_affordable,
        tables::{IndexedMetadata, MarginTables},
        AssetRegistration, AssetRegistrationRoute, CreationInputs, CreationNames, DexRegistry,
        NewPair, Pdi, RegistrationContext, RegistrationError, RegistrationFee, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    Address,
};

type Ch = Clearinghouse<IndexedMetadata<()>>;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-register-asset-charge/oracle.tsv");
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

fn record(r: &AssetRecord) -> String {
    format!(
        "{}/{}/{}/{}",
        String::from_utf8_lossy(&r.name),
        r.key,
        r.flag,
        r.decimals
    )
}

const DEPLOYER: Address = [0x5d; 20];
const OTHER: Address = [0x77; 20];
const MAIN_MSG: &str = "reserve deployments not available for main dex";
const NONE_MSG: &str = "no reserve deployments remaining";

fn addr(tag: &str) -> Address {
    match tag {
        "D" => DEPLOYER,
        "O" => OTHER,
        "Z" => [0; 20],
        _ => panic!("address {tag}"),
    }
}

fn registry_error(e: &RegistryError) -> (String, Option<&'static str>) {
    let (code, msg) = match e {
        RegistryError::DexNameTooLong => (0x158, None),
        RegistryError::RegistrationValueTooLarge => (0x154, None),
        RegistryError::DexRegistrationMismatch => (0x156, None),
        RegistryError::RegistrationContextAbsent => (0x190, None),
        RegistryError::RegistrationOwnerMismatch => (0xf4, None),
        RegistryError::ReserveUnavailableForMain => (0xf0, Some(MAIN_MSG)),
        RegistryError::NoReserveDeploymentsRemaining => (0xf0, Some(NONE_MSG)),
        RegistryError::RegistrationPriceClosed => (0x18c, None),
        RegistryError::RegistrationChargeUnaffordable => (0x18f, None),
        other => panic!("unexpected {other:?}"),
    };
    (format!("{code:#x}"), msg)
}

/// One step through `register_after_stake` (PrepareNew for step 0).
fn step(
    reg: &mut DexRegistry<Ch>,
    registration: &AssetRegistration,
    name: &str,
    coin: &[u8],
    px: &str,
    creation: CreationInputs<'_>,
) -> Result<Pdi, RegistrationError<RegistrationFailure>> {
    let rec = AssetRecord {
        name: coin.to_vec(),
        key: 1,
        flag: 1,
        decimals: 2,
    };
    let mut asset = AssetRequest {
        rules: Admission {
            prefix: "unused",
            require_flag: false,
            kind: creation.exchange_b9a,
        },
        record: &rec,
        value: px,
        stamp: STAMP,
    }
    .indexed_step(decimal, |_| panic!("binary conversion reached"));
    let result = reg.register_after_stake(
        registration,
        name,
        || {
            (
                creation,
                CreationNames {
                    rows_68: &[],
                    rows_38: &[],
                },
                None,
            )
        },
        |pdi, _, _| {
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
        &mut asset,
    );
    result.map_err(|e| match e {
        RegistrationError::Asset(AppendError::Rejected(f)) => RegistrationError::Asset(f),
        RegistrationError::Registry(r) => RegistrationError::Registry(r),
        RegistrationError::StalePdi => RegistrationError::StalePdi,
        RegistrationError::Asset(other) => panic!("{other:?}"),
    })
}

/// The payer's `(total, hold)` for `token` in the oracle's `spot` fixture
/// (`none`, or `key:shape:token/total/hold,...` for a one-row spot map).
fn spot_entry(spot: &str, payer: &str, token: u64) -> Option<(u64, u64)> {
    if spot == "none" {
        return None;
    }
    let f: Vec<&str> = spot.splitn(3, ':').collect();
    if f[0] != payer {
        return None;
    }
    f[2].split(',').find_map(|e| {
        let v: Vec<u64> = e.split('/').map(|x| x.parse().unwrap()).collect();
        (v[0] == token).then_some((v[1], v[2]))
    })
}

#[test]
fn register_asset_charge_matches_node115() {
    let mut lines = ORACLE.lines().filter(|l| !l.starts_with('#'));
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (mut runs, mut charged, mut affordable, mut counted) = (0, 0, 0, 0);
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), header.len());
        let get = |name: &str| f[col(name)];
        let tag = get("tag");
        runs += 1;
        let main_assets = vec![b"BTC".to_vec(), b"ETH".to_vec()];
        let mut reg = registry(
            &format!(
                "main:-:{}:0;hip3:aaa:{}:0",
                "00".repeat(20),
                "ee".repeat(20)
            ),
            &main_assets,
        );
        let creation = CreationInputs {
            perp_count: 2,
            full_name: "Example DEX",
            collateral: 0,
            asset_count: 4,
            flag_4d: 0,
            exchange_b9a: 0,
            supported_collateral: &[0],
        };
        let owner_registration = |route| AssetRegistration {
            route,
            caller: DEPLOYER,
            deployer: DEPLOYER,
        };
        let pdi = step(
            &mut reg,
            &owner_registration(AssetRegistrationRoute::PrepareNew),
            "xyz",
            b"xyz:TEST",
            "10.5",
            creation,
        )
        .unwrap();
        for i in 0..get("pre").parse::<usize>().unwrap() {
            step(
                &mut reg,
                &owner_registration(AssetRegistrationRoute::Existing(pdi)),
                "xyz",
                format!("xyz:P{i}").as_bytes(),
                &format!("{}", i + 1),
                creation,
            )
            .unwrap();
        }
        if let DexMetadata::Hip3 { state, .. } = &mut reg.get_mut(pdi).unwrap().metadata {
            state.n_reserve_deployments_used = get("used").parse().unwrap();
        }
        let snapshot: Vec<String> = (0..reg.len())
            .map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()))
            .collect();

        let caller_tag = get("caller");
        let (caller, owner) = (addr(caller_tag), addr(get("owner")));
        let r8 = u64::from_str_radix(get("r8"), 16).unwrap();
        let r9 = u64::from_str_radix(get("r9"), 16).unwrap();
        let ctx = u32::from_str_radix(get("ctx").trim_start_matches("0x"), 16).unwrap();
        let context = RegistrationContext {
            tag: ctx,
            price: get("price").parse().unwrap(),
            token: get("token").parse().unwrap(),
        };
        let stake: Option<u64> = (get("stake") != "-").then(|| get("stake").parse().unwrap());
        let mode = get("mode");
        enum Out {
            Status(String, Option<String>),
            Boundary(String),
        }
        let mut charge_seen = None;
        let out = (|| {
            let provisional = AssetRegistration {
                route: AssetRegistrationRoute::Existing(Pdi::MAIN),
                caller,
                deployer: owner,
            };
            if let Err(e) = provisional.check_helper_prefix(r8, r9, ctx) {
                return Out::Status(registry_error(&e).0, None);
            }
            let found = reg.pdi_by_name("xyz").unwrap();
            let slot = reg.get(found).unwrap();
            let assets = slot.clearinghouse.metadata.assets.records.len() as u64;
            let registration = AssetRegistration {
                route: AssetRegistrationRoute::Existing(found),
                caller,
                deployer: owner,
            };
            let fee =
                match registration.existing_registration_fee(&slot.metadata, assets, r8, r9, ctx) {
                    Ok(fee) => fee,
                    Err(e) => {
                        let (code, msg) = registry_error(&e);
                        return Out::Status(code, msg.map(str::to_owned));
                    }
                };
            let charge = match fee.fixed_charge(context) {
                Ok(c) => c,
                Err(e) => return Out::Status(registry_error(&e).0, None),
            };
            let reserve = match fee {
                RegistrationFee::Charge { reserve, .. } => {
                    if charge.is_none() {
                        return Out::Boundary(format!("price reserve={}", u8::from(reserve)));
                    }
                    reserve
                }
                RegistrationFee::Exempt => false,
            };
            if let Some((price, token)) = charge {
                charge_seen = Some((price, token));
                let entry = spot_entry(get("spot"), caller_tag, token);
                if !registration_charge_affordable(entry, price) {
                    return Out::Status("0x18f".into(), None);
                }
            }
            let gate = registration.check_registration_stake(|key, selector| {
                assert_eq!(selector, 4, "{tag}");
                let have = if stake.is_some() && *key == owner {
                    stake.unwrap()
                } else {
                    0
                };
                let ok = have >= 100_000;
                let mut record = [0u8; 112];
                record[..2].copy_from_slice(&(if ok { 0x1a2u16 } else { 0x11a }).to_le_bytes());
                record
            });
            if let Err(record) = gate {
                return Out::Status(
                    format!("{:#x}", u16::from_le_bytes([record[0], record[1]])),
                    None,
                );
            }
            match step(&mut reg, &registration, "xyz", b"xyz:NEW", "10.5", creation) {
                Ok(p) => assert_eq!(p, found, "{tag}"),
                Err(RegistrationError::Registry(e)) => {
                    let (code, msg) = registry_error(&e);
                    return Out::Status(code, msg.map(str::to_owned));
                }
                Err(other) => panic!("{tag}: {other:?}"),
            }
            let Some((price, token)) = charge else {
                return Out::Status("0x1a2".into(), None);
            };
            match mode {
                "stop" => Out::Boundary(format!(
                    "transfer price={price} token={token} reserve={} payer={caller_tag} ctx=ctx",
                    u8::from(reserve)
                )),
                // The handler returns the transfer's error and keeps the commit.
                "fail" => Out::Status("0x18f".into(), None),
                "ok" => {
                    note_reserve_deployment(&mut reg.get_mut(found).unwrap().metadata, reserve);
                    Out::Status("0x1a2".into(), None)
                }
                other => panic!("mode {other}"),
            }
        })();
        // The charge check ran, with this token and price, exactly when #115 ran it.
        match charge_seen {
            Some((price, token)) => {
                charged += 1;
                assert_eq!(
                    get("charge"),
                    format!("ledger=+0x80 payer={caller_tag} token={token} price={price}"),
                    "{tag}"
                );
            }
            None => assert_eq!(get("charge"), "-", "{tag}"),
        }
        let after: Vec<String> = (0..reg.len())
            .map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()))
            .collect();
        let appended = get("effect") != "same";
        match out {
            Out::Boundary(at) => {
                assert_eq!(get("status"), "-", "{tag}");
                assert!(
                    get("boundary").starts_with(&at),
                    "{tag}: {} vs {at}",
                    get("boundary")
                );
            }
            Out::Status(code, message) => {
                assert_eq!(get("boundary"), "-", "{tag}");
                assert_eq!(get("status"), code, "{tag}");
                if code == "0x18f" && get("transfer") == "-" {
                    // A failed charge check returns before the stake gate.
                    assert!(!get("reached").contains("stake"), "{tag}");
                }
                if let Some(m) = message {
                    assert!(get("detail").starts_with(&format!("msg={m}")), "{tag}");
                }
                *by_status.entry(code).or_default() += 1;
            }
        }
        if charge_seen.is_some() && get("reached").contains("stake") {
            affordable += 1;
        }
        // Only row 2 changes, and only by the appended record (and the counter).
        for (p, (a, b)) in snapshot.iter().zip(&after).enumerate() {
            assert_eq!(a == b, p != pdi.0 || !appended, "{tag}: slot {p}");
        }
        let records = &reg.get(pdi).unwrap().clearinghouse.metadata.assets.records;
        assert_eq!(get("n"), records.len().to_string(), "{tag}");
        if appended {
            assert_eq!(get("record"), record(records.last().unwrap()), "{tag}");
        }
        if let DexMetadata::Hip3 { state, .. } = &reg.get(pdi).unwrap().metadata {
            assert_eq!(
                get("row448"),
                state.n_reserve_deployments_used.to_string(),
                "{tag}"
            );
            if get("row448") != get("used") {
                counted += 1;
            }
        }
    }
    assert_eq!((runs, charged, counted), (46, 37, 2));
    println!("{runs} handler runs ({charged} reached the charge check, {affordable} passed it, {counted} counted a reserve deployment; {by_status:?})");
}

#[test]
fn charge_check_boundaries() {
    // 0x3bf50b6..0x3bf50c2: hold + price, no wrap, at most total.
    assert!(registration_charge_affordable(None, 0));
    assert!(!registration_charge_affordable(None, 1));
    assert!(registration_charge_affordable(Some((5, 5)), 0));
    assert!(!registration_charge_affordable(Some((5, 6)), 0));
    assert!(registration_charge_affordable(
        Some((u64::MAX, u64::MAX - 9)),
        9
    ));
    assert!(!registration_charge_affordable(
        Some((u64::MAX, u64::MAX - 9)),
        10
    ));
    let mut meta = hip3("x", DEPLOYER);
    if let DexMetadata::Hip3 { state, .. } = &mut meta {
        state.n_reserve_deployments_used = u64::MAX;
    }
    note_reserve_deployment(&mut meta, true);
    if let DexMetadata::Hip3 { state, .. } = &meta {
        assert_eq!(state.n_reserve_deployments_used, u64::MAX);
    }
}

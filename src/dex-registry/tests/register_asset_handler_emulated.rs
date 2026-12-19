//! Replays the node #115 RegisterAsset handler `0x2c46270` on the Existing
//! route (packet `research/work-items/RE-007-i3920-register-asset-handler`)
//! through the dex-registry model, in the handler's order:
//! `check_helper_prefix` (bound 0x154), the name lookup (0x156),
//! `existing_registration_fee` (reserve check 0x45294a0, fee helper
//! 0x2c4e2c0), `check_registration_stake` (selector 4), and
//! `register_after_stake` (second lookup and owner check 0xf4, asset step,
//! commit). Every oracle row was produced by running the handler and all its
//! callees from the pinned binary in the offline interpreter, up to the charge
//! path (0x3be5790 / 0x3bf4fa0), which neither side models.
//!
//! The stake amount the gate compares is outside this crate (it is
//! `src/exchange/src/stake_requirement.rs`); the callback below compares the
//! fixture stake with the requirement the #115 run recorded (`req=`), which is
//! the gate's own `cmp %r12, %rdx` at 0x2c598dc. The decimal parser stand-in
//! is the round-6 one.

use std::collections::{BTreeMap, VecDeque};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        admission::{Admission, AssetRequest, RegistrationFailure},
        asset::{AssetMetadata, AssetRecord},
        check_reserve_deployment,
        oracle::{AppendError, Clearinghouse},
        reserve_deployment_allowance,
        tables::{IndexedMetadata, MarginTables},
        AssetRegistration, AssetRegistrationRoute, CreationInputs, CreationNames, DexRegistry,
        NewPair, Pdi, RegistrationError, RegistrationFee, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    Address,
};

type Ch = Clearinghouse<IndexedMetadata<()>>;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-register-asset-handler/oracle.tsv");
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

#[test]
fn register_asset_handler_matches_node115() {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (mut runs, mut accepted, mut stopped, mut grid) = (0, 0, 0, 0);
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    for line in lines {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f[0] == "R" {
            // 0x45294a0 alone: records, used, Main, status, detail.
            let (n, used): (u64, u64) = (f[1].parse().unwrap(), f[2].parse().unwrap());
            let mut st = state();
            st.n_reserve_deployments_used = used;
            let meta = if f[3] == "1" {
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                }
            } else {
                let mut m = hip3("g", DEPLOYER);
                if let DexMetadata::Hip3 { state, .. } = &mut m {
                    *state = st;
                }
                m
            };
            let got = match check_reserve_deployment(&meta, n) {
                Ok(()) => ("0x1a2".to_string(), "-".to_string()),
                Err(e) => {
                    let (code, msg) = registry_error(&e);
                    (code, format!("msg={}", msg.unwrap()))
                }
            };
            assert_eq!(got.0, f[4], "reserve check {n} {used} {}", f[3]);
            assert!(
                f[5].starts_with(&got.1),
                "reserve check {n} {used}: {} vs {}",
                f[5],
                got.1
            );
            if f[3] == "0" && f[4] == "0x1a2" {
                assert!(used < reserve_deployment_allowance(n, used));
            }
            grid += 1;
            continue;
        }
        assert_eq!(f.len(), header.len());
        let get = |name: &str| f[col(name)];
        let tag = get("tag");
        runs += 1;
        // The harness: Main (records = main_assets) and "aaa" owned by 0xee..,
        // then the PrepareNew chain for "xyz" (coin xyz:TEST) and `pre` Existing steps.
        let main_assets: Vec<Vec<u8>> = get("main_assets")
            .split(',')
            .map(|n| n.as_bytes().to_vec())
            .collect();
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
        assert_eq!(pdi, Pdi(2), "{tag}");
        let pre: usize = get("pre").parse().unwrap();
        for i in 0..pre {
            let coin = format!("xyz:P{i}");
            step(
                &mut reg,
                &owner_registration(AssetRegistrationRoute::Existing(pdi)),
                "xyz",
                coin.as_bytes(),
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

        // The handler, in #115 order.
        let name = String::from_utf8(hex(get("name"))).unwrap();
        let (caller, owner) = (addr(get("caller")), addr(get("owner")));
        let r8 = u64::from_str_radix(get("r8"), 16).unwrap();
        let r9 = u64::from_str_radix(get("r9"), 16).unwrap();
        let ctx: u32 = get("ctx").parse().unwrap();
        let stake: Option<u64> = (get("stake") != "-").then(|| get("stake").parse().unwrap());
        let staker = addr(get("staker"));
        let coin = hex(get("coin"));
        let px = String::from_utf8(hex(get("px"))).unwrap();
        enum Out {
            Status(String, Option<String>),
            Boundary(String),
        }
        let mut stake_seen = None;
        let out = (|| {
            if name.len() > 100 {
                return Out::Status("0x158".into(), None);
            }
            let provisional = AssetRegistration {
                route: AssetRegistrationRoute::Existing(Pdi::MAIN),
                caller,
                deployer: owner,
            };
            if let Err(e) = provisional.check_helper_prefix(r8, r9, ctx) {
                return Out::Status(registry_error(&e).0, None);
            }
            let Some(found) = reg.pdi_by_name(&name) else {
                return Out::Status("0x156".into(), None);
            };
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
            if let RegistrationFee::Charge { reserve, priced } = fee {
                let at = if priced { "price" } else { "charge" };
                return Out::Boundary(format!("{at} reserve={}", u8::from(reserve)));
            }
            let required: Option<u64> = get("stake_check")
                .strip_prefix("req=")
                .map(|t| t.split(' ').next().unwrap().parse().unwrap());
            let gate = registration.check_registration_stake(|key, selector| {
                assert_eq!(selector, 4, "{tag}: Existing stake selector");
                let have = if stake.is_some() && *key == staker {
                    stake.unwrap()
                } else {
                    0
                };
                stake_seen = Some(have);
                let ok =
                    have >= required.expect("stake gate ran but the oracle has no requirement");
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
            match step(&mut reg, &registration, &name, &coin, &px, creation) {
                Ok(p) => {
                    assert_eq!(p, found, "{tag}");
                    assert_eq!(fee, RegistrationFee::Exempt);
                    Out::Status("0x1a2".into(), None)
                }
                Err(RegistrationError::Registry(e)) => {
                    let (code, msg) = registry_error(&e);
                    Out::Status(code, msg.map(str::to_owned))
                }
                Err(RegistrationError::Asset(f)) => {
                    let (code, message) = match &f {
                        RegistrationFailure::Admission(e) => (e.tag().unwrap(), e.owned_message()),
                        RegistrationFailure::Metadata(e) => (e.tag(|t| *t), None),
                    };
                    Out::Status(format!("{code:#x}"), message)
                }
                Err(RegistrationError::StalePdi) => panic!("{tag}: stale"),
            }
        })();
        // The stake gate ran exactly when the #115 run recorded it.
        assert_eq!(
            stake_seen.is_some(),
            get("stake_check") != "-",
            "{tag}: stake gate reached"
        );
        let after: Vec<String> = (0..reg.len())
            .map(|p| format!("{:?}", reg.get(Pdi(p)).unwrap()))
            .collect();
        match out {
            Out::Boundary(at) => {
                stopped += 1;
                assert_eq!(
                    (get("status"), get("boundary")),
                    ("-", at.as_str()),
                    "{tag}"
                );
                assert_eq!(
                    after, snapshot,
                    "{tag}: registry changed before the charge path"
                );
            }
            Out::Status(code, message) => {
                assert_eq!(get("boundary"), "-", "{tag}");
                assert_eq!(get("status"), code, "{tag}");
                *by_status.entry(code.clone()).or_default() += 1;
                if let Some(m) = message {
                    assert!(
                        get("detail").starts_with(&format!("msg={m} ")),
                        "{tag}: {}",
                        get("detail")
                    );
                }
                if code == "0x1a2" {
                    accepted += 1;
                    let effect = format!("row-{}", pdi.0);
                    assert_eq!(get("effect"), effect, "{tag}");
                    for (p, (a, b)) in snapshot.iter().zip(&after).enumerate() {
                        assert_eq!(a == b, p != pdi.0, "{tag}: slot {p}");
                    }
                    let records = &reg.get(pdi).unwrap().clearinghouse.metadata.assets.records;
                    assert_eq!(get("n"), records.len().to_string(), "{tag}");
                    assert_eq!(get("record"), record(records.last().unwrap()), "{tag}");
                } else {
                    assert_eq!(get("effect"), "same", "{tag}");
                    assert_eq!(
                        after, snapshot,
                        "{tag}: rejected handler changed the registry"
                    );
                }
            }
        }
        // n_reserve_deployments_used (row +0x448) is never changed on these paths.
        if let DexMetadata::Hip3 { state, .. } = &reg.get(pdi).unwrap().metadata {
            assert_eq!(
                get("row448"),
                state.n_reserve_deployments_used.to_string(),
                "{tag}"
            );
        }
    }
    assert_eq!(grid, 1482);
    assert_eq!((runs, accepted, stopped), (41, 11, 8));
    println!("{runs} handler runs ({accepted} accepted, {stopped} at the charge path, {by_status:?}); {grid} reserve checks");
}

//! Replays the node #115 HIP-3 DEX creation constructor `0x4469de0`, run to
//! its success return, against `DexRegistry::prepare_registration` and
//! `registry::created_hip3_metadata`.
//!
//! Every row of `oracle.tsv` was produced by running the constructor and all
//! the functions it reaches (row construction `0x447edf0`, margin-table build
//! `0x3c41b70` with its std `Once`, collateral-name copy `0x3c43300`,
//! fresh-state constructor `0x44d9510`, boxing `0x38b4bf0`) from the pinned
//! binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-dex-creation-success`). Each row records
//! the clearinghouse words, the new row's metadata decoded with the
//! `MainOrHip3` decoder of `RE-007-i3920-dex-metadata-reader`, and whether any
//! byte of the existing registry changed.

use std::num::NonZeroU64;

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    format_address_hex,
    metadata_reader::{MetadataRead, Stamp},
    registry::{
        collect_ring_collateral, created_hip3_metadata, AssetRegistration, AssetRegistrationRoute,
        CreationInputs, CreationNames, DexRegistry, Pdi, PreparedRegistration,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    Address,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-dex-creation-success/oracle.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex20(text: &str) -> Address {
    hex(text).try_into().unwrap()
}

fn lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn addr(a: &[u8; 20]) -> String {
    format_address_hex(a)[2..].to_string()
}

fn join<T>(items: impl IntoIterator<Item = T>, f: impl Fn(T) -> String, sep: &str) -> String {
    items.into_iter().map(f).collect::<Vec<_>>().join(sep)
}

fn limits_of(qwords: &[u64]) -> Hip3Limits {
    Hip3Limits {
        total_oi_cap2: qwords[0],
        oi_sz_cap_per_perp: qwords[1],
        max_transfer_ntl2: qwords[2],
        max_under_initial_margin_transfer_ntl2: qwords[3],
        daily_px_range: NonZeroU64::new(qwords[4]).unwrap(),
        max_n_users_with_positions: qwords[5],
    }
}

fn hip3(name: &str, deployer: Address, state: u8) -> DexMetadata {
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
        limits: limits_of(&[1, 2, 3, 4, 5, 6]),
        schema: Box::new(Hip3Schema {
            name: name.to_owned(),
            full_name: String::new(),
            deployer,
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: match state {
                0 => DisabledState::Na,
                1 => DisabledState::UserDisabled,
                2 => DisabledState::ValidatorDisabled,
                3 => DisabledState::M,
                other => panic!("state {other}"),
            },
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

fn main_dex() -> DexMetadata {
    DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    }
}

/// Rows as the packets write them: `kind:name:owner:state` joined by `;`, or
/// `fillers:N` (Main plus HIP-3 rows `r1..r{N-1}` owned by 0xee..).
fn registry(spec: &str) -> DexRegistry<u64> {
    let mut rows: Vec<(String, String, Address, u8)> = Vec::new();
    if let Some(count) = spec.strip_prefix("fillers:") {
        let count: usize = count.parse().unwrap();
        rows.push(("main".into(), String::new(), [0; 20], 0));
        for i in 1..count {
            rows.push(("hip3".into(), format!("r{i}"), [0xee; 20], 0));
        }
    } else {
        for row in spec.split(';') {
            let f: Vec<&str> = row.split(':').collect();
            let name = if f[1] == "-" { "" } else { f[1] };
            rows.push((f[0].into(), name.into(), hex20(f[2]), f[3].parse().unwrap()));
        }
    }
    let mut reg = DexRegistry::new();
    for (i, (kind, name, owner, state)) in rows.into_iter().enumerate() {
        if kind == "main" {
            reg.register_main(main_dex(), i as u64).unwrap();
        } else {
            reg.register_hip3(hip3(&name, owner, state), i as u64)
                .unwrap();
        }
    }
    reg
}

fn stamp(s: &Stamp) -> String {
    format!("{}.{}.{}.{}", s.year, s.ordinal, s.secs, s.nanos)
}

/// The 12 bytes at creation +0x60: chrono date word (year << 13 | ordinal << 4
/// | flags), seconds of the day, nanoseconds.
fn deploy_time(text: &str) -> Stamp {
    let b = hex(text);
    let word = |i: usize| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
    let date = word(0) as i32;
    Stamp {
        year: date >> 13,
        ordinal: ((date >> 4) & 0x1ff) as u16,
        secs: word(1),
        nanos: word(2),
    }
}

/// Same text as `render_ok` in `dex_metadata_reader_emulated.rs`, for the
/// fields a new row can hold.
fn render(r: &MetadataRead) -> String {
    let MetadataRead::Hip3 {
        limits: l,
        schema: s,
        state: st,
        backstop,
        ss,
        df,
    } = r
    else {
        panic!("not a HIP-3 record")
    };
    assert!(backstop.is_empty() && df.is_empty());
    let opt = |a: &Option<[u8; 20]>| a.as_ref().map_or("-".to_string(), addr);
    let sub = join(
        &s.sub_deployers.permissions,
        |(action, set)| format!("{}:{}", *action as u8, join(set, addr, "+")),
        ";",
    );
    let ss = match ss {
        None => "-".to_string(),
        Some(ss) => {
            assert!(ss.approved.is_empty() && ss.mes.is_empty());
            "|".to_string()
        }
    };
    format!(
        "hip3 limits={},{},{},{},{},{} schema={},{},{},{},{},{},{} state={},{},{},{},{} bs= ss={} df=",
        l.total_oi_cap2,
        l.oi_sz_cap_per_perp,
        l.max_transfer_ntl2,
        l.max_under_initial_margin_transfer_ntl2,
        l.daily_px_range,
        l.max_n_users_with_positions,
        lower(s.name.as_bytes()),
        lower(s.full_name.as_bytes()),
        addr(&s.deployer),
        opt(&s.oracle_updater),
        opt(&s.fee_recipient),
        join(&s.asset_to_oi_cap, |(k, v)| format!("{k}:{v}"), ";"),
        sub,
        stamp(&st.last_settlement_time),
        stamp(&st.deploy_time),
        st.n_reserve_deployments_used,
        st.disabled_state,
        st.m as u8,
        ss,
    )
}

#[test]
fn successful_creation_matches_node115_constructor() {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(header.len(), 20);
    let mut total = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let tag = f[0];
        let perp_count: usize = f[1].parse().unwrap();
        let reg = registry(f[2]);
        let ring: Vec<[u8; 16]> = f[3]
            .split(',')
            .map(|pair| {
                let (value, flag) = pair.split_once('/').unwrap();
                let mut row = [0; 16];
                row[..8].copy_from_slice(&value.parse::<u64>().unwrap().to_le_bytes());
                row[8..].copy_from_slice(&flag.parse::<u64>().unwrap().to_le_bytes());
                row
            })
            .collect();
        let mut exchange = vec![0; 0x398];
        exchange[0x378..0x380].copy_from_slice(&(ring.len() as u64).to_le_bytes());
        exchange[0x390..0x398].copy_from_slice(&(ring.len() as u64).to_le_bytes());
        let supported = collect_ring_collateral(&exchange, &ring).unwrap();
        let tokens: Vec<Vec<u8>> = f[4]
            .split(',')
            .map(|t| if t == "-" { vec![] } else { hex(t) })
            .collect();
        let name = f[5];
        let full_name = String::from_utf8(hex(f[6])).unwrap();
        let deployer = hex20(f[7]);
        let collateral: u64 = f[8].parse().unwrap();
        let flag_4d: u8 = f[9].parse().unwrap();
        let oracle = (f[10] != "-").then(|| hex20(f[10]));
        let limits: Vec<u64> = f[12].split(',').map(|v| v.parse().unwrap()).collect();
        // In memory the record at creation +0x50 holds daily_px_range first.
        let limits = limits_of(&[
            limits[1], limits[2], limits[3], limits[4], limits[0], limits[5],
        ]);
        let registration = AssetRegistration {
            route: AssetRegistrationRoute::PrepareNew,
            caller: deployer,
            deployer,
        };
        let inputs = CreationInputs {
            perp_count,
            full_name: &full_name,
            collateral,
            asset_count: tokens.len() as u64,
            flag_4d,
            exchange_b9a: 0,
            supported_collateral: &supported,
        };
        let names = CreationNames {
            rows_68: &[],
            rows_38: &[],
        };
        let before = reg.len();
        let prepared = reg
            .prepare_registration(&registration, name, || (inputs, names, oracle))
            .unwrap_or_else(|e| panic!("{tag}: {e:?}"));
        assert_eq!(reg.len(), before);
        let PreparedRegistration::New {
            pdi,
            collateral: chosen,
            schema,
        } = prepared
        else {
            panic!("{tag}: not a new pair")
        };
        assert_eq!(f[13], "0x1a2", "{tag}");
        assert_eq!(pdi, Pdi(perp_count), "{tag}");
        let ch = format!(
            "pdi={} coll={} coll_name={}",
            pdi.0,
            chosen,
            if tokens[chosen as usize].is_empty() {
                "-".to_string()
            } else {
                lower(&tokens[chosen as usize])
            }
        );
        assert_eq!(ch, f[14], "{tag}");
        let meta = created_hip3_metadata(schema, limits, deploy_time(f[11]), flag_4d);
        assert_eq!(render(&meta), f[16], "{tag}");
        assert_eq!(f[17], "8", "{tag}: RandomState keys drawn");
        assert_eq!(
            f[18], "same",
            "{tag}: #115 changed an existing registry byte"
        );
        total += 1;
    }
    assert_eq!(total, 22);
}

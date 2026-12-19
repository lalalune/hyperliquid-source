//! Replays the node #115 HIP-3 DEX creation constructor `0x4469de0` against
//! `DexRegistry::prepare_registration`.
//!
//! Every row of `oracle.tsv` was produced by running the constructor and the
//! functions it reaches (single-DEX scan `0x446b170`, short-name validator
//! `0x446ab10`, duplicate-name check `0x446a8e0`, collateral collection
//! `0x3d71740`) from the pinned binary in the offline interpreter, stopping
//! at the row-construction call through GOT `0x64eaaa0` (packet
//! `research/work-items/RE-007-i3920-dex-creation-limits`). Each row records
//! the status and message, or `reached` with the new PDI, and whether any
//! byte of the existing registry changed.

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        collect_ring_collateral, AssetRegistration, AssetRegistrationRoute, CreationInputs,
        CreationNames, DexNameStatus, DexRegistry, Pdi, PreparedRegistration, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    Address,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-dex-creation-limits/oracle.tsv");

fn hex20(text: &str) -> Address {
    let mut out = [0; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn list(text: &str) -> Vec<&str> {
    if text == "-" {
        Vec::new()
    } else {
        text.split(',').collect()
    }
}

fn hip3(name: &str, deployer: Address, state: u8) -> DexMetadata {
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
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

/// Rows as the packet writes them: `kind:name:owner:state` joined by `;`, or
/// `fillers:N` (Main plus HIP-3 rows `r1..r{N-1}` owned by 0xee..) with an
/// optional `+row` suffix.
fn registry(spec: &str) -> DexRegistry<u64> {
    let mut rows: Vec<(String, String, Address, u8)> = Vec::new();
    let mut rest = spec;
    if let Some(tail) = spec.strip_prefix("fillers:") {
        let (count, extra) = tail.split_once('+').unwrap_or((tail, "-"));
        let count: usize = count.parse().unwrap();
        rows.push(("main".into(), String::new(), [0; 20], 0));
        for i in 1..count {
            rows.push(("hip3".into(), format!("r{i}"), [0xee; 20], 0));
        }
        rest = extra;
    }
    if rest != "-" {
        for row in rest.split(';') {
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
            reg.register_hip3(hip3(&name, owner, state), i as u64).unwrap();
        }
    }
    reg
}

fn reply(err: &RegistryError, full_len: usize) -> (String, String) {
    let f0 = |text: &str| ("0xf0".to_owned(), text.to_owned());
    match err {
        RegistryError::TooManyPerpDexes => f0("too many perp DEXs"),
        RegistryError::DeployerAlreadyRegistered => f0("can deploy at most one DEX"),
        RegistryError::DexNameTooLong => ("0x158".into(), format!("len={full_len}")),
        RegistryError::UnknownCollateral => ("0xfa".into(), "-".into()),
        RegistryError::RegistrationModeDenied => ("0x91".into(), "-".into()),
        RegistryError::NonzeroCollateralDenied => ("0x101".into(), "-".into()),
        RegistryError::UnsupportedCollateral => f0("Collateral asset not supported"),
        RegistryError::InvalidDexName(DexNameStatus::InvalidLength) => {
            f0("Perp DEX name must be between 2 and 4 characters long")
        }
        RegistryError::InvalidDexName(DexNameStatus::Canonical) => f0("cannot use canonical name"),
        RegistryError::InvalidDexName(DexNameStatus::InvalidCharacters) => {
            f0("Perp DEX name only accepts lower case characters")
        }
        RegistryError::InvalidDexFullNameLength => {
            f0("Perp DEX full name can be at most 50 characters long")
        }
        RegistryError::DuplicateDexName(_) => f0("duplicate perp DEX name"),
        RegistryError::RegistryLengthMismatch => f0("unexpected"),
        other => panic!("not a creation error: {other:?}"),
    }
}

#[test]
fn creation_checks_match_node115_constructor() {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(header.len(), 17);
    let (mut total, mut reached, mut limit, mut twice) = (0, 0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let tag = f[0];
        let perp_count: usize = f[1].parse::<u64>().unwrap().try_into().unwrap();
        let reg = registry(f[2]);
        let name = f[3];
        let full_len: usize = f[4].parse().unwrap();
        let full_name = "F".repeat(full_len);
        // Ring collateral at exchange +0x378 (capacity), +0x388 (head), +0x390 (length).
        let ring: Vec<[u8; 16]> = list(f[9])
            .iter()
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
        let rows_68 = list(f[10]);
        let rows_38 = list(f[11]);
        let deployer = hex20(f[12]);
        let registration = AssetRegistration {
            route: AssetRegistrationRoute::PrepareNew,
            caller: deployer,
            deployer,
        };
        let inputs = CreationInputs {
            perp_count,
            full_name: &full_name,
            collateral: f[5].parse().unwrap(),
            asset_count: f[6].parse().unwrap(),
            flag_4d: f[7].parse().unwrap(),
            exchange_b9a: f[8].parse().unwrap(),
            supported_collateral: &supported,
        };
        let names = CreationNames {
            rows_68: &rows_68,
            rows_38: &rows_38,
        };
        let before = reg.len();
        let got = match reg.prepare_registration(&registration, name, || (inputs, names, None)) {
            Ok(PreparedRegistration::New { pdi, schema, .. }) => {
                assert_eq!(pdi, Pdi(perp_count), "{tag}");
                assert_eq!((schema.name.as_str(), schema.deployer), (name, deployer));
                ("reached".to_owned(), format!("pdi={}", pdi.0))
            }
            Ok(other) => panic!("{tag}: {other:?}"),
            Err(err) => reply(&err, full_len),
        };
        assert_eq!(reg.len(), before);
        assert_eq!((got.0.as_str(), got.1.as_str()), (f[13], f[14]), "{tag}");
        assert_eq!(f[15], "same", "{tag}: #115 changed an existing registry byte");
        total += 1;
        reached += usize::from(f[13] == "reached");
        limit += usize::from(f[14] == "too many perp DEXs");
        twice += usize::from(
            f[14] == "can deploy at most one DEX" || f[14] == "duplicate perp DEX name",
        );
    }
    assert_eq!((total, reached, limit, twice), (97, 45, 11, 19));
}

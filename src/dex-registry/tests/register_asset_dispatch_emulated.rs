//! Replays the node #115 deploy dispatcher `0x2c47660` on RegisterAsset
//! (raw tags 0 and 1; packet
//! `research/work-items/RE-007-i3920-register-asset-dispatch`) through the
//! dex-registry model. Each oracle row ran the dispatcher, the handler
//! `0x2c46270` and all their callees from the pinned binary in the offline
//! interpreter.
//!
//! Checked here: `route_asset_registration` (name bound 0x158, lookup 0x156,
//! disabled 0x178, Main / owner / sub-deployer selector 8 0xf4) refuses
//! exactly the rows the dispatcher refused before the handler, with the same
//! status; where the handler was entered, the registration carries the signer
//! as caller and the row's deployer as owner (the harness compared the
//! handler's RDX / RCX with these); and `register_asset_record_flag` gives the
//! flag the committed record holds for each raw tag and image byte. The ledger
//! side (who pays, and that a 0x18f after the commit keeps the record) is
//! replayed in hl-node's `register_asset_fee` tests.

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        register_asset_record_flag, AssetRegistrationRoute, DexRegistry, Pdi, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    sub_deployers::Hip3DeployAction,
    Address,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-register-asset-dispatch/dispatch.tsv");
const DEPLOYER: Address = [0x5d; 20];

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    }
}

fn hip3(name: &str, deployer: Address, disabled: DisabledState) -> DexMetadata {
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
            last_settlement_time: ts(),
            deploy_time: ts(),
            n_reserve_deployments_used: 0,
            disabled_state: disabled,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

fn hex20(text: &str) -> Address {
    let v: Vec<u8> = (0..40)
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn action(selector: u8) -> Hip3DeployAction {
    match selector {
        8 => Hip3DeployAction::RegisterAsset,
        9 => Hip3DeployAction::SetOracle,
        other => panic!("selector {other}"),
    }
}

/// Main, `aaa` (another deployer) and `xyz` (the harness's committed row).
fn registry(disabled: &str, subs: &str) -> (DexRegistry<()>, Pdi) {
    let disabled = match disabled {
        "0" => DisabledState::Na,
        "1" => DisabledState::UserDisabled,
        "2" => DisabledState::ValidatorDisabled,
        other => panic!("disabled byte {other}"),
    };
    let mut reg = DexRegistry::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    reg.register_main(main, ()).unwrap();
    reg.register_hip3(hip3("aaa", [0xee; 20], DisabledState::Na), ())
        .unwrap();
    let pdi = reg
        .register_hip3(hip3("xyz", DEPLOYER, disabled), ())
        .unwrap();
    for grant in subs.split(';').filter(|g| *g != "-") {
        let (selector, users) = grant.split_once(':').unwrap();
        let DexMetadata::Hip3 { schema, .. } = &mut reg.get_mut(pdi).unwrap().metadata else {
            unreachable!()
        };
        for user in users.split(',') {
            schema
                .sub_deployers
                .grant(action(selector.parse().unwrap()), hex20(user));
        }
    }
    (reg, pdi)
}

fn code(e: &RegistryError) -> u16 {
    match e {
        RegistryError::DexNameTooLong => 0x158,
        RegistryError::DexRegistrationMismatch => 0x156,
        RegistryError::DexDisabled(_) => 0x178,
        RegistryError::UnauthorizedDeployer => 0xf4,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn register_asset_dispatch_matches_node115() {
    let mut lines = ORACLE.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
    let (mut runs, mut refused, mut entered, mut flags) = (0, 0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), head.len());
        let label = f[col("label")];
        runs += 1;
        let (reg, pdi) = registry(f[col("disabled")], f[col("subs")]);
        let caller = hex20(f[col("caller")]);
        let name = f[col("name")].replace('-', "");
        let routed = reg.route_asset_registration(&name, 1 << 63, &caller);
        if f[col("handler")] == "-" {
            refused += 1;
            let err = routed.expect_err(label);
            assert_eq!(f[col("result")], format!("0xf:{:#x}", code(&err)), "{label}");
            assert_eq!(f[col("effect")], "same", "{label}");
            continue;
        }
        entered += 1;
        let registration = routed.unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(registration.route, AssetRegistrationRoute::Existing(pdi), "{label}");
        assert_eq!(registration.caller, caller, "{label}");
        assert_eq!(registration.deployer, DEPLOYER, "{label}");
        let raw: u8 = f[col("raw")].parse().unwrap();
        let byte: u8 = f[col("b74")].parse().unwrap();
        let flag = register_asset_record_flag(raw, byte).unwrap();
        assert_eq!(f[col("handler")], format!("iso={flag}"), "{label}");
        let record = f[col("record")];
        if record != "-" {
            flags += 1;
            let fields: Vec<&str> = record.split('/').collect();
            assert_eq!(fields[2], flag.to_string(), "{label}: record flag");
        }
    }
    assert_eq!((runs, refused, entered, flags), (35, 9, 26, 18));
    assert_eq!(register_asset_record_flag(2, 1), None);
}

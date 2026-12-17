//! Replays node #115 deploy-dispatcher authorization records against
//! `DexRegistry::authorize_hip3_action`.
//!
//! `oracle.tsv` is re-derived by running the dispatcher `0x2c47660` from its
//! entry in the offline interpreter (packet
//! `research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation`).
//! A record holds the raw action tag, the selector byte CL the dispatcher
//! chose, the row kind and the disabled byte at row +0x468, the caller, and
//! the join the dispatcher reached. The sub-deployer table grants `GRANTED`
//! only the record's selector and `OTHER` every other action, beside three
//! filler addresses, in both the #115 run and here.

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{DexRegistry, Pdi, RegistryError},
    schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard},
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation/oracle.tsv"
);

/// Selector byte of raw tag 11: it names no sub-deployer action.
const OWNER_ONLY: u8 = 0x17;

/// The 20-byte address `start, start + 1, ...` used by the emulation.
fn seq(start: u8) -> [u8; 20] {
    std::array::from_fn(|i| start + i as u8)
}

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}

fn registry(selector: Hip3DeployAction, disabled: DisabledState) -> DexRegistry<u64> {
    let mut reg = DexRegistry::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    };
    assert_eq!(reg.register_main(main, 0).unwrap(), Pdi::MAIN);
    let mut sub_deployers = SubDeployers::default();
    for action in Hip3DeployAction::ALL {
        for filler in [seq(0x01), seq(0x40), seq(0xe0)] {
            sub_deployers.grant(action, filler);
        }
        let holder = if action == selector { seq(0x20) } else { seq(0x30) };
        sub_deployers.grant(action, holder);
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
            name: "dex".to_string(),
            full_name: "Dex".to_string(),
            deployer: seq(0x10),
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers,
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
    };
    assert_eq!(reg.register_hip3(hip3, 1).unwrap(), Pdi(1));
    reg
}

#[test]
fn authorization_matches_node115_dispatcher() {
    use DisabledState::{Na, UserDisabled, ValidatorDisabled, M};
    let states = [Na, UserDisabled, ValidatorDisabled, M];
    let mut registries = BTreeMap::new();
    let (mut checked, mut owner_only) = (0, 0);
    for line in ORACLE.lines().filter(|line| line.starts_with("auth\t")) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [_, raw, _sub, cl, row, state, caller, _form, result, _trace] = fields[..] else {
            panic!("malformed record {line}");
        };
        let cl = u8::from_str_radix(cl.trim_start_matches("0x"), 16).unwrap();
        let state = states[state.parse::<usize>().unwrap()];
        let caller = match caller {
            "deployer" => seq(0x10),
            "granted" => seq(0x20),
            "other" => seq(0x30),
            "stranger" => seq(0x90),
            other => panic!("unknown caller {other}"),
        };
        if cl == OWNER_ONLY {
            // No Hip3DeployAction: only the deployer of an enabled HIP-3 row passes.
            assert_eq!(raw, "11", "{line}");
            let want = match (row, state) {
                ("main", _) => "err:0xf3",
                (_, Na) if caller == seq(0x10) => "ok",
                (_, Na) => "err:0xf3",
                _ => "err:0x178",
            };
            assert_eq!(result, want, "{line}");
            owner_only += 1;
            continue;
        }
        let action = Hip3DeployAction::ALL[usize::from(cl)];
        assert_eq!(raw == "16", action == Hip3DeployAction::MigrateDexQuoteToken, "{line}");
        let (pdi, disabled) = if row == "main" { (Pdi::MAIN, Na) } else { (Pdi(1), state) };
        let reg = registries
            .entry((cl, disabled as u8))
            .or_insert_with(|| registry(action, disabled));
        let want = match result {
            "ok" => Ok(()),
            "err:0x178" => Err(RegistryError::DexDisabled(state)),
            "err:0xf4" => Err(RegistryError::UnauthorizedDeployer),
            "err:0x156" => Err(RegistryError::MainDexMigration),
            "err:0xf0:perp DEX not disabled" => Err(RegistryError::DexNotDisabled),
            "err:0xf0:perp DEX already migrated" => Err(RegistryError::DexAlreadyMigrated),
            other => panic!("unmapped #115 result {other} in {line}"),
        };
        let got = reg.authorize_hip3_action(pdi, action, &caller).map(|_| ());
        assert_eq!(got, want, "{line}");
        checked += 1;
    }
    assert_eq!((checked, owner_only), (1152, 48));
}

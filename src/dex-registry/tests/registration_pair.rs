use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    registry::{
        CreationInputs, CreationNames, DexRegistry, NewPair, Pdi, RegistrationAssetStep,
        RegistrationError, RegistryError,
    },
    schema::{DexMetadata, Hip3Limits, Hip3State},
    sub_deployers::Hip3DeployAction,
};

struct Step {
    first: u16,
    second: u16,
    trace: u8,
}

fn result(tag: u16, words: [u64; 2]) -> Result<[u64; 2], [u8; 112]> {
    if tag == 0x1a2 {
        Ok(words)
    } else {
        let mut record = [0x5a; 112];
        record[..2].copy_from_slice(&tag.to_le_bytes());
        Err(record)
    }
}

impl RegistrationAssetStep<u64> for Step {
    type Error = [u8; 112];

    fn check(&mut self, selected: &u64, main: &u64) -> Result<[u64; 2], Self::Error> {
        assert_eq!((*selected, *main), (20, 10));
        self.trace |= 1;
        result(self.first, [31, 32])
    }
    fn apply(&mut self, selected: &mut u64, checked: [u64; 2]) -> Result<[u64; 2], Self::Error> {
        assert_eq!(checked, [31, 32]);
        self.trace |= 2;
        let words = result(self.second, [41, 42])?;
        *selected = 21;
        Ok(words)
    }
}

fn run_case(
    existing: bool,
    embedded: usize,
    first: u16,
    second: u16,
) -> (u16, u8, usize, usize, u64, bool) {
    let mut reg = DexRegistry::new();
    reg.register_main(
        DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        },
        10,
    )
    .unwrap();
    let owner = [0x11; 20];
    let updater = [0x22; 20];
    let mut step = Step {
        first,
        second,
        trace: 0,
    };
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    };
    if existing {
        let new = reg.route_asset_registration("xyz", 0, &owner).unwrap();
        let mut create = Step {
            first: 0x1a2,
            second: 0x1a2,
            trace: 0,
        };
        let pdi = reg
            .register_after_stake(
                &new,
                "xyz",
                inputs,
                |p, c, s| {
                    assert_eq!((p, c, s.deployer), (Pdi(1), 0, owner));
                    (p, pair(ts, 20))
                },
                &mut create,
            )
            .unwrap();
        assert_eq!(pdi, Pdi(1));
        let row = reg.get_mut(pdi).unwrap();
        row.clearinghouse = 20;
        assert_eq!(row.asset_entries.len(), 1);
        row.pdi = Pdi(embedded);
    }
    let registration = reg
        .route_asset_registration("xyz", if existing { 1 << 63 } else { 0 }, &owner)
        .unwrap();
    let outcome = reg.register_after_stake(
        &registration,
        "xyz",
        || {
            assert!(!existing);
            inputs()
        },
        |p, c, s| {
            assert!(!existing);
            assert_eq!((p, c, s.deployer), (Pdi(1), 0, owner));
            (Pdi(embedded), pair(ts, 20))
        },
        &mut step,
    );
    let (status, index) = match outcome {
        Ok(p) => (0x1a2, p.0),
        Err(RegistrationError::StalePdi) => (0x194, 0),
        Err(RegistrationError::Asset(e)) => {
            assert_eq!(&e[2..], &[0x5a; 110]);
            (u16::from_le_bytes([e[0], e[1]]), 0)
        }
        Err(RegistrationError::Registry(RegistryError::UnknownPdi { pdi, len })) => {
            assert_eq!((pdi, len), (Pdi(embedded), 2));
            (0, 0) // Synthetic marker for checked access in place of the native trap.
        }
        other => panic!("{other:?}"),
    };
    let (value, recorded) = if let Some(p) = reg.pdi_by_name("xyz") {
        reg.authorize_hip3_action(p, Hip3DeployAction::SetOracle, &updater)
            .unwrap();
        assert!(matches!(
            reg.authorize_hip3_action(p, Hip3DeployAction::RegisterAsset, &updater),
            Err(RegistryError::UnauthorizedDeployer)
        ));
        let row = reg.get(p).unwrap();
        let appended = row.asset_entries.len() - usize::from(existing);
        assert!(appended <= 1);
        for entry in &row.asset_entries {
            assert_eq!(
                (entry.word_108, entry.word_110, entry.word_118),
                (42, 41, 0)
            );
        }
        (row.clearinghouse, appended == 1)
    } else {
        (0, false)
    };
    (status, step.trace, index, reg.len(), value, recorded)
}

fn inputs() -> (
    CreationInputs<'static>,
    CreationNames<'static>,
    Option<[u8; 20]>,
) {
    (
        CreationInputs {
            perp_count: 1,
            full_name: "Example",
            collateral: 0,
            asset_count: 1,
            flag_4d: 0,
            exchange_b9a: 0,
            supported_collateral: &[0],
        },
        CreationNames {
            rows_68: &[],
            rows_38: &[],
        },
        Some([0x22; 20]),
    )
}

fn pair<C>(ts: Timestamp, clearinghouse: C) -> NewPair<C> {
    NewPair {
        clearinghouse,
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 2,
            max_transfer_ntl2: 3,
            max_under_initial_margin_transfer_ntl2: 4,
            daily_px_range: std::num::NonZeroU64::new(5).unwrap(),
            max_n_users_with_positions: 6,
        },
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

#[test]
fn asset_step_precedes_new_pair_commit() {
    assert_eq!(run_case(false, 2, 0xfa, 0x1a2), (0xfa, 1, 0, 1, 0, false));
    assert_eq!(run_case(false, 2, 0x1a2, 0xf0), (0xf0, 3, 0, 1, 0, false));
    assert_eq!(run_case(false, 2, 0x1a2, 0x1a2), (0x194, 3, 0, 1, 0, false));
    assert_eq!(run_case(false, 1, 0x1a2, 0x1a2), (0x1a2, 3, 1, 2, 21, true));
}
#[test]
fn existing_pair_uses_stored_index_without_append() {
    assert_eq!(run_case(true, 1, 0x1a2, 0x1a2), (0x1a2, 3, 1, 2, 21, true));
    assert_eq!(run_case(true, 1, 0x1a2, 0xf4), (0xf4, 3, 0, 2, 20, false));
    assert_eq!(run_case(true, 2, 0x1a2, 0x1a2), (0, 0, 0, 2, 20, false));
}

#[test]
fn oracle_and_perp_consume_the_same_asset_result() {
    use dex_registry::registry::asset::{AssetFailure, AssetMetadata, AssetRecord};
    use dex_registry::registry::oracle::{AppendError, Clearinghouse, OracleStep};
    type State = Clearinghouse<AssetMetadata>;
    let state = |pdi| State {
        metadata: AssetMetadata {
            pdi,
            records: vec![],
        },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    };
    let mut reg = DexRegistry::new();
    reg.register_main(
        DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        },
        state(Pdi::MAIN),
    )
    .unwrap();
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    for i in 0..4 {
        let route = reg
            .route_asset_registration("xyz", if i == 0 { 0 } else { 1 << 63 }, &[17; 20])
            .unwrap();
        let mut step = OracleStep {
            stamp: [i as u8; 12],
            check_asset: |s: &State, m: &State| {
                assert_eq!(
                    (s.metadata.records.len(), m.metadata.records.len()),
                    (i.min(2) as usize, 0)
                );
                Ok([1, 71 + i])
            },
            register_metadata: |meta: &mut AssetMetadata| {
                meta.register_text(
                    AssetRecord {
                        name: vec![b'A' + i as u8],
                        key: 50,
                        flag: 1,
                        decimals: 4,
                    },
                    ["0.42", "4.3e-1", "-0e0", "NaN"][i as usize],
                    |key| key == 50,
                    |text| (text == "0.42").then_some(((42u128 << 64) | (2 << 16)).to_le_bytes()),
                    |bits| {
                        assert_eq!(bits, 0.43f64.to_bits());
                        Some(((43u128 << 64) | (2 << 16)).to_le_bytes())
                    },
                )
            },
        };
        let result = reg.register_after_stake(
            &route,
            "xyz",
            inputs,
            |p, _, _| (p, pair(ts, state(p))),
            &mut step,
        );
        if i >= 2 {
            assert_eq!(
                result,
                Err(RegistrationError::Asset(AppendError::Rejected(if i == 2 {
                    AssetFailure::RolledBack
                } else {
                    AssetFailure::Parse(0xb0)
                })))
            )
        } else {
            assert_eq!(result, Ok(Pdi(1)))
        }
    }
    let row = reg.get(Pdi(1)).unwrap();
    let s = &row.clearinghouse;
    assert_eq!(s.metadata.records.len(), 2);
    assert_eq!(s.metadata.records[1].name, b"B");
    assert_eq!(
        (
            row.asset_entries.len(),
            s.oracle.len(),
            s.tracked.as_ref().unwrap().len()
        ),
        (2, 2, 2)
    );
    for (i, entry) in row.asset_entries.iter().enumerate() {
        assert_eq!(entry.word_110, 10000 + i as u64);
        assert_eq!(entry.word_108, 42 + i as u64);
        assert_eq!(s.oracle[i][0].values, [entry.word_108; 2]);
        assert_eq!(
            s.overrides.as_ref().unwrap()[&entry.word_110],
            71 + i as u64
        );
    }
}

#[test]
fn admission_before_metadata_for_staged_and_existing_pairs() {
    use dex_registry::registry::{
        admission::{Admission, AdmissionError, AssetRequest, RegistrationFailure::*},
        asset::{AssetFailure, AssetMetadata, AssetRecord},
        oracle::{AppendError, Clearinghouse},
    };
    let row = |name: &[u8], flag| AssetRecord {
        name: name.to_vec(),
        key: 50,
        decimals: 4,
        flag,
    };
    let state = |pdi, records| Clearinghouse {
        metadata: AssetMetadata { pdi, records },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    };
    let mut reg = DexRegistry::new();
    reg.register_main(
        DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        },
        state(Pdi::MAIN, vec![row(b"B", 1), row(b"A", 1)]),
    )
    .unwrap();
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let mut retained = 0;
    for (name, flag, value, error, accesses) in [
        (
            "bad:A",
            1,
            "0.42",
            Some(Admission(AdmissionError::Prefix)),
            0,
        ),
        (
            "xyz:C",
            1,
            "?",
            Some(Admission(AdmissionError::UnknownName(b"C".to_vec()))),
            0,
        ),
        ("xyz:A", 1, "0.42", None, 2),
        (
            "bad:B",
            1,
            "0.42",
            Some(Admission(AdmissionError::Prefix)),
            0,
        ),
        (
            "xyz:A",
            0,
            "?",
            Some(Admission(AdmissionError::CrossMargin)),
            0,
        ),
        (
            "xyz:A",
            1,
            "?",
            Some(Metadata(AssetFailure::Duplicate(b"xyz:A".to_vec()))),
            0,
        ),
        (
            "xyz:B",
            1,
            "?",
            Some(Metadata(AssetFailure::Parse(0xb0))),
            2,
        ),
        ("xyz:B", 1, "0", Some(Metadata(AssetFailure::RolledBack)), 2),
        ("xyz:B", 1, "0.42", None, 2),
    ] {
        let route = reg
            .route_asset_registration("xyz", if retained == 0 { 0 } else { 1 << 63 }, &[17; 20])
            .unwrap();
        let calls = std::cell::Cell::new(0);
        let record = row(name.as_bytes(), flag);
        let request = AssetRequest {
            rules: Admission {
                prefix: "bad",
                kind: 0,
                require_flag: true,
            },
            record: &record,
            value,
            stamp: [7; 12],
        };
        let mut step = request.step(
            |k| {
                calls.set(calls.get() + 1);
                k == 50
            },
            |text| {
                calls.set(calls.get() + 1);
                (text == "0.42").then_some(((42u128 << 64) | (2 << 16)).to_le_bytes())
            },
            |_| unreachable!(),
        );
        let outcome = reg.register_after_stake(
            &route,
            "xyz",
            inputs,
            |p, _, _| (p, pair(ts, state(p, vec![]))),
            &mut step,
        );
        assert_eq!(calls.get(), accesses);
        if let Some(e) = error {
            assert_eq!(
                outcome,
                Err(RegistrationError::Asset(AppendError::Rejected(e)))
            );
        } else {
            assert_eq!(outcome, Ok(Pdi(1)));
            retained += 1;
        }
        assert_eq!(reg.len(), 1 + usize::from(retained != 0));
        if retained == 0 {
            continue;
        }
        let slot = reg.get(Pdi(1)).unwrap();
        let s = &slot.clearinghouse;
        let map = s.overrides.as_ref().unwrap();
        assert_eq!(
            [
                slot.asset_entries.len(),
                s.metadata.records.len(),
                s.oracle.len(),
                s.tracked.as_ref().unwrap().len(),
                map.len()
            ],
            [retained; 5]
        );
        for i in 0..retained {
            let id = 10000 + i as u64;
            assert_eq!(map[&id], 1 - i as u64);
            assert_eq!(slot.asset_entries[i].word_110, id);
            assert_eq!(slot.asset_entries[i].word_108, 42);
        }
    }
}

#[test]
fn selected_keys_and_main_names_have_distinct_sources() {
    use dex_registry::registry::{
        admission::{AssetRequest, RegistrationFailure},
        asset::{AssetFailure, AssetMetadata, AssetRecord},
        oracle::{AppendError, Clearinghouse},
        tables::{IndexedMetadata, MarginTables},
    };
    let row = |name: &[u8], key| AssetRecord {
        name: name.to_vec(),
        key,
        flag: 1,
        decimals: 4,
    };
    let state = |pdi, records, tables| Clearinghouse {
        metadata: IndexedMetadata {
            assets: AssetMetadata { pdi, records },
            tables,
        },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    };
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    for tree in [false, true] {
        let tables = |key| {
            if tree {
                MarginTables::Tree([(key, ())].into())
            } else {
                MarginTables::Flat([(key, ())].into())
            }
        };
        let mut reg = DexRegistry::new();
        reg.register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            state(Pdi::MAIN, vec![row(b"B", 50), row(b"A", 50)], tables(50)),
        )
        .unwrap();
        for (i, name) in ["xyz:A", "xyz:B"].into_iter().enumerate() {
            let route = reg
                .route_asset_registration("xyz", if i == 0 { 0 } else { 1 << 63 }, &[17; 20])
                .unwrap();
            for key in [50, 51] {
                let record = row(name.as_bytes(), key);
                let mut exchange = vec![0; 0x42af];
                exchange[0x42ae] = 0x80;
                exchange[0x60..0x6c].copy_from_slice(&[7 + i as u8; 12]);
                assert!(
                    AssetRequest::from_exchange(&exchange[..0x42ae], "bad", &record, "0.42")
                        .is_none()
                );
                let request =
                    AssetRequest::from_exchange(&exchange, "bad", &record, "0.42").unwrap();
                exchange[0x3ad0] = 1;
                exchange[0xb8] = 1;
                assert!(
                    CreationInputs::from_exchange(&exchange[..0x3ad7], "Example", 0, 1, &[0])
                        .is_none()
                );
                let creation =
                    CreationInputs::from_exchange(&exchange, "Example", 0, 1, &[0]).unwrap();
                assert_eq!(creation.exchange_b9a, request.rules.kind);
                exchange.fill(0);
                let mut step = request.indexed_step(
                    |_| {
                        assert_eq!(key, 51);
                        Some(((42u128 << 64) | (2 << 16)).to_le_bytes())
                    },
                    |_| unreachable!(),
                );
                let actual = reg.register_after_stake(
                    &route,
                    "xyz",
                    || {
                        assert_eq!(i, 0);
                        (creation, inputs().1, inputs().2)
                    },
                    |p, _, _| (p, pair(ts, state(p, vec![], tables(51)))),
                    &mut step,
                );
                if key == 50 {
                    assert_eq!(
                        actual,
                        Err(RegistrationError::Asset(AppendError::Rejected(
                            RegistrationFailure::Metadata(AssetFailure::UnknownKey(50))
                        )))
                    );
                } else {
                    assert_eq!(actual, Ok(Pdi(1)));
                }
                let n = i + usize::from(key == 51);
                assert_eq!(reg.len(), 1 + usize::from(n > 0));
                if n > 0 {
                    let slot = reg.get(Pdi(1)).unwrap();
                    let c = &slot.clearinghouse;
                    for (index, lanes) in c.oracle.iter().enumerate() {
                        assert_eq!(lanes[0].stamp, [7 + index as u8; 12]);
                        assert_eq!(lanes[1].stamp, lanes[0].stamp);
                        assert_ne!(lanes[2].stamp, lanes[0].stamp);
                    }
                    assert_eq!(
                        [
                            slot.asset_entries.len(),
                            c.metadata.assets.records.len(),
                            c.oracle.len(),
                            c.tracked.as_ref().unwrap().len(),
                            c.overrides.as_ref().unwrap().len()
                        ],
                        [n; 5]
                    );
                    assert_eq!(
                        c.overrides.as_ref().unwrap()[&(9999 + n as u64)],
                        (2 - n) as u64
                    );
                }
                assert_eq!(
                    reg.get(Pdi::MAIN)
                        .unwrap()
                        .clearinghouse
                        .metadata
                        .assets
                        .records
                        .len(),
                    2
                );
            }
        }
    }
}

#[test]
fn wrapped_collateral_drives_creation() {
    use dex_registry::registry::{
        collect_ring_collateral, AssetRegistration, AssetRegistrationRoute,
    };
    let mut exchange = [0u8; 0x3ad8];
    exchange[0xb8] = 10;
    exchange[0x3ad0] = 1;
    exchange[0x378] = 5;
    exchange[0x388] = 3;
    exchange[0x390] = 4;
    let mut rows = [3u64, 2, 5, 2, 4].map(|index| {
        let mut row = [0xff; 16];
        row[..8].copy_from_slice(&index.to_le_bytes());
        row[8] = 0;
        row
    });
    rows[4][8] = 0x80;
    let supported = collect_ring_collateral(&exchange, &rows).unwrap();
    assert_eq!(supported, [2, 3, 2]);
    let registry = DexRegistry::<()>::new();
    let new = AssetRegistration {
        route: AssetRegistrationRoute::PrepareNew,
        caller: [0; 20],
        deployer: [1; 20],
    };
    for index in 2..=5 {
        let outcome = registry.after_registration_stake(&new, "xyz", || {
            CreationInputs::from_exchange(&exchange, "Example", index, 0, &supported).unwrap()
        });
        assert_eq!(
            outcome,
            if index < 4 {
                Ok(AssetRegistrationRoute::PrepareNew)
            } else {
                Err(RegistryError::UnsupportedCollateral)
            }
        );
    }
    assert!(collect_ring_collateral(&exchange[..0x397], &rows).is_none());
    assert!(collect_ring_collateral(&exchange, &rows[..4]).is_none());
    exchange[0x388] = 5;
    assert!(collect_ring_collateral(&exchange, &rows).is_none());
    exchange[0x388] = 0;
    exchange[0x390] = 6;
    assert!(collect_ring_collateral(&exchange, &rows).is_none());
    exchange[0x390] = 0;
    assert_eq!(collect_ring_collateral(&exchange, &[]), Some(vec![]));
    exchange[0x378..0x380].copy_from_slice(&(1u64 << 63).to_le_bytes());
    assert!(collect_ring_collateral(&exchange, &[]).is_none());
}

#[test]
fn creation_seeds_asset_indices_before_first_admission() {
    use dex_registry::registry::{
        admission::{Admission, AdmissionError, AssetRequest, RegistrationFailure},
        asset::{AssetFailure, AssetMetadata, AssetRecord},
        oracle::{AppendError, Clearinghouse},
        tables::{IndexedMetadata, MarginTables},
    };
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let row = |name: &[u8], key| AssetRecord {
        name: name.to_vec(),
        key,
        decimals: 4,
        flag: 1,
    };
    for flag_4d in 0..=u8::MAX {
        let mut reg = DexRegistry::new();
        reg.register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            Clearinghouse {
                metadata: IndexedMetadata {
                    assets: AssetMetadata {
                        pdi: Pdi::MAIN,
                        records: vec![row(b"B", 51), row(b"A", 51)],
                    },
                    tables: MarginTables::Tree([(51, ())].into()),
                },
                oracle: vec![],
                tracked: None,
                overrides: None,
            },
        )
        .unwrap();

        let mapped = flag_4d % 2 == 1;
        let creation = CreationInputs {
            flag_4d,
            ..inputs().0
        };
        // Main contains key 51, but the staged table contains only 50.
        // A missing Main suffix takes precedence only on the mapped route.
        let missing = RegistrationFailure::Admission(AdmissionError::UnknownName(b"C".to_vec()));
        let unknown = RegistrationFailure::Metadata(AssetFailure::UnknownKey(51));
        for (name, key, error) in [
            ("xyz:C", 51, Some(if mapped { missing } else { unknown })),
            (
                "xyz:A",
                51,
                Some(RegistrationFailure::Metadata(AssetFailure::UnknownKey(51))),
            ),
            (if mapped { "xyz:A" } else { "xyz:C" }, 50, None),
            ("xyz:B", 49, None),
        ] {
            let live = reg.len() == 2;
            let route = reg
                .route_asset_registration("xyz", if live { 1 << 63 } else { 0 }, &[17; 20])
                .unwrap();
            let record = row(name.as_bytes(), key);
            let mut step = AssetRequest {
                rules: Admission {
                    prefix: "ignored",
                    kind: 0,
                    require_flag: true,
                },
                record: &record,
                value: "0.42",
                stamp: [7; 12],
            }
            .indexed_step(
                |_| {
                    assert_ne!(key, 51);
                    Some(((42u128 << 64) | (2 << 16)).to_le_bytes())
                },
                |_| unreachable!(),
            );
            let result = reg.register_after_stake(
                &route,
                "xyz",
                || {
                    assert!(!live);
                    (creation, inputs().1, None)
                },
                |_, _, _| {
                    let state = Clearinghouse::for_creation(creation);
                    (state.metadata.assets.pdi, pair(ts, state))
                },
                &mut step,
            );
            if let Some(error) = error {
                assert_eq!(
                    result,
                    Err(RegistrationError::Asset(AppendError::Rejected(error)))
                );
                assert_eq!(reg.len(), 1);
                continue;
            }
            assert_eq!(result, Ok(Pdi(1)));
            let slot = reg.get(Pdi(1)).unwrap();
            let state = &slot.clearinghouse;
            let n = if live { 2 } else { 1 };
            assert_eq!(state.metadata.assets.records.len(), n);
            assert_eq!(state.oracle.len(), n);
            assert_eq!(slot.asset_entries.len(), n);
            assert_eq!(state.tracked.as_ref().unwrap().len(), n);
            assert_eq!(state.overrides.is_some(), mapped);
            for (i, entry) in slot.asset_entries.iter().enumerate() {
                let id = 10_000 + i as u64;
                assert_eq!(entry.word_110, id);
                assert!(state.tracked.as_ref().unwrap().contains(&id));
                if let Some(map) = &state.overrides {
                    assert_eq!(map.len(), n);
                    assert_eq!(map[&id], 1 - i as u64);
                }
            }
        }
    }
}

#[test]
fn creation_at_last_admitted_pdi_starts_empty_with_one_custom_table() {
    use dex_registry::registry::{oracle::Clearinghouse, tables::MarginTables};
    let state = Clearinghouse::for_creation(CreationInputs {
        perp_count: 1999,
        ..inputs().0
    });
    assert_eq!(state.metadata.assets.pdi, Pdi(1999));
    assert!(state.metadata.assets.records.is_empty());
    assert!(state.oracle.is_empty());
    assert!(state.tracked.unwrap().is_empty());
    assert!(state.overrides.is_none());
    let MarginTables::Flat(rows) = state.metadata.tables else {
        panic!("expected the single-row flat store");
    };
    assert_eq!(rows, [(50, ())]);
}

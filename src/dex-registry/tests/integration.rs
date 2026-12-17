use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    format_address_hex,
    registry::{AssetRegistration, DexRegistry, Pdi, RegistryError},
    schema::{
        DexKind, DexMetadata, Hip3Limits, Hip3Schema, Hip3State, RecentOiBucketGuard, WireMode,
    },
    sub_deployers::{encode_sub_deployer_element, Hip3DeployAction, SubDeployers},
};

fn ts() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(12 * 3600, 0).unwrap(),
    }
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn all_23_hip3_deploy_actions_match_node115_name_table_bytes() {
    // Exact pinned bytes from research/work-items/dex-registry-sub-deployers-115/name-table.tsv.
    let expected: &[(u8, &str)] = &[
        (0, "81a86869703353746172ae6d6f64696679417070726f76616c"),
        (
            1,
            "81a86869703353746172d9206d6f646966794261636b73746f704c697175696461746f72417070726f76616c",
        ),
        (2, "81a86869703353746172ad7365745265647563654f6e6c79"),
        (3, "81a86869703353746172a663616e63656c"),
        (4, "81a86869703353746172a963616e63656c416c6c"),
        (5, "81a86869703353746172a56f72646572"),
        (6, "81a86869703353746172a973656e644173736574"),
        (7, "81a86869703353746172a97365744f7261636c65"),
        (8, "ad72656769737465724173736574"),
        (9, "a97365744f7261636c65"),
        (10, "b1696e736572744d617267696e5461626c65"),
        (11, "af736574466565526563697069656e74"),
        (12, "ab68616c7454726164696e67"),
        (13, "b17365744d617267696e5461626c65496473"),
        (14, "b37365744f70656e496e74657265737443617073"),
        (15, "b573657446756e64696e674d756c7469706c69657273"),
        (16, "ae7365744d617267696e4d6f646573"),
        (17, "af7365744465706c6f79657246656573"),
        (18, "b773657446756e64696e67496e7465726573745261746573"),
        (19, "aa64697361626c65446578"),
        (20, "b173657450657270416e6e6f746174696f6e"),
        (21, "b46d69677261746544657851756f7465546f6b656e"),
        (22, "b073657446756e64696e67436c616d7073"),
    ];
    assert_eq!(Hip3DeployAction::ALL.len(), expected.len());
    for &(tag, want_hex) in expected {
        let action = Hip3DeployAction::from_tag(tag).unwrap();
        let mut buf = Vec::new();
        action.encode_msgpack(&mut buf);
        assert_eq!(hex_of(&buf), want_hex, "tag {tag} ({action:?})");
    }
    assert_eq!(Hip3DeployAction::from_tag(23), None);
}

#[test]
fn sub_deployer_element_encodes_pair_with_lowercase_0x_addresses() {
    let addr = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb,
    ];
    assert_eq!(
        format_address_hex(&addr),
        "0x0123456789abcdef00112233445566778899aabb"
    );
    let mut set = BTreeSet::new();
    set.insert(addr);
    let mut out = Vec::new();
    encode_sub_deployer_element(&mut out, Hip3DeployAction::SetOracle, &set);
    // 0x92 (pair), 0xa9 "setOracle", 0x91 (1-element array), 0xd9 0x2a (42-byte str), "0x..."
    assert_eq!(out[0], 0x92);
    assert_eq!(&out[1..11], b"\xa9setOracle");
    assert_eq!(out[11], 0x91);
    assert_eq!(&out[12..14], &[0xd9, 42]);
    assert_eq!(&out[14..], b"0x0123456789abcdef00112233445566778899aabb");
}

#[test]
fn main_and_hip3_envelope_dynamic_field_counts_and_visitor() {
    assert_eq!(DexKind::from_name("Main"), Some(DexKind::Main));
    assert_eq!(DexKind::from_name("Hip3"), Some(DexKind::Hip3));
    assert_eq!(DexKind::from_name("main"), None);
    assert_eq!(DexKind::Main.visitor_result_word(), 0x0009);
    assert_eq!(DexKind::Hip3.visitor_result_word(), 0x0109);

    let mut sub = SubDeployers::default();
    sub.grant(Hip3DeployAction::SetOracle, [0x22; 20]);

    let hip3 = DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1_000_000,
            oi_sz_cap_per_perp: 500_000,
            max_transfer_ntl2: 250_000,
            max_under_initial_margin_transfer_ntl2: 100_000,
            daily_px_range: std::num::NonZeroU64::new(50).unwrap(),
            max_n_users_with_positions: 10_000,
        },
        schema: Box::new(Hip3Schema {
            name: "xyz".to_string(),
            full_name: "XYZ Perps".to_string(),
            deployer: [0x11; 20],
            oracle_updater: Some([0x22; 20]),
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::from([(0, 100_000)]),
            sub_deployers: sub,
        }),
        state: Hip3State {
            last_settlement_time: ts(),
            deploy_time: ts(),
            n_reserve_deployments_used: 2,
            disabled_state: DisabledState::Na,
            m: true,
        },
        backstop_liquidator_state: Some(vec![0xc0]),
        ss: None,
        df: Some(vec![0xc3]),
    };

    assert_eq!(hip3.hip3_field_count(), Some(5));
    let mut map_bytes = Vec::new();
    hip3.encode_msgpack(WireMode::Map, &mut map_bytes);
    // 0x81, 0xa4 "Hip3", 0x85 (5-field fixmap)
    assert_eq!(&map_bytes[..7], b"\x81\xa4Hip3\x85");

    let mut arr_bytes = Vec::new();
    hip3.encode_msgpack(WireMode::Array, &mut arr_bytes);
    // 0x81, 0xa4 "Hip3", 0x95 (5-field fixarray)
    assert_eq!(&arr_bytes[..7], b"\x81\xa4Hip3\x95");
}

#[test]
fn registry_pdi_lookup_name_index_and_deployer_authorization() {
    let deployer = [0x11; 20];
    let oracle_sub = [0x22; 20];
    let stranger = [0x99; 20];

    let mut reg: DexRegistry<u64> = DexRegistry::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    };
    assert_eq!(reg.register_main(main, 100).unwrap(), Pdi::MAIN);

    let mut sub = SubDeployers::default();
    sub.grant(Hip3DeployAction::SetOracle, oracle_sub);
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
            name: "abc".to_string(),
            full_name: "ABC".to_string(),
            deployer,
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers: sub,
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

    let pdi1 = reg.register_hip3(hip3.clone(), 200).unwrap();
    assert_eq!(pdi1, Pdi(1));
    assert_eq!(reg.pdi_by_name(""), Some(Pdi::MAIN));
    for symbol in ["", "abc", ":abc", "abc：BTC"] {
        assert_eq!(reg.pdi_by_symbol(symbol), Some(Pdi::MAIN));
    }
    for symbol in ["abc:", "abc:BTC", "abc:α:β"] {
        assert_eq!(reg.pdi_by_symbol(symbol), Some(pdi1));
    }
    assert_eq!(reg.pdi_by_symbol("ABC:BTC"), None);
    assert_eq!(reg.pdi_by_symbol("x:abc:BTC"), None);
    assert_eq!(reg.pdi_by_name("abc"), Some(Pdi(1)));
    assert_eq!(reg.pdi_by_name("missing"), None);
    use dex_registry::registry::AssetRegistrationRoute::{Existing, PrepareNew};
    let route =
        |name: &str, word, caller: &[u8; 20]| reg.route_asset_registration(name, word, caller);
    let sentinel = 1u64 << 63;
    use dex_registry::registry::CreationInputs;
    let existing = route("abc", sentinel, &deployer).unwrap();
    assert_eq!(
        reg.after_registration_stake(&existing, "abc", || panic!()),
        Ok(Existing(pdi1))
    );
    let new = route("xyz", 0, &stranger).unwrap();
    reg.check_creation_deployer(&new, 0, 0, |_| 0).unwrap();
    new.check_registration_stake(|_, selector| {
        assert_eq!(selector, 0);
        let mut ok = [0; 112];
        ok[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        ok
    })
    .unwrap();
    let input = CreationInputs {
        perp_count: 1999,
        full_name: "Example",
        collateral: 1,
        asset_count: 2,
        flag_4d: 2,
        exchange_b9a: 3,
        supported_collateral: &[0, 1],
    };
    assert_eq!(
        reg.after_registration_stake(&new, "xyz", || input),
        Ok(PrepareNew)
    );
    use dex_registry::registry::{CreationNames, DexNameStatus};
    assert_eq!(
        reg.check_registration_metadata(&existing, "abc", || panic!()),
        Ok(Existing(pdi1))
    );
    let check_name = |name: &str, full_name: &str| {
        reg.check_registration_metadata(&new, name, || {
            (
                CreationInputs { full_name, ..input },
                CreationNames {
                    rows_68: &["foo", "bar"],
                    rows_38: &["xyz"],
                },
            )
        })
    };
    assert_eq!(
        check_name("Ahl", ""),
        Err(RegistryError::InvalidDexName(DexNameStatus::Canonical))
    );
    for name in ["abc", "bar", "xyz", "spot"] {
        assert_eq!(
            check_name(name, "Demo"),
            Err(RegistryError::DuplicateDexName(name.to_owned()))
        );
    }
    assert_eq!(check_name("xy", &"é".repeat(25)), Ok(PrepareNew));
    use dex_registry::registry::PreparedRegistration;
    assert_eq!(
        reg.prepare_registration(&existing, "abc", || panic!()),
        Ok(PreparedRegistration::Existing(pdi1))
    );
    let prepare = |name: &str, perp_count, updater| {
        reg.prepare_registration(&new, name, || {
            (
                CreationInputs {
                    perp_count,
                    ..input
                },
                CreationNames {
                    rows_68: &[],
                    rows_38: &[],
                },
                updater,
            )
        })
    };
    assert_eq!(
        prepare("spot", 1, None),
        Err(RegistryError::DuplicateDexName("spot".into()))
    );
    assert_eq!(
        prepare("xyz", 1, None),
        Err(RegistryError::RegistryLengthMismatch)
    );
    for updater in [None, Some([0; 20]), Some(stranger), Some(oracle_sub)] {
        let PreparedRegistration::New {
            pdi,
            collateral,
            schema,
        } = prepare("xyz", 2, updater).unwrap()
        else {
            panic!()
        };
        assert_eq!((pdi, collateral), (Pdi(2), 1));
        assert_eq!(schema.name, "xyz");
        assert_eq!(schema.full_name, input.full_name);
        assert_eq!(schema.deployer, stranger);
        assert_eq!(schema.oracle_updater, updater);
        assert_eq!(schema.fee_recipient, None);
        assert!(schema.asset_to_oi_cap.is_empty());
        let mut grants = SubDeployers::default();
        if let Some(address) = updater {
            grants.grant(Hip3DeployAction::SetOracle, address);
        }
        assert_eq!(schema.sub_deployers, grants);
        assert_eq!(reg.len(), 2);
    }
    for full in ["", &"é".repeat(26)] {
        assert_eq!(
            check_name("spot", full),
            Err(RegistryError::InvalidDexFullNameLength)
        );
    }
    let mut changed = reg.clone();
    let DexMetadata::Hip3 { schema, .. } = &mut changed.get_mut(pdi1).unwrap().metadata else {
        unreachable!()
    };
    schema.deployer = stranger;
    assert_eq!(
        changed.after_registration_stake(&new, "xyz", || input),
        Err(RegistryError::DeployerAlreadyRegistered)
    );
    assert_eq!(
        changed.after_registration_stake(&new, "xyz", || CreationInputs {
            perp_count: 2000,
            ..input
        }),
        Err(RegistryError::TooManyPerpDexes)
    );
    assert_eq!(
        route("abc", sentinel, &deployer),
        Ok(AssetRegistration {
            route: Existing(pdi1),
            caller: deployer,
            deployer
        })
    );
    assert_eq!(
        route("abc", sentinel, &stranger),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        route("", sentinel, &deployer),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        route("missing", sentinel, &deployer),
        Err(RegistryError::DexRegistrationMismatch)
    );
    for word in [0, sentinel - 1, sentinel + 1, u64::MAX] {
        assert_eq!(
            route("abc", word, &stranger),
            Err(RegistryError::DexRegistrationMismatch)
        );
        assert_eq!(
            route("", word, &deployer),
            Err(RegistryError::DexRegistrationMismatch)
        );
        assert_eq!(
            route("missing", word, &stranger),
            Ok(AssetRegistration {
                route: PrepareNew,
                caller: stranger,
                deployer: stranger
            })
        );
    }
    let limit = "é".repeat(50);
    assert_eq!(
        route(&limit, 0, &stranger),
        Ok(AssetRegistration {
            route: PrepareNew,
            caller: stranger,
            deployer: stranger
        })
    );
    assert_eq!(
        route(&(limit + "x"), sentinel, &deployer),
        Err(RegistryError::DexNameTooLong)
    );
    assert_eq!(
        DexRegistry::<()>::new().route_asset_registration("", 0, &stranger),
        Err(RegistryError::InvalidMainDexOrder)
    );
    let fresh = route("missing", 0, &stranger).unwrap();
    let existing = route("abc", sentinel, &deployer).unwrap();
    let zero = route("missing", 0, &[0; 20]).unwrap();
    zero.check_registration_stake(|_, _| unreachable!()).unwrap();
    fresh.check_registration_stake(|key, selector| {
        assert_eq!((*key, selector), (stranger, 0));
        let mut result = [0xff; 112];
        result[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        result
    }).unwrap();
    let duplicate = route("missing", 0, &deployer).unwrap();
    assert_eq!(
        reg.check_creation_deployer(&duplicate, 0, 0, |_| 4),
        Err(RegistryError::RegistrationClassDenied)
    );
    reg.check_creation_deployer(&existing, 0, 0, |_| unreachable!()).unwrap();
    for tag in [DisabledState::Na, DisabledState::UserDisabled,
                DisabledState::ValidatorDisabled, DisabledState::M] {
        let mut rows = reg.clone();
        let DexMetadata::Hip3 { state, schema, .. } = &mut rows.get_mut(pdi1).unwrap().metadata else {
            unreachable!()
        };
        state.disabled_state = tag;
        schema.deployer = [0; 20];
        let expected = if tag == DisabledState::M {
            Ok(())
        } else {
            Err(RegistryError::DeployerAlreadyRegistered)
        };
        assert_eq!(rows.check_creation_deployer(&zero, 0, 0, |_| unreachable!()), expected);
        rows.check_creation_deployer(&fresh, 0, 0, |_| 1).unwrap();
    }
    for bypass in [zero, existing] {
        bypass
            .check_creation_class(0, 0, |_| unreachable!())
            .unwrap();
    }
    for (class, first, second, allowed) in [
        (0, 0, 0, true),
        (1, 0, 0, true),
        (2, 1, 0, false),
        (3, 0, 2, true),
        (4, 0, 1, false),
        (4, 128, 0, true),
        (255, 1, 0, false),
    ] {
        let result = fresh.check_creation_class(first, second, |key| {
            assert_eq!(key, &stranger);
            class
        });
        assert_eq!(
            result,
            if allowed {
                Ok(())
            } else {
                Err(RegistryError::RegistrationClassDenied)
            }
        );
    }
    let bound = 0x0ccc_cccc_cccc_cccb;
    for registration in [fresh, existing, zero] {
        for odd in [1, 3, u64::MAX] {
            assert_eq!(registration.check_helper_prefix(odd, bound, 1), Ok(()));
            assert_eq!(
                registration.check_helper_prefix(odd, bound + 1, 2),
                Err(RegistryError::RegistrationValueTooLarge)
            );
        }
        assert_eq!(registration.check_helper_prefix(2, u64::MAX, 3), Ok(()));
    }
    assert_eq!(zero.check_helper_prefix(1, 0, 2), Ok(()));
    for index in 0..20 {
        let mut caller = [0; 20];
        caller[index] = 1;
        let new_row = route("missing", 0, &caller).unwrap();
        assert_eq!(
            new_row.check_helper_prefix(0, u64::MAX, 2),
            Err(RegistryError::RegistrationContextAbsent)
        );
        assert_eq!(new_row.check_helper_prefix(1, 0, 0x102), Ok(()));
    }
    // The two #115 name lookups return the first matching current row.
    let mut edited = reg.clone();
    let rename = |metadata: &mut DexMetadata, name: &str| {
        let DexMetadata::Hip3 { schema, .. } = metadata else {
            panic!("expected HIP-3 row");
        };
        schema.name = name.into();
    };
    rename(&mut edited.get_mut(pdi1).unwrap().metadata, "a\0c");
    assert_eq!(edited.pdi_by_name("abc"), None);
    assert_eq!(edited.pdi_by_name("a"), None);
    assert_eq!(edited.pdi_by_name("a\0C"), None);
    assert_eq!(edited.pdi_by_name("a\0c"), Some(pdi1));
    let duplicate = edited.get(pdi1).unwrap().metadata.clone();
    assert_eq!(
        edited.register_hip3(duplicate, 300),
        Err(RegistryError::DuplicateDexName("a\0c".into()))
    );
    let second = edited.register_hip3(hip3.clone(), 300).unwrap();
    assert_eq!(edited.pdi_by_name("abc"), Some(second));
    rename(&mut edited.get_mut(pdi1).unwrap().metadata, "abc");
    assert_eq!(edited.pdi_by_name("abc"), Some(pdi1));
    edited.get_mut(pdi1).unwrap().metadata = edited.get(Pdi::MAIN).unwrap().metadata.clone();
    assert_eq!(edited.pdi_by_name("abc"), Some(second));

    // The empty name is Main's wire name: a HIP-3 DEX under it would be
    // shadowed by Main in pdi_by_name, so it is refused as a duplicate
    // and nothing is registered.
    let mut empty_named = hip3.clone();
    if let DexMetadata::Hip3 { schema, .. } = &mut empty_named {
        schema.name = String::new();
    }
    assert_eq!(
        reg.register_hip3(empty_named, 300),
        Err(RegistryError::DuplicateDexName(String::new()))
    );
    assert_eq!(reg.len(), 2);
    assert_eq!(reg.pdi_by_name(""), Some(Pdi::MAIN));

    // Duplicate name rejected.
    assert_eq!(
        reg.register_hip3(hip3, 300),
        Err(RegistryError::DuplicateDexName("abc".to_string()))
    );

    // Out-of-bounds PDI rejected.
    assert_eq!(
        reg.get(Pdi(2)).unwrap_err(),
        RegistryError::UnknownPdi { pdi: Pdi(2), len: 2 }
    );

    // Authorization: deployer allowed for all actions, sub-deployer only for SetOracle.
    assert!(reg
        .authorize_hip3_action(pdi1, Hip3DeployAction::HaltTrading, &deployer)
        .is_ok());
    assert!(reg
        .authorize_hip3_action(pdi1, Hip3DeployAction::SetOracle, &oracle_sub)
        .is_ok());
    assert_eq!(
        reg.authorize_hip3_action(pdi1, Hip3DeployAction::HaltTrading, &oracle_sub),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        reg.authorize_hip3_action(pdi1, Hip3DeployAction::SetOracle, &stranger),
        Err(RegistryError::UnauthorizedDeployer)
    );

    // Raw 16 dispatches on state before consulting permission 21.
    let migrate = Hip3DeployAction::MigrateDexQuoteToken;
    let migration_sub = [0x44; 20];
    let mut migration = reg.clone();
    for initial in [
        DisabledState::UserDisabled,
        DisabledState::Na,
        DisabledState::ValidatorDisabled,
        DisabledState::M,
    ] {
        let DexMetadata::Hip3 { schema, state, .. } =
            &mut migration.get_mut(pdi1).unwrap().metadata
        else {
            unreachable!()
        };
        state.disabled_state = initial;
        schema.sub_deployers.grant(migrate, migration_sub);
        for caller in [deployer, migration_sub, oracle_sub, stranger] {
            let result = migration.authorize_hip3_action(pdi1, migrate, &caller);
            let expected = match initial {
                DisabledState::UserDisabled if caller == deployer || caller == migration_sub => None,
                DisabledState::UserDisabled => Some(RegistryError::UnauthorizedDeployer),
                DisabledState::Na => Some(RegistryError::DexNotDisabled),
                DisabledState::ValidatorDisabled => Some(RegistryError::DexDisabled(initial)),
                DisabledState::M => Some(RegistryError::DexAlreadyMigrated),
            };
            assert_eq!(result.err(), expected, "{initial:?}, {caller:?}");
        }
    }
    assert_eq!(
        migration.authorize_hip3_action(Pdi::MAIN, migrate, &deployer),
        Err(RegistryError::MainDexMigration)
    );
    assert!(matches!(
        migration.authorize_hip3_action(Pdi(2), migrate, &deployer),
        Err(RegistryError::UnknownPdi { .. })
    ));

    // Cross-DEX scan finds clearinghouse 200.
    assert!(reg.any_slot(|s| s.clearinghouse == 200));
    assert!(!reg.any_slot(|s| s.clearinghouse == 999));

    // Raw action 14 uses permission selector 0x13. The oracle delegate
    // lacks this permission and the second delegate has it.
    let disable_sub = [0x33; 20];
    let DexMetadata::Hip3 { schema, .. } = &mut reg.get_mut(pdi1).unwrap().metadata else {
        unreachable!()
    };
    schema
        .sub_deployers
        .grant(Hip3DeployAction::DisableDex, disable_sub);
    assert!(reg
        .authorize_hip3_action(pdi1, Hip3DeployAction::DisableDex, &disable_sub)
        .is_ok());
    assert_eq!(
        reg.set_disabled_state(pdi1, &oracle_sub, DisabledState::UserDisabled, false),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        reg.clone()
            .set_disabled_state(pdi1, &disable_sub, DisabledState::UserDisabled, false),
        Ok(DisabledState::Na)
    );
    assert_eq!(
        reg.set_disabled_state(pdi1, &deployer, DisabledState::UserDisabled, false),
        Ok(DisabledState::Na)
    );
    assert_eq!(
        reg.authorize_hip3_action(pdi1, Hip3DeployAction::SetOracle, &oracle_sub),
        Err(RegistryError::DexDisabled(DisabledState::UserDisabled))
    );

    // Selectors reached with AL=1 after successful preparation. Include
    // the nested selectors and both sides of the owner comparison.
    let ordinary = Hip3DeployAction::ALL.into_iter().filter(|&a| a != migrate);
    let register = Hip3DeployAction::RegisterAsset;
    let asset_sub = [0x55; 20];
    let mut enabled = reg.clone();
    let DexMetadata::Hip3 { schema, state, .. } = &mut enabled.get_mut(pdi1).unwrap().metadata else {
        unreachable!()
    };
    state.disabled_state = DisabledState::Na;
    schema.sub_deployers.grant(register, asset_sub);
    // Every chunk of the assembled owner differs from the delegate.
    let owner = std::array::from_fn(|i| i as u8 + 1);
    let mut delegated = enabled.clone();
    let DexMetadata::Hip3 { schema, .. } = &mut delegated.get_mut(pdi1).unwrap().metadata else {
        unreachable!()
    };
    schema.deployer = owner;
    assert_eq!(
        delegated.route_asset_registration("abc", sentinel, &asset_sub),
        Ok(AssetRegistration {
            route: Existing(pdi1),
            caller: asset_sub,
            deployer: owner
        })
    );
    let request = delegated.route_asset_registration("abc", sentinel, &asset_sub).unwrap();
    assert_eq!(delegated.resolve_registration_owner("abc", &request.deployer), Ok(pdi1));
    assert_eq!(
        delegated.resolve_registration_owner("abc", &request.caller),
        Err(RegistryError::RegistrationOwnerMismatch)
    );
    let mut changed = delegated.clone();
    let DexMetadata::Hip3 { schema, .. } = &mut changed.get_mut(pdi1).unwrap().metadata else {
        unreachable!()
    };
    schema.deployer[19] ^= 1;
    assert_eq!(
        changed.resolve_registration_owner("abc", &request.deployer),
        Err(RegistryError::RegistrationOwnerMismatch)
    );
    assert_eq!(
        changed.resolve_registration_owner("missing", &request.deployer),
        Err(RegistryError::DexRegistrationMismatch)
    );
    let mut rejection = std::array::from_fn(|i| i as u8);
    rejection[..2].copy_from_slice(&0x11au16.to_le_bytes());
    assert_eq!(request.check_registration_stake(|key, selector| {
        assert_eq!((*key, selector), (owner, 4));
        rejection
    }), Err(rejection));
    assert_eq!(
        delegated.route_asset_registration("new", 0, &owner),
        Ok(AssetRegistration {
            route: PrepareNew,
            caller: owner,
            deployer: owner
        })
    );
    assert_eq!(
        delegated.route_asset_registration("abc", sentinel, &deployer),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert!(enabled.authorize_hip3_action(pdi1, register, &asset_sub).is_ok());
    assert_eq!(
        enabled.authorize_hip3_action(pdi1, register, &oracle_sub),
        Err(RegistryError::UnauthorizedDeployer)
    );
    for action in ordinary.clone() {
        assert!(enabled.authorize_hip3_action(pdi1, action, &deployer).is_ok());
        assert_eq!(
            enabled.authorize_hip3_action(pdi1, action, &stranger),
            Err(RegistryError::UnauthorizedDeployer),
        );
    }

    // At 0x2c4835f all three nonzero bytes reject before the owner and
    // permission checks, even for a caller lacking the disable selector.
    for initial in [
        DisabledState::ValidatorDisabled,
        DisabledState::UserDisabled,
        DisabledState::M,
    ] {
        let mut trial = enabled.clone();
        let DexMetadata::Hip3 { state, .. } = &mut trial.get_mut(pdi1).unwrap().metadata else {
            unreachable!()
        };
        state.disabled_state = initial;
        for action in ordinary.clone() {
            for caller in [deployer, stranger, asset_sub] {
                assert_eq!(
                    trial.authorize_hip3_action(pdi1, action, &caller),
                    Err(RegistryError::DexDisabled(initial)),
                    "{action:?}, {initial:?}, {caller:?}"
                );
            }
        }
        for caller in [deployer, disable_sub, oracle_sub] {
            assert_eq!(
                trial.set_disabled_state(pdi1, &caller, DisabledState::UserDisabled, false),
                Err(RegistryError::DexDisabled(initial)),
                "initial={initial:?}, caller={caller:?}"
            );
            assert_eq!(
                trial.authorize_hip3_action(pdi1, Hip3DeployAction::DisableDex, &caller),
                Err(RegistryError::DexDisabled(initial)),
            );
            let DexMetadata::Hip3 { state, .. } = &trial.get(pdi1).unwrap().metadata else {
                unreachable!()
            };
            assert_eq!(state.disabled_state, initial);
        }
    }

    // A deployer transition cannot forge the validator-disabled state.
    assert_eq!(
        reg.set_disabled_state(pdi1, &deployer, DisabledState::ValidatorDisabled, false),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        reg.authorize_hip3_action(pdi1, Hip3DeployAction::SetOracle, &oracle_sub),
        Err(RegistryError::DexDisabled(DisabledState::UserDisabled))
    );
    // Validator override transitions to ValidatorDisabled regardless of caller.
    assert_eq!(
        reg.set_disabled_state(pdi1, &stranger, DisabledState::ValidatorDisabled, true),
        Ok(DisabledState::UserDisabled)
    );
    // Nor can the deployer undo a validator disable, by re-enabling the
    // DEX or by downgrading it to the user-disabled state.
    assert_eq!(
        reg.set_disabled_state(pdi1, &deployer, DisabledState::Na, false),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        reg.set_disabled_state(pdi1, &deployer, DisabledState::UserDisabled, false),
        Err(RegistryError::DexDisabled(DisabledState::ValidatorDisabled))
    );
    assert_eq!(
        reg.authorize_hip3_action(pdi1, Hip3DeployAction::SetOracle, &oracle_sub),
        Err(RegistryError::DexDisabled(DisabledState::ValidatorDisabled))
    );
}

/// RE-007-node115-hip3-oi-cap-pairs: #115 writes `asset_to_oi_cap` through the
/// array header `0x25e7c10` and the pair writer `0x22877f0` (`0x92`, uint key,
/// uint value), not as a MessagePack map.
#[test]
fn asset_to_oi_cap_is_an_array_of_uint_pairs() {
    let schema = |caps: BTreeMap<u64, u64>| Hip3Schema {
        name: String::new(),
        full_name: String::new(),
        deployer: [0; 20],
        oracle_updater: None,
        fee_recipient: None,
        asset_to_oi_cap: caps,
        sub_deployers: SubDeployers::default(),
    };
    // Array mode: name, full_name, deployer (str8, 42 bytes), two nils, the
    // pairs, then an empty sub_deployers sequence.
    let array_bytes = |oi: &[u8]| {
        let mut want = vec![0x97, 0xa0, 0xa0, 0xd9, 0x2a];
        want.extend_from_slice(b"0x");
        want.extend_from_slice(&[b'0'; 40]);
        want.extend_from_slice(&[0xc0, 0xc0]);
        want.extend_from_slice(oi);
        want.push(0x90);
        want
    };
    let encode = |s: &Hip3Schema, mode| {
        let mut out = Vec::new();
        s.encode_msgpack(mode, &mut out);
        out
    };

    assert_eq!(encode(&schema(BTreeMap::new()), WireMode::Array), array_bytes(&[0x90]));
    assert_eq!(
        encode(&schema(BTreeMap::from([(0, 100_000)])), WireMode::Array),
        array_bytes(&[0x91, 0x92, 0x00, 0xce, 0x00, 0x01, 0x86, 0xa0])
    );

    // Unsigned widths of the shared writer, for keys and values alike.
    let widths = BTreeMap::from([
        (1, 0x7f),
        (2, 0x80),
        (0x100, 0xffff),
        (0x1_0000, 0x1_0000_0000),
        (u64::from(u32::MAX), u64::MAX),
    ]);
    let mut oi = vec![0x95];
    oi.extend_from_slice(&[0x92, 0x01, 0x7f]);
    oi.extend_from_slice(&[0x92, 0x02, 0xcc, 0x80]);
    oi.extend_from_slice(&[0x92, 0xcd, 0x01, 0x00, 0xcd, 0xff, 0xff]);
    oi.extend_from_slice(&[0x92, 0xce, 0x00, 0x01, 0x00, 0x00]);
    oi.extend_from_slice(&[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]);
    oi.extend_from_slice(&[0x92, 0xce, 0xff, 0xff, 0xff, 0xff, 0xcf]);
    oi.extend_from_slice(&[0xff; 8]);
    assert_eq!(encode(&schema(widths), WireMode::Array), array_bytes(&oi));

    // Header boundary at 16 entries: 0x9f, then 0xdc with a big-endian u16.
    for (n, header) in [(15_u64, vec![0x9f]), (16, vec![0xdc, 0x00, 0x10])] {
        let caps: BTreeMap<u64, u64> = (0..n).map(|k| (k, 0)).collect();
        let mut oi = header;
        for k in 0..n {
            oi.extend_from_slice(&[0x92, k as u8, 0x00]);
        }
        assert_eq!(encode(&schema(caps), WireMode::Array), array_bytes(&oi));
    }

    // Map mode keeps the same pair array after the inline 15-byte key.
    let map = encode(&schema(BTreeMap::from([(7, 9)])), WireMode::Map);
    let key = b"\xafasset_to_oi_cap";
    let at = map
        .windows(key.len())
        .position(|w| w == key)
        .expect("asset_to_oi_cap key")
        + key.len();
    assert_eq!(&map[at..at + 4], &[0x91, 0x92, 0x07, 0x09]);
    assert_eq!(&map[at + 4..], b"\xadsub_deployers\x90");
}

/// RE-007-node115-main-oi-state-fields: the four `Main` fields as the #115
/// helpers `0x21f4f80`, `0x21f3d10`, `0x2c7dea0` and `0x2246990` write them.
#[test]
fn main_oi_state_fields_match_node115_helpers() {
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![
            (0, 0),
            (1, -1),
            (2, -32),
            (3, -33),
            (4, -128),
            (5, -129),
            (6, -32_768),
            (7, -32_769),
            (8, i64::from(i32::MIN)),
            (9, i64::from(i32::MIN) - 1),
            (10, i64::MIN),
            (11, 127),
            (12, 128),
            (13, i64::MAX),
        ],
        override_max_oi_per_second: vec![(0x100, 0xffff), (1, 1)],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard {
            last_bucket: 0x1_0000_0000,
            bucket_millis: 60_000,
        },
        assets_at_open_interest_cap: BTreeSet::from([0x80, 5, 0]),
    };
    // Signed widths of `0x25e8e80`: negative fixint, 0xd0..0xd3, and the
    // unsigned forms for values from 0 up.
    #[rustfmt::skip]
    let recent: &[u8] = &[
        0x9e,
        0x92, 0x00, 0x00,
        0x92, 0x01, 0xff,
        0x92, 0x02, 0xe0,
        0x92, 0x03, 0xd0, 0xdf,
        0x92, 0x04, 0xd0, 0x80,
        0x92, 0x05, 0xd1, 0xff, 0x7f,
        0x92, 0x06, 0xd1, 0x80, 0x00,
        0x92, 0x07, 0xd2, 0xff, 0xff, 0x7f, 0xff,
        0x92, 0x08, 0xd2, 0x80, 0x00, 0x00, 0x00,
        0x92, 0x09, 0xd3, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff,
        0x92, 0x0a, 0xd3, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x92, 0x0b, 0x7f,
        0x92, 0x0c, 0xcc, 0x80,
        0x92, 0x0d, 0xcf, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    // Entries keep the given container order; they are not re-sorted.
    #[rustfmt::skip]
    let overrides: &[u8] = &[
        0x92,
        0x92, 0xcd, 0x01, 0x00, 0xcd, 0xff, 0xff,
        0x92, 0x01, 0x01,
    ];
    let last_bucket: &[u8] = &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0];
    let bucket_millis: &[u8] = &[0xcd, 0xea, 0x60];
    // The set is written in ascending key order.
    let set: &[u8] = &[0x93, 0x00, 0x05, 0xcc, 0x80];

    let mut want = b"\x81\xa4Main\x94".to_vec();
    want.extend_from_slice(recent);
    want.extend_from_slice(overrides);
    want.push(0x92);
    want.extend_from_slice(last_bucket);
    want.extend_from_slice(bucket_millis);
    want.extend_from_slice(set);
    let mut got = Vec::new();
    main.encode_msgpack(WireMode::Array, &mut got);
    assert_eq!(hex_of(&got), hex_of(&want));

    let mut want = b"\x81\xa4Main\x84\xb2asset_to_recent_oi".to_vec();
    want.extend_from_slice(recent);
    want.extend_from_slice(b"\xbaoverride_max_oi_per_second");
    want.extend_from_slice(overrides);
    want.extend_from_slice(b"\xbcreset_recent_oi_bucket_guard\x82\xablast_bucket");
    want.extend_from_slice(last_bucket);
    want.extend_from_slice(b"\xadbucket_millis");
    want.extend_from_slice(bucket_millis);
    want.extend_from_slice(b"\xbbassets_at_open_interest_cap");
    want.extend_from_slice(set);
    let mut got = Vec::new();
    main.encode_msgpack(WireMode::Map, &mut got);
    assert_eq!(hex_of(&got), hex_of(&want));

    // Empty containers are empty arrays, never the map header 0x80 or nil.
    let empty = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    };
    let mut got = Vec::new();
    empty.encode_msgpack(WireMode::Array, &mut got);
    assert_eq!(got, b"\x81\xa4Main\x94\x90\x90\x92\x00\x00\x90");
}

#[test]
fn permissions_use_outer_variant_order_before_star_subtags() {
    // #115 0x35bf6cd..0x35bf6e4, 0x35bf750 and 0x4552da8..0x4552df6.
    let mut permissions = SubDeployers::default();
    for action in Hip3DeployAction::ALL.into_iter().rev() {
        permissions.grant(action, [action as u8; 20]);
    }
    let tags: Vec<_> = permissions.permissions.keys().map(|&a| a as u8).collect();
    assert_eq!(tags, (8..=22).chain(0..8).collect::<Vec<_>>());

    let mut wire = Vec::new();
    permissions.encode_msgpack(&mut wire);
    let mut expected = vec![0xdc, 0, 23];
    for tag in (8..=22).chain(0..8) {
        let action = Hip3DeployAction::from_tag(tag).unwrap();
        encode_sub_deployer_element(&mut expected, action, &permissions.permissions[&action]);
    }
    assert_eq!(wire, expected);
}

#[test]
fn pending_tuple_uses_hint_and_unsigned_markers_only_once() {
    use dex_registry::sub_deployers::encode_address_field;
    let users = std::collections::BTreeSet::new();
    let mut pending = Some(vec![0, 127, 128, 255]);
    let mut out = Vec::new();
    encode_address_field(&mut out, &mut pending, 5, &users);
    assert_eq!(out, [0x95, 0, 127, 0xcc, 128, 0xcc, 255, 0x90]);
    assert!(pending.is_none());
    out.clear();
    encode_address_field(&mut out, &mut pending, 16, &users);
    assert_eq!(out, [0x90]);
    out.clear();
    encode_address_field(&mut out, &mut Some(Vec::new()), 16, &users);
    assert_eq!(out, [0xdc, 0, 16, 0x90]);
}

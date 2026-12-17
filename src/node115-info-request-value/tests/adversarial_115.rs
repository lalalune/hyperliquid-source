use node115_info_request_value::{to_value, Address, FileSnapshotRequest, InfoRequest, RequestValue};

fn extract_fields(val: &RequestValue) -> &[(&'static str, RequestValue)] {
    match val {
        RequestValue::Object(fields) => fields.as_slice(),
        other => panic!("expected RequestValue::Object, got {other:?}"),
    }
}

#[test]
fn file_snapshot_l4_omits_optional_coin_and_false_details_flag() {
    let minimal = to_value(&InfoRequest::FileSnapshot {
        request: FileSnapshotRequest::L4Snapshots {
            coin: None,
            include_users: false,
            include_trigger_orders: false,
            include_l4_details: false,
        },
        out_path: "/tmp/snap.json",
        include_height_in_output: false,
    });
    let top = extract_fields(&minimal);
    assert_eq!(top[0], ("type", RequestValue::String("fileSnapshot".into())));
    assert_eq!(
        top[2],
        ("outPath", RequestValue::String("/tmp/snap.json".into()))
    );
    assert_eq!(
        top[3],
        ("includeHeightInOutput", RequestValue::Bool(false))
    );
    let inner = extract_fields(&top[1].1);
    assert_eq!(
        inner,
        &[
            ("type", RequestValue::String("l4Snapshots".into())),
            ("includeUsers", RequestValue::Bool(false)),
            ("includeTriggerOrders", RequestValue::Bool(false)),
        ]
    );

    // Now enable both optional fields and verify exact field order.
    let full = to_value(&InfoRequest::FileSnapshot {
        request: FileSnapshotRequest::L4Snapshots {
            coin: Some("ETH"),
            include_users: true,
            include_trigger_orders: true,
            include_l4_details: true,
        },
        out_path: "/var/l4.json",
        include_height_in_output: true,
    });
    let full_inner = extract_fields(&extract_fields(&full)[1].1);
    assert_eq!(
        full_inner,
        &[
            ("type", RequestValue::String("l4Snapshots".into())),
            ("includeUsers", RequestValue::Bool(true)),
            ("includeTriggerOrders", RequestValue::Bool(true)),
            ("coin", RequestValue::String("ETH".into())),
            ("includeL4Details", RequestValue::Bool(true)),
        ]
    );
}

#[test]
fn file_snapshot_referrer_states_has_exact_nested_object() {
    let val = to_value(&InfoRequest::FileSnapshot {
        request: FileSnapshotRequest::ReferrerStates,
        out_path: "",
        include_height_in_output: true,
    });
    let top = extract_fields(&val);
    assert_eq!(
        top[1],
        (
            "request",
            RequestValue::Object(vec![("type", RequestValue::String("referrerStates".into()))])
        )
    );
    assert_eq!(top[2], ("outPath", RequestValue::String(String::new())));
    assert_eq!(top[3], ("includeHeightInOutput", RequestValue::Bool(true)));
}

#[test]
fn addresses_format_as_lowercase_0x_prefixed_42_char_hex_and_null_when_none() {
    let addr: Address = [
        0x00, 0x01, 0x09, 0x0a, 0x0f, 0x10, 0xab, 0xcd, 0xef, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a,
        0xbc, 0xde, 0xf0, 0x00, 0xff,
    ];
    let expected = "0x0001090a0f10abcdefff123456789abcdef000ff";

    let web2_some = to_value(&InfoRequest::WebData2 { user: Some(addr) });
    assert_eq!(
        extract_fields(&web2_some),
        &[
            ("type", RequestValue::String("webData2".into())),
            ("user", RequestValue::String(expected.into())),
        ]
    );

    let web2_none = to_value(&InfoRequest::WebData2 { user: None });
    assert_eq!(
        extract_fields(&web2_none),
        &[
            ("type", RequestValue::String("webData2".into())),
            ("user", RequestValue::Null),
        ]
    );

    let vaults_none = to_value(&InfoRequest::VaultSummaries { leader: None });
    assert_eq!(
        extract_fields(&vaults_none),
        &[
            ("type", RequestValue::String("vaultSummaries".into())),
            ("leader", RequestValue::Null),
        ]
    );
}

#[test]
fn boundary_integers_and_snake_case_db_flags_are_preserved() {
    let mt = to_value(&InfoRequest::MarginTable {
        dex: "xyz",
        id: u32::MAX,
    });
    assert_eq!(
        extract_fields(&mt),
        &[
            ("type", RequestValue::String("marginTable".into())),
            ("dex", RequestValue::String("xyz".into())),
            ("id", RequestValue::Unsigned(u64::from(u32::MAX))),
        ]
    );

    let settled_out = to_value(&InfoRequest::SettledOutcome {
        outcome: u64::MAX,
        only_use_db: true,
    });
    assert_eq!(
        extract_fields(&settled_out),
        &[
            ("type", RequestValue::String("settledOutcome".into())),
            ("outcome", RequestValue::Unsigned(u64::MAX)),
            ("only_use_db", RequestValue::Bool(true)),
        ]
    );

    let settled_q = to_value(&InfoRequest::SettledQuestion {
        question: 0,
        only_use_db: false,
    });
    assert_eq!(
        extract_fields(&settled_q),
        &[
            ("type", RequestValue::String("settledQuestion".into())),
            ("question", RequestValue::Unsigned(0)),
            ("only_use_db", RequestValue::Bool(false)),
        ]
    );

    let aqa = to_value(&InfoRequest::Aqav2InterestHistory { token: u64::MAX });
    assert_eq!(
        extract_fields(&aqa),
        &[
            ("type", RequestValue::String("aqav2InterestHistory".into())),
            ("token", RequestValue::Unsigned(u64::MAX)),
        ]
    );
}

#[test]
fn all_55_request_variants_produce_distinct_type_discriminators() {
    let u: Address = [0xaa; 20];
    let b: Address = [0xbb; 20];
    let all: Vec<InfoRequest<'_>> = vec![
        InfoRequest::FileSnapshot {
            request: FileSnapshotRequest::ReferrerStates,
            out_path: "p",
            include_height_in_output: false,
        },
        InfoRequest::WebData2 { user: None },
        InfoRequest::WebData3 { user: u },
        InfoRequest::Meta { dex: "" },
        InfoRequest::SpotMeta {
            include_debug_details: false,
        },
        InfoRequest::OutcomeMeta,
        InfoRequest::OutcomeDeployerLimits { venue: "" },
        InfoRequest::ClearinghouseState { user: u, dex: "" },
        InfoRequest::SpotClearinghouseState {
            user: u,
            ignore_portfolio_margin: false,
        },
        InfoRequest::OpenOrders { user: u, dex: "" },
        InfoRequest::ExchangeStatus,
        InfoRequest::FrontendOpenOrders { user: u, dex: "" },
        InfoRequest::ActiveAssetData {
            user: u,
            coin: "BTC",
        },
        InfoRequest::MaxMarketOrderNtls,
        InfoRequest::VaultSummaries { leader: Some(u) },
        InfoRequest::UserVaultEquities { user: u },
        InfoRequest::LeadingVaults { user: u },
        InfoRequest::ExtraAgents { user: u },
        InfoRequest::SubAccounts { user: u, dex: "" },
        InfoRequest::SubAccounts2 { user: u },
        InfoRequest::UserFees { user: u },
        InfoRequest::UserRateLimit { user: u },
        InfoRequest::SpotDeployState { user: u },
        InfoRequest::SpotPairDeployAuctionStatus,
        InfoRequest::PerpDeployAuctionStatus,
        InfoRequest::Votes { user: u },
        InfoRequest::Delegations { user: u },
        InfoRequest::DelegatorSummary { user: u },
        InfoRequest::MaxBuilderFee {
            user: u,
            builder: b,
        },
        InfoRequest::UserToMultiSigSigners { user: u },
        InfoRequest::UserRole { user: u },
        InfoRequest::PerpsAtOpenInterestCap { dex: "" },
        InfoRequest::PerpDexLimits { dex: "" },
        InfoRequest::ValidatorL1Votes,
        InfoRequest::MarginTable { dex: "", id: 0 },
        InfoRequest::PerpDexs,
        InfoRequest::AllPerpMetas,
        InfoRequest::UserDexAbstraction { user: u },
        InfoRequest::PerpDexStatus { dex: "" },
        InfoRequest::BorrowLendUserState { user: u },
        InfoRequest::BorrowLendReserveState { token: 0 },
        InfoRequest::AllBorrowLendReserveStates,
        InfoRequest::UserAbstraction { user: u },
        InfoRequest::PerpAnnotation { coin: "BTC" },
        InfoRequest::PerpCategories,
        InfoRequest::PerpConciseAnnotations,
        InfoRequest::TokenAnnotation { token: 0 },
        InfoRequest::TokenConciseAnnotations,
        InfoRequest::SettledOutcome {
            outcome: 1,
            only_use_db: false,
        },
        InfoRequest::SettledQuestion {
            question: 1,
            only_use_db: false,
        },
        InfoRequest::ApprovedBuilders { user: u },
        InfoRequest::GossipPriorityAuctionStatus,
        InfoRequest::OutcomeTemplates,
        InfoRequest::Aqav2InterestHistory { token: 1 },
        InfoRequest::UserStarState { user: u },
    ];
    assert_eq!(all.len(), 55);
    let mut seen = std::collections::BTreeSet::new();
    for req in &all {
        let val = to_value(req);
        let fields = extract_fields(&val);
        assert_eq!(fields[0].0, "type");
        let RequestValue::String(kind) = &fields[0].1 else {
            panic!("type field must be string");
        };
        assert!(seen.insert(kind.clone()), "duplicate type kind: {kind}");
    }
    assert_eq!(seen.len(), 55);
}

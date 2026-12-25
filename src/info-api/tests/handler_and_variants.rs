use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use global_constants::ChainName;
use info_api::handler::{
    ExtraAgentSnapshot, InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary, PerpMetaEntry,
    VaultSnapshot,
};
use info_api::request::{InfoRequestKind, ALL_INFO_REQUEST_KINDS};
use info_api::response::extended::{
    FrontendOpenOrderSnapshot, MarginSummaryReply, OrderSide, OrderTif, PerpDexSnapshot,
};
use info_api::response::spot::{BalanceReply, SpotStateReply};
use info_api::response::vault_summaries::VaultRelationship;
use info_api::response::DelegatorSummary;
use info_api::router::HANDLE_REQUEST_RATE_LIMITER;

fn seeded_info_server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 500_000, 1_700_000_000_000);
    snap.perp_universe.push(PerpMetaEntry {
        name: "BTC".to_string(),
        sz_decimals: 5,
        max_leverage: 50,
        margin_table_id: 7,
        only_isolated: false,
        is_delisted: false,
        ..PerpMetaEntry::default()
    });
    let user = [0x11; 20];
    let builder = [0x22; 20];
    snap.clearinghouse_states.insert(
        user,
        PerpClearinghouseSummary {
            margin_summary: MarginSummaryReply {
                account_value: "12345.67".to_string(),
                total_ntl_pos: "5000.0".to_string(),
                total_raw_usd: "12345.67".to_string(),
                total_margin_used: "100.0".to_string(),
            },
            cross_margin_summary: MarginSummaryReply {
                account_value: "12345.67".to_string(),
                total_ntl_pos: "5000.0".to_string(),
                total_raw_usd: "12345.67".to_string(),
                total_margin_used: "100.0".to_string(),
            },
            cross_maintenance_margin_used: "50.0".to_string(),
            withdrawable: "7345.67".to_string(),
            time: 1_700_000_000_000,
        },
    );
    snap.spot_states.insert(
        user,
        SpotStateReply {
            balances: vec![BalanceReply {
                coin: "USDC".to_string(),
                token: Some(0),
                total: "1000.0".to_string(),
                hold: "50.0".to_string(),
                entry_ntl: "0.0".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    snap.open_orders.insert(
        user,
        vec![FrontendOpenOrderSnapshot {
            coin: "BTC".to_string(),
            side: OrderSide::Buy,
            limit_px: 90000.0,
            sz: 0.25,
            oid: 99,
            timestamp: 1_700_000_000_000,
            trigger_condition: "N/A".to_string(),
            is_trigger: false,
            trigger_px: 0.0,
            children: vec![],
            is_position_tpsl: false,
            reduce_only: false,
            order_type: "Limit".to_string(),
            orig_sz: 0.5,
            tif: Some(OrderTif::Gtc),
            cloid: None,
        }],
    );
    snap.delegator_summaries.insert(
        user,
        DelegatorSummary {
            delegated: 500.5,
            undelegated: 25.0,
            total_pending_withdrawal: 0.0,
            n_pending_withdrawals: 0,
        },
    );
    snap.max_builder_fees.insert((user, builder), 15);
    snap.user_roles.insert(user, info_api::response::extended::UserRoleReply::User);
    snap.perps_at_oi_cap.insert("HYPE".to_string());
    snap.approved_builders.push(builder);
    InfoApiServer::new(snap)
}

#[test]
fn spot_meta_preserves_wire_order_for_empty_and_supplied_snapshots() {
    let mut srv = seeded_info_server();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let request = br#"{"type":"spotMeta"}"#;
    let empty = srv.handle_post(peer, request, 0.0);
    assert_eq!(empty.status, 200);
    assert_eq!(empty.body, r#"{"universe":[],"tokens":[]}"#);

    let supplied = r#"{"universe":[{"tokens":[8,3],"name":"B/Q","index":12,"isCanonical":false}],"tokens":[]}"#;
    srv.snapshot.spot_meta_json = supplied.to_owned();
    let populated = srv.handle_post(peer, request, 0.0);
    assert_eq!(populated.status, 200);
    assert_eq!(populated.body, supplied);
}

#[test]
fn max_market_order_ntls_preserves_pair_order_and_amount_strings() {
    let mut srv = seeded_info_server();
    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let request = br#"{"type":"maxMarketOrderNtls"}"#;
    let expected = r#"[[25,"30000000.0"],[20,"5000000.0"],[10,"2000000.0"],[1,"500000.0"]]"#;
    for height in [0, u64::MAX] {
        srv.snapshot.height = height;
        let response = srv.handle_post(peer, request, 0.0);
        assert_eq!(response.status, 200);
        assert_eq!(response.body, expected);
        assert_eq!(srv.active_snapshot_readers(), 0);
    }
    let unknown = br#"{"type":"maxMarketOrderNtlS"}"#;
    assert_eq!(srv.handle_post(peer, unknown, 0.0).status, 422);
}

#[test]
fn all_55_info_request_variants_dispatch_cleanly_with_guard_balance() {
    let mut srv = seeded_info_server();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let user_hex = format!("0x{}", "11".repeat(20));
    let builder_hex = format!("0x{}", "22".repeat(20));

    assert_eq!(ALL_INFO_REQUEST_KINDS.len(), 55);
    for &kind in &ALL_INFO_REQUEST_KINDS {
        // Every declared field of every variant, well-formed: the
        // dispatch arms refuse a missing `coin`/`venue` and a
        // `fileSnapshot` without `request`/`outPath` at
        // deserialization, and unknown fields are ignored by the
        // variants that do not declare them.
        let req = format!(
            r#"{{"type":"{}","user":"{}","builder":"{}","id":0,"token":0,"outcome":0,"question":0,"dex":"","coin":"BTC","venue":"hl","request":{{"type":"referrerStates"}},"includeHeightInOutput":false,"outPath":"snap.bin"}}"#,
            kind.as_wire_name(),
            user_hex,
            builder_hex
        );
        let resp = srv.handle_post(loopback, req.as_bytes(), 0.005);
        use InfoRequestKind::{BorrowLendReserveState, FileSnapshot, WebData2, WebData3};
        // No reserve is seeded for token 0: the #115 query error (0x2a40cc0).
        let refused = matches!(kind, BorrowLendReserveState | FileSnapshot | WebData2 | WebData3);
        let status = if refused { 500 } else { 200 };
        assert_eq!(resp.status, status, "variant {:?} failed: {}", kind, resp.body);
        assert_eq!(srv.active_snapshot_readers(), 0);
        let metric = srv.last_metric.expect("metric recorded");
        assert_eq!(metric.metric_label, HANDLE_REQUEST_RATE_LIMITER);
        assert_eq!(metric.kind, kind);
        assert_eq!(metric.sanitized_elapsed_secs, 0.005);
    }
    assert_eq!(srv.total_requests, 55);
}

#[test]
fn state_backed_info_responses_match_expected_wire_shapes() {
    let mut srv = seeded_info_server();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let user_hex = format!("0x{}", "11".repeat(20));
    let builder_hex = format!("0x{}", "22".repeat(20));

    let meta = srv.handle_post(loopback, br#"{"type":"meta"}"#, 0.001);
    assert_eq!(
        meta.body,
        r#"{"universe":[{"szDecimals":5,"name":"BTC","maxLeverage":50,"marginTableId":7}],"collateralToken":0}"#
    );

    let ch = srv.handle_post(
        loopback,
        format!(r#"{{"type":"clearinghouseState","user":"{user_hex}"}}"#).as_bytes(),
        0.002,
    );
    assert!(ch.body.contains(r#""accountValue":"12345.67""#));
    assert!(ch.body.contains(r#""withdrawable":"7345.67""#));

    let spot = srv.handle_post(
        loopback,
        format!(r#"{{"type":"spotClearinghouseState","user":"{user_hex}"}}"#).as_bytes(),
        0.002,
    );
    assert!(spot.body.contains(r#""coin":"USDC""#));
    assert!(spot.body.contains(r#""total":"1000.0""#));

    let orders = srv.handle_post(
        loopback,
        format!(r#"{{"type":"openOrders","user":"{user_hex}"}}"#).as_bytes(),
        0.002,
    );
    assert_eq!(
        orders.body,
        r#"[{"coin":"BTC","side":"B","limitPx":"90000.0","sz":"0.25","oid":99,"timestamp":1700000000000,"origSz":"0.5"}]"#
    );

    let fe_orders = srv.handle_post(
        loopback,
        format!(r#"{{"type":"frontendOpenOrders","user":"{user_hex}"}}"#).as_bytes(),
        0.002,
    );
    assert_eq!(
        fe_orders.body,
        r#"[{"coin":"BTC","side":"B","limitPx":"90000.0","sz":"0.25","oid":99,"timestamp":1700000000000,"triggerCondition":"N/A","isTrigger":false,"triggerPx":"0.0","children":[],"isPositionTpsl":false,"reduceOnly":false,"orderType":"Limit","origSz":"0.5","tif":"Gtc","cloid":null}]"#
    );

    let del = srv.handle_post(
        loopback,
        format!(r#"{{"type":"delegatorSummary","user":"{user_hex}"}}"#).as_bytes(),
        0.002,
    );
    assert_eq!(
        del.body,
        r#"{"delegated":"500.5","undelegated":"25.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#
    );

    let mbf = srv.handle_post(
        loopback,
        format!(r#"{{"type":"maxBuilderFee","user":"{user_hex}","builder":"{builder_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(mbf.body, "15");

    let role = srv.handle_post(
        loopback,
        format!(r#"{{"type":"userRole","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(role.body, r#"{"role":"user"}"#);

    srv.snapshot.exchange_special_statuses = Some(vec!["maintenance".to_string()]);
    let ex_status = srv.handle_post(loopback, br#"{"type":"exchangeStatus"}"#, 0.001);
    assert_eq!(
        ex_status.body,
        r#"{"specialStatuses":["maintenance"],"time":1700000000000}"#
    );

    srv.snapshot.perp_dex_entries = vec![
        None,
        Some(PerpDexSnapshot {
            name: "xyz".to_string(),
            full_name: "XYZ Exchange".to_string(),
            deployer: [0x22; 20],
            ..PerpDexSnapshot::default()
        }),
    ];
    let dexs = srv.handle_post(loopback, br#"{"type":"perpDexs"}"#, 0.001);
    assert_eq!(
        dexs.body,
        format!(
            r#"[null,{{"name":"xyz","fullName":"XYZ Exchange","deployer":"{builder_hex}","oracleUpdater":null,"feeRecipient":null,"assetToStreamingOiCap":[],"subDeployers":[],"assetToFundingMultiplier":[],"assetToFundingInterestRate":[],"assetToFundingClamp":[]}}]"#
        )
    );

    srv.snapshot.vaults = Some(vec![VaultSnapshot {
        name: "Alpha Vault".to_string(),
        vault_address: [0x22; 20],
        leader: [0x11; 20],
        is_closed: false,
        relationship: VaultRelationship::Normal,
        create_time_millis: 1,
        equity: 1000,
    }]);
    let lv = srv.handle_post(
        loopback,
        format!(r#"{{"type":"leadingVaults","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(
        lv.body,
        format!(r#"[{{"address":"{builder_hex}","name":"Alpha Vault"}}]"#)
    );

    srv.snapshot.extra_agents.insert(
        [0x11; 20],
        vec![ExtraAgentSnapshot {
            name: "bot".to_string(),
            address: [0x22; 20],
            packed_date: 0,
            seconds: 0,
            nanoseconds: 0,
        }],
    );
    let ea = srv.handle_post(
        loopback,
        format!(r#"{{"type":"extraAgents","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(
        ea.body,
        format!(r#"[{{"name":"bot","address":"{builder_hex}","validUntil":null}}]"#)
    );
}

#[test]
fn perp_universe_preserves_unsigned_widths_and_independent_flags() {
    let mut srv = seeded_info_server();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    srv.snapshot.perp_universe.push(PerpMetaEntry {
        name: "ALT".to_string(),
        sz_decimals: 0,
        max_leverage: u8::MAX,
        margin_table_id: u32::MAX,
        only_isolated: false,
        is_delisted: false,
        ..PerpMetaEntry::default()
    });
    for (isolated, delisted, suffix) in [
        (false, false, ""),
        (true, false, r#","onlyIsolated":true"#),
        (false, true, r#","isDelisted":true"#),
        (true, true, r#","onlyIsolated":true,"isDelisted":true"#),
    ] {
        let asset = &mut srv.snapshot.perp_universe[1];
        asset.only_isolated = isolated;
        asset.is_delisted = delisted;
        let expected = format!(
            concat!(
                r#"{{"universe":[{{"szDecimals":5,"name":"BTC","maxLeverage":50,"marginTableId":7}},"#,
                r#"{{"szDecimals":0,"name":"ALT","maxLeverage":255,"marginTableId":4294967295{}}}],"collateralToken":0}}"#
            ),
            suffix
        );
        let meta = srv.handle_post(peer, br#"{"type":"meta"}"#, 0.001);
        assert_eq!(meta.body, expected);
        let all = srv.handle_post(peer, br#"{"type":"allPerpMetas"}"#, 0.001);
        assert_eq!(all.body, format!("[{expected}]"));
    }
}

#[test]
fn perp_metadata_renders_the_snapshot_token_as_an_unsigned_number() {
    let mut srv = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0));
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (token, expected) in [
        (9_999, r#"{"universe":[],"collateralToken":9999}"#),
        (10_000, r#"{"universe":[],"collateralToken":10000}"#),
        (
            u64::MAX,
            r#"{"universe":[],"collateralToken":18446744073709551615}"#,
        ),
    ] {
        srv.snapshot.perp_collateral_token = token;
        let meta = srv.handle_post(peer, br#"{"type":"meta"}"#, 0.001);
        assert_eq!(meta.body, expected);
        let all = srv.handle_post(peer, br#"{"type":"allPerpMetas"}"#, 0.001);
        assert_eq!(all.body, format!("[{expected}]"));
    }
}

#[test]
fn adversarial_localhost_gate_json_errors_and_elapsed_sanitization() {
    let mut srv = seeded_info_server();
    let remote_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let remote_v6 = IpAddr::V6("2001:db8::1".parse().unwrap());
    let local_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    // Another host gets the reply of a written file. This server writes none for a local one.
    let snapshot = br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"includeHeightInOutput":false,"outPath":"snap.bin"}"#;
    for (peer, status) in [(remote_v4, 200), (remote_v6, 200), (local_v6, 500)] {
        let resp = srv.handle_post(peer, snapshot, 0.001);
        assert_eq!((resp.status, resp.body == "null"), (status, status == 200), "{peer}");
        assert_eq!(srv.active_snapshot_readers(), 0);
    }
    for name in ["webData2", "webData3"] {
        let body = format!(r#"{{"type":"{name}","user":"0x{}"}}"#, "11".repeat(20));
        let resp = srv.handle_post(local_v6, body.as_bytes(), 0.001);
        assert_eq!(resp.status, 500, "{name}");
    }

    // Non-loopback allowed for ordinary read queries; non-finite/negative elapsed sanitized to 0.0
    for bad_elapsed in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let resp = srv.handle_post(remote_v4, br#"{"type":"meta"}"#, bad_elapsed);
        assert_eq!(resp.status, 200);
        assert_eq!(srv.last_metric.unwrap().sanitized_elapsed_secs, 0.0);
    }

    // Well-formed JSON that cannot decode as an InfoRequest.
    for bad_body in [
        &b"[]"[..],
        b"{}",
        b"null",
        br#"{"type":"nonExistentInfoMethod"}"#,
        br#"{"type":3}"#,
        br#"{"type":"meta","type":"meta"}"#,
        br#"{"type":"clearinghouseState"}"#,
        br#"{"type":"clearinghouseState","user":"0x1234"}"#,
    ] {
        let resp = srv.handle_post(remote_v4, bad_body, 0.001);
        assert_eq!(resp.status, 422, "{bad_body:?}");
        assert_eq!(resp.body, "Failed to deserialize the JSON body into the target type");
        assert_eq!(srv.active_snapshot_readers(), 0);
    }
    let _ = InfoRequestKind::Meta;
}

#[test]
fn approved_builders_reads_only_the_requested_owner_in_key_order() {
    let mut srv = seeded_info_server();
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let owner = [0x11; 20];
    let mut other = owner;
    other[19] ^= 1;
    srv.snapshot.max_builder_fees.clear();
    srv.snapshot.max_builder_fees.insert((other, [7; 20]), 99);
    srv.snapshot.approved_builders.push([7; 20]);
    let request = br#"{"type":"approvedBuilders","user":"0x1111111111111111111111111111111111111111"}"#;
    assert_eq!(srv.handle_post(ip, request, 0.0).body, "[]");

    let mut key = [0; 20];
    key[19] = 0xab;
    for builder in [[0xff; 20], key, [0; 20]] {
        srv.snapshot.max_builder_fees.insert((owner, builder), 9);
    }
    let response = srv.handle_post(ip, request, 0.0);
    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        r#"["0x0000000000000000000000000000000000000000","0x00000000000000000000000000000000000000ab","0xffffffffffffffffffffffffffffffffffffffff"]"#
    );
    assert_eq!(srv.active_snapshot_readers(), 0);
}

#[test]
fn approved_builders_requires_a_top_level_address_before_lookup() {
    use info_api::handler::approved_builders_response;
    for bad in [
        r#"{"type":"approvedBuilders"}"#,
        r#"{"type":"approvedBuilders","user":"0x00"}"#,
        r#"{"type":"approvedBuilders","user":"0x111111111111111111111111111111111111111G"}"#,
        r#"{"type":"approvedBuilders","nested":{"user":"0x1111111111111111111111111111111111111111"}}"#,
    ] {
        let result = approved_builders_response(bad.as_bytes(), |_| -> Vec<[u8; 20]> {
            panic!("invalid owner must not trigger a lookup")
        });
        assert_eq!(result.status, 422);
    }
}

#[test]
fn top_level_u64_field_rejects_non_integer_numbers() {
    use info_api::handler::extract_top_level_u64_field;
    assert_eq!(
        extract_top_level_u64_field(br#"{"type":"tokenDetails","token":12}"#, "token"),
        Some(12)
    );
    assert_eq!(
        extract_top_level_u64_field(br#"{"token":0}"#, "token"),
        Some(0)
    );
    for bad in [
        &br#"{"token":1.5}"#[..],
        br#"{"token":1e3}"#,
        br#"{"token":12abc}"#,
        br#"{"token":012}"#,
        br#"{"token":-1}"#,
    ] {
        assert_eq!(extract_top_level_u64_field(bad, "token"), None, "{bad:?}");
    }
}

#[test]
fn required_numeric_fields_do_not_default_to_zero() {
    let mut server = seeded_info_server();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (name, key) in [
        ("marginTable", "id"),
        ("borrowLendReserveState", "token"),
        ("tokenAnnotation", "token"),
        ("settledOutcome", "outcome"),
        ("settledQuestion", "question"),
        ("aqav2InterestHistory", "token"),
    ] {
        for value in ["null", "true", "-1", "1.2", "1e3", "\"0\"", "18446744073709551616"] {
            let req = format!(r#"{{"type":"{name}","{key}":{value}}}"#);
            let resp = server.handle_post(peer, req.as_bytes(), 0.0);
            assert_eq!(resp.status, 422, "{req}");
            assert_eq!(resp.body, "Failed to deserialize the JSON body into the target type");
            assert_eq!(server.active_snapshot_readers(), 0);
        }
        let missing = format!(r#"{{"type":"{name}","other":{{"{key}":0}}}}"#);
        assert_eq!(server.handle_post(peer, missing.as_bytes(), 0.0).status, 422, "{missing}");
        let max = if key == "id" { u64::from(u32::MAX) } else { u64::MAX };
        for value in [0, max] {
            let req = format!(r#"{{"type":"{name}","{key}":{value}}}"#);
            // Parsed, not 422. A marginTable id >= 50 missing from the DEX's custom map is the
            // #115 query error 0x16a, answered 500 (RE-015-i3921-margin-table-refusal-115).
            // A token without a borrow-lend reserve is an error too (0x2a40cc0).
            let refused = (key == "id" && value == max) || name == "borrowLendReserveState";
            let want = if refused { 500 } else { 200 };
            assert_eq!(server.handle_post(peer, req.as_bytes(), 0.0).status, want, "{req}");
        }
    }
    let too_wide = br#"{"type":"marginTable","id":4294967296}"#;
    assert_eq!(server.handle_post(peer, too_wide, 0.0).status, 422);
}

#[test]
fn wide_token_does_not_alias_a_low_snapshot_key() {
    use info_api::response::extended::AssetAnnotationSnapshot;
    let mut server = seeded_info_server();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    server.snapshot.token_annotations.insert(
        7,
        AssetAnnotationSnapshot {
            category: "low".to_owned(),
            description: "entry".to_owned(),
            display_name: None,
            keywords: Vec::new(),
        },
    );
    let small = br#"{"type":"tokenAnnotation","token":7}"#;
    let wide = br#"{"type":"tokenAnnotation","token":4294967303}"#;
    assert!(server.handle_post(peer, small, 0.0).body.contains("low"));
    let miss = server.handle_post(peer, wide, 0.0);
    assert_eq!(miss.status, 200);
    assert_eq!(miss.body, "null");
}

#[test]
fn info_http_body_uses_one_json_value_before_charging_the_peer() {
    use info_api::request::parse_info_request_kind;
    use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter};

    let peer = "192.0.2.1".parse().unwrap();
    let mut router = InfoHttpRouter::new(
        seeded_info_server(),
        InfoRequestRateLimiter::new(20, 60_000),
    );
    for body in [
        &b""[..],
        b"{",
        b"nonsense",
        br#"{"type":"meta""#,
        br#"{"type":"meta",}"#,
        br#"{"type":"meta","other":[1,]}"#,
    ] {
        let response = router.route("POST", "/info", peer, body, 1_000, 0.0);
        assert_eq!(response.status, 400, "{body:?}");
        assert_eq!(response.body, "Failed to parse the request body as JSON");
    }
    let data = router.route("POST", "/info", peer, br#"{"type":3}"#, 1_000, 0.0);
    assert_eq!(data.status, 422);
    assert_eq!(data.body, "Failed to deserialize the JSON body into the target type");
    assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 0);

    assert_eq!(router.server.total_requests, 7);
    assert_eq!(router.server.active_snapshot_readers(), 0);

    // A second value cannot supply a field or bypass the limiter. The
    // standalone parser still requires a complete document.
    let body = br#"{"type":"meta"} {"dex":null}"#;
    assert!(parse_info_request_kind(body).is_err());
    let expected = seeded_info_server().handle_post(peer, br#"{"type":"meta"}"#, 0.0);
    let actual = router.route("POST", "/info", peer, body, 1_000, 0.0);
    assert_eq!(actual.status, 200);
    assert_eq!(actual.body, expected.body);
    assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 20);
    let limited = router.route("POST", "/info", peer, body, 1_000, 0.0);
    assert_eq!(limited.status, 429);
    assert_eq!(router.server.total_requests, 8);
}

#[test]
fn syntax_position_stays_in_the_parser_diagnostic() {
    use info_api::request::{parse_info_request_kind, RequestParseError};

    // The wire response is fixed, even though the local caller can
    // still locate the fault on the second line of a multi-line body.
    let body = b"{\n  ?\n}";
    assert!(matches!(
        parse_info_request_kind(body),
        Err(RequestParseError::Syntax { line: 2, column: 2, .. })
    ));
    let peer = "192.0.2.1".parse().unwrap();
    let reply = seeded_info_server().handle_post(peer, body, 0.0);
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body, "Failed to parse the request body as JSON");
}

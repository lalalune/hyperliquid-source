//! HTTP `/info` wiring tests for `vaultSummaries` and `fileSnapshot` (`l4Snapshots`),
//! plus verification that ungrounded `/info` variants remain honestly HTTP 500.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_assets::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-ir-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn start_server(engine: Arc<RwLock<NodeEngine>>) -> LocalHttpServer {
    LocalHttpServer::start(
        engine,
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap()
}

fn add_market(engine: &mut NodeEngine, name: &str, sz_decimals: u8) {
    engine.perps_mut().markets.push(PerpMarket {
        name: name.into(),
        sz_decimals,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
}

fn insert_order(
    engine: &mut NodeEngine,
    asset: u32,
    oid: u64,
    user: [u8; 20],
    side: Side,
    limit_px: u64,
    sz: u64,
) {
    let request = InsertOrderRequest {
        oid,
        user,
        side,
        limit_px: Px(limit_px),
        sz: Sz(sz),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_735_689_600_000,
        cloid: None,
        builder: None,
    };
    let mut risk = UnboundedRiskOracle::default();
    engine
        .books_mut()
        .insert_order(asset, request, &mut risk, &mut NoopOverflowSink)
        .unwrap();
}

#[test]
fn empty_vault_summaries_returns_empty_array_and_rejects_bad_leader() {
    let dir = Dir::new("vs-empty");
    let engine = Arc::new(RwLock::new(dir.open()));
    let root = engine.read().unwrap().abci_state_root();
    let server = start_server(Arc::clone(&engine));
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();

    for body in [
        r#"{"type":"vaultSummaries"}"#,
        r#"{"type":"vaultSummaries","leader":null}"#,
        &format!(r#"{{"type":"vaultSummaries","leader":"{}"}}"#, format_hex_20(&[0x11; 20])),
    ] {
        let reply = send(body);
        assert_eq!(reply.status_code, 200, "{body}: {}", reply.body);
        assert_eq!(reply.body, "[]");
    }

    assert_eq!(send(r#"{"type":"vaultSummaries","leader":"0x1234"}"#).status_code, 422);
    assert_eq!(send(r#"{"type":"vaultSummaries","leader":123}"#).status_code, 422);
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

#[test]
fn file_snapshot_l4_snapshots_writes_json_and_enforces_node115_guards() {
    let dir = Dir::new("l4");
    let mut engine = dir.open();
    add_market(&mut engine, "BTC", 2);
    add_market(&mut engine, "AAA", 0);
    let alice = [0xaa; 20];
    let bob = [0xbb; 20];
    insert_order(&mut engine, 0, 10, alice, Side::Bid, 10_000, 100);
    insert_order(&mut engine, 1, 20, bob, Side::Ask, 1_500_000, 5);
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: vec![],
            evm_kvs_writes: vec![],
        })
        .unwrap();
    let root = engine.abci_state_root();
    let engine = Arc::new(RwLock::new(engine));
    let server = start_server(Arc::clone(&engine));
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();

    // 1. All markets, without height, with users.
    let out_all = dir.0.join("a.json");
    let out_all_s = out_all.to_str().unwrap();
    assert!(out_all_s.len() <= 100, "test path too long: {out_all_s}");
    let body = serde_json::json!({
        "type": "fileSnapshot",
        "request": {
            "type": "l4Snapshots",
            "includeUsers": true,
            "includeTriggerOrders": false,
        },
        "outPath": out_all_s,
        "includeHeightInOutput": false,
    })
    .to_string();
    let reply = send(&body);
    assert_eq!((reply.status_code, reply.body.as_str()), (200, "null"));
    let written: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out_all).unwrap()).unwrap();
    let pairs = written.as_array().unwrap();
    assert_eq!(pairs.len(), 2);
    // Alphabetical by market name ("AAA", then "BTC").
    assert_eq!(pairs[0][0], "AAA");
    assert_eq!(pairs[1][0], "BTC");
    // AAA has one ask from bob (`[bids, asks]`).
    assert_eq!(pairs[0][1][0].as_array().unwrap().len(), 0);
    assert_eq!(pairs[0][1][1][0][0], format_hex_20(&bob));
    assert_eq!(pairs[0][1][1][0][1]["oid"], 20);
    // BTC has one bid from alice.
    assert_eq!(pairs[1][1][0][0][0], format_hex_20(&alice));
    assert_eq!(pairs[1][1][0][0][1]["oid"], 10);
    assert_eq!(pairs[1][1][1].as_array().unwrap().len(), 0);

    // 2. Single coin + includeHeightInOutput: true + includeTriggerOrders: true (0 triggers) + bare orders.
    let out_height = dir.0.join("h.json");
    let out_height_s = out_height.to_str().unwrap();
    let body = serde_json::json!({
        "type": "fileSnapshot",
        "request": {
            "type": "l4Snapshots",
            "includeUsers": false,
            "includeTriggerOrders": true,
            "coin": "BTC",
            "includeL4Details": false,
        },
        "outPath": out_height_s,
        "includeHeightInOutput": true,
    })
    .to_string();
    let reply = send(&body);
    assert_eq!((reply.status_code, reply.body.as_str()), (200, "null"));
    let height_text = fs::read_to_string(&out_height).unwrap();
    assert!(
        height_text.starts_with("[\n  1,\n  [\n    [\n      \"BTC\","),
        "expected #115 2-space pretty [height, rows] layout, got:\n{height_text}"
    );
    let written: serde_json::Value = serde_json::from_str(&height_text).unwrap();
    let pair = written.as_array().unwrap();
    assert_eq!(pair.len(), 2);
    assert_eq!(pair[0], 1); // latest_height() == 1
    let books = pair[1].as_array().unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books[0][0], "BTC");
    assert_eq!(books[0][1]["book_orders"][0][0]["oid"], 10);
    assert_eq!(books[0][1]["untriggered_orders"], serde_json::json!([]));

    // 3. /dev/null succeeds with 200 "null".
    let dev_null = r#"{"type":"fileSnapshot","request":{"type":"l4Snapshots","includeUsers":false,"includeTriggerOrders":false},"outPath":"/dev/null","includeHeightInOutput":false}"#;
    let reply = send(dev_null);
    assert_eq!((reply.status_code, reply.body.as_str()), (200, "null"));

    // 4. Overlong coin (>100 bytes) is dropped without writing a file (#115 0x22b7148) -> 200 "null".
    let out_overlong_coin = dir.0.join("oc.json");
    let body = serde_json::json!({
        "type": "fileSnapshot",
        "request": {
            "type": "l4Snapshots",
            "includeUsers": false,
            "includeTriggerOrders": false,
            "coin": "X".repeat(101),
        },
        "outPath": out_overlong_coin.to_str().unwrap(),
        "includeHeightInOutput": false,
    })
    .to_string();
    let reply = send(&body);
    assert_eq!((reply.status_code, reply.body.as_str()), (200, "null"));
    assert!(!out_overlong_coin.exists());

    // 5. Exact 100-byte outPath succeeds; 101-byte outPath fails with 500 without writing (#115 0x29739f3).
    let prefix = format!("{}/", dir.0.to_str().unwrap());
    assert!(prefix.len() <= 90, "temp dir prefix too long: {prefix}");
    let exact_100 = format!("{prefix}{}.json", "p".repeat(100 - prefix.len() - 5));
    assert_eq!(exact_100.len(), 100);
    let body_100 = serde_json::json!({
        "type": "fileSnapshot",
        "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false},
        "outPath": exact_100,
        "includeHeightInOutput": false,
    })
    .to_string();
    let reply_100 = send(&body_100);
    assert_eq!((reply_100.status_code, reply_100.body.as_str()), (200, "null"));
    assert!(PathBuf::from(&exact_100).exists());

    let over_101 = format!("{prefix}{}.json", "q".repeat(101 - prefix.len() - 5));
    assert_eq!(over_101.len(), 101);
    let body_101 = serde_json::json!({
        "type": "fileSnapshot",
        "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false},
        "outPath": over_101,
        "includeHeightInOutput": false,
    })
    .to_string();
    let reply_101 = send(&body_101);
    assert_eq!(reply_101.status_code, 500, "{}", reply_101.body);
    assert!(!PathBuf::from(&over_101).exists());

    // 6. Fail-closed controls: unknown coin, includeL4Details: true, .rmp,
    //    unwritable parent dir, /dev/null with invalid coin, referrerStates,
    //    unlisted non-empty book, and active trigger orders.
    let out_fail = dir.0.join("nope.json");
    let bad_dir = dir.0.join("missing/x.json");
    assert!(bad_dir.to_str().unwrap().len() <= 100);
    let fail_cases = [
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false, "coin": "NOPE"},
            "outPath": out_fail.to_str().unwrap(),
            "includeHeightInOutput": false,
        }),
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false, "coin": "NOPE"},
            "outPath": "/dev/null",
            "includeHeightInOutput": false,
        }),
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false, "includeL4Details": true},
            "outPath": out_fail.to_str().unwrap(),
            "includeHeightInOutput": false,
        }),
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false},
            "outPath": dir.0.join("out.rmp").to_str().unwrap(),
            "includeHeightInOutput": false,
        }),
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false},
            "outPath": bad_dir.to_str().unwrap(),
            "includeHeightInOutput": false,
        }),
    ];
    for case in fail_cases {
        let reply = send(&case.to_string());
        assert_eq!(reply.status_code, 500, "{case}: {}", reply.body);
    }
    let referrer_reply = send(&serde_json::json!({
        "type": "fileSnapshot",
        "request": {"type": "referrerStates"},
        "outPath": out_fail.to_str().unwrap(),
        "includeHeightInOutput": false,
    })
    .to_string());
    assert_eq!(
        (referrer_reply.status_code, referrer_reply.body.as_str()),
        (500, r#"{"error":"fileSnapshot requires state that is not loaded"}"#)
    );
    assert!(!out_fail.exists());
    assert!(!dir.0.join("out.rmp").exists());
    // State root was not mutated by any read-only /info request so far.
    assert_eq!(engine.read().unwrap().abci_state_root(), root);

    // An unlisted asset book with resting orders fails all-market snapshots,
    // while explicit `coin: "BTC"` still succeeds.
    insert_order(&mut engine.write().unwrap(), 99, 55, alice, Side::Bid, 5_000, 10);
    let root_with_unlisted = engine.read().unwrap().abci_state_root();
    let all_with_unlisted = serde_json::json!({
        "type": "fileSnapshot",
        "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false},
        "outPath": out_fail.to_str().unwrap(),
        "includeHeightInOutput": false,
    })
    .to_string();
    assert_eq!(send(&all_with_unlisted).status_code, 500);
    assert!(!out_fail.exists());
    let btc_only_with_unlisted = serde_json::json!({
        "type": "fileSnapshot",
        "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false, "coin": "BTC"},
        "outPath": "/dev/null",
        "includeHeightInOutput": false,
    })
    .to_string();
    assert_eq!(send(&btc_only_with_unlisted).status_code, 200);
    assert_eq!(engine.read().unwrap().abci_state_root(), root_with_unlisted);

    // Active trigger orders with includeTriggerOrders: true must fail closed without writing
    // (including for /dev/null and explicit coin).
    engine.write().unwrap().trigger_book_mut().insert(TriggerOrder {
        oid: 99,
        user: alice,
        side: Side::Ask,
        limit_px: Px(9_000),
        sz: Sz(10),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(9_500), tpsl: Tpsl::Sl },
        timestamp: 1_735_689_600_000,
        cloid: None,
        peer_oid: None,
    });
    let root_with_trigger = engine.read().unwrap().abci_state_root();
    for trig_case in [
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": true},
            "outPath": out_fail.to_str().unwrap(),
            "includeHeightInOutput": false,
        }),
        serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": true, "coin": "BTC"},
            "outPath": "/dev/null",
            "includeHeightInOutput": false,
        }),
    ] {
        assert_eq!(send(&trig_case.to_string()).status_code, 500, "{trig_case}");
    }
    assert!(!out_fail.exists());
    assert_eq!(engine.read().unwrap().abci_state_root(), root_with_trigger);
    server.stop();
}

#[test]
fn ungrounded_info_routes_remain_http_500() {
    let dir = Dir::new("ungrounded");
    let mut engine = dir.open();
    add_market(&mut engine, "BTC", 2);
    let root = engine.abci_state_root();
    let engine = Arc::new(RwLock::new(engine));
    let server = start_server(Arc::clone(&engine));
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let user = format_hex_20(&[0x07; 20]);

    let ungrounded = [
        ("webData2", r#"{"type":"webData2"}"#.to_owned()),
        ("webData3", format!(r#"{{"type":"webData3","user":"{user}"}}"#)),
        ("activeAssetData", format!(r#"{{"type":"activeAssetData","user":"{user}","coin":"BTC"}}"#)),
        ("perpsAtOpenInterestCap", r#"{"type":"perpsAtOpenInterestCap"}"#.to_owned()),
        ("votes", format!(r#"{{"type":"votes","user":"{user}"}}"#)),
        ("validatorL1Votes", r#"{"type":"validatorL1Votes"}"#.to_owned()),
        ("outcomeMeta", r#"{"type":"outcomeMeta"}"#.to_owned()),
        ("outcomeDeployerLimits", r#"{"type":"outcomeDeployerLimits","venue":"v"}"#.to_owned()),
        ("spotDeployState", format!(r#"{{"type":"spotDeployState","user":"{user}"}}"#)),
        ("spotPairDeployAuctionStatus", r#"{"type":"spotPairDeployAuctionStatus"}"#.to_owned()),
        ("perpDeployAuctionStatus", r#"{"type":"perpDeployAuctionStatus"}"#.to_owned()),
        ("userDexAbstraction", format!(r#"{{"type":"userDexAbstraction","user":"{user}"}}"#)),
        ("userAbstraction", format!(r#"{{"type":"userAbstraction","user":"{user}"}}"#)),
        ("borrowLendUserState", format!(r#"{{"type":"borrowLendUserState","user":"{user}"}}"#)),
        ("borrowLendReserveState", r#"{"type":"borrowLendReserveState","token":0}"#.to_owned()),
        ("allBorrowLendReserveStates", r#"{"type":"allBorrowLendReserveStates"}"#.to_owned()),
        ("perpAnnotation", r#"{"type":"perpAnnotation","coin":"BTC"}"#.to_owned()),
        ("perpCategories", r#"{"type":"perpCategories"}"#.to_owned()),
        ("perpConciseAnnotations", r#"{"type":"perpConciseAnnotations"}"#.to_owned()),
        ("tokenAnnotation", r#"{"type":"tokenAnnotation","token":0}"#.to_owned()),
        ("tokenConciseAnnotations", r#"{"type":"tokenConciseAnnotations"}"#.to_owned()),
        ("settledOutcome", r#"{"type":"settledOutcome","outcome":1}"#.to_owned()),
        ("settledQuestion", r#"{"type":"settledQuestion","question":1}"#.to_owned()),
        ("gossipPriorityAuctionStatus", r#"{"type":"gossipPriorityAuctionStatus"}"#.to_owned()),
        ("outcomeTemplates", r#"{"type":"outcomeTemplates"}"#.to_owned()),
        ("aqav2InterestHistory", r#"{"type":"aqav2InterestHistory","token":0}"#.to_owned()),
        ("userStarState", format!(r#"{{"type":"userStarState","user":"{user}"}}"#)),
    ];
    for (name, body) in ungrounded {
        let reply = send(&body);
        assert_eq!(reply.status_code, 500, "{name}: {}", reply.body);
        assert_eq!(
            reply.body,
            format!(r#"{{"error":"{name} requires state that is not loaded"}}"#),
            "{name}"
        );
    }
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

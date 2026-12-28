use super::{NodeEngine, format_hex_20};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::ledgers::put;
use crate::perp_ledger::PerpMarket;
use crate::sub_accounts::moment;
use crate::trades::{Held, Trading};
use crate::user_vaults::Vaults;
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use global_constants::ChainName;
use node115_base::time::{unix_millis, utc_now};
use std::sync::{Arc, RwLock};

#[test]
fn restored_vault_summaries_filter_by_leader_or_cutoff_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!("hl-vault-summaries-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();

    let now_ms = unix_millis(&utc_now());
    let recent_ms = now_ms.saturating_sub(60_000);
    let old_ms = 1_700_000_000_123u64;
    let pre_epoch_parts = (719_162i32, (86_399u32, 999_999_999u32)); // 1969-12-31 23:59:59.999 -> floors to 0

    let leader_a = [0xa1; 20];
    let leader_b = [0xb2; 20];

    type RawTime = (i32, (u32, u32));
    type RawFollower = ([u8; 20], (u64, (u64, (i64, ([u8; 12], [u8; 12])))));

    let row = |id: u8,
               leader: [u8; 20],
               name: &str,
               created: Option<RawTime>,
               closed: bool| {
        let meta = (leader, (name.to_owned(), String::new()));
        let terms = (created, (0u64, 20u32));
        let flags = (closed, (true, false));
        let followers: Vec<RawFollower> = Vec::new();
        ([id; 20], (meta, (terms, (flags, followers))))
    };

    let recent_parts = {
        let (d, s, n) = moment(recent_ms).unwrap().parts();
        (d, (s, n))
    };
    let old_parts = {
        let (d, s, n) = moment(old_ms).unwrap().parts();
        (d, (s, n))
    };

    // Insert out of key order; response must emit ascending 20-byte key order: 0x10, 0x20, 0x30.
    let rows = vec![
        row(0x30, leader_a, "Old \"Closed\"\\n\n\u{1f}雪", Some(old_parts), true),
        row(0x10, leader_a, "Recent A", Some(recent_parts), false),
        row(0x20, leader_b, "PreEpoch B", Some(pre_epoch_parts), false),
    ];
    let mut data = Vec::new();
    put(&mut data, (rows, None::<(i32, (u32, u32))>));
    engine.ledgers.vaults = Vaults::decode(&mut data.as_slice()).unwrap();

    for name in ["USDC", "OTHER"] {
        engine.ledgers.spot.tokens.push(SpotTokenSpec {
            name: name.to_owned(),
            sz_decimals: 2,
            wei_decimals: 8,
        });
    }
    // Vault 0x10: cash 8_765_433 + floor(1_099 / 100) = 8_765_443 -> tvl "8.765443".
    // Token 1 and `hold` must be ignored (0x44a9430).
    let spot_10 = engine.ledgers.spot.user_states.entry([0x10; 20]).or_default();
    spot_10.insert(0, SpotBalance { total: 1_099, hold: 990, entry_ntl: 0 });
    spot_10.insert(1, SpotBalance { total: 90_000_000, hold: 0, entry_ntl: 500 });

    engine.ledgers.perps.markets.push(PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
    engine.ledgers.perps.trading = Some(Trading::sample());
    engine.ledgers.perps.balances.insert([0x10; 20], 8_765_433);
    engine.ledgers.perps.balances.insert([0x20; 20], -2_500_000); // negative tvl "-2.5"
    engine.ledgers.perps.balances.insert([0x30; 20], 0); // zero tvl "0.0"

    engine.refresh_state_root();
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = Arc::new(RwLock::new(open()));
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    let server = LocalHttpServer::start(
        Arc::clone(&engine),
        HttpServerConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();

    let v10 = format!(
        r#"{{"name":"Recent A","vaultAddress":"{}","leader":"{}","tvl":"8.765443","isClosed":false,"relationship":{{"type":"normal"}},"createTimeMillis":{recent_ms}}}"#,
        format_hex_20(&[0x10; 20]),
        format_hex_20(&leader_a),
    );
    let v20 = format!(
        r#"{{"name":"PreEpoch B","vaultAddress":"{}","leader":"{}","tvl":"-2.5","isClosed":false,"relationship":{{"type":"normal"}},"createTimeMillis":0}}"#,
        format_hex_20(&[0x20; 20]),
        format_hex_20(&leader_b),
    );
    let v30 = format!(
        "{{\"name\":\"Old \\\"Closed\\\"\\\\n\\n\\u001f雪\",\"vaultAddress\":\"{}\",\"leader\":\"{}\",\"tvl\":\"0.0\",\"isClosed\":true,\"relationship\":{{\"type\":\"normal\"}},\"createTimeMillis\":{old_ms}}}",
        format_hex_20(&[0x30; 20]),
        format_hex_20(&leader_a),
    );

    // 1. Leaderless (absent and explicit null) keeps only vaults created within the last 2h.
    for body in [r#"{"type":"vaultSummaries"}"#, r#"{"type":"vaultSummaries","leader":null}"#] {
        let reply = send(body);
        assert_eq!(reply.status_code, 200, "{body}: {}", reply.body);
        assert_eq!(reply.body, format!("[{v10}]"));
    }

    // 2. Leader filter ignores creation time and closed flag, preserving ascending key order.
    let by_a = send(&format!(
        r#"{{"type":"vaultSummaries","leader":"{}"}}"#,
        format_hex_20(&leader_a)
    ));
    assert_eq!(by_a.status_code, 200, "{}", by_a.body);
    assert_eq!(by_a.body, format!("[{v10},{v30}]"));

    let by_b = send(&format!(
        r#"{{"type":"vaultSummaries","leader":"{}"}}"#,
        format_hex_20(&leader_b)
    ));
    assert_eq!(by_b.status_code, 200, "{}", by_b.body);
    assert_eq!(by_b.body, format!("[{v20}]"));

    let by_none = send(&format!(
        r#"{{"type":"vaultSummaries","leader":"{}"}}"#,
        format_hex_20(&[0xff; 20])
    ));
    assert_eq!((by_none.status_code, by_none.body.as_str()), (200, "[]"));
    assert_eq!(engine.read().unwrap().abci_state_root(), root);

    // Parts 3 and 4 change vault fields at an unchanged vault count, for which
    // #115 serves its cached build (`0x29694b4`). Each check therefore starts a
    // server, whose startup build (`0x2504af0`) sees the changed state.
    // RE-012-i11361-vault-summaries.
    server.stop();
    let fresh = |body: &str| {
        let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
        let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
        let reply = http_post(server.local_addr(), "/info", body).unwrap();
        server.stop();
        reply
    };

    // 3. Child vault (`mode == 1`, no children) renders `{"type":"child"}`.
    {
        let mut eng = engine.write().unwrap();
        eng.ledgers.vaults.set_mode_for_test(&[0x20; 20], 1);
    }
    let child_reply = fresh(&format!(
        r#"{{"type":"vaultSummaries","leader":"{}"}}"#,
        format_hex_20(&leader_b)
    ));
    assert_eq!(child_reply.status_code, 200, "{}", child_reply.body);
    assert!(child_reply.body.contains(r#""relationship":{"type":"child"}"#));
    {
        let mut eng = engine.write().unwrap();
        eng.ledgers.vaults.set_mode_for_test(&[0x20; 20], 0);
    }

    // 4. Fail-closed controls: ANY unpriceable or incomplete vault fails the whole query (500).
    let query_a = format!(
        r#"{{"type":"vaultSummaries","leader":"{}"}}"#,
        format_hex_20(&leader_a)
    );

    // A parent includes its own cash and adds each direct child, even a
    // closed one. Check the sorted wire relationship through a fresh cache.
    engine.write().unwrap().ledgers.vaults.set_mode_for_test(&[0x20; 20], 2);
    let parent_query = format!(r#"{{"type":"vaultSummaries","leader":"{}"}}"#, format_hex_20(&leader_b));
    let empty = fresh(&parent_query);
    assert_eq!(empty.status_code, 200);
    assert!(empty.body.contains(r#""tvl":"-2.5""#));
    assert!(empty.body.contains(r#""type":"parent","data":{"childAddresses":[]}"#));
    {
        let mut eng = engine.write().unwrap();
        let row = eng.ledgers.vaults.rows.get_mut(&[0x20; 20]).unwrap();
        row.children = [[0x30; 20], [0x10; 20]].into();
    }
    let reply = fresh(&parent_query);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert!(reply.body.contains(r#""tvl":"6.265443""#));
    let keys = [0x10, 0x30].map(|id| format_hex_20(&[id; 20]));
    assert!(reply.body.contains(&format!(r#""childAddresses":["{}","{}"]"#, keys[0], keys[1])));
    // A missing child amount must fail even when the leader filter would remove the parent.
    engine.write().unwrap().ledgers.vaults.rows.get_mut(&[0x20; 20]).unwrap().children.insert([0x88; 20]);
    assert_eq!(fresh(&query_a).status_code, 500);
    {
        let mut eng = engine.write().unwrap();
        let row = eng.ledgers.vaults.rows.get_mut(&[0x20; 20]).unwrap();
        row.mode = 0;
        row.children.clear();
    }

    // 4b. Lending-enabled vault fails closed.
    engine.write().unwrap().ledgers.vaults.set_borrow_lend_for_test(&[0x20; 20], true);
    assert_eq!(fresh(&query_a).status_code, 500);
    engine.write().unwrap().ledgers.vaults.set_borrow_lend_for_test(&[0x20; 20], false);

    // 4c. Missing creation timestamp fails closed.
    engine.write().unwrap().ledgers.vaults.clear_created_for_test(&[0x20; 20]);
    assert_eq!(fresh(&query_a).status_code, 500);
    engine.write().unwrap().ledgers.vaults.set_created_for_test(&[0x20; 20], moment(old_ms));
    assert_eq!(fresh(&query_a).status_code, 200);

    // 4d. A position without leverage terms fails closed.
    engine
        .write()
        .unwrap()
        .perps_mut()
        .trading
        .as_mut()
        .unwrap()
        .hold([0x30; 20], 0, Held { size: 1, ..Held::default() });
    assert_eq!(fresh(&query_a).status_code, 500);
    engine
        .write()
        .unwrap()
        .perps_mut()
        .trading
        .as_mut()
        .unwrap()
        .hold([0x30; 20], 0, Held { size: 0, isolated_balance: 5, ..Held::default() });
    assert_eq!(fresh(&query_a).status_code, 500);
    engine.write().unwrap().perps_mut().trading = Some(Trading::sample());
    assert_eq!(fresh(&query_a).status_code, 200);

    // 4e. Missing cash balance fails closed.
    engine.write().unwrap().perps_mut().balances.remove(&[0x20; 20]);
    assert_eq!(fresh(&query_a).status_code, 500);
    engine.write().unwrap().perps_mut().balances.insert([0x20; 20], -2_500_000);

    // 4f. Missing trading data fails closed.
    engine.write().unwrap().perps_mut().trading = None;
    assert_eq!(fresh(&query_a).status_code, 500);

    // 4g. Missing Main clearinghouse fails closed while vaults are non-empty.
    engine.write().unwrap().perps_mut().markets.clear();
    assert_eq!(fresh(&query_a).status_code, 500);

    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

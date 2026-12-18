//! RE-012 #11361. Main `meta` is available only for built-in margin tables.

use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;

fn market(name: &str, sz_decimals: u8, margin_table: u32) -> PerpMarket {
    PerpMarket {
        name: name.into(),
        sz_decimals,
        margin_table,
        oracle_px: 10_000,
        mark_px: 10_000,
    }
}

#[test]
fn main_builtin_meta_and_unsupported_scopes() {
    let dir = std::env::temp_dir().join(format!("hl-meta-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: (Ipv4Addr::LOCALHOST, 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let meta = || ask(r#"{"type":"meta"}"#);

    assert_eq!(meta().status_code, 500);
    assert_eq!(ask(r#"{"type":"meta","dex":"unknown"}"#).status_code, 500);
    for body in [
        r#"{"type":"meta","dex":null}"#,
        r#"{"type":"meta","dex":1}"#,
        r#"{"type":"meta","dex":true}"#,
    ] {
        assert_eq!(ask(body).status_code, 422, "{body}");
    }

    {
        let mut state = engine.write().unwrap();
        let mut perps = state.perps_mut();
        perps.markets.push(market("ALPHA", 2, 1));
        perps.markets.push(market("B\"\\", 5, 49));
    }
    let root = engine.read().unwrap().abci_state_root();
    let expected = r#"{"universe":[{"szDecimals":2,"name":"ALPHA","maxLeverage":1,"marginTableId":1},{"szDecimals":5,"name":"B\"\\","maxLeverage":49,"marginTableId":49}],"collateralToken":0}"#;
    let reply = meta();
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert_eq!(reply.body, expected);
    assert!(!reply.body.contains("marginTables"));
    assert!(!reply.body.contains("onlyIsolated"));
    assert!(!reply.body.contains("isDelisted"));
    assert_eq!(ask(r#"{"type":"meta","dex":""}"#).body, expected);
    assert_eq!(ask(r#"{"type":"meta","dex":"unknown"}"#).status_code, 500);
    assert_eq!(engine.read().unwrap().abci_state_root(), root);

    for invalid in [0, 50] {
        engine.write().unwrap().perps_mut().markets[0].margin_table = invalid;
        let invalid_root = engine.read().unwrap().abci_state_root();
        assert_eq!(meta().status_code, 500, "margin table {invalid}");
        assert_eq!(engine.read().unwrap().abci_state_root(), invalid_root);
        engine.write().unwrap().perps_mut().markets[0].margin_table = 1;
    }

    // Native output includes even an unused custom map, whose descriptions are
    // absent from this ledger. Do not silently drop that response field.
    engine
        .write()
        .unwrap()
        .perps_mut()
        .margin_tables
        .insert(77, Vec::new());
    assert_eq!(meta().status_code, 500);
    engine.write().unwrap().perps_mut().margin_tables.clear();
    assert_eq!(meta().status_code, 200);

    engine.write().unwrap().perps_mut().markets.clear();
    let cleared_root = engine.read().unwrap().abci_state_root();
    assert_eq!(meta().status_code, 500);
    assert_eq!(engine.read().unwrap().abci_state_root(), cleared_root);
    server.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn all_perp_metas_projects_only_the_loaded_main_ledger() {
    let dir = std::env::temp_dir().join(format!("hl-all-perp-metas-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: (Ipv4Addr::LOCALHOST, 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = || http_post(server.local_addr(), "/info", r#"{"type":"allPerpMetas"}"#).unwrap();

    assert_eq!(ask().status_code, 500);
    for (body, status) in [
        (r#"{"type":null}"#, 422),
        (r#"{"type":"allPerpMetas""#, 400),
        (r#"{"type":"allPerpMetas","type":1}"#, 422),
    ] {
        let reply = http_post(server.local_addr(), "/info", body).unwrap();
        assert_eq!(reply.status_code, status, "{body}");
    }
    {
        let mut state = engine.write().unwrap();
        let mut perps = state.perps_mut();
        perps.markets.push(market("ALPHA", 2, 1));
        perps.markets.push(market("B\"\\", 5, 49));
    }
    let root = engine.read().unwrap().abci_state_root();
    let object = r#"{"universe":[{"szDecimals":2,"name":"ALPHA","maxLeverage":1,"marginTableId":1},{"szDecimals":5,"name":"B\"\\","maxLeverage":49,"marginTableId":49}],"collateralToken":0}"#;
    let expected = format!("[{object}]");
    for _ in 0..2 {
        let reply = ask();
        assert_eq!(reply.status_code, 200, "{}", reply.body);
        assert_eq!(reply.body, expected);
        assert_eq!(engine.read().unwrap().abci_state_root(), root);
    }
    // This is a different request arm; the established Main meta reply stays intact.
    let meta = http_post(server.local_addr(), "/info", r#"{"type":"meta"}"#).unwrap();
    assert_eq!(meta.status_code, 200);
    assert_eq!(meta.body, object);

    for invalid in [0, 50, u32::MAX] {
        engine.write().unwrap().perps_mut().markets[0].margin_table = invalid;
        let invalid_root = engine.read().unwrap().abci_state_root();
        assert_eq!(ask().status_code, 500, "margin table {invalid}");
        assert_eq!(engine.read().unwrap().abci_state_root(), invalid_root);
        engine.write().unwrap().perps_mut().markets[0].margin_table = 1;
    }

    // The target response can contain custom-table descriptions, but this
    // synchronized ledger does not store them. Do not silently omit the field.
    engine
        .write()
        .unwrap()
        .perps_mut()
        .margin_tables
        .insert(77, Vec::new());
    let custom_root = engine.read().unwrap().abci_state_root();
    assert_eq!(ask().status_code, 500);
    assert_eq!(engine.read().unwrap().abci_state_root(), custom_root);
    engine.write().unwrap().perps_mut().margin_tables.clear();
    assert_eq!(ask().status_code, 200);

    engine.write().unwrap().perps_mut().markets.clear();
    let cleared_root = engine.read().unwrap().abci_state_root();
    assert_eq!(ask().status_code, 500);
    assert_eq!(engine.read().unwrap().abci_state_root(), cleared_root);
    server.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

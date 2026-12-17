use super::Trading;
use crate::engine::NodeEngine;
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::perp_ledger::PerpMarket;
use global_constants::ChainName;
use std::sync::{Arc, RwLock};

#[test]
fn restored_perp_dex_status_reads_the_signed_aggregate() {
    let dir = std::env::temp_dir().join(format!("hl-perp-dex-status-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut state = open();
    {
        let mut perps = state.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        // These inputs deliberately differ from the signed aggregate (-122).
        perps.balances.insert([93; 20], 13_000_000);
        perps.trading = Some(Trading::sample());
    }
    let root = state.abci_state_root();
    state.persist_checkpoint().unwrap();
    drop(state);

    let engine = Arc::new(RwLock::new(open()));
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let main = || ask(r#"{"type":"perpDexStatus","dex":""}"#);
    let check = |amount: &str| {
        let root = engine.read().unwrap().abci_state_root();
        let reply = main();
        assert_eq!(reply.status_code, 200, "{}", reply.body);
        assert_eq!(reply.body, format!(r#"{{"totalNetDeposit":"{amount}"}}"#));
        assert_eq!(engine.read().unwrap().compute_state_root().unwrap(), root);
    };
    check("-0.000122");
    for (aggregate, expected) in [
        (0, "0.0"),
        (1, "0.000001"),
        (-1, "-0.000001"),
        (17_000_000, "17.0"),
        (1_234_567, "1.234567"),
        (i64::MIN, "-9223372036854.775390625"),
        (i64::MAX, "9223372036854.775390625"),
    ] {
        engine
            .write()
            .unwrap()
            .perps_mut()
            .trading
            .as_mut()
            .unwrap()
            .aggregate = aggregate;
        check(expected);
    }
    for name in ["ABC", "Main", "other"] {
        let body = format!(r#"{{"type":"perpDexStatus","dex":"{name}"}}"#);
        assert_eq!(ask(&body).status_code, 500);
    }
    for body in [
        r#"{"type":"perpDexStatus"}"#,
        r#"{"type":"perpDexStatus","dex":null}"#,
        r#"{"type":"perpDexStatus","dex":0}"#,
    ] {
        assert_eq!(ask(body).status_code, 422);
    }
    // Neither the markets alone nor the trading section alone establishes the result.
    let trading = engine.write().unwrap().perps_mut().trading.take();
    assert_eq!(main().status_code, 500);
    {
        let mut state = engine.write().unwrap();
        let mut perps = state.perps_mut();
        perps.markets.clear();
        perps.trading = trading;
    }
    assert_eq!(main().status_code, 500);
    server.stop();
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}

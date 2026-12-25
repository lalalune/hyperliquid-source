//! `activeAssetData` for a coin #115 does not resolve is answered by the
//! service error join: HTTP 500 with body `null`, like `perpAnnotation`.

use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;

#[test]
fn unknown_coin_is_refused_with_null_not_an_error_object() {
    let dir = std::env::temp_dir().join(format!("hl-active-asset-unknown-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: (Ipv4Addr::LOCALHOST, 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let user = "0x0707070707070707070707070707070707070707";
    let ask = |coin: &str| {
        http_post(
            server.local_addr(),
            "/info",
            &format!(r#"{{"type":"activeAssetData","user":"{user}","coin":"{coin}"}}"#),
        )
        .unwrap()
    };

    // No markets loaded yet: the state-not-loaded reply is unchanged.
    let empty = ask("BTC");
    assert_eq!(empty.status_code, 500);
    assert_eq!(
        empty.body,
        r#"{"error":"activeAssetData requires state that is not loaded"}"#
    );

    {
        let mut state = engine.write().unwrap();
        state.perps_mut().markets.push(PerpMarket {
            name: "BTC".into(),
            sz_decimals: 5,
            margin_table: 40,
            oracle_px: 50_000,
            mark_px: 50_000,
        });
    }
    let root = engine.read().unwrap().abci_state_root();

    assert_eq!(ask("BTC").status_code, 200);
    for coin in ["UNKNOWN", "xyz:BTC", &"C".repeat(101)] {
        let reply = ask(coin);
        assert_eq!((reply.status_code, reply.body.as_str()), (500, "null"), "coin={coin}");
    }
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

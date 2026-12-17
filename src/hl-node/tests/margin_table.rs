//! RE-012 #11361. The native marginTable reader selects built-ins before the custom map.

use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;

#[test]
fn main_dex_builtin_tables_and_unsupported_scopes() {
    let dir = std::env::temp_dir().join(format!("hl-margin-table-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: (Ipv4Addr::LOCALHOST, 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let query = |id: u32| ask(&format!(r#"{{"type":"marginTable","id":{id}}}"#));
    assert_eq!(query(1).status_code, 500);

    // The only market uses a custom table. The built-ins are independent of it.
    {
        let mut state = engine.write().unwrap();
        let mut perps = state.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let margin = MarginTier {
            lower_bound: 0,
            max_leverage: 7,
            maintenance_deduction: 0,
        };
        perps
            .margin_tables
            .insert(50, vec![TradeTier { margin, cap: None }]);
    }
    let root = engine.read().unwrap().abci_state_root();

    let zero = query(0);
    assert_eq!(zero.status_code, 200, "{}", zero.body);
    assert_eq!(zero.body, r#"{"description":"","marginTiers":[]}"#);
    for id in 1..=49 {
        let reply = query(id);
        assert_eq!(reply.status_code, 200, "id {id}: {}", reply.body);
        assert_eq!(
            reply.body,
            format!(
                r#"{{"description":"","marginTiers":[{{"lowerBound":"0.0","maxLeverage":{id}}}]}}"#
            )
        );
    }
    let main = ask(r#"{"type":"marginTable","dex":"","id":49}"#);
    assert_eq!(main.status_code, 200);
    assert_eq!(main.body, query(49).body);
    // A stored custom tier lacks the description needed for the reply.
    for id in [50, 51, u32::MAX] {
        assert_eq!(query(id).status_code, 500);
    }
    assert_eq!(
        ask(r#"{"type":"marginTable","id":1,"dex":"ABC"}"#).status_code,
        500
    );
    for body in [
        r#"{"type":"marginTable"}"#,
        r#"{"type":"marginTable","id":-1}"#,
        r#"{"type":"marginTable","id":4294967296}"#,
        r#"{"type":"marginTable","id":1,"dex":null}"#,
    ] {
        assert_eq!(ask(body).status_code, 422, "{body}");
    }
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

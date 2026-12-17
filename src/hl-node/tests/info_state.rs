//! `/info` may only answer 200 from state that the engine holds.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};

#[test]
fn requests_without_backing_state_fail_instead_of_reporting_zero() {
    let dir = std::env::temp_dir().join(format!("hl-info-state-{}", std::process::id()));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    engine.credit_staking_balance([7; 20], 1_000);
    let engine = Arc::new(RwLock::new(engine));
    let server = LocalHttpServer::start(
        Arc::clone(&engine),
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let address = "07".repeat(20);
    let ask = |name: &str| {
        send(&format!(r#"{{"type":"{name}","user":"0x{address}","builder":"0x{address}"}}"#))
    };

    // These replied with empty or zero values before. Remove a name here only
    // when the engine holds the state that its reply reports.
    for name in ["allPerpMetas", "clearinghouseState", "meta", "perpDexs", "userFees"] {
        let reply = ask(name);
        assert_eq!(reply.status_code, 500, "{name}: {}", reply.body);
        assert_eq!(reply.body, format!(r#"{{"error":"{name} requires state that is not loaded"}}"#));
    }
    let of_user = [
        "approvedBuilders",
        "delegations",
        "delegatorSummary",
        "frontendOpenOrders",
        "maxBuilderFee",
        "openOrders",
        "spotClearinghouseState",
        "webData2",
    ];
    assert!(ask("delegatorSummary").body.contains(r#""undelegated":1000,"#));
    for name in of_user {
        assert_eq!(ask(name).status_code, 200, "{name}");
        // Only `webData2` can be asked without a user, and no state answers that.
        let status = if name == "webData2" { 500 } else { 422 };
        assert_eq!(send(&format!(r#"{{"type":"{name}"}}"#)).status_code, status, "{name}");
        assert_eq!(send(&format!(r#"{{"type":"{name}","user":"0x07"}}"#)).status_code, 422);
    }

    assert_eq!(ask("approvedBuilders").body, "[]");
    {
        let mut state = engine.write().unwrap();
        state.approve_builder_fee([7; 20], [0xfe; 20], 0.00012).unwrap();
        state.approve_builder_fee([8; 20], [0x33; 20], 0.00023).unwrap();
        state.approve_builder_fee([7; 20], [0x0a; 20], 0.00034).unwrap();
    }
    assert_eq!(
        ask("approvedBuilders").body,
        format!(r#"["0x{}","0x{}"]"#, "0a".repeat(20), "fe".repeat(20))
    );
    engine.write().unwrap().approve_builder_fee([7; 20], [0x0a; 20], 0.0).unwrap();
    assert_eq!(ask("approvedBuilders").body, format!(r#"["0x{}"]"#, "fe".repeat(20)));

    let usdc = SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 };
    engine.write().unwrap().register_spot_token(usdc);
    assert!(ask("spotMeta").body.contains(r#""name":"USDC""#));
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

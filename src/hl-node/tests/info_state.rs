//! `/info` may only answer 200 from state that the engine holds.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::spot_state;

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
        state.approve_builder_fee([7; 20], [0xfe; 20], 12);
        state.approve_builder_fee([8; 20], [0x33; 20], 23);
        state.approve_builder_fee([7; 20], [0x0a; 20], 34);
    }
    assert_eq!(
        ask("approvedBuilders").body,
        format!(r#"["0x{}","0x{}"]"#, "0a".repeat(20), "fe".repeat(20))
    );
    engine.write().unwrap().approve_builder_fee([7; 20], [0x0a; 20], 0);
    assert_eq!(ask("approvedBuilders").body, format!(r#"["0x{}"]"#, "fe".repeat(20)));

    // The fee is a bare number, and 0 for a builder without an approval.
    let fee = |builder: &str| {
        let builder = builder.repeat(20);
        let user = "07".repeat(20);
        send(&format!(r#"{{"type":"maxBuilderFee","user":"0x{user}","builder":"0x{builder}"}}"#)).body
    };
    assert_eq!([fee("fe"), fee("33"), fee("0a")], ["12", "0", "0"]);

    let usdc = SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 };
    engine.write().unwrap().register_spot_token(usdc);
    assert!(ask("spotMeta").body.contains(r#""name":"USDC""#));
    assert!(ask("spotMeta").body.contains(&format!(r#""tokenId":"0x{}""#, "00".repeat(16))));
    engine.write().unwrap().set_spot_token_id(0, [0x6d; 16]);
    assert!(ask("spotMeta").body.contains(&format!(r#""tokenId":"0x{}""#, "6d".repeat(16))));
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spot_balances_are_answered_in_the_json_of_node_115() {
    let dir = std::env::temp_dir().join(format!("hl-spot-state-{}", std::process::id()));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let user = [7; 20];
    let ask = |engine: &NodeEngine| {
        spot_state::json(engine.spot_tokens(), engine.spot_user_balances(&user))
    };
    assert_eq!(ask(&engine).unwrap(), r#"{"balances":[]}"#);
    for (name, wei_decimals) in [("first", 8), ("PURR", 5), ("a\"b", 0), ("WIDE", 18)] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 0, wei_decimals });
    }
    // Credited out of order. Token 2 is credited with nothing.
    for (token, wei) in [(3, 1_234_567_891_500_000_000), (2, 0), (1, 100_000), (0, 1)] {
        engine.credit_spot_user_balance(user, token, wei).unwrap();
    }
    let row = |coin: &str, token: usize, total: &str| {
        format!(r#"{{"coin":"{coin}","token":{token},"total":"{total}","hold":"0.0","entryNtl":"0.0"}}"#)
    };
    // Token 0 is always called USDC. Ten decimals are kept.
    let rows = [row("USDC", 0, "0.00000001"), row("PURR", 1, "1.0"), row("WIDE", 3, "1.2345678915")];
    assert_eq!(ask(&engine).unwrap(), format!(r#"{{"balances":[{}]}}"#, rows.join(",")));
    engine.credit_spot_user_balance(user, 2, u64::MAX).unwrap();
    assert!(ask(&engine).unwrap().contains(&row(r#"a\"b"#, 2, "18446744073709551616.0")));
    // A balance of a token that does not exist has no name or unit.
    engine.credit_spot_user_balance(user, 4, 1).unwrap();
    assert_eq!(ask(&engine), Err("no token 4".into()));

    // `hold` is in units of the token and `entryNtl` always has eight decimals. A
    // row needs one of `total` and `hold`.
    let balances = [(0, 0, 9), (0, 250_000, 0), (300_000, 100_000, 1_250_000_000)];
    let balances = balances.map(|(total, hold, entry_ntl)| SpotBalance { total, hold, entry_ntl });
    let purr = engine.spot_tokens()[1].clone();
    let tokens = [purr.clone(), purr.clone(), purr];
    assert_eq!(
        spot_state::json(&tokens, balances.into_iter().enumerate()).unwrap(),
        concat!(
            r#"{"balances":[{"coin":"PURR","token":1,"total":"0.0","hold":"2.5","entryNtl":"0.0"},"#,
            r#"{"coin":"PURR","token":2,"total":"3.0","hold":"1.0","entryNtl":"12.5"}]}"#
        )
    );
    let _ = std::fs::remove_dir_all(&dir);
}

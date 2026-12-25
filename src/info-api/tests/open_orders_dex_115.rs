//! `openOrders` / `frontendOpenOrders` select orders by their `dex` field:
//! only `ALL_DEXS` bypasses the #115 registry lookup (`0x2b7c502`, see
//! `hl-node` `http_server/refused_writers.rs`), the empty name is the main
//! DEX, a registered name is that HIP-3 DEX's `dex:COIN` rows, and an
//! unknown name is refused with status 500 and body `null`. The handler arms
//! used to read `dex` only to type-check it and then list every order.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoHttpResponse, InfoStateSnapshot};
use info_api::response::extended::FrontendOpenOrderSnapshot;

const USER_HEX: &str = "0x1111111111111111111111111111111111111111";

fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.open_orders.insert(
        [0x11; 20],
        vec![
            FrontendOpenOrderSnapshot {
                coin: "BTC".to_string(),
                oid: 1,
                ..FrontendOpenOrderSnapshot::default()
            },
            FrontendOpenOrderSnapshot {
                coin: "abc:FOO".to_string(),
                oid: 2,
                ..FrontendOpenOrderSnapshot::default()
            },
        ],
    );
    InfoApiServer::new(snap)
}

fn post(kind: &str, dex: Option<&str>) -> InfoHttpResponse {
    let dex = dex.map_or_else(String::new, |dex| format!(r#","dex":"{dex}""#));
    let body = format!(r#"{{"type":"{kind}","user":"{USER_HEX}"{dex}}}"#);
    server().handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001)
}

#[test]
fn open_orders_dex_selects_rows_and_refuses_unknown_names() {
    for kind in ["openOrders", "frontendOpenOrders"] {
        // Absent and empty `dex` are the main DEX: no HIP-3 rows.
        for dex in [None, Some("")] {
            let out = post(kind, dex);
            assert_eq!(out.status, 200, "{kind} {dex:?}: {}", out.body);
            assert!(out.body.contains(r#""coin":"BTC""#), "{kind}: {}", out.body);
            assert!(!out.body.contains("abc:FOO"), "{kind}: {}", out.body);
        }
        // A registered name lists only that DEX's rows.
        let out = post(kind, Some("abc"));
        assert_eq!(out.status, 200, "{kind} abc: {}", out.body);
        assert!(out.body.contains(r#""coin":"abc:FOO""#), "{kind}: {}", out.body);
        assert!(!out.body.contains(r#""coin":"BTC""#), "{kind}: {}", out.body);
        // `ALL_DEXS` bypasses the lookup and lists every row.
        let out = post(kind, Some("ALL_DEXS"));
        assert_eq!(out.status, 200, "{kind} ALL_DEXS: {}", out.body);
        assert!(out.body.contains(r#""coin":"BTC""#), "{kind}: {}", out.body);
        assert!(out.body.contains(r#""coin":"abc:FOO""#), "{kind}: {}", out.body);
        // An unknown name is the #115 service error, not the user's orders.
        assert_eq!(
            post(kind, Some("nope")),
            InfoHttpResponse::service_error(),
            "{kind} nope"
        );
    }
}

//! `perpsAtOpenInterestCap` selects capped perps by its `dex` field:
//! the empty name is the main DEX (unprefixed coins) and a named DEX
//! keeps only its `dex:COIN` rows, as `meta` selects that DEX's
//! universe. The handler arm used to read `dex` only to type-check it
//! and then list every capped perp. An unknown name is not refused
//! (no `perpsAtOpenInterestCap` refusal in `hl-node`
//! `http_server/refused_writers.rs`); it answers an empty list.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoHttpResponse, InfoStateSnapshot};

fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.perps_at_oi_cap.insert("BTC".to_string());
    snap.perps_at_oi_cap.insert("abc:FOO".to_string());
    InfoApiServer::new(snap)
}

fn post(dex: Option<&str>) -> InfoHttpResponse {
    let dex = dex.map_or_else(String::new, |dex| format!(r#","dex":"{dex}""#));
    let body = format!(r#"{{"type":"perpsAtOpenInterestCap"{dex}}}"#);
    server().handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001)
}

#[test]
fn perps_at_oi_cap_dex_selects_coins() {
    // Absent and empty `dex` are the main DEX: no HIP-3 coins.
    for dex in [None, Some("")] {
        let out = post(dex);
        assert_eq!(out.status, 200, "{dex:?}: {}", out.body);
        assert_eq!(out.body, r#"["BTC"]"#, "{dex:?}");
    }
    // A named DEX lists only that DEX's capped perps.
    let out = post(Some("abc"));
    assert_eq!(out.status, 200, "abc: {}", out.body);
    assert_eq!(out.body, r#"["abc:FOO"]"#);
    // An unknown name matches no coin prefix: empty list, not every coin.
    let out = post(Some("nope"));
    assert_eq!(out.status, 200, "nope: {}", out.body);
    assert_eq!(out.body, "[]");
}

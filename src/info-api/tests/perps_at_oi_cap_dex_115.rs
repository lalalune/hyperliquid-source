//! Each request selects one DEX's capped markets. Failed lookups use
//! the #115 error reply in RE-012-i3921-cap-dex-lookup.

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
}

#[test]
fn cap_lookup_requires_the_registered_name() {
    for name in [
        "nope",
        "ab",
        "ABC",
        "ALL_DEXS",
        &"é".repeat(50),
        &"x".repeat(101),
    ] {
        let out = post(Some(name));
        assert_eq!((out.status, out.body.as_str()), (500, "null"), "{name}");
    }
    // A registered DEX with no capped markets still succeeds.
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snapshot.perp_dexs = vec![String::new(), "ABC".into()];
    let out = InfoApiServer::new(snapshot).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"perpsAtOpenInterestCap","dex":"ABC"}"#,
        0.001,
    );
    assert_eq!((out.status, out.body.as_str()), (200, "[]"));
}

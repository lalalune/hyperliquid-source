//! `perpDexLimits`/`perpDexStatus` declare a required `dex` string in
//! node #115 (`src/hl-node/src/info_request.rs`: `dex: String`, no
//! default), unlike the optional `dex` of `meta`. A body without
//! `dex`, or with `dex: null`, is refused at deserialization (422);
//! it must not be answered for the empty dex with a 200.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};

#[test]
fn missing_or_null_dex_is_a_deserialize_error() {
    let mut srv = InfoApiServer::new(InfoStateSnapshot::new(
        ChainName::Mainnet,
        900_000,
        1_710_000_000_000,
    ));
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for body in [
        &br#"{"type":"perpDexLimits"}"#[..],
        br#"{"type":"perpDexLimits","dex":null}"#,
        br#"{"type":"perpDexStatus"}"#,
        br#"{"type":"perpDexStatus","dex":null}"#,
    ] {
        let resp = srv.handle_post(peer, body, 0.001);
        assert_eq!(resp.status, 422, "{}", String::from_utf8_lossy(body));
        assert_eq!(
            resp.body,
            "Failed to deserialize the JSON body into the target type"
        );
    }
    // A present string, including the empty main-DEX name, is served.
    for body in [
        &br#"{"type":"perpDexLimits","dex":""}"#[..],
        br#"{"type":"perpDexStatus","dex":""}"#,
        br#"{"type":"meta"}"#,
    ] {
        let resp = srv.handle_post(peer, body, 0.001);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(body));
    }
}

#[test]
fn unknown_or_overlong_dex_is_refused_not_served() {
    // The registry lookup (0x446af70) refuses a name it does not find
    // (0x156) and a name over 100 bytes (0x158); the error join answers
    // 500 `null`, as the hl-node `refused_writers` gate already does
    // for both kinds. Serving the default status / `null` limits with
    // a 200 answered a DEX that does not exist.
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 900_000, 1_710_000_000_000);
    snap.perp_dexs = vec![String::new(), "hip3".to_string()];
    let mut srv = InfoApiServer::new(snap);
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for kind in ["perpDexLimits", "perpDexStatus"] {
        for dex in ["missing", "ALL_DEXS", &"x".repeat(101)] {
            let body = format!(r#"{{"type":"{kind}","dex":"{dex}"}}"#);
            let resp = srv.handle_post(peer, body.as_bytes(), 0.001);
            assert_eq!((resp.status, resp.body.as_str()), (500, "null"), "{body}");
        }
        // The empty main name and a registered name are still served.
        for dex in ["", "hip3"] {
            let body = format!(r#"{{"type":"{kind}","dex":"{dex}"}}"#);
            let resp = srv.handle_post(peer, body.as_bytes(), 0.001);
            assert_eq!(resp.status, 200, "{body}: {}", resp.body);
        }
    }
}

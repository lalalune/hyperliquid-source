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
        br#"{"type":"perpDexStatus","dex":"hip3"}"#,
        br#"{"type":"meta"}"#,
    ] {
        let resp = srv.handle_post(peer, body, 0.001);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(body));
    }
}

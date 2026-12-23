//! `meta` with a named DEX serves that DEX's universe, not the main DEX's.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{
    InfoApiServer, InfoHttpResponse, InfoStateSnapshot, PerpMetaEntry, PerpMetaSnapshot,
};

fn entry(name: &str) -> PerpMetaEntry {
    PerpMetaEntry {
        name: name.to_string(),
        sz_decimals: 5,
        max_leverage: 50,
        margin_table_id: 7,
        ..PerpMetaEntry::default()
    }
}

fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.perp_universe = vec![entry("BTC")];
    snap.all_perp_metas = Some(vec![
        PerpMetaSnapshot {
            universe: vec![entry("BTC")],
            margin_tables: Vec::new(),
            collateral_token: 0,
        },
        PerpMetaSnapshot {
            universe: vec![entry("abc:FOO")],
            margin_tables: Vec::new(),
            collateral_token: 7,
        },
    ]);
    InfoApiServer::new(snap)
}

fn post(body: &[u8]) -> InfoHttpResponse {
    server().handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body, 0.001)
}

#[test]
fn meta_named_dex_serves_that_dex_universe() {
    let abc = post(br#"{"type":"meta","dex":"abc"}"#);
    assert_eq!(abc.status, 200);
    assert_eq!(
        abc.body,
        r#"{"universe":[{"szDecimals":5,"name":"abc:FOO","maxLeverage":50,"marginTableId":7}],"collateralToken":7}"#
    );
    // The main DEX answer is unchanged, with or without an explicit empty dex.
    for body in [&br#"{"type":"meta"}"#[..], br#"{"type":"meta","dex":""}"#] {
        let main = post(body);
        assert_eq!(main.status, 200);
        assert!(main.body.contains(r#""name":"BTC""#), "{}", main.body);
        assert!(!main.body.contains("abc:FOO"), "{}", main.body);
    }
    // An unregistered dex is still refused.
    assert_eq!(post(br#"{"type":"meta","dex":"missing"}"#).status, 500);
}

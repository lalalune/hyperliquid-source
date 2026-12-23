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

/// Slot 31, 0x44883f0: Main uses the stored set of asset indices. A stale
/// member without a market must not appear, even when names collide.
#[test]
fn main_cap_indices_match_115() {
    use info_api::handler::PerpMetaEntry;
    let vectors =
        include_str!("../../../research/work-items/RE-012-i3921-cap-main-set/vectors.tsv");
    let mut count = 0;
    for line in vectors.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        assert_eq!(cols.len(), 4);
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        snap.perp_dexs = vec![String::new(), "abc".into()];
        snap.perps_at_oi_cap
            .extend(["stale".into(), "abc:ETH".into()]);
        for raw in cols[0].split(',').filter(|s| !s.is_empty()) {
            let name = if raw == "-" { "" } else { raw };
            let bytes: Vec<u8> = (0..name.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&name[i..i + 2], 16).unwrap())
                .collect();
            snap.perp_universe.push(PerpMetaEntry {
                name: String::from_utf8(bytes).unwrap(),
                ..Default::default()
            });
        }
        snap.main_assets_at_open_interest_cap = Some(
            cols[1]
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().unwrap())
                .collect(),
        );
        let mut server = InfoApiServer::new(snap);
        for (dex, expected) in [("", cols[2]), ("abc", r#"["abc:ETH"]"#)] {
            let request = format!(r#"{{"type":"perpsAtOpenInterestCap","dex":"{dex}"}}"#);
            let out =
                server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
            assert_eq!((out.status, out.body.as_str()), (200, expected), "{line}");
        }
        count += 1;
    }
    assert_eq!(count, 41);
}

#[test]
fn cap_membership_uses_the_main_asset_quotient() {
    use info_api::handler::PerpMetaEntry;
    // 0x2eeca1d and 0x2eecb74 check asset / 10,000 against Main's zero.
    // This is a synthetic over-size row, not an assertion of reachability.
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snapshot.perp_universe = vec![PerpMetaEntry::default(); 10_001];
    snapshot.perp_universe[0].name = "wrong-modulo".into();
    snapshot.perp_universe[9_999].name = "last".into();
    snapshot.perp_universe[10_000].name = "wrong-index".into();
    snapshot.main_assets_at_open_interest_cap = Some([9_999, 10_000].into());
    let out = InfoApiServer::new(snapshot).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"perpsAtOpenInterestCap"}"#,
        0.001,
    );
    assert_eq!((out.status, out.body.as_str()), (200, r#"["","last"]"#));
}

//! `perpsAtOpenInterestCap` for a named DEX walks that DEX's universe: a
//! capped name no longer listed there (delisted/removed) must not appear,
//! matching the Main arm's stored-index walk.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{
    InfoApiServer, InfoStateSnapshot, PerpMetaEntry, PerpMetaSnapshot,
};

fn entry(name: &str) -> PerpMetaEntry {
    PerpMetaEntry {
        name: name.to_string(),
        ..PerpMetaEntry::default()
    }
}

#[test]
fn named_dex_cap_drops_names_outside_its_universe() {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.all_perp_metas = Some(vec![
        PerpMetaSnapshot {
            universe: vec![entry("BTC")],
            margin_tables: Vec::new(),
            collateral_token: 0,
        },
        PerpMetaSnapshot {
            universe: vec![entry("abc:FOO")],
            margin_tables: Vec::new(),
            collateral_token: 0,
        },
    ]);
    // abc:OLD was capped before it left the abc universe; BTC is Main's.
    snap.perps_at_oi_cap
        .extend(["BTC".into(), "abc:FOO".into(), "abc:OLD".into()]);
    let out = InfoApiServer::new(snap).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"perpsAtOpenInterestCap","dex":"abc"}"#,
        0.001,
    );
    assert_eq!((out.status, out.body.as_str()), (200, r#"["abc:FOO"]"#));
}

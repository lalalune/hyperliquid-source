//! `leadingVaults` on a cache-only snapshot (`vaults: None`): the field
//! doc says `None` supplies only the precomputed cache, and
//! `vaultSummaries` serves from it, so `leadingVaults` must list the
//! leader's open vaults from the same summaries instead of `[]`.
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::vault_summaries::{VaultRelationship, VaultSummary, VaultSummaryCache};

fn summary(name: &str, vault: u8, leader: u8, is_closed: bool) -> VaultSummary {
    VaultSummary {
        name: name.into(),
        vault_address: [vault; 20],
        leader: [leader; 20],
        tvl: 2.5,
        is_closed,
        relationship: VaultRelationship::Normal,
        create_time_millis: 7,
    }
}

#[test]
fn leading_vaults_serves_cache_only_snapshot() {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 0);
    assert!(snap.vaults.is_none());
    snap.vault_cache = VaultSummaryCache::from_startup_build(vec![
        summary("open", 0xaa, 0x11, false),
        summary("closed", 0xbb, 0x11, true),
        summary("other", 0xcc, 0x22, false),
    ]);
    let mut api = InfoApiServer::new(snap);
    let user = format!("0x{}", "11".repeat(20));
    let body = format!(r#"{{"type":"leadingVaults","user":"{user}"}}"#);
    let out = api.handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        body.as_bytes(),
        0.0,
    );
    assert_eq!(out.status, 200, "{}", out.body);
    assert_eq!(
        out.body,
        format!(r#"[{{"address":"0x{}","name":"open"}}]"#, "aa".repeat(20))
    );
}

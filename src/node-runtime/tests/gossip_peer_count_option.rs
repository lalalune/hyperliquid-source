//! RE-012 #115: `GossipConfigInner.n_gossip_peers` stays an Option and roots stay `Ip(..)` entries.
//! The vectors come from x86_115 runs of startup 0x5644fd0 and admission 0x5a62b6f
//! (research/work-items/RE-012-node115-gossip-peer-count-option).

use std::net::Ipv4Addr;

use node_runtime::gossip_config::GossipConfigFile;
use node_runtime::{Chain, GossipConfigInner};
use serde_json::Value;

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-node115-gossip-peer-count-option/records.json"
);

fn records() -> Value {
    serde_json::from_str(RECORDS).expect("packet records")
}

fn chain(byte: &Value) -> Chain {
    // Chain table 0x9287b4 is indexed by this byte.
    match byte.as_u64().unwrap() {
        0 => Chain::Local,
        1 => Chain::Sandbox,
        2 => Chain::Testnet,
        3 => Chain::Mainnet,
        other => panic!("chain byte {other}"),
    }
}

fn ips(row: &Value) -> Vec<Ipv4Addr> {
    row["root_node_ips"]["ips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ip| ip.as_str().unwrap().parse().unwrap())
        .collect()
}

#[test]
fn admission_limit_matches_every_emulated_threshold() {
    let records = records();
    let rows = records["admission"]["vectors"].as_array().unwrap();
    assert_eq!(rows.len(), 14);
    let mut cfg =
        GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::new(192, 0, 2, 9)])
            .unwrap();
    for row in rows {
        let payload: u64 = row["payload"].as_str().unwrap().parse().unwrap();
        let count = match row["tag"].as_u64().unwrap() {
            0 => None,
            1 => Some(usize::try_from(payload).unwrap()),
            tag => panic!("tag {tag}"),
        };
        cfg.n_gossip_peers = count;
        let limit = cfg.effective_peer_limit();
        assert_eq!(limit as u64, row["threshold"].as_u64().unwrap(), "{row}");
        // The admission branch skips its clipping diagnostic only when the value is unchanged.
        let unchanged = count == Some(limit);
        assert_eq!(row["branch"] == "unchanged (equal)", unchanged, "{row}");
        // The config keeps the value it was given.
        assert_eq!(cfg.n_gossip_peers, count);
    }
}

#[cfg(unix)]
#[test]
fn startup_routes_store_no_count_like_the_emulated_bytes() {
    use node_runtime::gossip_config::GossipStartup;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    // An empty directory: no override file, so built-in chains take their fixed roots.
    let dir = std::env::temp_dir().join(format!(
        "hl-gossip-peer-count-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let records = records();
    let rows = records["startup_values"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for row in rows {
        let chain = chain(&row["chain_byte"]);
        let roots = ips(row);
        let built_in = row["rdx_cap_word"] == "0x8000000000000000";
        let explicit = (!built_in).then(|| roots.clone());
        let result = GossipStartup::resolve(&dir, chain, explicit);
        if roots.is_empty() {
            // The emulation stops before 0x5645453, whose zero-length arm asserts at 0x5645dce.
            assert!(result.is_err(), "{row}");
            continue;
        }
        let GossipStartup::Fixed(cfg) = result.unwrap() else {
            panic!("no override file selects the fixed config")
        };
        assert_eq!(row["variant_tag"], 1);
        assert_eq!(row["n_gossip_peers_tag"], 0);
        assert_eq!(row["n_gossip_peers_payload_unwritten"], true);
        assert_eq!(cfg.n_gossip_peers, None, "{row}");
        assert_eq!(cfg.effective_peer_limit(), 8);
        assert_eq!(cfg.try_new_peers, row["try_new_peers"] == 1);
        assert_eq!(cfg.split_client_blocks, row["split_client_blocks"] == 1);
        assert_eq!(
            cfg.reserved_peer_ips.len() as u64,
            row["reserved_peer_ips"]["len"].as_u64().unwrap()
        );
        assert_eq!(cfg.chain, chain);
        assert_eq!(cfg.root_ips().collect::<Vec<_>>(), roots, "{row}");
        let entries: Vec<String> = roots.iter().map(|ip| format!("Ip({ip})")).collect();
        assert_eq!(
            format!("{:?}", cfg.root_node_ips),
            format!("[{}]", entries.join(", "))
        );
        let debug = format!("{cfg:?}");
        assert!(debug.contains("n_gossip_peers: None"), "{debug}");
    }
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn reload_moves_an_absent_or_present_count_unchanged() {
    let records = records();
    // 0x57d3148..0x57d3178 store all 0x48 decoded bytes, the Option at +0x0 included.
    let moves = records["reload_move"]["instructions"].as_array().unwrap();
    assert_eq!(moves.len(), 10);
    let absent =
        r#"{"root_node_ips":[{"Ip":"192.0.2.9"}],"try_new_peers":false,"chain":"Testnet"}"#;
    let runtime = GossipConfigFile::from_json(absent)
        .unwrap()
        .into_runtime()
        .unwrap();
    assert_eq!(runtime.n_gossip_peers, None);
    assert_eq!(runtime.effective_peer_limit(), 8);
    for (count, limit) in [(0, 8), (9, 9), (500, 100)] {
        let present = absent.replace(
            r#""chain":"Testnet""#,
            &format!(r#""chain":"Testnet","n_gossip_peers":{count}"#),
        );
        let runtime = GossipConfigFile::from_json(&present)
            .unwrap()
            .into_runtime()
            .unwrap();
        assert_eq!(runtime.n_gossip_peers, Some(count));
        assert_eq!(runtime.effective_peer_limit(), limit);
    }
}

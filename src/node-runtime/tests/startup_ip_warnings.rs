//! RE-012-node115-startup-ip-warnings. The lines that #115 core::fmt::write
//! (0x1680500) writes for the root arm template 0x43099f and the validator
//! template 0x43460d, interpreted from the pinned ELF with "T" for the time
//! and "hl-node" for the program label. The message and the root list go
//! through the 10,000-byte LimitedDisplay adapters 0x2600610 and 0x2600010.
use node_runtime::gossip_config::RootNodeIp;
use node_runtime::local_abci_state::{root_node_ips_warning, validator_node_ips_warning};
use serde_json::Value;
use std::net::Ipv4Addr;

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-node115-startup-ip-warnings/cases.jsonl");

#[test]
fn lines_match_the_interpreted_templates() {
    let mut replayed = 0;
    for row in CASES.lines() {
        let case: Value = serde_json::from_str(row).unwrap();
        let name = case["case"].as_str().unwrap();
        let line = case["line"].as_str().unwrap();
        let model = match case["ips"].as_array() {
            Some(ips) => {
                let roots: Vec<RootNodeIp> = ips
                    .iter()
                    .map(|ip| RootNodeIp::Ip(ip.as_str().unwrap().parse::<Ipv4Addr>().unwrap()))
                    .collect();
                root_node_ips_warning("T", "hl-node", &roots)
            }
            None => validator_node_ips_warning("T", "hl-node"),
        };
        assert_eq!(model, line, "{name}");
        replayed += 1;
    }
    assert_eq!(replayed, 11);
}

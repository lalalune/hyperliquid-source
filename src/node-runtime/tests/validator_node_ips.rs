//! Replays #115 collector 0x3d6dc40 against the model. The cases come from
//! RE-012-node115-validator-ip-collector/verify.py, which interprets the
//! #115 set initializers and the collector over ring and tree profile maps.
//! The collector walks the chain's four keys in ascending byte order, skips
//! keys without a profile and pushes each profile's IPv4 (value +0x38). Its
//! first push allocates capacity 4; without a hit it allocates nothing.
use node_runtime::{home_node::validator_node_ips, Chain};
use serde_json::Value;
use std::{collections::BTreeMap, net::Ipv4Addr};

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-node115-validator-ip-collector/cases.jsonl");

fn address(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40);
    let mut out = [0; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn ip(value: &Value) -> Ipv4Addr {
    value.as_str().unwrap().parse().unwrap()
}

/// The #115 chain byte that selects each set (RE-015).
fn chain(byte: u64) -> Chain {
    match byte {
        1 => Chain::Sandbox,
        2 => Chain::Testnet,
        3 => Chain::Mainnet,
        _ => panic!("no #115 set for chain byte {byte}"),
    }
}

#[test]
fn model_matches_the_interpreted_collector() {
    let mut replayed = 0;
    for line in CASES.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let label = format!("chain {} {}", case["chain"], case["case"]);
        let profiles: BTreeMap<[u8; 20], Ipv4Addr> = case["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (address(row[0].as_str().unwrap()), ip(&row[1])))
            .collect();
        let keys: Vec<[u8; 20]> = case["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| address(key.as_str().unwrap()))
            .collect();
        let expected: Vec<Ipv4Addr> = case["ips"].as_array().unwrap().iter().map(ip).collect();

        let mut queried = Vec::new();
        let ips = validator_node_ips(chain(case["chain"].as_u64().unwrap()), |key| {
            queried.push(*key);
            profiles.get(key).copied()
        });
        assert_eq!(queried, keys, "{label}: each key once, ascending");
        assert_eq!(ips, expected, "{label}");
        assert_eq!(ips.capacity() as u64, case["capacity"].as_u64().unwrap(), "{label}");
        replayed += 1;
    }
    assert_eq!(replayed, 99);
}

#[test]
#[should_panic(expected = "invalid chain")]
fn local_chain_has_no_validator_set() {
    validator_node_ips(Chain::Local, |_| None);
}

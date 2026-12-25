//! `home_validator::check` against the outcomes of the #115 bytes of `0x24b7920`.
//! `verify.py` of RE-012-i3927-validator-home-checks derives the cases.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use node_runtime::Chain;
use node_runtime::home_node::HomeNodeState;
use node_runtime::home_validator::check;
use node115_base::l1_map::L1Map;
use serde_json::Value;

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-i3927-validator-home-checks/cases.jsonl");

fn address(value: &Value) -> [u8; 20] {
    let text = value.as_str().unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..][..2], 16).unwrap())
}

fn ip(value: &Value) -> Ipv4Addr {
    value.as_str().unwrap().parse().unwrap()
}

#[test]
fn every_wallet_ends_as_in_115() {
    let mut warnings = 0;
    for line in CASES.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let chain = match case["chain"].as_u64() {
            Some(1) => Chain::Sandbox,
            Some(2) => Chain::Testnet,
            Some(3) => Chain::Mainnet,
            other => panic!("{other:?}"),
        };
        let mut home = HomeNodeState::new(chain);
        let mut ips = BTreeMap::new();
        for row in case["profiles"].as_array().unwrap() {
            ips.insert(address(&row[0]), ip(&row[1]));
            home.signers.insert(address(&row[0]), address(&row[2]));
        }
        let mut node_ips = L1Map::new();
        for row in case["node_ips"].as_array().unwrap() {
            node_ips.insert(address(&row[0]), ip(&row[1]));
        }
        let mut warning = None;
        let public_ip = case["public_ip"].as_str().unwrap();
        let end = catch_unwind(AssertUnwindSafe(|| {
            check(
                &home,
                &ips,
                address(&case["wallet"]),
                public_ip,
                &node_ips,
                |text| warning = Some(text),
            )
        }));
        let want = &case["want"];
        match end {
            Ok(home) => assert_eq!(home, ip(&want["home"]), "{line}"),
            Err(panic) => assert_eq!(
                panic.downcast::<String>().unwrap().as_str(),
                want["panic"].as_str().unwrap_or_else(|| panic!("{line}"))
            ),
        }
        assert_eq!(warning.as_deref(), want["warning"].as_str(), "{line}");
        warnings += usize::from(warning.is_some());
    }
    assert!(warnings > 0);
}

#[test]
#[should_panic(expected = "invalid chain")]
fn local_has_no_main_validators() {
    let mut home = HomeNodeState::new(Chain::Local);
    home.signers.insert([1; 20], [2; 20]);
    let ips = BTreeMap::from([([1; 20], Ipv4Addr::LOCALHOST)]);
    let mut node_ips = L1Map::new();
    node_ips.insert([2; 20], Ipv4Addr::LOCALHOST);
    check(&home, &ips, [2; 20], "127.0.0.1", &node_ips, |_| {});
}

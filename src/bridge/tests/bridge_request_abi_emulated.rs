//! Differential replay of all 8 `BridgeRequest` tags (`0x4526230`) and the outer
//! EIP-712 `Agent` payload builder (`0x4526e40`) against interpreted node #115 bytes.
//!
//! `vectors.tsv` and `agent_vectors.tsv` are produced by `tools/x86_115.py` running
//! the real #115 ABI encoders, word-flatten (`0x4302cd0`), `Chain::fmt` (`0x1778c60`),
//! and Keccak-256 (`0x5cda910`/`0x5cdad40`) with zero crypto/ABI stubs.

use std::collections::BTreeMap;

use bridge::{
    bridge2_contract_lookup_key, BridgeRequest, BridgeRole,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-request-abi-emulation/vectors.tsv");
const AGENT_VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-request-abi-emulation/agent_vectors.tsv");

fn parse_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2, "expected {} hex chars, got {}", N * 2, s.len());
    let mut out = [0u8; N];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_members_desc(text: &str) -> (Vec<[u8; 20]>, Vec<[u8; 20]>, Vec<u64>) {
    if text == "-" {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let mut rows: Vec<(u64, [u8; 20], [u8; 20])> = text
        .split(',')
        .map(|cell| {
            let mut it = cell.split(':');
            let p = it.next().unwrap().parse::<u64>().unwrap();
            let h = parse_hex::<20>(it.next().unwrap());
            let c = parse_hex::<20>(it.next().unwrap());
            (p, h, c)
        })
        .collect();
    // #115 `0x3675e90` iterates the BTreeSet in descending order (greatest to least)
    // for both tag 4 (`updateValidatorSet`) and tag 6 (`unlock`).
    rows.sort();
    rows.reverse();
    let hot = rows.iter().map(|r| r.1).collect();
    let cold = rows.iter().map(|r| r.2).collect();
    let powers = rows.iter().map(|r| r.0).collect();
    (hot, cold, powers)
}

fn parse_request(tag: u8, payload: &str) -> BridgeRequest {
    match tag {
        0 => {
            let parts: Vec<&str> = payload.split(':').collect();
            let role = match parts[0].parse::<u8>().unwrap() {
                0 => BridgeRole::Locker,
                1 => BridgeRole::Finalizer,
                r => panic!("bad role {r}"),
            };
            let active = parts[1] == "1";
            let user = parse_hex::<20>(parts[2]);
            let nonce = parts[3].parse().unwrap();
            BridgeRequest::ModifyRole { role, user, active, nonce }
        }
        1 => {
            let (v, n) = payload.split_once(':').unwrap();
            BridgeRequest::ChangeDisputePeriodSeconds {
                dispute_period_seconds: v.parse().unwrap(),
                nonce: n.parse().unwrap(),
            }
        }
        2 => {
            let (v, n) = payload.split_once(':').unwrap();
            BridgeRequest::ChangeBlockDurationMillis {
                block_duration_millis: v.parse().unwrap(),
                nonce: n.parse().unwrap(),
            }
        }
        3 => {
            let (v, n) = payload.split_once(':').unwrap();
            BridgeRequest::ChangeLockerThreshold {
                locker_threshold: v.parse().unwrap(),
                nonce: n.parse().unwrap(),
            }
        }
        4 => {
            let (ep, m) = payload.split_once('|').unwrap();
            let (hot_addresses, cold_addresses, powers) = parse_members_desc(m);
            BridgeRequest::UpdateValidatorSet {
                epoch: ep.parse().unwrap(),
                hot_addresses,
                cold_addresses,
                powers,
            }
        }
        5 => {
            let parts: Vec<&str> = payload.split(':').collect();
            BridgeRequest::RequestWithdrawal {
                user: parse_hex::<20>(parts[0]),
                destination: parse_hex::<20>(parts[1]),
                usd: parts[2].parse().unwrap(),
                nonce: parts[3].parse().unwrap(),
            }
        }
        6 => {
            let (head, m) = payload.split_once('|').unwrap();
            let (ep, nonce) = head.split_once(':').unwrap();
            let (hot_addresses, cold_addresses, powers) = parse_members_desc(m);
            BridgeRequest::Unlock {
                epoch: ep.parse().unwrap(),
                hot_addresses,
                cold_addresses,
                powers,
                nonce: nonce.parse().unwrap(),
            }
        }
        7 => {
            let (nonce, msgs) = payload.split_once('|').unwrap();
            let messages = if msgs == "-" {
                Vec::new()
            } else {
                msgs.split(',').map(parse_hex::<32>).collect()
            };
            BridgeRequest::InvalidateWithdrawals {
                messages,
                nonce: nonce.parse().unwrap(),
            }
        }
        _ => panic!("unknown tag {tag}"),
    }
}

fn parse_chain(name: &str) -> ChainName {
    match name {
        "Local" => ChainName::Local,
        "Sandbox" => ChainName::Sandbox,
        "Testnet" => ChainName::Testnet,
        "Mainnet" => ChainName::Mainnet,
        other => panic!("unknown chain {other}"),
    }
}

#[test]
fn all_8_bridge_request_tags_match_interpreted_node115_inner_hash() {
    let mut seen_tags = [false; 8];
    let mut rows = 0;
    for line in VECTORS.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells.len(), 4, "{line}");
        let tag: u8 = cells[1].parse().unwrap();
        seen_tags[tag as usize] = true;
        let req = parse_request(tag, cells[2]);
        assert_eq!(req.tag(), tag, "{line}");
        assert_eq!(to_hex(&req.inner_hash()), cells[3], "{line}");
        rows += 1;
    }
    assert_eq!(rows, 24);
    assert!(seen_tags.iter().all(|&b| b), "all 8 tags 0..=7 must be tested");
}

#[test]
fn to_agent_payload_matches_interpreted_node115_across_all_4_chains() {
    let mut req_by_name: BTreeMap<&str, BridgeRequest> = BTreeMap::new();
    for line in VECTORS.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        req_by_name.insert(cells[0], parse_request(cells[1].parse().unwrap(), cells[2]));
    }

    let mut rows = 0;
    for line in AGENT_VECTORS.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells.len(), 8, "{line}");
        let req = &req_by_name[cells[0]];
        let chain = parse_chain(cells[1]);
        let contract = parse_hex::<20>(cells[2]);
        let exp_key = cells[3];
        let exp_source = cells[5];
        let exp_arb_chain_id: u64 = cells[6].parse().unwrap();
        let exp_conn_id = cells[7];

        assert_eq!(bridge2_contract_lookup_key(chain), exp_key, "{line}");
        let payload = req.to_agent_payload(chain, &contract);
        assert_eq!(payload.source, exp_source, "{line}");
        assert_eq!(payload.arb_chain_id, exp_arb_chain_id, "{line}");
        assert_eq!(to_hex(&payload.connection_id), exp_conn_id, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 24);
}

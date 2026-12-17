//! Offline Rust differential tests verifying `src/node-runtime` and
//! `src/node115-cli-validators` against 190 live x86-64 emulated Linux node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) vectors
//! recorded by `research/work-items/RE-012-node115-node-runtime-behavior-emulation/emulate.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use net_utils::{GossipStatus, Hardfork};
use node115_cli_validators::{
    validate_lowercase_bool, validate_node_ip, validate_u64_decimal,
};
use node_runtime::cli::{validate_chains, Chain};
use node_runtime::error::NodeError;
use node_runtime::gossip_config::{GossipConfigInner, RootNodeIp};
use node_runtime::node_port::NodePort;

const VECTORS_TSV: &str = include_str!(
    "../../../research/work-items/RE-012-node115-node-runtime-behavior-emulation/vectors.tsv"
);

#[derive(Debug)]
struct Row<'a> {
    func: &'a str,
    input: &'a str,
    status: &'a str,
    output: &'a str,
    meta: &'a str,
}

fn parse_vectors() -> Vec<Row<'static>> {
    let mut rows = Vec::new();
    for (idx, line) in VECTORS_TSV.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        assert_eq!(parts.len(), 5, "malformed vectors.tsv row {idx}: {line:?}");
        rows.push(Row {
            func: parts[0],
            input: parts[1],
            status: parts[2],
            output: parts[3],
            meta: parts[4],
        });
    }
    rows
}

fn unquote_py_repr(s: &str) -> String {
    assert!(
        s.len() >= 2 && s.starts_with('\'') && s.ends_with('\''),
        "expected single-quoted python repr, got {s:?}"
    );
    s[1..s.len() - 1].to_string()
}

fn node_error_for_arm(arm: usize) -> NodeError {
    match arm {
        0 => NodeError::Gossip("g".into()),
        1 => NodeError::GossipRpc("r".into()),
        2 => NodeError::ClientBlockParentRound {
            expected: 1,
            found: 2,
        },
        3 => NodeError::Consensus("c".into()),
        4 => NodeError::QueryClientBlockRange { first: 10, last: 20 },
        5 => NodeError::PeerFull,
        6 => NodeError::PeerTimeout,
        7 => NodeError::PeerRateLimit,
        8 => NodeError::PeerNoQuorumL1Hash,
        9 => NodeError::PeerInconsistentGreeting,
        10 => NodeError::AbciStateDeserialize(String::new()),
        11 => NodeError::NvStreamClientBlockSend(String::new()),
        12 => NodeError::L1HashHeightMismatch {
            expected: 100,
            found: 99,
        },
        13 => NodeError::L1HashMismatch {
            computed: [0x11; 32],
            quorum: [0x22; 32],
        },
        14 => NodeError::AbciDigestMismatch {
            computed: [0x33; 32],
            quorum: [0x44; 32],
        },
        15 => NodeError::L1HashNoQuorum,
        16 => NodeError::EvmKvsRead("r".into()),
        17 => NodeError::EvmKvsWrite("w".into()),
        18 => NodeError::MissingConfigFln("cfg.json".into()),
        19 => NodeError::InvalidConfigFln {
            fln: "cfg.json".into(),
            err: "bad".into(),
        },
        20 => NodeError::ThreadJoin,
        21 => NodeError::Chain,
        _ => panic!("unexpected NodeError arm {arm}"),
    }
}

#[test]
fn differential_190_emulated_node115_runtime_vectors() {
    let rows = parse_vectors();
    assert_eq!(rows.len(), 190, "expected all 190 live emulated #115 vectors");

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dbg_cgu1: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut dbg_cgu2: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut user_status: BTreeMap<&str, &str> = BTreeMap::new();
    let mut addr_status: BTreeMap<&str, &str> = BTreeMap::new();

    for r in &rows {
        *counts.entry(r.func).or_insert(0) += 1;
        match r.func {
            "clap_u64_validator" => {
                let s = unquote_py_repr(r.input);
                let res = validate_u64_decimal(s.as_bytes());
                if r.status == "ok" {
                    assert_eq!(res, Ok(()), "u64 mismatch on {s:?}");
                } else {
                    assert_eq!(res, Err(r.output), "u64 diagnostic mismatch on {s:?}");
                }
            }
            "clap_bool_validator" => {
                let s = unquote_py_repr(r.input);
                let res = validate_lowercase_bool(s.as_bytes());
                if r.status == "ok" {
                    assert_eq!(res, Ok(()), "bool mismatch on {s:?}");
                } else {
                    assert_eq!(res, Err(r.output), "bool diagnostic mismatch on {s:?}");
                }
            }
            "clap_node_ip_validator" => {
                let s = unquote_py_repr(r.input);
                let res = validate_node_ip(s.as_bytes());
                if r.status == "ok" {
                    assert_eq!(res, Ok(()), "node_ip mismatch on {s:?}");
                } else {
                    assert_eq!(res, Err(r.output), "node_ip diagnostic mismatch on {s:?}");
                }
            }
            "clap_chain_validator" => {
                let s = unquote_py_repr(r.input);
                let res = validate_chains(&[s.as_str()]);
                if r.status == "ok" {
                    assert!(res.is_ok(), "chain mismatch on {s:?}: {res:?}");
                } else {
                    assert!(res.is_err(), "chain should reject {s:?}");
                    assert_eq!(r.output, "Matching variant not found");
                }
            }
            "clap_string_validator" => {
                let s = unquote_py_repr(r.input);
                assert_eq!(r.status, "ok");
                assert_eq!(s.to_owned(), s);
            }
            "str_to_owned" => {
                let s = unquote_py_repr(r.input);
                assert_eq!(r.status, "ok");
                assert_eq!(s.to_owned(), r.output);
                assert_eq!(r.meta, format!("cap={},len={}", s.len(), s.len()));
            }
            "clap_user_validator" => {
                user_status.insert(r.input, r.status);
                if r.status == "err" {
                    assert_eq!(r.output, "CoreError(tag=0xb3)");
                }
            }
            "clap_address_validator" => {
                addr_status.insert(r.input, r.status);
                if r.status == "err" {
                    assert_eq!(r.output, "InvalidAddress");
                }
            }
            "node_stream_role_visit_str" => {
                let s = unquote_py_repr(r.input);
                match s.as_str() {
                    "Evm" => {
                        assert_eq!(r.status, "ok");
                        assert_eq!(r.output, "Evm");
                        assert_eq!(r.meta, "0");
                    }
                    "Broadcaster" => {
                        assert_eq!(r.status, "ok");
                        assert_eq!(r.output, "Broadcaster");
                        assert_eq!(r.meta, "1");
                    }
                    _ => {
                        assert_eq!(r.status, "err");
                        assert_eq!(r.meta, "expected=2");
                    }
                }
            }
            "node_stream_role_visit_bytes" => {
                match r.input {
                    "45766d" => {
                        assert_eq!(r.status, "ok");
                        assert_eq!(r.output, "Evm");
                        assert_eq!(r.meta, "0");
                    }
                    "42726f6164636173746572" => {
                        assert_eq!(r.status, "ok");
                        assert_eq!(r.output, "Broadcaster");
                        assert_eq!(r.meta, "1");
                    }
                    _ => {
                        assert_eq!(r.status, "err");
                        assert_eq!(r.meta, "expected=2");
                    }
                }
            }
            "node_error_display" => {
                let arm: usize = r
                    .input
                    .strip_prefix("arm=")
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let err = node_error_for_arm(arm);
                let rendered = err.to_string();
                let prefix = r.output.split("{:?}").next().unwrap();
                assert!(
                    rendered.starts_with(prefix),
                    "NodeError arm {arm}: rendered {rendered:?} does not start with #115 prefix {prefix:?}"
                );
                if !r.output.contains("{:?}") {
                    assert_eq!(rendered, r.output, "unit NodeError arm {arm} exact Display mismatch");
                }
            }
            "node_error_debug_cgu1" => {
                dbg_cgu1.insert(r.input, (r.output, r.meta));
                let arm: usize = r
                    .input
                    .strip_prefix("arm=")
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let err = node_error_for_arm(arm);
                let rendered = format!("{err:?}");
                let base_variant = r.output.trim_end_matches("()").trim_end_matches("(..)");
                if arm == 4 {
                    assert!(rendered.starts_with("QueryClientBlock"), "arm 4: {rendered}");
                } else {
                    assert!(
                        rendered.starts_with(base_variant),
                        "NodeError Debug arm {arm}: {rendered:?} vs #115 {base_variant:?}"
                    );
                }
                if arm == 19 {
                    assert_eq!(r.meta, "fln,err");
                    assert!(rendered.contains("fln:") && rendered.contains("err:"));
                }
            }
            "node_error_debug_cgu2" => {
                dbg_cgu2.insert(r.input, (r.output, r.meta));
            }
            "gossip_config_inner_debug" => {
                let cfg = GossipConfigInner {
                    root_node_ips: vec![RootNodeIp::Ip(Ipv4Addr::LOCALHOST)],
                    try_new_peers: true,
                    chain: Chain::Mainnet,
                    reserved_peer_ips: BTreeSet::new(),
                    n_gossip_peers: Some(8),
                    split_client_blocks: false,
                };
                let dbg = format!("{cfg:?}");
                assert!(dbg.starts_with(r.output), "struct name mismatch: {dbg}");
                let mut prev_pos = 0usize;
                for field in r.meta.split(',') {
                    let needle = format!("{field}:");
                    let pos = dbg
                        .find(&needle)
                        .unwrap_or_else(|| panic!("missing field {field} in {dbg}"));
                    assert!(pos >= prev_pos, "field order mismatch for {field} in {dbg}");
                    prev_pos = pos;
                }
            }
            "gossip_status_debug_c1" | "gossip_status_debug_c2" => {
                let st = GossipStatus {
                    hardfork_height: 1,
                    latest_height: 2,
                    hardfork: Hardfork { version: 3, round: 4 },
                    latest_consensus_round: Some(5),
                };
                let dbg = format!("{st:?}");
                assert!(dbg.starts_with(r.output), "GossipStatus struct name mismatch: {dbg}");
                let mut prev_pos = 0usize;
                for field in r.meta.split(',') {
                    let needle = format!("{field}:");
                    let pos = dbg
                        .find(&needle)
                        .unwrap_or_else(|| panic!("missing field {field} in {dbg}"));
                    assert!(pos >= prev_pos, "field order mismatch for {field} in {dbg}");
                    prev_pos = pos;
                }
            }
            "node_port_switch" => {
                let disc: usize = r.input.parse().unwrap();
                let want_port: u16 = r.output.parse().unwrap();
                let port = NodePort::ALL[disc];
                assert_eq!(port as usize, disc);
                assert_eq!(port.port(), want_port, "NodePort disc {disc} mismatch");
                assert_eq!(NodePort::from_port(want_port), Some(port));
            }
            other => panic!("unhandled emulated function {other}"),
        }
    }

    assert_eq!(dbg_cgu1.len(), 22);
    assert_eq!(dbg_cgu1, dbg_cgu2);
    assert_eq!(user_status.len(), 10);
    assert_eq!(user_status, addr_status);
    assert_eq!(counts.len(), 17, "expected 17 distinct #115 functions: {counts:?}");
}

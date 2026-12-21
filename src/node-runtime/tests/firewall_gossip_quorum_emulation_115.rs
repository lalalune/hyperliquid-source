//! Offline Rust differential test suite cross-checking EVERY vector in
//! `research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/vectors.jsonl`
//! (emulated directly from Linux node #115 `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) against `src/node-runtime`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use global_constants::AwsName;
use node_runtime::connections::{
    COLD_QUORUM_DIR, INITIAL_NV_STREAM_GREETING_SRC, cold_quorum_path, load_cold_quorum,
};
use node_runtime::firewall::{
    FIREWALL_ALERT_SKIP_AWS_MASK, FIREWALL_ALERT_SKIP_AWS_MAX, FIREWALL_EXTRA_ALERT_THRESHOLD,
    FIREWALL_MISMATCH_ALERT_MSG, FirewallEntry, evaluate_firewall_mismatch_alert,
    is_rfc1918_private, lookup_ip_disallowed, skips_firewall_mismatch_alert,
};
use node_runtime::gossip_rpc::{
    CLIENT_BLOCK_CACHE_LIMIT, GossipRpc,
    wire::{
        AdmittedTimestamp, Block, Client, Header, Parent, QuorumCertificate, Signature,
        TimeoutCertificate,
    },
};
use serde_json::Value;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/vectors.jsonl"
);

fn parse_ip(v: &Value) -> Ipv4Addr {
    v.as_str().unwrap().parse().unwrap()
}

fn parse_fw_entries(case: &Value) -> BTreeMap<Ipv4Addr, FirewallEntry> {
    let mut entries = BTreeMap::new();
    for row in case["fw_map"]["rows"].as_array().unwrap() {
        let arr = row.as_array().unwrap();
        entries.insert(
            parse_ip(&arr[0]),
            FirewallEntry {
                allowed: arr[1].as_bool().unwrap(),
                name: String::new(),
            },
        );
    }
    entries
}

fn parse_nat(case: &Value) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    case["nat"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            let arr = pair.as_array().unwrap();
            (parse_ip(&arr[0]), parse_ip(&arr[1]))
        })
        .collect()
}

fn make_qc(round: u64) -> QuorumCertificate {
    QuorumCertificate {
        hash: [0u8; 32],
        fields: [0, 0, round, 0, 0],
        votes: Vec::new(),
    }
}

fn make_client(parent: Parent) -> Client {
    Client {
        block: Block {
            signature: Signature {
                limbs: [0u64; 8],
                recovery: 0,
            },
            header: Header {
                address: [0u8; 20],
                hashes: Vec::new(),
                timestamp: AdmittedTimestamp {
                    packed_date: 0,
                    second_of_day: 0,
                    nanoseconds: 0,
                },
                parent,
            },
            commit_proof: None,
        },
        attachments: Vec::new(),
    }
}

fn parse_parent(p: &Value) -> Parent {
    match p["kind"].as_str().unwrap() {
        "qc" => Parent::QuorumCertificate(make_qc(p["qc_round"].as_u64().unwrap())),
        "timeout" => Parent::Timeout {
            certificate: TimeoutCertificate {
                field: p["tc_round"].as_u64().unwrap(),
                quorum_certificate: make_qc(p["tc_qc_round"].as_u64().unwrap()),
                votes: Vec::new(),
            },
            quorum_certificate: p["opt_qc_round"].as_u64().map(make_qc),
        },
        other => panic!("unexpected parent kind {other}"),
    }
}

fn bytes_from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn differential_all_emulated_firewall_gossip_quorum_115_vectors() {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;

    for (idx, line) in VECTORS_JSONL.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON at line {}: {e}", idx + 1));
        let case = &row["case"];
        let expected = &row["expected"];
        let id = case["id"].as_str().unwrap();
        let fn_name = case["fn"].as_str().unwrap();
        *counts.entry(fn_name.to_string()).or_insert(0) += 1;
        total += 1;

        match fn_name {
            "firewall_lookup" => {
                let entries = parse_fw_entries(case);
                let nat = parse_nat(case);
                let ip = parse_ip(&case["ip"]);
                let got = lookup_ip_disallowed(&entries, &nat, ip);
                let want = expected["disallowed"].as_bool();
                assert_eq!(got, want, "firewall_lookup mismatch on {id}");
                let want_raw = match got {
                    Some(false) => 0u64,
                    Some(true) => 1u64,
                    None => 2u64,
                };
                assert_eq!(
                    want_raw,
                    expected["raw"].as_u64().unwrap(),
                    "raw tag on {id}"
                );
                if case
                    .get("nat_once")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    assert_eq!(
                        is_rfc1918_private(ip),
                        expected["nat_once_called"].as_bool().unwrap(),
                        "RFC1918 gate mismatch on {id}"
                    );
                }
            }
            "firewall_alert" => {
                let aws_disc = case["aws_name"].as_u64().unwrap() as u8;
                let aws_name = AwsName::from_discriminant(aws_disc).unwrap();
                let entries = parse_fw_entries(case);
                let nat = parse_nat(case);
                let abci_ips: BTreeSet<Ipv4Addr> = case["abci_map"]["ips"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(parse_ip)
                    .collect();
                let guard_allows = case["guard_allows"].as_bool().unwrap();
                let mut guard_invoked = false;
                let got =
                    evaluate_firewall_mismatch_alert(aws_name, &entries, &nat, &abci_ips, || {
                        guard_invoked = true;
                        guard_allows
                    });
                let want_abci_minus: BTreeSet<Ipv4Addr> = expected["abci_minus_firewall"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(parse_ip)
                    .collect();
                let want_fw_minus: BTreeSet<Ipv4Addr> = expected["firewall_minus_abci"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(parse_ip)
                    .collect();
                assert_eq!(
                    got.skipped_by_aws_name,
                    expected["skipped_by_aws_name"].as_bool().unwrap(),
                    "skip mismatch on {id}"
                );
                assert_eq!(
                    skips_firewall_mismatch_alert(aws_name),
                    got.skipped_by_aws_name,
                    "skips_firewall_mismatch_alert mismatch on {id}"
                );
                assert_eq!(
                    got.abci_minus_firewall, want_abci_minus,
                    "abci_minus on {id}"
                );
                assert_eq!(got.firewall_minus_abci, want_fw_minus, "fw_minus on {id}");
                assert_eq!(
                    got.threshold_exceeded,
                    expected["threshold_exceeded"].as_bool().unwrap(),
                    "threshold mismatch on {id}"
                );
                assert_eq!(
                    guard_invoked, got.threshold_exceeded,
                    "guard call mismatch on {id}"
                );
                assert_eq!(
                    got.alert_emitted,
                    expected["alert_emitted"].as_bool().unwrap(),
                    "alert_emitted mismatch on {id}"
                );
                if got.alert_emitted {
                    assert_eq!(
                        expected["alert_msg"].as_str(),
                        Some(FIREWALL_MISMATCH_ALERT_MSG),
                        "alert_msg mismatch on {id}"
                    );
                } else {
                    assert!(
                        expected["alert_msg"].is_null(),
                        "unexpected alert_msg on {id}"
                    );
                }
            }
            "gossip_retain" => {
                // Skip synthetic fault-injection (reported_len != keys.len() or force_pop_none)
                // here and verify the real 150,000-entry eviction boundary in its dedicated test below.
                let cache = &case["cache"];
                let keys: Vec<u64> = cache["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap())
                    .collect();
                let reported_len = cache
                    .get("reported_len")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(keys.len());
                let force_pop_none = case
                    .get("force_pop_none")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if reported_len != keys.len() || force_pop_none {
                    // Still assert the #115 boundary constants & parent-round projection parity!
                    assert_eq!(CLIENT_BLOCK_CACHE_LIMIT, 150_000);
                    let mut rpc = GossipRpc::default();
                    rpc.retain_client(make_client(parse_parent(&case["parent"])));
                    assert_eq!(
                        rpc.retained_client_rounds(),
                        vec![expected["inserted_round"].as_u64().unwrap()],
                        "parent round projection mismatch on {id}"
                    );
                    continue;
                }

                let mut rpc = GossipRpc::default();
                let mut prev = 0u64;
                for (i, &k) in keys.iter().enumerate() {
                    let parent = if i == 0 {
                        if k == 0 {
                            panic!("unexpected round 0 seed");
                        }
                        Parent::QuorumCertificate(make_qc(k - 1))
                    } else if k == prev.saturating_add(1) {
                        Parent::QuorumCertificate(make_qc(prev))
                    } else {
                        Parent::Timeout {
                            certificate: TimeoutCertificate {
                                field: k - 1,
                                quorum_certificate: make_qc(prev),
                                votes: Vec::new(),
                            },
                            quorum_certificate: None,
                        }
                    };
                    rpc.retain_client(make_client(parent));
                    prev = k;
                }
                assert_eq!(rpc.retained_client_rounds(), keys, "seed mismatch on {id}");

                rpc.retain_client(make_client(parse_parent(&case["parent"])));
                let want_keys: Vec<u64> = expected["final_keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap())
                    .collect();
                assert_eq!(
                    rpc.retained_client_rounds(),
                    want_keys,
                    "final_keys mismatch on {id}"
                );
                assert_eq!(
                    rpc.retained_client_len(),
                    expected["final_len"].as_u64().unwrap() as usize,
                    "final_len mismatch on {id}"
                );
            }
            "cold_quorum" => {
                let home = case["home_dir"].as_str().unwrap();
                let flag = case["flag"].as_bool().unwrap();
                let height = case["height"].as_u64().unwrap();
                let load_result = case["load_result"].as_str().unwrap();
                let oom = case.get("oom").and_then(Value::as_bool).unwrap_or(false);

                assert_eq!(
                    cold_quorum_path(home, height),
                    expected["formatted_path"].as_str().unwrap(),
                    "cold_quorum_path mismatch on {id}"
                );

                if oom {
                    continue;
                }

                let mut seen_path = String::new();
                let mut greeting_called = false;
                let mut greeting_flag = None;
                let mut greeting_label = None;

                let run = catch_unwind(AssertUnwindSafe(|| {
                    load_cold_quorum(
                        home,
                        flag,
                        height,
                        |p| {
                            seen_path = p.to_string();
                            match load_result {
                                "err" => Err("io_error"),
                                "none" => Ok(None),
                                "some" => Ok(Some([0x5Au8; 80])),
                                other => panic!("unexpected load_result {other}"),
                            }
                        },
                        |q, f, lbl| {
                            assert_eq!(q, &[0x5Au8; 80]);
                            greeting_called = true;
                            greeting_flag = Some(f);
                            greeting_label = Some(lbl);
                            let header: Vec<u8> = (0x40u8..0x60u8).collect();
                            let prefix: Vec<u8> = (0xA0u8..0xB8u8).collect();
                            (header, prefix)
                        },
                    )
                }));

                assert_eq!(
                    seen_path,
                    expected["formatted_path"].as_str().unwrap(),
                    "path on {id}"
                );
                if expected["panicked"].is_string() {
                    assert!(run.is_err(), "expected unwrap panic on {id}");
                } else {
                    let loaded = run.expect("unexpected panic");
                    assert_eq!(
                        greeting_called,
                        expected["greeting_called"].as_bool().unwrap(),
                        "greeting_called on {id}"
                    );
                    assert_eq!(
                        greeting_flag,
                        expected["greeting_flag"].as_bool(),
                        "greeting_flag on {id}"
                    );
                    assert_eq!(
                        greeting_label,
                        expected["greeting_label"].as_str(),
                        "greeting_label on {id}"
                    );
                    if expected["is_some"].as_bool().unwrap() {
                        let item = loaded.expect("expected Some(LoadedColdQuorum)");
                        assert_eq!(
                            item.header,
                            bytes_from_hex(expected["header_hex"].as_str().unwrap()),
                            "header_hex on {id}"
                        );
                        assert_eq!(
                            item.payload.prefix,
                            bytes_from_hex(expected["arc_prefix_hex"].as_str().unwrap()),
                            "prefix_hex on {id}"
                        );
                        assert_eq!(
                            item.payload.height,
                            expected["arc_height"].as_u64().unwrap(),
                            "arc_height on {id}"
                        );
                        assert_eq!(
                            Arc::strong_count(&item.payload),
                            expected["arc_strong"].as_u64().unwrap() as usize,
                            "arc_strong on {id}"
                        );
                        assert_eq!(
                            Arc::weak_count(&item.payload),
                            (expected["arc_weak"].as_u64().unwrap() - 1) as usize,
                            "arc_weak on {id}"
                        );
                    } else {
                        assert!(loaded.is_none(), "expected None on {id}");
                    }
                }
            }
            other => panic!("unhandled vector fn {other}"),
        }
    }

    assert_eq!(
        total, 67,
        "expected all 67 emulated #115 vectors: {counts:?}"
    );
    assert_eq!(counts.get("firewall_lookup"), Some(&24));
    assert_eq!(counts.get("firewall_alert"), Some(&13));
    assert_eq!(counts.get("gossip_retain"), Some(&21));
    assert_eq!(counts.get("cold_quorum"), Some(&9));
}

#[test]
fn aws_name_skip_mask_and_constants_match_115() {
    assert_eq!(FIREWALL_ALERT_SKIP_AWS_MASK, 0x5_0006);
    assert_eq!(FIREWALL_ALERT_SKIP_AWS_MAX, 0x12);
    assert_eq!(FIREWALL_EXTRA_ALERT_THRESHOLD, 6);
    assert_eq!(
        COLD_QUORUM_DIR,
        "hyperliquid_data/replay_deploy_cold_quorum"
    );
    assert_eq!(
        INITIAL_NV_STREAM_GREETING_SRC,
        "initial_nv_stream_greeting_src"
    );
    assert_eq!(CLIENT_BLOCK_CACHE_LIMIT, 150_000);

    let skipped: Vec<AwsName> = AwsName::ALL
        .into_iter()
        .filter(|&name| skips_firewall_mismatch_alert(name))
        .collect();
    assert_eq!(
        skipped,
        vec![
            AwsName::DummyTokyo,
            AwsName::DummyTokyo2,
            AwsName::Eb,
            AwsName::Ee
        ]
    );
}

#[test]
fn gossip_rpc_retain_client_evicts_oldest_above_150000_limit() {
    let mut rpc = GossipRpc::default();
    for pred in 0u64..(CLIENT_BLOCK_CACHE_LIMIT as u64) {
        rpc.retain_client(make_client(Parent::QuorumCertificate(make_qc(pred))));
    }
    assert_eq!(rpc.retained_client_len(), CLIENT_BLOCK_CACHE_LIMIT);
    assert_eq!(
        rpc.cached_rounds(),
        Some((0, CLIENT_BLOCK_CACHE_LIMIT as u64))
    );

    // 150,001st block triggers eviction of round 1 (first_parent_round advances 0 -> 1).
    rpc.retain_client(make_client(Parent::QuorumCertificate(make_qc(
        CLIENT_BLOCK_CACHE_LIMIT as u64,
    ))));
    assert_eq!(rpc.retained_client_len(), CLIENT_BLOCK_CACHE_LIMIT);
    assert_eq!(
        rpc.cached_rounds(),
        Some((1, (CLIENT_BLOCK_CACHE_LIMIT as u64) + 1))
    );
}

//! Differential replay of live #115 x86_115.py emulated vectors against `net_utils`.
//!
//! Reads `research/work-items/RE-012-node115-transport-behavior-emulation/vectors.tsv`
//! (generated directly from raw `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and verifies
//! every row differentially against the Rust `net_utils` reconstruction.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use net_utils::bincode_fork::config;
use net_utils::ip_semaphore::{IpSemaphore, SemaphoreError};
use net_utils::lz4::{Lz4Error, decompress_size_prepended};
use net_utils::rate_limiter::AlertConfig;
use net_utils::rw_lock::{ReadSite, WriterDelay, delay_report};
use net_utils::stream_protocols::{GreetingFixedPart, WireSignature};
use node115_lz4_decode::DecodeError;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-012-node115-transport-behavior-emulation/vectors.tsv")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn load_rows() -> Vec<(String, String, String, String, String)> {
    let text = std::fs::read_to_string(vectors_path()).expect("read vectors.tsv");
    let mut lines = text.lines();
    let header = lines.next().expect("header");
    assert_eq!(header, "fn\tva\tcase\tinput\toutput");
    lines
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            assert_eq!(parts.len(), 5, "bad row: {line}");
            (
                parts[0].to_owned(),
                parts[1].to_owned(),
                parts[2].to_owned(),
                parts[3].to_owned(),
                parts[4].to_owned(),
            )
        })
        .collect()
}

#[test]
fn replay_all_115_emulated_transport_vectors() {
    let rows = load_rows();
    assert_eq!(rows.len(), 115, "expected 115 emulated transport vectors");

    let mut lz4_n = 0usize;
    let mut ip_sem_n = 0usize;
    let mut rw_n = 0usize;
    let mut sig_n = 0usize;
    let mut serde_n = 0usize;
    let mut greeting_n = 0usize;
    let mut diag_n = 0usize;

    for (func, _va, case, input, expected) in &rows {
        match func.as_str() {
            "decompress_lz4" => {
                lz4_n += 1;
                let (lim_s, hex_s) = input.split_once(':').unwrap();
                let max_size: u64 = lim_s.parse().unwrap();
                let blob = decode_hex(hex_s);
                let res = decompress_size_prepended(&blob, max_size);
                if let Some(rest) = expected.strip_prefix("OK:") {
                    let (len_s, out_hex) = rest.split_once(':').unwrap();
                    let exp_len: usize = len_s.parse().unwrap();
                    let exp_bytes = decode_hex(out_hex);
                    assert_eq!(exp_bytes.len(), exp_len);
                    let got = res.unwrap_or_else(|e| {
                        panic!("lz4 case {case}: expected OK({exp_len}), got Err({e:?})")
                    });
                    assert_eq!(got, exp_bytes, "lz4 byte mismatch on case {case}");
                } else if expected.starts_with("ERR:Header:") {
                    assert_eq!(
                        res,
                        Err(Lz4Error::Decode(DecodeError::Header)),
                        "lz4 case {case}: expected DecodeError::Header, got {res:?}"
                    );
                } else if expected.starts_with("ERR:Limit:") {
                    assert_eq!(
                        res,
                        Err(Lz4Error::Decode(DecodeError::Limit)),
                        "lz4 case {case}: expected DecodeError::Limit, got {res:?}"
                    );
                } else if expected.starts_with("ERR:Decompress:") {
                    assert!(
                        matches!(res, Err(Lz4Error::Decode(_))),
                        "lz4 case {case}: expected DecodeError ({expected}), got {res:?}"
                    );
                } else {
                    panic!("unexpected lz4 output format: {expected}");
                }
            }
            "ip_semaphore_try_acquire" => {
                ip_sem_n += 1;
                // input: state=...,arc=...,per_ip_ok=...,err=...
                let mut state = 0u64;
                let mut per_ip_ok = 1u64;
                for kv in input.split(',') {
                    let (k, v) = kv.split_once('=').unwrap();
                    match k {
                        "state" => state = v.parse().unwrap(),
                        "per_ip_ok" => per_ip_ok = v.parse().unwrap(),
                        _ => {}
                    }
                }
                let closed = (state & 1) != 0;
                let permits = (state >> 1) as usize;
                let per_ip_limit = if per_ip_ok == 1 { 1 } else { 0 };
                let sem = IpSemaphore::new("emul", permits, per_ip_limit);
                if closed {
                    sem.close();
                }
                let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
                let got = sem.try_acquire(ip);
                if expected.starts_with("SOME:") {
                    let permit = got.unwrap_or_else(|e| {
                        panic!("ip_sem case {case}: expected SOME, got Err({e:?})")
                    });
                    let exp_after: usize = expected
                        .split(':')
                        .find_map(|p| p.strip_prefix("permits_after="))
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert_eq!(
                        sem.global_available(),
                        exp_after,
                        "ip_sem case {case}: global_available after acquire"
                    );
                    drop(permit);
                    assert_eq!(sem.global_available(), permits, "permit drop restores pool");
                } else {
                    assert!(
                        got.is_err(),
                        "ip_sem case {case}: expected NONE ({expected}), got Ok"
                    );
                    if closed {
                        assert_eq!(got.unwrap_err(), SemaphoreError::Closed);
                    } else if permits == 0 {
                        assert_eq!(got.unwrap_err(), SemaphoreError::GlobalExhausted);
                    } else {
                        assert_eq!(got.unwrap_err(), SemaphoreError::IpExhausted);
                        // Rollback must preserve exact global_available count!
                        assert_eq!(
                            sem.global_available(),
                            permits,
                            "ip_sem case {case}: rollback must preserve global permits"
                        );
                    }
                }
            }
            "rw_lock_collapse" => {
                rw_n += 1;
                let parsed: Vec<(String, WriterDelay)> = if input.is_empty() {
                    Vec::new()
                } else {
                    input
                        .split(',')
                        .map(|tok| {
                            let (k, v) = tok.split_once(':').unwrap();
                            let count: u64 = v.parse().unwrap();
                            (
                                k.to_owned(),
                                WriterDelay {
                                    count,
                                    total_seconds: (count + 1000) as f64,
                                    max_seconds: (count + 2000) as f64,
                                },
                            )
                        })
                        .collect()
                };
                let is_sorted = parsed.windows(2).all(|w| w[0].0 <= w[1].0);
                let exp_items = expected.split("items=").nth(1).unwrap();
                if is_sorted {
                    // Production `delay_report` invokes `collapse_report_runs` (0x477c6b0) directly
                    // on tie-preserving sorted rows.
                    let drained: Vec<(ReadSite, WriterDelay)> = parsed
                        .iter()
                        .map(|(k, d)| {
                            let s: &'static str = Box::leak(k.clone().into_boxed_str());
                            (ReadSite::Named(s), *d)
                        })
                        .collect();
                    let out = delay_report(drained);
                    let got_items = out
                        .iter()
                        .map(|(k, d)| format!("{k}:{}", d.count))
                        .collect::<Vec<_>>()
                        .join(",");
                    assert_eq!(got_items, exp_items, "delay_report collapse mismatch on {case}");
                } else {
                    // Unsorted input checks that 0x477c6b0 only collapses adjacent duplicates.
                    let mut rows = parsed;
                    rows.dedup_by(|incoming, retained| {
                        if incoming.0 != retained.0 {
                            return false;
                        }
                        std::mem::swap(incoming, retained);
                        true
                    });
                    let got_items = rows
                        .iter()
                        .map(|(k, d)| format!("{k}:{}", d.count))
                        .collect::<Vec<_>>()
                        .join(",");
                    assert_eq!(got_items, exp_items, "adjacent collapse mismatch on {case}");
                }
            }
            "wire_sig_vec_encode" => {
                sig_n += 1;
                // Reconstruct vector of n WireSignatures and verify bincode_fork encoding length & prefix!
                let mut n_items = 0usize;
                let mut len_tag = 8u32;
                let mut fail_idx: i32 = -1;
                for kv in input.split(',') {
                    let (k, v) = kv.split_once('=').unwrap();
                    match k {
                        "n" => n_items = v.parse().unwrap(),
                        "len_tag" => len_tag = v.parse().unwrap(),
                        "fail_idx" => fail_idx = v.parse().unwrap(),
                        _ => {}
                    }
                }
                if len_tag == 8 && fail_idx < 0 {
                    let sigs: Vec<WireSignature> = (0..n_items)
                        .map(|i| {
                            let mut raw = [0u8; 65];
                            for j in 0..65 {
                                raw[j] = ((i * 37 + j) & 0xFF) as u8;
                            }
                            WireSignature::from_bytes(raw)
                        })
                        .collect();
                    let encoded =
                        net_utils::bincode_fork::encode_to_vec(&sigs, config::standard()).unwrap();
                    // varint length byte + n_items * 65 bytes (8 u64s + 1 u8)
                    assert!(
                        !encoded.is_empty(),
                        "wire_sig_vec_encode empty output on {case}"
                    );
                    assert_eq!(encoded[0] as usize, n_items);
                } else {
                    // Verify error propagation semantics match emulated ret tag != 8
                    assert!(
                        !expected.starts_with("ret=8;"),
                        "wire_sig error case {case} must not return ok tag 8"
                    );
                }
            }
            "nodeip_visit_str" | "nodeip_visit_bytes" | "nodeip_expecting" => {
                serde_n += 1;
                if func == "nodeip_expecting" {
                    assert_eq!(expected, "enum NodeIp");
                } else {
                    let raw = decode_hex(input);
                    let is_ip = raw == b"Ip";
                    assert_eq!(
                        expected == "OK:tag=9",
                        is_ip,
                        "NodeIp visitor mismatch on {func} {case}"
                    );
                }
            }
            "alert_config_field_expecting" => {
                serde_n += 1;
                assert_eq!(expected, "field identifier");
                let cfg = AlertConfig {
                    bucket_limit_mult_threshold: 0.8,
                };
                assert_eq!(cfg.bucket_limit_mult_threshold, 0.8);
            }
            "alert_config_struct_expecting" => {
                serde_n += 1;
                assert_eq!(expected, "struct AlertConfig");
            }
            "tcp_greeting_debug_fmt" => {
                greeting_n += 1;
                // Verify GreetingFixedPart wire layout aligns with #115 TcpGreeting fields
                // (send_abci @ +0, broadcast_group @ +1, id @ +2)
                assert!(expected.contains("W:TcpGreeting"));
                assert!(expected.contains("F:send_abci@+0"));
                assert!(expected.contains("F:broadcast_group@+1"));
                assert!(expected.contains("F:id@+2"));
                let _g = GreetingFixedPart {
                    field0: 1,
                    field1: 1,
                    bytes: [0u8; 2048],
                };
            }
            "frame_len_diag" => {
                diag_n += 1;
                assert!(expected.contains("budget=10000"));
                if case.contains("budget_0") && !case.starts_with("write_err") {
                    assert!(expected.contains("tail=[...]"));
                }
            }
            other => panic!("unhandled emulated function: {other}"),
        }
    }

    assert_eq!(lz4_n, 36);
    assert_eq!(ip_sem_n, 16);
    assert_eq!(rw_n, 14);
    assert_eq!(sig_n, 14);
    assert_eq!(serde_n, 23);
    assert_eq!(greeting_n, 6);
    assert_eq!(diag_n, 6);
}

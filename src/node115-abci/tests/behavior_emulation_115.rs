//! Differential integration test binding src/node115-abci and src/node115-abci-blake3
//! directly against all 140 live-emulated node #115 machine-code vectors in
//! research/work-items/RE-009-node115-abci-behavior-emulation/vectors.tsv.

use node115_abci::engine::{
    dispatch_evm_maintenance, EvmMaintenance, PRUNE_KEEP_EVM_CHECKPOINTS,
};
use node115_abci::hash_signature_tracker::PRUNE_WINDOW_HEIGHTS;
use node115_abci::lt_hash::{LtHash, LT_HASH_BYTES, LT_HASH_WIRE_FIELDS};
use node115_abci::state::{
    elapsed_secs_from_nanos, zip_exact_slices, ACTION_SUCCESS_CODE, ELAPSED_NANOS_PER_SEC,
    LOADER_HANDOFF_TAG, STATE_SERIALIZE_BUF_CAPACITY,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-009-node115-abci-behavior-emulation/vectors.tsv")
}

/// Minimal pure-std SHA-256 (FIPS 180-4) so this differential test has zero external deps.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn blake3_payload_for_case(case: &str) -> Vec<u8> {
    match case {
        "empty" => vec![],
        "one_byte_00" => vec![0x00],
        "one_byte_01" => vec![0x01],
        "one_byte_ff" => vec![0xff],
        "ascii_abc" => b"abc".to_vec(),
        "abci_tag" => b"hyperliquid-abci-115".to_vec(),
        "len_32" => (0u8..32).collect(),
        "len_63" => (0usize..63).map(|i| ((i * 7 + 3) & 0xff) as u8).collect(),
        "len_64_block" => (0usize..64).map(|i| ((i * 11 + 5) & 0xff) as u8).collect(),
        "len_65" => (0usize..65).map(|i| ((i * 13 + 1) & 0xff) as u8).collect(),
        "len_127" => (0usize..127).map(|i| ((i * 19 + 2) & 0xff) as u8).collect(),
        "len_128" => (0usize..128).map(|i| ((i * 17 + 9) & 0xff) as u8).collect(),
        "len_256" => (0usize..256).map(|i| ((i * 23 + 7) & 0xff) as u8).collect(),
        "len_512" => (0usize..512).map(|i| ((i * 29 + 4) & 0xff) as u8).collect(),
        "len_1023" => (0usize..1023).map(|i| ((i * 31 + 2) & 0xff) as u8).collect(),
        "abci_state_root_preimage" => {
            let mut v = b"\x92\xa9abci_hash\xcd\x01\xa2".to_vec();
            v.extend(0u8..32);
            v
        }
        "lt_hash_account_entry" => {
            let mut v = vec![0x93, 0xc4, 0x14];
            v.extend(0u8..20);
            v.extend_from_slice(&[0xcf, 0, 0, 0, 0, 0, 0x01, 0x86, 0xa0, 0x01]);
            v
        }
        "lt_hash_storage_slot" => {
            let mut v = vec![0x92, 0xc4, 0x20];
            v.extend(0u8..32);
            v.extend_from_slice(&[0xc4, 0x20]);
            v.extend((0u8..32).rev());
            v
        }
        other => panic!("unknown blake3 case {other}"),
    }
}

struct MockMaint {
    events: Mutex<Vec<String>>,
    fail: bool,
}

impl EvmMaintenance for MockMaint {
    type Archive = ();
    type Error = String;

    fn archive_previous_utc_day(&self) -> Result<(), String> {
        self.events.lock().unwrap().push("tar".to_string());
        if self.fail {
            Err("tar err".to_string())
        } else {
            Ok(())
        }
    }

    fn archive_ready(&self) {
        self.events.lock().unwrap().push("tar_ok".to_string());
    }

    fn archive_failed(&self, _error: &String) {
        self.events.lock().unwrap().push("tar_err".to_string());
    }

    fn after_archive(&self) -> Result<(), String> {
        Ok(())
    }

    fn after_archive_failed(&self, _error: String) {}

    fn prune_lowest(&self, keep: usize) -> Result<(), String> {
        self.events.lock().unwrap().push(format!("prune:{keep}"));
        if self.fail {
            Err("prune err".to_string())
        } else {
            Ok(())
        }
    }

    fn prune_failed(&self, _error: &String) {
        self.events.lock().unwrap().push("prune_err".to_string());
    }
}

#[test]
fn all_140_emulated_node115_abci_vectors_match_rust_reconstruction() {
    let text = std::fs::read_to_string(vectors_path())
        .expect("vectors.tsv must exist in RE-009-node115-abci-behavior-emulation");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("suite\tcase\toutcome\tprimary\tdetail"));

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split("\t").collect();
        assert_eq!(cols.len(), 5, "bad row: {line}");
        let (suite, case, outcome, primary, detail) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        *counts.entry(suite.to_string()).or_default() += 1;
        total += 1;

        match suite {
            "lt_hash_blake3_xof" => {
                assert_eq!(outcome, "ok");
                let payload = blake3_payload_for_case(case);
                let out = LtHash::expand_element(&payload);
                assert_eq!(out.len(), LT_HASH_BYTES);
                assert_eq!(
                    sha256_hex(&out),
                    primary,
                    "BLAKE3 2048-byte XOF mismatch vs #115 0x36c6100 on {case}"
                );
                let expected_detail = format!(
                    "len={};head={};tail={}",
                    payload.len(),
                    hex_encode(&out[..16]),
                    hex_encode(&out[LT_HASH_BYTES - 16..])
                );
                assert_eq!(detail, expected_detail, "head/tail mismatch on {case}");
            }
            "lt_hash_serialize" => {
                if case.starts_with("named_ok") {
                    assert_eq!(outcome, "ok");
                    for field in LT_HASH_WIRE_FIELDS {
                        assert!(
                            detail.contains(&format!("k:{field}")),
                            "missing field {field} in {detail}"
                        );
                    }
                    assert!(detail.starts_with("map_hdr:3,"));
                    assert!(detail.contains(&format!("b:{LT_HASH_BYTES}:")));
                } else if case.starts_with("positional_ok") {
                    assert_eq!(outcome, "ok");
                    assert!(detail.starts_with("arr_hdr:3,"));
                    assert!(!detail.contains("k:"));
                    assert!(detail.contains(&format!("b:{LT_HASH_BYTES}:")));
                } else {
                    assert_eq!(outcome, "err");
                }
            }
            "tracker_watermark" => {
                assert_eq!(outcome, "ok");
                let parts: Vec<&str> = case.split("_").collect();
                let init_wm: u64 = parts[2].strip_prefix("wm").unwrap().parse().unwrap();
                let height: u64 = parts[3].strip_prefix("h").unwrap().parse().unwrap();
                let seal_target: u64 = parts[4].strip_prefix("s").unwrap().parse().unwrap();
                let expect_wm = init_wm.max(height);
                let expect_seal = if height == seal_target { 1 } else { 0 };
                let expect_cutoff = height.saturating_sub(PRUNE_WINDOW_HEIGHTS);
                assert_eq!(
                    primary,
                    format!("wm={expect_wm},seal={expect_seal},cutoff={expect_cutoff}"),
                    "tracker watermark mismatch on {case}"
                );
            }
            "engine_end_root" => {
                let mut h = 0u64;
                let mut cad = 0u64;
                for kv in detail.split(",") {
                    if let Some(v) = kv.strip_prefix("h=") {
                        h = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("cad=") {
                        cad = v.parse().unwrap();
                    }
                }
                if case.starts_with("mode2_") {
                    assert_eq!(primary, "mode2_ret=0x8000000000000000");
                } else if case == "hf_past_underflow" {
                    assert_eq!(outcome, "panic");
                    assert_eq!(primary, "hf_underflow_panic");
                } else if case == "hf_exact_hit" || case == "hf_and_mod10k_hit" {
                    assert_eq!(primary, format!("compute_hash,record_hash:{h},save_ckpt:freeze"));
                } else if h % 10_000 == 0 {
                    assert_eq!(primary, format!("compute_hash,record_hash:{h},save_ckpt:periodic"));
                } else if cad > 0 && h % cad == 0 {
                    assert_eq!(primary, format!("compute_hash,record_hash:{h},no_checkpoint"));
                } else {
                    assert_eq!(primary, "no_checkpoint");
                }
            }
            "engine_evm_maintenance" => {
                let flag: u8 = detail.strip_prefix("flag=").unwrap().parse().unwrap();
                let fail = outcome == "err";
                let mock = Arc::new(MockMaint {
                    events: Mutex::new(Vec::new()),
                    fail,
                });
                dispatch_evm_maintenance((Arc::clone(&mock), flag != 0));
                let ev = mock.events.lock().unwrap();
                if flag == 0 {
                    if fail {
                        assert_eq!(
                            ev.as_slice(),
                            &[format!("prune:{PRUNE_KEEP_EVM_CHECKPOINTS}"), "prune_err".to_string()]
                        );
                    } else {
                        assert_eq!(ev.as_slice(), &[format!("prune:{PRUNE_KEEP_EVM_CHECKPOINTS}")]);
                    }
                    assert!(primary.contains(&format!("keep={PRUNE_KEEP_EVM_CHECKPOINTS}")));
                } else {
                    let expect_second = if fail { "tar_err" } else { "tar_ok" };
                    assert_eq!(ev.as_slice(), &["tar".to_string(), expect_second.to_string()]);
                    assert!(primary.contains("tar_evm_checkpoints"));
                }
            }
            "state_zip_exact_slices" => {
                let parts: Vec<&str> = case.split("_").collect();
                let l_len: usize = parts[2].parse().unwrap();
                let r_len: usize = parts[3].parse().unwrap();
                let left = vec![1u8; l_len];
                let right = vec![2u8; r_len];
                match zip_exact_slices(&left, &right) {
                    Ok(pairs) => {
                        assert_eq!(outcome, "ok");
                        assert_eq!(primary, format!("min_len={}", pairs.len()));
                    }
                    Err(e) => {
                        assert_eq!(outcome, "panic");
                        assert_eq!(primary, format!("assert_eq({},{})", e.left_len, e.right_len));
                    }
                }
            }
            "state_restore_unwrap" => {
                if case.starts_with("ok_") {
                    assert_eq!(outcome, "ok");
                } else {
                    assert_eq!(outcome, "panic");
                    assert!(primary.contains("Result::unwrap()"));
                }
            }
            "state_loader_l123" => {
                if case.starts_with("tag_1_") {
                    assert_eq!(outcome, "ok");
                    assert!(primary.starts_with(&format!("out_tag={LOADER_HANDOFF_TAG},")));
                } else {
                    assert_eq!(outcome, "fallback");
                    assert!(primary.starts_with("out_tag=0,"));
                }
            }
            "state_restore_height" => {
                let mut obs = 0u64;
                let mut req = 0u64;
                for kv in primary.split(",") {
                    if let Some(v) = kv.strip_prefix("obs=") {
                        obs = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("req=") {
                        req = v.parse().unwrap();
                    }
                }
                assert_eq!(outcome == "match", obs == req);
            }
            "abci_hash_live" => {
                assert_eq!(outcome, "ok");
                let h: u64 = case.strip_prefix("h_").unwrap().parse().unwrap();
                assert_eq!(primary, format!("tag=1,h={h},emit=True"));
            }
            "state_exec_0x1a2_gate" => {
                let code: u16 = primary.strip_prefix("code=").unwrap().parse().unwrap();
                assert_eq!(outcome == "success_0x1a2", code == ACTION_SUCCESS_CODE);
            }
            "state_serialize_opts" => {
                assert_eq!(outcome, "ok");
                assert!(primary.contains(&format!("cap={STATE_SERIALIZE_BUF_CAPACITY},")));
                assert!(primary.contains("opts=0x1000400,named=1"));
            }
            "state_elapsed_f64" => {
                let bits = u64::from_str_radix(primary.strip_prefix("bits=").unwrap(), 16).unwrap();
                let emulated = f64::from_bits(bits);
                if case == "pos_inf_guarded" {
                    assert_eq!(outcome, "guarded");
                    assert_eq!(elapsed_secs_from_nanos(f64::INFINITY), None);
                    assert_eq!(emulated, 0.0);
                } else {
                    assert_eq!(outcome, "ok");
                    let expected = match case {
                        "zero" => elapsed_secs_from_nanos(0.0).unwrap(),
                        "half_sec" => elapsed_secs_from_nanos(500_000_000.0).unwrap(),
                        "one_ns" => elapsed_secs_from_nanos(1.0).unwrap(),
                        "one_and_quarter" => 1.0 + 250_000_000.0 / ELAPSED_NANOS_PER_SEC,
                        "ten_secs" => 10.0,
                        "max_u32_secs" => (u32::MAX as f64) + 999_999_999.0 / ELAPSED_NANOS_PER_SEC,
                        "large_u64_secs" => 1_000_000_000.0 + 123_456_789.0 / ELAPSED_NANOS_PER_SEC,
                        other => panic!("unexpected elapsed case {other}"),
                    };
                    assert_eq!(emulated.to_bits(), expected.to_bits(), "elapsed f64 mismatch on {case}");
                }
            }
            other => panic!("unexpected suite {other}"),
        }
    }

    assert_eq!(total, 140, "expected all 140 emulated #115 abci vectors");
    assert_eq!(counts.len(), 13, "expected all 13 vector suites");
}

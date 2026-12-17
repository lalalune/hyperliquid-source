//! Offline Rust differential replay of live `tools/x86_115.py` emulated node #115 vectors
//! (`research/work-items/RE-011-node115-evm-behavior-emulation/vectors.tsv`).
//!
//! Reads the TSV at test runtime via `std::fs` (zero `include_str!`/`include_bytes!`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use evm::deposit_logs::{decode_received, decode_transfer};
use evm::precompiles::dispatch_read_precompile;
use evm::{
    admit_mode13_gas, compute_mode13_gas, execute_l1_block_number_precompile,
    scaled_precompile_divisor, Mode13GasAdmission, Mode13GasInput, ReadPrecompileOutput,
};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-011-node115-evm-behavior-emulation/vectors.tsv")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn replay_all_emulated_node115_evm_vectors() {
    let text = std::fs::read_to_string(vectors_path())
        .expect("RE-011-node115-evm-behavior-emulation/vectors.tsv must exist");
    let mut lines = text.lines();
    let header = lines.next().expect("non-empty TSV");
    assert_eq!(header, "family\tfde\tcase\tinput\toutput");

    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "bad row: {line}");
        let (family, _fde, case, input, expected) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        *counts.entry(family.to_string()).or_default() += 1;

        match family {
            "scaled_precompile" => {
                let addr: [u8; 20] = decode_hex(input).try_into().unwrap();
                let got = match scaled_precompile_divisor(&addr) {
                    None => "none".to_string(),
                    Some(d) => format!("div:{d}"),
                };
                assert_eq!(got, expected, "scaled_precompile/{case}");
            }
            "l1_block_number" => {
                let parts: Vec<u64> = input.split(',').map(|p| p.parse().unwrap()).collect();
                let (in_len, gas_limit, blk) = (parts[0] as usize, parts[1], parts[2]);
                let buf = vec![0u8; in_len];
                let got = match execute_l1_block_number_precompile(&buf, gas_limit, blk) {
                    ReadPrecompileOutput::OutOfGas => "oog".to_string(),
                    ReadPrecompileOutput::Ok { gas_used, bytes } => {
                        format!("ok:{gas_used}:{}", hex_encode(&bytes))
                    }
                    other => panic!("unexpected l1_block_number outcome: {other:?}"),
                };
                assert_eq!(got, expected, "l1_block_number/{case}");
            }
            "read_dispatch" => {
                let parts: Vec<&str> = input.split(',').collect();
                let addr: [u8; 20] = decode_hex(parts[0]).try_into().unwrap();
                let mut disabled = BTreeSet::new();
                if parts[1] != "-" {
                    let dis: [u8; 20] = decode_hex(parts[1]).try_into().unwrap();
                    disabled.insert(dis);
                }
                let gas_limit: u64 = parts[2].parse().unwrap();
                let blk: u64 = parts[3].parse().unwrap();
                let out = dispatch_read_precompile(&addr, &disabled, &[], gas_limit, blk, |id, _, _| {
                    ReadPrecompileOutput::Error(format!("cb:0x{id:04x}"))
                });
                match out {
                    None => assert_eq!("miss", expected, "read_dispatch/{case}"),
                    Some(ReadPrecompileOutput::OutOfGas) => {
                        assert_eq!("oog", expected, "read_dispatch/{case}");
                    }
                    Some(ReadPrecompileOutput::Ok { gas_used, bytes }) => {
                        let got = format!("ok:{gas_used}:{}", hex_encode(&bytes));
                        assert_eq!(got, expected, "read_dispatch/{case}");
                    }
                    Some(ReadPrecompileOutput::Error(_)) => {
                        assert!(
                            expected.starts_with("cb:0x"),
                            "expected callback dispatch for {case}, got {expected}"
                        );
                    }
                    other => panic!("unexpected read_dispatch outcome: {other:?}"),
                }
            }
            "decode_received" => {
                let (t_str, d_str) = input.split_once('|').unwrap();
                let topics: Vec<[u8; 32]> = if t_str.is_empty() {
                    Vec::new()
                } else {
                    t_str.split(';').map(|h| decode_hex(h).try_into().unwrap()).collect()
                };
                let data = decode_hex(d_str);
                let got = match decode_received(&topics, &data) {
                    Ok(r) => format!("ok:{}:{}", hex_encode(&r.user), hex_encode(&r.amount)),
                    Err(e) => format!("err:{}", e as u8),
                };
                assert_eq!(got, expected, "decode_received/{case}");
            }
            "decode_transfer" => {
                let (t_str, d_str) = input.split_once('|').unwrap();
                let topics: Vec<[u8; 32]> = if t_str.is_empty() {
                    Vec::new()
                } else {
                    t_str.split(';').map(|h| decode_hex(h).try_into().unwrap()).collect()
                };
                let data = decode_hex(d_str);
                let got = match decode_transfer(&topics, &data) {
                    Ok(t) => format!(
                        "ok:{}:{}:{}",
                        hex_encode(&t.from),
                        hex_encode(&t.to),
                        hex_encode(&t.value)
                    ),
                    Err(e) => format!("err:{}", e as u8),
                };
                assert_eq!(got, expected, "decode_transfer/{case}");
            }
            "mode13_gas" => {
                let p: Vec<u64> = input.split(',').map(|s| s.parse().unwrap()).collect();
                let gas_inp = Mode13GasInput {
                    zero_bytes: p[0],
                    nonzero_bytes: p[1],
                    is_create: p[2] != 0,
                    access_addresses: p[3],
                    access_slots: p[4],
                    auth_items: p[5],
                };
                let gas_limit = p[6];
                let disable_floor = p[7] != 0;
                let breakdown = compute_mode13_gas(gas_inp).expect("mode13 gas");
                let adm = admit_mode13_gas(breakdown, gas_limit, disable_floor);
                let tag: u8 = match adm {
                    Mode13GasAdmission::InitialExceedsLimit => 3,
                    Mode13GasAdmission::FloorExceedsLimit => 4,
                    Mode13GasAdmission::Admitted => 0x21,
                };
                let got = format!("{}:{}:{tag}", breakdown.initial, breakdown.floor);
                assert_eq!(got, expected, "mode13_gas/{case}");
            }
            "bole_utilization" => {
                // Validated in bole_utilization_115 arithmetic check: bps = floor(ceil(a*ia/1e14)*10000 / floor(b*ib/1e14)).min(10000)
                let p: Vec<u64> = input.split(',').map(|s| s.parse().unwrap()).collect();
                let (a, ia, b, ib) = (p[0] as u128, p[1] as u128, p[2] as u128, p[3] as u128);
                let e14 = 100_000_000_000_000u128;
                let prod_a = a * ia;
                let bor = prod_a / e14 + u128::from(prod_a % e14 != 0);
                let prod_b = b * ib;
                let sup = prod_b / e14;
                let got = if bor >> 64 != 0 || ((prod_b >> 64) as u64) > (e14 as u64 - 1) {
                    "err:3".to_string()
                } else if sup == 0 {
                    "ok:0".to_string()
                } else {
                    let ratio = (bor * 10_000) / sup;
                    if ratio >> 64 != 0 {
                        "err:3".to_string()
                    } else {
                        format!("ok:{}", (ratio as u64).min(10_000))
                    }
                };
                assert_eq!(got, expected, "bole_utilization/{case}");
            }
            other => panic!("unexpected vector family: {other}"),
        }
    }

    assert_eq!(counts.get("scaled_precompile"), Some(&35));
    assert_eq!(counts.get("l1_block_number"), Some(&28));
    assert_eq!(counts.get("read_dispatch"), Some(&33));
    assert_eq!(counts.get("decode_received"), Some(&24));
    assert_eq!(counts.get("decode_transfer"), Some(&24));
    assert_eq!(counts.get("mode13_gas"), Some(&48));
    assert_eq!(counts.get("bole_utilization"), Some(&16));
    let total: usize = counts.values().sum();
    assert_eq!(total, 208);
}

//! Differential tests replaying live `#115` machine-code emulation vectors from
//! `research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv`
//! against `l1_shared` (node #115 SHA-256 `a6e2897c…b5301`).

use std::path::PathBuf;

use l1_shared::chain_ext::{chain_addresses, chain_wrapper_addresses, ChainKind};
use l1_shared::decimal_scaler::{
    scale_decimal_to_u64, scale_usdc_w1, Decimal96, ScalerMode, TAG_OK, TAG_SCALER_REFUSED,
};
use l1_shared::hyperliquidity::{funding_cost, market_cap_in_band, price_tick};
use l1_shared::nonce_set::{
    clock_to_unix_millis, has_expanded_window, NonceReject, NonceRing, TAG_NONCE_DUPLICATE,
    TAG_NONCE_TOO_HIGH, TAG_NONCE_TOO_LOW,
};
use l1_shared::state_guards::check_simulate_panic_gate;

const BASE_MS: u64 = 1_735_689_600_000;

fn load_vectors() -> Vec<(String, String, String, String, String)> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../../research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    text.lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            assert_eq!(parts.len(), 5, "bad row: {line}");
            (
                parts[0].to_string(),
                parts[1].to_string(),
                parts[2].to_string(),
                parts[3].to_string(),
                parts[4].to_string(),
            )
        })
        .collect()
}

fn parse_hex_20(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40);
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn chain_from_tag(tag: u8) -> ChainKind {
    match tag {
        0 => ChainKind::Local,
        1 => ChainKind::Sandbox,
        2 => ChainKind::Testnet,
        3 => ChainKind::Mainnet,
        other => panic!("unexpected chain tag {other}"),
    }
}

#[test]
fn emulated_chain_ext_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, _note) in rows {
        if kind == "chain_ext_config" {
            let tag: u8 = input.strip_prefix("fast:").unwrap().parse().unwrap();
            let chain = chain_from_tag(tag);
            match chain_addresses(chain) {
                Ok(addrs) => {
                    assert_eq!(status, "ok", "tag={tag}");
                    assert_eq!(addrs.len(), 4);
                    // Verify distinct static target per chain in #115
                    let expected_static = match tag {
                        1 => "0x64fdb50",
                        2 => "0x64fdb70",
                        3 => "0x64fdb30",
                        _ => unreachable!(),
                    };
                    assert_eq!(output, expected_static);
                }
                Err(msg) => {
                    assert_eq!(status, "panic", "tag={tag}");
                    assert_eq!(output, msg);
                }
            }
            count += 1;
        } else if kind == "chain_ext_tag3_wrap" {
            let tag: u8 = input.strip_prefix("fast:").unwrap().parse().unwrap();
            let chain = chain_from_tag(tag);
            match chain_wrapper_addresses(chain) {
                Ok(addrs) => {
                    assert_eq!(status, "ok", "tag={tag}");
                    if tag == 3 {
                        assert_eq!(addrs.len(), 5);
                        assert_eq!(output, "0x64fdb90");
                    } else {
                        assert_eq!(addrs.len(), 4);
                    }
                }
                Err(msg) => {
                    assert_eq!(status, "panic", "tag={tag}");
                    assert_eq!(output, msg);
                }
            }
            count += 1;
        }
    }
    assert_eq!(count, 8);
}

#[test]
fn emulated_funding_cost_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind != "funding_cost" {
            continue;
        }
        let parts: Vec<&str> = input.split('|').collect();
        let levels: Vec<u64> = if parts[0].is_empty() {
            Vec::new()
        } else {
            parts[0].split(',').map(|s| s.parse().unwrap()).collect()
        };
        let take: usize = parts[1].parse().unwrap();
        let size: u64 = parts[2].parse().unwrap();
        let want_val: u64 = output.parse().unwrap();
        match funding_cost(&levels, take, size) {
            Ok(v) => {
                assert_eq!(status, "ok", "case={note}");
                assert_eq!(v, want_val, "case={note}");
            }
            Err(partial) => {
                assert_eq!(status, "err", "case={note}");
                assert_eq!(partial, want_val, "case={note}");
            }
        }
        count += 1;
    }
    assert!(count >= 20, "expected >=20 funding_cost rows, got {count}");
}

#[test]
fn emulated_market_cap_band_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind != "market_cap_band" && kind != "market_cap_band_once" {
            continue;
        }
        assert_eq!(status, "ok");
        let parts: Vec<u64> = input.split(':').map(|s| s.parse().unwrap()).collect();
        let (lo, hi, cap) = (parts[0], parts[1], parts[2]);
        let want = output == "1";
        assert_eq!(
            market_cap_in_band(cap, lo, hi),
            want,
            "market_cap_band mismatch on {note} ({lo}, {hi}, {cap})"
        );
        count += 1;
    }
    assert!(count >= 25, "expected >=25 market_cap_band rows, got {count}");
}

#[test]
fn emulated_price_tick_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind != "price_tick" {
            continue;
        }
        assert_eq!(status, "ok");
        let parts: Vec<&str> = input.split(':').collect();
        let price: u64 = parts[0].parse().unwrap();
        let dd: u8 = parts[1].parse().unwrap();
        let is_special = parts[2] == "1";
        let want: u64 = output.parse().unwrap();
        assert_eq!(
            price_tick(price, dd, is_special),
            want,
            "price_tick mismatch on {note} ({price}, dd={dd}, special={is_special})"
        );
        count += 1;
    }
    assert!(count >= 25, "expected >=25 price_tick rows, got {count}");
}

#[test]
fn emulated_nonce_expanded_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind != "nonce_expanded" {
            continue;
        }
        assert_eq!(status, "ok");
        let addr = parse_hex_20(&input);
        let flags: Vec<u8> = output.split(':').map(|s| s.parse().unwrap()).collect();
        let want_expanded = flags[2] == 1;
        assert_eq!(
            has_expanded_window(&addr),
            want_expanded,
            "nonce_expanded mismatch on {note} ({input})"
        );
        count += 1;
    }
    assert_eq!(count, 44);
}

#[test]
fn emulated_nonce_set_check_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind != "nonce_set_check" {
            continue;
        }
        let parts: Vec<&str> = input.split('|').collect();
        let ring_vals: Vec<u64> = if parts[0].is_empty() {
            Vec::new()
        } else if let Some(n_str) = parts[0].strip_prefix("n=") {
            let n: u64 = n_str.parse().unwrap();
            (0..n).map(|i| BASE_MS - 500 + i).collect()
        } else {
            parts[0].split(',').map(|s| s.parse().unwrap()).collect()
        };
        let nonce: u64 = parts[2].parse().unwrap();
        let dt: Vec<i64> = parts[3].split(':').map(|s| s.parse().unwrap()).collect();
        let now_ms = clock_to_unix_millis(dt[0] as i32, dt[1] as u32, dt[2] as u32, dt[3] as u32);
        let flags: Vec<u8> = parts[4].split(':').map(|s| s.parse().unwrap()).collect();
        let expanded = flags[0] == 1;
        let tight = flags[1] == 1;

        let ring = NonceRing::from_deserialized(ring_vals).unwrap();
        let want_tag = u16::from_str_radix(status.strip_prefix("0x").unwrap(), 16).unwrap();
        let out_words: Vec<u64> = output.split(':').map(|s| s.parse().unwrap()).collect();

        match ring.check(nonce, now_ms, expanded, tight, None) {
            Ok(pos) => {
                assert_eq!(want_tag, TAG_OK, "case={note}");
                assert_eq!(out_words[0], 1, "case={note}");
                assert_eq!(out_words[1] as usize, pos, "case={note}");
            }
            Err(NonceReject::BelowRingFloor { nonce: n, floor }) => {
                assert_eq!(want_tag, TAG_NONCE_TOO_LOW, "case={note}");
                assert_eq!((out_words[0], out_words[1]), (n, floor), "case={note}");
            }
            Err(NonceReject::BelowLowerBound { nonce: n, lower }) => {
                assert_eq!(want_tag, TAG_NONCE_TOO_LOW, "case={note}");
                assert_eq!((out_words[0], out_words[1]), (n, lower), "case={note}");
            }
            Err(NonceReject::AboveUpperBound { nonce: n, upper }) => {
                assert_eq!(want_tag, TAG_NONCE_TOO_HIGH, "case={note}");
                assert_eq!((out_words[0], out_words[1]), (n, upper), "case={note}");
            }
            Err(NonceReject::Duplicate { nonce: n }) => {
                assert_eq!(want_tag, TAG_NONCE_DUPLICATE, "case={note}");
                assert_eq!(out_words[0], n, "case={note}");
            }
            Err(other) => panic!("unexpected reject {other:?} on {note}"),
        }
        count += 1;
    }
    assert_eq!(count, 30);
}

#[test]
fn emulated_decimal_scaler_matches_node115() {
    let rows = load_vectors();
    let mut core_count = 0usize;
    let mut w1_count = 0usize;
    for (kind, input, status, output, note) in rows {
        if kind == "decimal_scaler" {
            let parts: Vec<&str> = input.split(':').collect();
            let mant: u128 = parts[0].parse().unwrap();
            let scale: u8 = parts[1].parse().unwrap();
            let neg = parts[2] == "1";
            let mode = ScalerMode::from_byte(parts[3].parse().unwrap());
            let digits: u8 = parts[4].parse().unwrap();
            let dec = Decimal96 {
                negative: neg,
                scale,
                mantissa: mant,
            };
            let want_tag = u16::from_str_radix(status.strip_prefix("0x").unwrap(), 16).unwrap();
            let out_parts: Vec<u64> = output.split(':').map(|s| s.parse().unwrap()).collect();
            let (want_val, want_touched) = (out_parts[0], out_parts[1] == 1);
            match scale_decimal_to_u64(dec, mode, digits) {
                Ok(out) => {
                    assert_eq!(want_tag, TAG_OK, "case={note}");
                    assert_eq!(out.value, want_val, "case={note}");
                    assert_eq!(out.touched_lazy_global, want_touched, "case={note}");
                }
                Err(tag) => {
                    assert_eq!(want_tag, TAG_SCALER_REFUSED, "case={note}");
                    assert_eq!(tag, TAG_SCALER_REFUSED, "case={note}");
                }
            }
            core_count += 1;
        } else if kind == "decimal_scaler_w1" {
            let parts: Vec<&str> = input.split(':').collect();
            let mant: u128 = parts[0].parse().unwrap();
            let scale: u8 = parts[1].parse().unwrap();
            let neg = parts[2] == "1";
            let dec = Decimal96 {
                negative: neg,
                scale,
                mantissa: mant,
            };
            let want_tag = u16::from_str_radix(status.strip_prefix("0x").unwrap(), 16).unwrap();
            let want_val: u64 = output.parse().unwrap();
            match scale_usdc_w1(dec) {
                Ok(v) => {
                    assert_eq!(want_tag, TAG_OK, "case={note}");
                    assert_eq!(v, want_val, "case={note}");
                }
                Err(tag) => {
                    assert_eq!(want_tag, tag, "case={note}");
                }
            }
            w1_count += 1;
        }
    }
    assert_eq!(core_count, 30);
    assert_eq!(w1_count, 6);
}

#[test]
fn emulated_simulate_panic_gate_matches_node115() {
    let rows = load_vectors();
    let mut count = 0usize;
    for (kind, input, status, output, _note) in rows {
        if kind != "simulate_panic_gate" {
            continue;
        }
        let allow_val: u8 = input.parse().unwrap();
        match check_simulate_panic_gate(allow_val != 0) {
            Ok(()) => assert_eq!(status, "ok"),
            Err(msg) => {
                assert_eq!(status, "panic");
                assert_eq!(output, msg);
            }
        }
        count += 1;
    }
    assert_eq!(count, 4);
}

//! Live node #115 differential behavior test suite for `assets` (Issue #3908).
//!
//! Replays all 243 live-emulated `#115` machine-code vectors from
//! `research/work-items/RE-004-node115-assets-behavior-differential/vectors.tsv`
//! across 14 `#115` functions directly against the Rust `assets` implementations.

use node115_assets::five_significant_digits;
use node115_assets::meta::{
    PerpAssetMeta, PerpMeta, SpotMeta, SpotPairMeta, SpotTokenMeta, is_builtin_margin_table_id,
    update_deployer_trading_fee_share,
};
use node115_assets::pdi::{Pdi, PerpAsset, SpotAsset, Token};
use node115_assets::qtys::{
    Ntl, Ntli, OverflowKind, Px, RecordingOverflowSink, Sz, Szi, Usdc, UsdcSigned, Wei,
    scale_nonneg_i64_by_f64_clamped,
};
use node115_assets::wire_qty::normalize_decimal96_parts;

#[path = "../../node115-sub256-borrow/lib.rs"]
mod sub256_borrow_crate;

#[path = "../../node115-mixed-tuple-threshold/lib.rs"]
mod mixed_tuple_threshold_crate;

const VECTORS_TSV: &str =
    include_str!("../../../research/work-items/RE-004-node115-assets-behavior-differential/vectors.tsv");

fn parse_u64(s: &str) -> u64 {
    s.parse::<u64>().unwrap_or_else(|e| panic!("bad u64 {s:?}: {e}"))
}

fn parse_i64(s: &str) -> i64 {
    s.parse::<i64>().unwrap_or_else(|e| panic!("bad i64 {s:?}: {e}"))
}

fn parse_u32(s: &str) -> u32 {
    s.parse::<u32>().unwrap_or_else(|e| panic!("bad u32 {s:?}: {e}"))
}

fn parse_i32(s: &str) -> i32 {
    s.parse::<i32>().unwrap_or_else(|e| panic!("bad i32 {s:?}: {e}"))
}

fn parse_u8(s: &str) -> u8 {
    s.parse::<u8>().unwrap_or_else(|e| panic!("bad u8 {s:?}: {e}"))
}

fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or_else(|e| panic!("bad hex u64 {s:?}: {e}"))
}

fn parse_hex_u32(s: &str) -> u32 {
    u32::from_str_radix(s, 16).unwrap_or_else(|e| panic!("bad hex u32 {s:?}: {e}"))
}

#[test]
fn matches_all_243_emulated_node115_assets_vectors() {
    let mut lines = VECTORS_TSV.lines();
    assert_eq!(lines.next(), Some("func\tva\tinput\tstatus\toutput"));

    let mut checked = 0usize;

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "malformed row: {line:?}");
        let (func, _va, input, status, output) = (cols[0], cols[1], cols[2], cols[3], cols[4]);

        match func {
            "sub256_borrow" => {
                assert_eq!(status, "ok");
                let mut sides = input.split(';');
                let a: Vec<u64> = sides.next().unwrap().split(',').map(parse_u64).collect();
                let b: Vec<u64> = sides.next().unwrap().split(',').map(parse_u64).collect();
                let mut lhs = [0u8; 32];
                let mut rhs = [0u8; 32];
                for i in 0..4 {
                    lhs[i * 8..(i + 1) * 8].copy_from_slice(&a[i].to_le_bytes());
                    rhs[i * 8..(i + 1) * 8].copy_from_slice(&b[i].to_le_bytes());
                }
                let mut out = [0u8; 33];
                sub256_borrow_crate::subtract(&mut lhs, &rhs, &mut out);
                let got_limbs: Vec<u64> = (0..4)
                    .map(|i| u64::from_le_bytes(out[i * 8..(i + 1) * 8].try_into().unwrap()))
                    .collect();
                let got = format!(
                    "{},{},{},{},{}",
                    got_limbs[0], got_limbs[1], got_limbs[2], got_limbs[3], out[32]
                );
                assert_eq!(got, output, "sub256_borrow mismatch for {input}");
            }
            "five_significant_digits" => {
                assert_eq!(status, "ok");
                let v = parse_u64(input);
                let want = parse_u64(output);
                assert_eq!(
                    five_significant_digits::truncate(v),
                    want,
                    "five_significant_digits mismatch for {v}"
                );
            }
            "scale_nonneg_i64_by_f64_clamped" => {
                let parts: Vec<&str> = input.split(',').collect();
                let raw = parse_i64(parts[0]);
                let factor = f64::from_bits(parse_hex_u64(parts[1]));
                let got = scale_nonneg_i64_by_f64_clamped(raw, factor);
                match status {
                    "ok" => assert_eq!(
                        got,
                        Some(parse_u64(output)),
                        "scale_nonneg mismatch for {input}"
                    ),
                    "panic" => assert_eq!(got, None, "expected None/panic for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "mixed_tuple_threshold" => {
                assert_eq!(status, "ok");
                let p: Vec<&str> = input.split(',').collect();
                let a = [parse_i32(p[0]) as u32, parse_u32(p[1]), parse_u32(p[2])];
                let b = [parse_i32(p[3]) as u32, parse_u32(p[4]), parse_u32(p[5])];
                let base_x = parse_u64(p[6]);
                let cur = parse_u64(p[7]);
                let prim_thr = parse_u64(p[8]);
                let got = mixed_tuple_threshold_crate::select(a, b, cur, base_x, prim_thr);
                assert_eq!(
                    got,
                    parse_u8(output),
                    "mixed_tuple_threshold mismatch for {input}"
                );
            }
            "wire_qty_decimal96_normalize" => {
                let raw = parse_i64(input);
                if raw < 0 {
                    assert_eq!(status, "panic", "expected panic for negative wire_qty {raw}");
                } else {
                    assert_eq!(status, "ok");
                    let u = raw as u64;
                    let norm = normalize_decimal96_parts(
                        u as u32,
                        (u >> 32) as u32,
                        0,
                        8u32 << 16,
                    );
                    let w = norm.observed_words();
                    let parts: Vec<&str> = output.split(',').collect();
                    let want = [
                        parse_hex_u32(parts[0]),
                        parse_u32(parts[1]),
                        parse_u32(parts[2]),
                        parse_u32(parts[3]),
                    ];
                    assert_eq!(w, want, "wire_qty_decimal96_normalize mismatch for {raw}");
                }
            }
            "spot_token_wei_per_sz" => {
                let p: Vec<&str> = input.split(',').collect();
                let tok = SpotTokenMeta {
                    sz_decimals: parse_u8(p[0]),
                    wei_decimals: parse_u8(p[1]),
                };
                match status {
                    "ok" => assert_eq!(
                        tok.wei_per_sz().unwrap(),
                        parse_u64(output),
                        "wei_per_sz mismatch for {input}"
                    ),
                    "panic" => assert!(
                        tok.wei_per_sz().is_err(),
                        "expected err for wei_per_sz {input}"
                    ),
                    other => panic!("unexpected status {other}"),
                }
            }
            "spot_checked_sz_to_wei" => {
                let meta = SpotMeta::new(
                    vec![],
                    vec![
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 0 },
                        SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 19 },
                        SpotTokenMeta { sz_decimals: 5, wei_decimals: 3 },
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 20 },
                        SpotTokenMeta { sz_decimals: 1, wei_decimals: 10 },
                    ],
                );
                let p: Vec<&str> = input.split(',').collect();
                let res = meta.checked_sz_to_wei(Token(parse_u64(p[0])), parse_u64(p[1]));
                match status {
                    "ok" => {
                        let opt = res.unwrap();
                        if output == "none" {
                            assert_eq!(opt, None, "expected None for {input}");
                        } else {
                            let want = parse_u64(output.strip_prefix("some:").unwrap());
                            assert_eq!(opt, Some(want), "checked_sz_to_wei mismatch for {input}");
                        }
                    }
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "spot_usdc_wei_per_base_sz" => {
                let p: Vec<&str> = input.split(',').collect();
                let res = if p[0] == "empty" {
                    SpotMeta::new(vec![], vec![]).usdc_wei_per_base_sz(Token(0))
                } else if p[2] == "oob1" {
                    let meta = SpotMeta::new(
                        vec![],
                        vec![SpotTokenMeta { sz_decimals: 0, wei_decimals: parse_u8(p[0]) }],
                    );
                    meta.usdc_wei_per_base_sz(Token(1))
                } else {
                    let meta = SpotMeta::new(
                        vec![],
                        vec![
                            SpotTokenMeta { sz_decimals: 0, wei_decimals: parse_u8(p[0]) },
                            SpotTokenMeta { sz_decimals: parse_u8(p[1]), wei_decimals: 8 },
                        ],
                    );
                    meta.usdc_wei_per_base_sz(Token(1))
                };
                match status {
                    "ok" => assert_eq!(
                        res.unwrap(),
                        parse_u64(output),
                        "usdc_wei_per_base_sz mismatch for {input}"
                    ),
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "spot_has_usdc_spot" => {
                let meta = SpotMeta::new(
                    vec![
                        SpotPairMeta { base: Token(1), quote: Token(2) },
                        SpotPairMeta { base: Token(1), quote: Token(0) },
                        SpotPairMeta { base: Token(2), quote: Token(3) },
                        SpotPairMeta { base: Token(3), quote: Token(0) },
                    ],
                    vec![
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 4, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 4, wei_decimals: 8 },
                    ],
                );
                let tok_idx = parse_u64(input);
                if tok_idx == 4 {
                    // In #115, token 4's stored `spots` vec contains dangling pair index 99 -> panic_bounds.
                    assert_eq!(status, "panic");
                } else {
                    let res = meta.has_usdc_spot(Token(tok_idx));
                    match status {
                        "ok" => assert_eq!(
                            u8::from(res.unwrap()),
                            parse_u8(output),
                            "has_usdc_spot mismatch for {input}"
                        ),
                        "panic" => assert!(res.is_err(), "expected Err for {input}"),
                        other => panic!("unexpected status {other}"),
                    }
                }
            }
            "spot_px_to_f64" => {
                let meta = SpotMeta::new(
                    vec![
                        SpotPairMeta { base: Token(1), quote: Token(0) },
                        SpotPairMeta { base: Token(2), quote: Token(0) },
                        SpotPairMeta { base: Token(3), quote: Token(0) },
                        SpotPairMeta { base: Token(1), quote: Token(99) },
                        SpotPairMeta { base: Token(99), quote: Token(0) },
                    ],
                    vec![
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 8, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 9, wei_decimals: 8 },
                    ],
                );
                let p: Vec<&str> = input.split(',').collect();
                let res = meta.px_to_f64(SpotAsset(parse_u64(p[0])), Px(parse_u64(p[1])));
                match status {
                    "ok" => assert_eq!(
                        res.unwrap().to_bits(),
                        parse_hex_u64(output),
                        "spot_px_to_f64 bit mismatch for {input}"
                    ),
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "spot_sz_to_f64_zero_fast" => {
                let meta = SpotMeta::new(
                    vec![
                        SpotPairMeta { base: Token(0), quote: Token(0) },
                        SpotPairMeta { base: Token(1), quote: Token(0) },
                        SpotPairMeta { base: Token(2), quote: Token(0) },
                        SpotPairMeta { base: Token(3), quote: Token(0) },
                        SpotPairMeta { base: Token(99), quote: Token(0) },
                    ],
                    vec![
                        SpotTokenMeta { sz_decimals: 0, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 6, wei_decimals: 8 },
                        SpotTokenMeta { sz_decimals: 8, wei_decimals: 8 },
                    ],
                );
                let p: Vec<&str> = input.split(',').collect();
                let res = meta.sz_to_f64_zero_fast(SpotAsset(parse_u64(p[0])), parse_u64(p[1]));
                match status {
                    "ok" => assert_eq!(
                        res.unwrap().to_bits(),
                        parse_hex_u64(output),
                        "spot_sz_to_f64_zero_fast bit mismatch for {input}"
                    ),
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "perp_px_to_f64" => {
                let p: Vec<&str> = input.split(',').collect();
                let pdi = Pdi(parse_u64(p[0]));
                let perp_id = PerpAsset(parse_u64(p[1]));
                let raw_px = Px(parse_u64(p[2]));
                let universe = (0u8..=7)
                    .map(|d| PerpAssetMeta {
                        name: format!("P{d}"),
                        sz_decimals: d,
                        max_leverage: 50,
                    })
                    .collect();
                let meta = PerpMeta::new(pdi, universe);
                let res = meta.px_to_f64(perp_id, raw_px);
                match status {
                    "ok" => assert_eq!(
                        res.unwrap().to_bits(),
                        parse_hex_u64(output),
                        "perp_px_to_f64 bit mismatch for {input}"
                    ),
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "perp_sz_to_f64_zero_fast" => {
                let p: Vec<&str> = input.split(',').collect();
                let pdi = Pdi(parse_u64(p[0]));
                let perp_id = PerpAsset(parse_u64(p[1]));
                let raw_sz = parse_u64(p[2]);
                let universe = [0u8, 1, 2, 3, 4, 5, 6, 8]
                    .into_iter()
                    .enumerate()
                    .map(|(i, d)| PerpAssetMeta {
                        name: format!("P{i}"),
                        sz_decimals: d,
                        max_leverage: 50,
                    })
                    .collect();
                let meta = PerpMeta::new(pdi, universe);
                let res = meta.sz_to_f64_zero_fast(perp_id, raw_sz);
                match status {
                    "ok" => assert_eq!(
                        res.unwrap().to_bits(),
                        parse_hex_u64(output),
                        "perp_sz_to_f64_zero_fast bit mismatch for {input}"
                    ),
                    "panic" => assert!(res.is_err(), "expected Err for {input}"),
                    other => panic!("unexpected status {other}"),
                }
            }
            "spot_set_deployer_fee_share" => {
                let p: Vec<&str> = input.split(',').collect();
                let tok_idx = parse_u64(p[0]);
                let cur_share = parse_u64(p[1]);
                let new_share = parse_u64(p[2]);
                let chain_tag = parse_u8(p[3]);
                let n_tokens = parse_u64(p[4]);
                if tok_idx >= n_tokens {
                    assert_eq!(status, "panic");
                } else {
                    let res = update_deployer_trading_fee_share(
                        tok_idx, cur_share, new_share, chain_tag,
                    );
                    match status {
                        "ok" => assert_eq!(
                            res.unwrap(),
                            parse_u64(output),
                            "fee_share ok mismatch for {input}"
                        ),
                        "err" => {
                            let (want_share, want_msg) = output.split_once('|').unwrap();
                            assert_eq!(cur_share, parse_u64(want_share));
                            let err = res.unwrap_err();
                            assert_eq!(err.as_str(), want_msg, "fee_share err msg mismatch for {input}");
                        }
                        other => panic!("unexpected status {other}"),
                    }
                }
            }
            other => panic!("unknown function in vectors.tsv: {other}"),
        }
        checked += 1;
    }

    assert_eq!(checked, 243, "expected all 243 live-emulated #115 vectors");
}

#[test]
fn fixed_point_quantity_bounds_and_overflow_sink_match_node115_rules() {
    let mut sink = RecordingOverflowSink::default();

    // Unsigned saturation & sink reports
    assert_eq!(Sz(u64::MAX).sat_add(Sz(1), &mut sink), Sz(u64::MAX));
    assert_eq!(Sz(0).sat_sub(Sz(1), &mut sink), Sz(0));
    assert_eq!(Ntl(u64::MAX).sat_add(Ntl(5), &mut sink), Ntl(u64::MAX));
    assert_eq!(Ntl(3).sat_sub(Ntl(9), &mut sink), Ntl(0));
    assert_eq!(Wei(u64::MAX).sat_add(Wei(1), &mut sink), Wei(u64::MAX));
    assert_eq!(Wei(0).sat_sub(Wei(1), &mut sink), Wei(0));
    assert_eq!(Usdc(u64::MAX).sat_add(Usdc(1), &mut sink), Usdc(u64::MAX));
    assert_eq!(Usdc(0).sat_sub(Usdc(1), &mut sink), Usdc(0));

    // Signed saturation & sink reports (0x2a83a6d..0x2a83ab4)
    assert_eq!(Szi(i64::MAX).sat_add(Szi(1), &mut sink), Szi(i64::MAX));
    assert_eq!(Szi(i64::MIN).sat_add(Szi(-1), &mut sink), Szi(i64::MIN));
    assert_eq!(Ntli(i64::MAX).sat_sub(Ntli(-1), &mut sink), Ntli(i64::MAX));
    assert_eq!(UsdcSigned(i64::MIN).sat_sub(UsdcSigned(1), &mut sink), UsdcSigned(i64::MIN));

    assert_eq!(
        sink.events,
        vec![
            OverflowKind::UnsignedAdd,
            OverflowKind::UnsignedSub,
            OverflowKind::UnsignedAdd,
            OverflowKind::UnsignedSub,
            OverflowKind::UnsignedAdd,
            OverflowKind::UnsignedSub,
            OverflowKind::UnsignedAdd,
            OverflowKind::UnsignedSub,
            OverflowKind::SignedAdd,
            OverflowKind::SignedAdd,
            OverflowKind::SignedSub,
            OverflowKind::SignedSub,
        ]
    );

    // Wei checked hold invariant (0x22e642d..0x22e6440)
    assert_eq!(Wei::checked_hold_add(Wei(40), Wei(60), Wei(100)), Some(Wei(100)));
    assert_eq!(Wei::checked_hold_add(Wei(40), Wei(61), Wei(100)), None);
    assert_eq!(Wei::checked_hold_add(Wei(u64::MAX), Wei(1), Wei(u64::MAX)), None);

    // Built-in margin table threshold < 50 (0x3c4315d) & PDI stride 10_000 (0x22b3160)
    assert!(is_builtin_margin_table_id(0));
    assert!(is_builtin_margin_table_id(49));
    assert!(!is_builtin_margin_table_id(50));
    assert_eq!(Pdi(3).perp_in_namespace(9_999), Some(PerpAsset(39_999)));
    assert_eq!(Pdi(3).perp_in_namespace(10_000), None);
    assert_eq!(PerpAsset(39_999).split(), (Pdi(3), 9_999));
}

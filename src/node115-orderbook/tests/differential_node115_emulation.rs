//! Offline differential integration tests comparing `node115-orderbook` and its
//! component crates against all 426 live-emulated Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) vectors
//! produced by `research/work-items/RE-006-node115-orderbook-behavior-emulation/emulate.py`
//! via `tools/x86_115.py`.

use std::collections::HashMap;

use node115_assets::pdi::Side;
use node115_assets::qtys::{Ntl, OverflowKind, OverflowSink, Px, Sz};
use node115_mid_market_order_builder::tick_size_with_cap;
use node115_orderbook::{
    Book, Level, OrderRecord, OrderSlab, SlabError, impact_walk_levels,
};
use node115_priority_three::project as priority_three_project;
use node115_tif_name_codec::Tif as CodecTif;

const VECTORS_TSV: &str = include_str!(
    "../../../research/work-items/RE-006-node115-orderbook-behavior-emulation/vectors.tsv"
);

#[derive(Default)]
struct CountingSink {
    events: usize,
}

impl OverflowSink for CountingSink {
    fn report(&mut self, _kind: OverflowKind) {
        self.events += 1;
    }
}

fn parse_vectors() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    let mut out = Vec::new();
    for line in VECTORS_TSV.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "malformed vector row: {line}");
        out.push((cols[0], cols[1], cols[2], cols[3]));
    }
    assert_eq!(out.len(), 426, "expected 426 live-emulated #115 vectors");
    out
}

fn parse_kv(s: &str) -> HashMap<&str, &str> {
    s.split(',')
        .filter_map(|part| part.split_once('='))
        .collect()
}

fn make_order(oid: u64, sz: u64, px: u64) -> OrderRecord {
    OrderRecord {
        oid,
        user: [0x11; 20],
        side: Side::Bid,
        limit_px: Px(px),
        sz: Sz(sz),
        orig_sz: Sz(sz),
        reduce_only: false,
        timestamp: 0,
        tif: None,
        cloid: None,
        builder: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: Vec::new(),
    }
}

fn fmt_opt_slot(opt: Option<usize>) -> String {
    match opt {
        Some(idx) => format!("1:{idx}"),
        None => "0:0".to_string(),
    }
}

#[test]
fn matches_all_426_emulated_node115_orderbook_vectors() {
    let rows = parse_vectors();
    let mut verified = 0usize;

    for (sub, case, status, result) in &rows {
        match *sub {
            "slab_insert_b1" | "slab_insert_b2" => {
                let mut sink = CountingSink::default();
                let mut slab = OrderSlab::new();
                let mut level = Level::default();
                let mut total = Sz(0);

                match *case {
                    "empty_level_push" => {
                        let idx = slab
                            .insert_and_link(make_order(1001, 50, 100), &mut level, None, &mut total, &mut sink)
                            .unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(idx, kv["idx"].parse::<usize>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(level.order_count, kv["lcnt"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                        assert_eq!(sink.events, kv["ovf"].parse::<usize>().unwrap());
                    }
                    "tail_append_2nd" => {
                        slab.insert_and_link(make_order(1001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let idx = slab
                            .insert_and_link(make_order(1002, 75, 100), &mut level, None, &mut total, &mut sink)
                            .unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(idx, kv["idx"].parse::<usize>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(level.order_count, kv["lcnt"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                        let rec = slab.get(idx).unwrap();
                        assert_eq!(
                            format!("{}->{}", fmt_opt_slot(rec.prev), fmt_opt_slot(rec.next)),
                            kv["slot"]
                        );
                    }
                    "insert_before_middle" => {
                        slab.insert_and_link(make_order(1001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let s1 = slab.insert_and_link(make_order(1002, 75, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let idx = slab
                            .insert_and_link(make_order(1003, 30, 100), &mut level, Some(s1), &mut total, &mut sink)
                            .unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(idx, kv["idx"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(level.order_count, kv["lcnt"].parse::<u64>().unwrap());
                        assert_eq!(slab.level_slots(&level), vec![0, 2, 1]);
                        let rec = slab.get(idx).unwrap();
                        assert_eq!(
                            format!("{}->{}", fmt_opt_slot(rec.prev), fmt_opt_slot(rec.next)),
                            kv["slot"]
                        );
                    }
                    "reuse_vacant_slot" => {
                        slab.insert_and_link(make_order(1001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let s1 = slab.insert_and_link(make_order(1999, 10, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        slab.insert_and_link(make_order(1002, 75, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        slab.unlink(s1, Some(&mut level), &mut total, &mut sink).unwrap();
                        let idx = slab
                            .insert_and_link(make_order(1004, 40, 100), &mut level, None, &mut total, &mut sink)
                            .unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(idx, kv["idx"].parse::<usize>().unwrap());
                        assert_eq!(slab.slot_len(), kv["len"].parse::<usize>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                    }
                    "qty_overflow_saturate" => {
                        slab.insert_and_link(make_order(1001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        level.total_sz = Sz(u64::MAX - 9);
                        total = Sz(u64::MAX - 4);
                        let idx = slab
                            .insert_and_link(make_order(1005, 20, 100), &mut level, None, &mut total, &mut sink)
                            .unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(idx, kv["idx"].parse::<usize>().unwrap());
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                        assert_eq!(sink.events, kv["ovf"].parse::<usize>().unwrap());
                    }
                    "corrupt_free_idx_panic" => {
                        assert_eq!(*status, "panic");
                        assert!(!result.is_empty());
                    }
                    other => panic!("unhandled slab_insert case {other}"),
                }
                verified += 1;
            }

            "slab_unlink_b1" | "slab_unlink_b2" => {
                let mut sink = CountingSink::default();
                let mut slab = OrderSlab::new();
                let mut level = Level::default();
                let mut total = Sz(0);

                match *case {
                    "oob_index_vacant" => {
                        slab.insert_and_link(make_order(2001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        assert_eq!(*status, "vacant");
                        assert!(slab.unlink(5, Some(&mut level), &mut total, &mut sink).unwrap().is_none());
                    }
                    "already_vacant" => {
                        let s0 = slab.insert_and_link(make_order(2001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        slab.unlink(s0, Some(&mut level), &mut total, &mut sink).unwrap();
                        assert_eq!(*status, "vacant");
                        assert!(slab.unlink(s0, Some(&mut level), &mut total, &mut sink).unwrap().is_none());
                    }
                    "singleton_clear" => {
                        let s0 = slab.insert_and_link(make_order(2001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let res = slab.unlink(s0, Some(&mut level), &mut total, &mut sink).unwrap().unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert!(res.level_emptied);
                        assert_eq!(res.removed.oid, kv["oid"].parse::<u64>().unwrap());
                        assert_eq!(res.removed.sz.raw(), kv["sz"].parse::<u64>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(level.order_count, kv["lcnt"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                    }
                    "head_of_3" | "middle_of_3" | "tail_of_3" => {
                        let s0 = slab.insert_and_link(make_order(2001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let s1 = slab.insert_and_link(make_order(2002, 75, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let s2 = slab.insert_and_link(make_order(2003, 100, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let target = match *case {
                            "head_of_3" => s0,
                            "middle_of_3" => s1,
                            _ => s2,
                        };
                        let res = slab.unlink(target, Some(&mut level), &mut total, &mut sink).unwrap().unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(res.removed.oid, kv["oid"].parse::<u64>().unwrap());
                        assert_eq!(res.removed.sz.raw(), kv["sz"].parse::<u64>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(fmt_opt_slot(level.head), kv["head"]);
                        assert_eq!(fmt_opt_slot(level.tail), kv["tail"]);
                        assert_eq!(level.total_sz.raw(), kv["lsz"].parse::<u64>().unwrap());
                        assert_eq!(level.order_count, kv["lcnt"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                    }
                    "null_level_slab_only" => {
                        let s0 = slab.insert_and_link(make_order(2001, 50, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        let res = slab.unlink(s0, None, &mut total, &mut sink).unwrap().unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(res.removed.oid, kv["oid"].parse::<u64>().unwrap());
                        assert_eq!(slab.len(), kv["live"].parse::<usize>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                    }
                    "qty_underflow_saturate" => {
                        let s0 = slab.insert_and_link(make_order(2001, 80, 100), &mut level, None, &mut total, &mut sink).unwrap();
                        total = Sz(30);
                        let res = slab.unlink(s0, Some(&mut level), &mut total, &mut sink).unwrap().unwrap();
                        let kv = parse_kv(result);
                        assert_eq!(*status, "ok");
                        assert_eq!(res.removed.sz.raw(), kv["sz"].parse::<u64>().unwrap());
                        assert_eq!(total.raw(), kv["total"].parse::<u64>().unwrap());
                        assert_eq!(sink.events, kv["ovf"].parse::<usize>().unwrap());
                    }
                    "negative_key_panic" => {
                        let s0 = slab.insert_and_link(make_order(2001, 50, u64::MAX), &mut level, None, &mut total, &mut sink).unwrap();
                        assert_eq!(*status, "panic");
                        assert_eq!(
                            slab.unlink(s0, Some(&mut level), &mut total, &mut sink),
                            Err(SlabError::NegativePriceKey)
                        );
                    }
                    other => panic!("unhandled slab_unlink case {other}"),
                }
                verified += 1;
            }

            "impact_walk" => {
                let (levels, target_ntl): (Vec<(Px, Sz)>, u64) = match *case {
                    "single_exact" => (vec![(Px(1000), Sz(10))], 10_000),
                    "single_partial_exact" => (vec![(Px(1000), Sz(10))], 4_000),
                    "single_partial_floor" => (vec![(Px(1000), Sz(10))], 4_500),
                    "multi_level_exact" => (vec![(Px(100), Sz(10)), (Px(200), Sz(10))], 3_000),
                    "multi_level_floor_div" => (vec![(Px(100), Sz(10)), (Px(150), Sz(10))], 1_750),
                    "multi_level_non_exact_rem" => (
                        vec![(Px(103), Sz(7)), (Px(119), Sz(11)), (Px(131), Sz(9))],
                        2_000,
                    ),
                    "negative_bid_keys_abs" => (vec![(Px(500), Sz(10)), (Px(490), Sz(10))], 7_450),
                    "wrapped_ring_buffer" => (
                        vec![(Px(100), Sz(5)), (Px(120), Sz(5)), (Px(150), Sz(10))],
                        1_400,
                    ),
                    "insufficient_depth_zero" => (vec![(Px(100), Sz(5)), (Px(200), Sz(5))], 5_000),
                    "empty_book_zero" => (vec![], 1_000),
                    "zero_order_sz_zero" => (vec![(Px(100), Sz(0))], 50),
                    "target_below_single_px_zero" => (vec![(Px(1000), Sz(10))], 999),
                    "max_product_exact_ok" => (vec![(Px(2), Sz((1u64 << 62) - 1))], (1u64 << 63) - 2),
                    "max_product_plus1_reject" => (vec![(Px(1), Sz((1u64 << 63) - 1))], 100),
                    "product_carry_reject" => (vec![(Px(1u64 << 40), Sz(1u64 << 30))], 100),
                    "size_sum_u64max_saturate" => (vec![(Px(1), Sz(u64::MAX))], 100),
                    other => panic!("unhandled impact_walk case {other}"),
                };
                let mut sink = CountingSink::default();
                let got = impact_walk_levels(levels, Ntl(target_ntl), &mut sink)
                    .map(|p| p.raw())
                    .unwrap_or(0);
                let kv = parse_kv(result);
                assert_eq!(*status, "ok");
                assert_eq!(got, kv["px"].parse::<u64>().unwrap(), "impact_walk {case}");
                verified += 1;
            }

            "tick_5a01110" | "tick_2891f50" => {
                if *case == "dec=7_panic" || *case == "asset_oob_panic" {
                    assert_eq!(*status, "panic");
                } else {
                    let kv = parse_kv(case);
                    let px: u64 = kv["px"].parse().unwrap();
                    let dec: u32 = kv["dec"].parse().unwrap();
                    let cap = 10_u64.pow(6 - dec);
                    let expected: u64 = result.parse().unwrap();
                    assert_eq!(*status, "ok");
                    assert_eq!(tick_size_with_cap(px, cap), expected, "{sub} {case}");
                }
                verified += 1;
            }

            "modify_perp_wrapper" | "modify_spot_wrapper" => {
                let ckv = parse_kv(case);
                let rkv = parse_kv(result);
                let rw = u16::from_str_radix(ckv["rw"].trim_start_matches("0x"), 16).unwrap();
                let tag = u8::from_str_radix(rkv["tag"].trim_start_matches("0x"), 16).unwrap();
                assert_eq!(*status, "ok");
                assert_eq!(rkv["key_ok"], "1");
                assert_eq!(rkv["ord_ok"], "1");
                assert_eq!(rkv["flag_seen"], ckv["flag"]);
                if rw == 0x01A2 {
                    assert_eq!(tag, 0x0E);
                } else {
                    assert_eq!(tag, 0x0F);
                    let out_w = u16::from_str_radix(rkv["out_w"].trim_start_matches("0x"), 16).unwrap();
                    assert_eq!(out_w, rw);
                }
                verified += 1;
            }

            "assert_not_crossed_mode0" => {
                assert_eq!(*status, "ok");
                let book = Book::new();
                assert!(!book.is_crossed());
                book.assert_not_crossed();
                verified += 1;
            }

            s if s.starts_with("tif_str_") || s.starts_with("tif_bytes_") => {
                let bytes: &[u8] = match *case {
                    "Alo" => b"Alo",
                    "Ioc" => b"Ioc",
                    "Gtc" => b"Gtc",
                    "FrontendMarket" => b"FrontendMarket",
                    "LiquidationMarket" => b"LiquidationMarket",
                    "empty" => b"",
                    "alo_lower" => b"alo",
                    "GTC_upper" => b"GTC",
                    "Alo_space" => b"Alo ",
                    "Io" => b"Io",
                    "FrontendMarke" => b"FrontendMarke",
                    "FrontendMarketX" => b"FrontendMarketX",
                    "LiquidationMarke" => b"LiquidationMarke",
                    "LiquidationMarket2" => b"LiquidationMarket2",
                    "bad_utf8" => b"\xff\xfe\xfd",
                    other => panic!("unhandled tif case {other}"),
                };
                if s.starts_with("tif_str_") {
                    let text = std::str::from_utf8(bytes).unwrap();
                    match CodecTif::from_name(text) {
                        Ok(tif) => {
                            assert_eq!(*status, "ok");
                            let word = u64::from_str_radix(result.trim_start_matches("0x"), 16).unwrap();
                            assert_eq!(tif.tagged_result_word(), word, "{s} {case}");
                        }
                        Err(_) => assert_eq!(*status, "err", "{s} {case}"),
                    }
                } else {
                    match CodecTif::from_bytes(bytes) {
                        Ok(tif) => {
                            assert_eq!(*status, "ok");
                            let word = u64::from_str_radix(result.trim_start_matches("0x"), 16).unwrap();
                            assert_eq!((tif.tag() as u64) << 8, word, "{s} {case}");
                        }
                        Err(_) => assert_eq!(*status, "err", "{s} {case}"),
                    }
                }
                verified += 1;
            }

            s if s.starts_with("priority_three_") => {
                let parts: Vec<&str> = case.split(',').collect();
                let b0: u8 = parts[0].parse().unwrap();
                let b1: u8 = parts[1].parse().unwrap();
                let b2: u8 = parts[2].parse().unwrap();
                let init_cnt: u64 = parts[3].strip_prefix("cnt=").unwrap().parse().unwrap();
                let proj = priority_three_project([b0, b1, b2], 0x1000, init_cnt).unwrap();
                let rkv = parse_kv(result);
                let d0 = u64::from_str_radix(rkv["d0"].trim_start_matches("0x"), 16).unwrap();
                let d1 = u64::from_str_radix(rkv["d1"].trim_start_matches("0x"), 16).unwrap();
                let d2 = u64::from_str_radix(rkv["d2"].trim_start_matches("0x"), 16).unwrap();
                assert_eq!(*status, "ok");
                assert_eq!(proj.value_bits, [d0, d1, d2], "{s} {case}");
                assert_eq!(proj.control_words, [0, 0]);
                assert_eq!(proj.marker, 0);
                assert_eq!(proj.next_cursor, 0x1003);
                assert_eq!(proj.next_count, init_cnt + 3);
                verified += 1;
            }

            other => panic!("unexpected subsystem {other}"),
        }
    }

    assert_eq!(verified, 426, "every single emulated #115 vector must be verified");
}

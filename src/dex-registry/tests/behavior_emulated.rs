//! Replays all 672 live-emulated Linux x86-64 node #115 differential vectors from
//! `research/work-items/RE-007-node115-dex-registry-behavior-emulation/vectors.tsv`
//! against `src/dex-registry`, `src/node115-hip3-disabled-state-codec`, and
//! `src/node115-hip3-disabled-record`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    rc::Rc,
};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::{self, Mode as RecordMode, Record, Timestamp},
    disabled_state_codec::DisabledState,
    registry::{
        apply_clearinghouse_slot, dex_name_from_symbol, ClearinghouseSlot, DexRegistry, Pdi,
        RegistryError, SlotApplyError, OBSERVED_CLEARINGHOUSE_STRIDE, OBSERVED_PERP_DEX_STRIDE,
    },
    scan::any_account_entry,
    schema::{
        to_record_disabled_state, DexKind, DexMetadata, Hip3Limits, Hip3Schema, Hip3State,
        RecentOiBucketGuard, WireMode,
    },
    sub_deployers::{Hip3DeployAction, SubDeployers},
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-dex-registry-behavior-emulation/vectors.tsv"
);

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_kv(s: &str) -> BTreeMap<&str, &str> {
    let mut map = BTreeMap::new();
    for part in s.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k, v);
        }
    }
    map
}

fn parse_u64_auto(s: &str) -> u64 {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).expect("hex u64")
    } else {
        s.parse::<u64>().expect("dec u64")
    }
}

fn dummy_main() -> DexMetadata {
    DexMetadata::Main {
        asset_to_recent_oi: Vec::new(),
        override_max_oi_per_second: Vec::new(),
        reset_recent_oi_bucket_guard: RecentOiBucketGuard::default(),
        assets_at_open_interest_cap: BTreeSet::new(),
    }
}

fn dummy_hip3(name: &str) -> DexMetadata {
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 1,
            max_transfer_ntl2: 1,
            max_under_initial_margin_transfer_ntl2: 1,
            daily_px_range: NonZeroU64::new(1).unwrap(),
            max_n_users_with_positions: 1,
        },
        schema: Box::new(Hip3Schema {
            name: name.to_string(),
            full_name: format!("{name}-full"),
            deployer: [0u8; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers: SubDeployers::default(),
        }),
        state: Hip3State {
            last_settlement_time: Timestamp {
                date: Date::new(2026, 2).unwrap(),
                time: Time::new(3 * 3600 + 4 * 60 + 5, 0).unwrap(),
            },
            deploy_time: Timestamp {
                date: Date::new(2025, 365).unwrap(),
                time: Time::new(23 * 3600 + 59 * 60 + 59, 500_000_000).unwrap(),
            },
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

#[test]
fn replay_all_672_node115_behavior_vectors() {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total = 0usize;

    for line in VECTORS.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "bad row: {line}");
        let (kind, input, status, output, _note) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        *counts.entry(kind).or_default() += 1;
        total += 1;

        match kind {
            "dex_kind_rmp" | "dex_kind_bytes" => {
                let raw = decode_hex(input);
                let parsed = std::str::from_utf8(&raw).ok().and_then(DexKind::from_name);
                if status == "ok" {
                    let dk = parsed.expect("must decode DexKind");
                    let expected = format!("word=0x{:04x}|tag={}", dk.visitor_result_word(), dk as u8);
                    assert_eq!(output, expected, "{line}");
                } else {
                    assert!(parsed.is_none(), "unexpected DexKind match: {line}");
                    assert!(output.starts_with("unk|table=0x644cbb0|n=2|"), "{line}");
                }
            }
            "disabled_rmp" | "disabled_json" => {
                let raw = decode_hex(input);
                let s = std::str::from_utf8(&raw).expect("utf-8");
                let parsed = DisabledState::from_name(s);
                if status == "ok" {
                    let ds = parsed.expect("must decode DisabledState");
                    if kind == "disabled_rmp" {
                        let expected = format!(
                            "word=0x{:04x}|tag={}",
                            ds.tagged_result_word(),
                            ds as u8
                        );
                        assert_eq!(output, expected, "{line}");
                    } else {
                        assert_eq!(output, format!("tag={}", ds as u8), "{line}");
                    }
                } else {
                    assert!(parsed.is_none(), "unexpected DisabledState match: {line}");
                    assert_eq!(
                        output,
                        "unk|table=0x644cbe8|n=4|exp=Na,UserDisabled,ValidatorDisabled,m",
                        "{line}"
                    );
                }
            }
            "hip3_star_rmp" | "hip3_star_json" => {
                let raw = decode_hex(input);
                let s = std::str::from_utf8(&raw).expect("utf-8");
                let parsed = Hip3DeployAction::from_hip3_star_name(s);
                if status == "ok" {
                    let act = parsed.expect("must decode Hip3Star");
                    assert!(act.is_hip3_star());
                    let tag = act as u8;
                    if kind == "hip3_star_rmp" {
                        let word = 0x09u16 | ((tag as u16) << 8);
                        assert_eq!(output, format!("word=0x{word:04x}|tag={tag}"), "{line}");
                    } else {
                        assert_eq!(output, format!("tag={tag}"), "{line}");
                    }
                } else {
                    assert!(parsed.is_none(), "unexpected Hip3Star match: {line}");
                    assert!(output.starts_with("unk|table=0x644d2a0|n=8|"), "{line}");
                }
            }
            "hip3_record_encode" => {
                assert_eq!(status, "ok");
                let kv = parse_kv(input);
                let mode = parse_u64_auto(kv["mode"]);
                let dtag = parse_u64_auto(kv["dtag"]) as u8;
                let mflag = parse_u64_auto(kv["m"]) != 0;
                let nres = parse_u64_auto(kv["nres"]);
                let ds = DisabledState::from_tag(dtag).expect("valid tag");
                let last_ts = Timestamp {
                    date: Date::new(2026, 2).unwrap(),
                    time: Time::new(3 * 3600 + 4 * 60 + 5, 0).unwrap(),
                };
                let deploy_ts = Timestamp {
                    date: Date::new(2025, 365).unwrap(),
                    time: Time::new(23 * 3600 + 59 * 60 + 59, 500_000_000).unwrap(),
                };
                // 1. Compare against node115-hip3-disabled-record::encode
                let rec = Record {
                    last_settlement_time: last_ts,
                    deploy_time: deploy_ts,
                    n_reserve_deployments_used: nres,
                    disabled_state: to_record_disabled_state(ds),
                    m: mflag,
                };
                let enc_rec = disabled_record::encode(
                    rec,
                    if mode == 1 {
                        RecordMode::Map
                    } else {
                        RecordMode::Array
                    },
                );
                assert_eq!(encode_hex(enc_rec.as_bytes()), output, "record crate: {line}");

                // 2. Compare against dex-registry::schema::Hip3State::encode_msgpack
                let state = Hip3State {
                    last_settlement_time: last_ts,
                    deploy_time: deploy_ts,
                    n_reserve_deployments_used: nres,
                    disabled_state: ds,
                    m: mflag,
                };
                let mut buf = Vec::new();
                state.encode_msgpack(
                    if mode == 1 {
                        WireMode::Map
                    } else {
                        WireMode::Array
                    },
                    &mut buf,
                );
                assert_eq!(encode_hex(&buf), output, "schema crate: {line}");
            }
            "index" => {
                let kv = parse_kv(input);
                let fn_va = parse_u64_auto(kv["fn"]);
                let len = parse_u64_auto(kv["len"]) as usize;
                let idx = parse_u64_auto(kv["idx"]) as usize;
                let stride = match fn_va {
                    0x4201750 | 0x42017d0 => OBSERVED_PERP_DEX_STRIDE,
                    0x446b2f0 | 0x446b370 | 0x446b3f0 => OBSERVED_CLEARINGHOUSE_STRIDE,
                    other => panic!("unexpected accessor 0x{other:x}"),
                };
                let mut reg: DexRegistry<usize> = DexRegistry::new();
                if len > 0 {
                    reg.register_main(dummy_main(), 0).unwrap();
                    for i in 1..len {
                        reg.register_hip3(dummy_hip3(&format!("d{i}")), i).unwrap();
                    }
                }
                let is_mut = matches!(fn_va, 0x42017d0 | 0x446b3f0);
                let res = if is_mut {
                    reg.get_mut(Pdi(idx)).map(|s| s.clearinghouse)
                } else {
                    reg.get(Pdi(idx)).map(|s| s.clearinghouse)
                };
                if status == "ok" {
                    assert_eq!(res, Ok(idx), "{line}");
                    let expected_off = idx * stride;
                    assert_eq!(output, format!("offset=0x{expected_off:x}|drop_tag=0x156"), "{line}");
                } else {
                    assert_eq!(
                        res,
                        Err(RegistryError::UnknownPdi { pdi: Pdi(idx), len }),
                        "{line}"
                    );
                    assert!(output.contains("|tag=0x156|"), "{line}");
                }
            }
            "by_name" => {
                let kv = parse_kv(input);
                let rows_n = parse_u64_auto(kv["rows"]) as usize;
                let q = kv["q"];
                let mut reg: DexRegistry<usize> = DexRegistry::new();
                if rows_n == 5 {
                    reg.register_main(dummy_main(), 0).unwrap();
                    reg.register_hip3(dummy_hip3("xyz"), 1).unwrap();
                    reg.register_hip3(dummy_hip3("abc"), 2).unwrap();
                    // Row 3 in the emulation is a Main-like sentinel skipped by non-empty lookup;
                    // we verify exact name matching on rows 0, 1, 2 and row 4 ("vntl").
                    reg.register_hip3(dummy_hip3("__placeholder__"), 3).unwrap();
                    reg.register_hip3(dummy_hip3("vntl"), 4).unwrap();
                }
                let got = reg.pdi_by_name(q);
                match status {
                    "ok" => {
                        let pdi = output
                            .strip_prefix("tag=0x1a2|pdi=")
                            .expect("pdi suffix")
                            .parse::<usize>()
                            .unwrap();
                        assert_eq!(got, Some(Pdi(pdi)), "{line}");
                    }
                    "err" | "panic" => {
                        assert_eq!(got, None, "{line}");
                    }
                    _ => panic!("unexpected status: {line}"),
                }
            }
            "by_symbol" => {
                let raw = decode_hex(input);
                let sym = std::str::from_utf8(&raw).expect("utf-8");
                let prefix = output
                    .split('|')
                    .next()
                    .unwrap()
                    .strip_prefix("prefix=")
                    .unwrap();
                assert_eq!(dex_name_from_symbol(sym), prefix, "{line}");
            }
            "scan" => {
                let kv = parse_kv(input);
                let nperp = parse_u64_auto(kv["perp"]) as usize;
                let nhouse = parse_u64_auto(kv["house"]) as usize;
                let hit = kv["hit"];
                let once = parse_u64_auto(kv["once"]);
                let perps: Vec<usize> = (0..nperp).collect();
                let houses: Vec<usize> = (0..nhouse).collect();
                let events = RefCell::new(String::new());
                let found = any_account_entry(
                    perps.iter().zip(houses.iter()),
                    |&i| {
                        events.borrow_mut().push_str(&format!("H{i}"));
                        hit == format!("house{i}")
                    },
                    |&i| {
                        events.borrow_mut().push_str(&format!("P{i}"));
                        hit == format!("perp{i}")
                    },
                    || {
                        events.borrow_mut().push('G');
                        hit == "global"
                    },
                    || hit == "final",
                );
                let mut parts = output.split('|');
                let want_res = parts
                    .next()
                    .unwrap()
                    .strip_prefix("result=")
                    .unwrap()
                    .parse::<u8>()
                    .unwrap();
                let want_ev = parts.next().unwrap().strip_prefix("events=").unwrap();
                assert_eq!(u8::from(found), want_res, "{line}");
                // Strip the length-mismatch diagnostic 'D' and Once initializer 'I' markers
                // (both of which are outside any_account_entry's pure iterator loop).
                let stripped: String = want_ev
                    .chars()
                    .filter(|&c| c != 'D' && (once == 0 || c != 'I'))
                    .collect();
                assert_eq!(events.into_inner(), stripped, "{line}");
            }
            "slot_apply" => {
                let kv = parse_kv(input);
                let tag = parse_u64_auto(kv["tag"]);
                let ch_len = parse_u64_auto(kv["ch"]) as usize;
                let perp_len = parse_u64_auto(kv["perp"]) as usize;
                let idx = parse_u64_auto(kv["idx"]) as usize;
                let prep_st = parse_u64_auto(kv["prep"]) as u16;
                let app_st = parse_u64_auto(kv["app"]) as u16;

                let drops: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
                struct TrackedPerp(Rc<RefCell<Vec<&'static str>>>);
                impl Drop for TrackedPerp {
                    fn drop(&mut self) {
                        self.0.borrow_mut().push("drop_perp");
                    }
                }
                struct TrackedHouse {
                    w58: u64,
                    drops: Rc<RefCell<Vec<&'static str>>>,
                }
                impl Drop for TrackedHouse {
                    fn drop(&mut self) {
                        self.drops.borrow_mut().push("drop_ch");
                    }
                }

                let mut perps: Vec<TrackedPerp> =
                    (0..perp_len).map(|_| TrackedPerp(Rc::clone(&drops))).collect();
                let mut houses: Vec<TrackedHouse> = (0..ch_len)
                    .map(|i| TrackedHouse {
                        w58: 0x1000 + i as u64,
                        drops: Rc::clone(&drops),
                    })
                    .collect();

                let slot = if tag == 1 {
                    ClearinghouseSlot::Existing {
                        pdi: Pdi(idx),
                        perps: &mut perps,
                        houses: &mut houses,
                    }
                } else {
                    ClearinghouseSlot::New {
                        boxed: Box::new((
                            TrackedPerp(Rc::clone(&drops)),
                            TrackedHouse {
                                w58: 0x9999,
                                drops: Rc::clone(&drops),
                            },
                        )),
                    }
                };

                let mut seen_w58 = None;
                let mut apply_called = false;
                let res = apply_clearinghouse_slot(
                    slot,
                    &42u64,
                    |h| h.w58,
                    |&_arg, w58| {
                        seen_w58 = Some(w58);
                        if prep_st == 0x1a2 {
                            Ok([0x30u8; 0x40])
                        } else {
                            Err(prep_st)
                        }
                    },
                    |_h, payload| {
                        apply_called = true;
                        assert_eq!(payload, [0x30u8; 0x40]);
                        if app_st == 0x1a2 {
                            Ok(())
                        } else {
                            Err(app_st)
                        }
                    },
                );

                match status {
                    "panic" => {
                        if output.contains("clearinghouses.rs:17:33") {
                            assert!(matches!(
                                res,
                                Err(SlotApplyError::ClearinghouseOutOfBounds {
                                    pdi,
                                    len
                                }) if pdi == Pdi(idx) && len == ch_len
                            ));
                        } else {
                            assert!(output.contains("perp_dex.rs:34:33"), "{line}");
                            assert!(matches!(
                                res,
                                Err(SlotApplyError::PerpDexOutOfBounds {
                                    pdi,
                                    len
                                }) if pdi == Pdi(idx) && len == perp_len
                            ));
                        }
                        assert!(seen_w58.is_none());
                        assert!(!apply_called);
                    }
                    "err" => {
                        let want_err = if prep_st != 0x1a2 { prep_st } else { app_st };
                        assert!(
                            matches!(res, Err(SlotApplyError::Step(e)) if e == want_err),
                            "{line}"
                        );
                        assert_eq!(
                            seen_w58,
                            Some(if tag == 1 { 0x1000 + idx as u64 } else { 0x9999 })
                        );
                        assert_eq!(apply_called, prep_st == 0x1a2);
                        // For New (tag 0), both PerpDex and Clearinghouse were dropped in order;
                        // for Existing (tag 1), neither slice element was dropped yet.
                        if tag == 0 {
                            assert_eq!(*drops.borrow(), vec!["drop_perp", "drop_ch"], "{line}");
                        } else {
                            assert!(drops.borrow().is_empty(), "{line}");
                        }
                    }
                    "ok" => {
                        let kept = res.expect("must succeed");
                        assert_eq!(
                            seen_w58,
                            Some(if tag == 1 { 0x1000 + idx as u64 } else { 0x9999 })
                        );
                        assert!(apply_called);
                        assert!(drops.borrow().is_empty(), "must not drop on Ok: {line}");
                        drop(kept);
                    }
                    _ => panic!("unexpected status: {line}"),
                }
            }
            other => panic!("unexpected vector kind: {other}"),
        }
    }

    assert_eq!(total, 672);
    assert_eq!(counts["dex_kind_rmp"], 13);
    assert_eq!(counts["dex_kind_bytes"], 8);
    assert_eq!(counts["disabled_rmp"], 22);
    assert_eq!(counts["disabled_json"], 22);
    assert_eq!(counts["hip3_star_rmp"], 28);
    assert_eq!(counts["hip3_star_json"], 28);
    assert_eq!(counts["hip3_record_encode"], 9);
    assert_eq!(counts["index"], 375);
    assert_eq!(counts["by_name"], 20);
    assert_eq!(counts["by_symbol"], 9);
    assert_eq!(counts["scan"], 124);
    assert_eq!(counts["slot_apply"], 14);
}

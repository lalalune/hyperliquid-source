//! Differential test comparing `action-dispatch` against live emulated node #115 machine code.
//!
//! Reads `research/work-items/RE-010-node115-dispatch-arm-emulation/vectors.tsv`, produced by
//! executing pinned node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! x86-64 machine code in the offline interpreter `tools/x86_115.py`, and verifies:
//! - Section A (1,520 rows): all 6 compiled routers (`central/timed/recording` outer + inner)
//!   across all 92 action arms + niche tags `< 0x86`, `flag_50` gating (`0x501d`), clock/record
//!   invocation, central-outer handler VAs, and argument-passing shapes (`ArgShape`).
//! - Section G (66 rows): all 3 inner routers' inline special-arm guards (arms 0, 61, 63, 64, 75)
//!   against `check_timed_router_arm_guard`.
//! - Section B (276 rows): all 3 copies x 92 outer-router entry wrappers (260 complete + 16
//!   explicitly documented residuals), verifying freeze-before-admission error rejection,
//!   prior-key clone gating (`run_prior_key_wrapper`), and dynamic vs static Ok-compared gates.
//! - Section C (10 rows): all 10 binary-mutation negative controls passed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use action_dispatch::{
    admission::{
        check_timed_router_arm_guard, run_prior_key_wrapper, PriorKeyWrapperOutcome,
        TimedRouterGuardOutcome, PRIOR_KEY_CLONE_INDICES, PRIOR_KEY_REJECT_CODE,
    },
    router::{
        arm_for_tag, is_gated_by_flag_50, route_action, ArgShape, FLAG_50_GATE_MASK, ROUTER_ARMS,
        ROUTER_FEATURE_FLAG_ID,
    },
};
use action_wire::{
    error_display::ACTION_SUCCESS_TAG,
    rmp_signable::{ENVELOPE_ERR_BYTE, ENVELOPE_OK_BYTE},
    Address,
};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-010-node115-dispatch-arm-emulation/vectors.tsv")
}

fn parse_hex_u64(s: &str) -> u64 {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16).unwrap_or_else(|e| panic!("bad hex {s:?}: {e}"))
}

fn load_rows() -> (Vec<Vec<String>>, Vec<Vec<String>>, Vec<Vec<String>>, Vec<Vec<String>>) {
    let text = fs::read_to_string(vectors_path()).expect("read vectors.tsv");
    let (mut a, mut g, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        if line.is_empty() || line.starts_with("section\t") {
            continue;
        }
        let cols: Vec<String> = line.split('\t').map(str::to_owned).collect();
        match cols[0].as_str() {
            "A" => a.push(cols),
            "G" => g.push(cols),
            "B" => b.push(cols),
            "C" => c.push(cols),
            other => panic!("unexpected section {other:?}"),
        }
    }
    (a, g, b, c)
}

#[test]
fn section_a_all_six_routers_92_arms_match_emulated_node115() {
    let (a, _, _, _) = load_rows();
    assert_eq!(a.len(), 1520, "expected 1,520 Section A emulated router vectors");

    let mut seen_routers: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for row in &a {
        assert_eq!(row.len(), 14, "Section A row column count");
        let router = &row[1];
        let index: usize = row[2].parse().unwrap();
        let tag = parse_hex_u64(&row[4]);
        let scenario = &row[5];
        let status = &row[6];
        let callee = &row[7];
        let args = &row[8];
        let flag_calls: usize = row[9].parse().unwrap();
        let clock_calls: usize = row[10].parse().unwrap();
        let record_calls: usize = row[11].parse().unwrap();

        assert_eq!(status, "ok", "{router} idx {index} {scenario}");
        seen_routers.entry(router.clone()).or_default().insert(index);

        // Parse dl/cl/flag/evm from scenario string `dlX.clY.flagZ.evmW`.
        let mut parts = scenario.split('.');
        let dl: u8 = parts.next().unwrap().strip_prefix("dl").unwrap().parse().unwrap();
        let cl: usize = parts.next().unwrap().strip_prefix("cl").unwrap().parse().unwrap();
        let flag: u8 = parts.next().unwrap().strip_prefix("flag").unwrap().parse().unwrap();
        let _evm: u8 = parts.next().unwrap().strip_prefix("evm").unwrap().parse().unwrap();

        // Tag-to-arm mapping matches Rust `arm_for_tag` (including niche tags < 0x86 -> arm 20).
        let arm = arm_for_tag(tag).expect("arm_for_tag");
        assert_eq!(arm.index, index, "{router} tag {tag:#x}");

        let is_inner_t = router == "timed-inner" || router == "recording-inner";
        let expected_gate = if is_inner_t {
            dl != 0 || is_gated_by_flag_50(cl)
        } else {
            is_gated_by_flag_50(index)
        };
        assert_eq!(
            flag_calls == 1,
            expected_gate,
            "{router} idx {index} {scenario}: flag_50 gate mismatch"
        );

        let expected_timed = !expected_gate || flag != 0;
        assert_eq!(
            clock_calls == 2 && record_calls == 1,
            expected_timed,
            "{router} idx {index} {scenario}: clock/record mismatch"
        );

        if router == "central-outer" {
            let emu_va = parse_hex_u64(callee);
            assert_eq!(
                arm.handler_va, emu_va,
                "central-outer idx {index}: Rust ROUTER_ARMS va {:#x} != emulated {emu_va:#x}",
                arm.handler_va
            );

            // Execute `route_action` end-to-end and verify flag query, timer, and handler dispatch.
            let mut queried_id = None;
            let mut ticks = 0u64;
            let outcome = route_action(
                tag,
                |fid| {
                    queried_id = Some(fid);
                    flag != 0
                },
                || {
                    ticks += 1;
                    (ticks * 10, 100)
                },
                |routed| routed.handler_va,
            )
            .expect("route_action");

            assert_eq!(outcome.arm.index, index);
            assert_eq!(outcome.output, emu_va);
            if expected_gate {
                assert_eq!(queried_id, Some(ROUTER_FEATURE_FLAG_ID));
            } else {
                assert_eq!(queried_id, None);
            }
            assert_eq!(outcome.latency.is_some(), expected_timed);
            assert_eq!(ticks, clock_calls as u64);

            // Cross-check ArgShape against the 4th argument register observed in emulation.
            let arg_rcx = args.split(',').nth(3).unwrap();
            match arm.arg_shape {
                ArgShape::TagPointer => assert_eq!(arg_rcx, "act", "idx {index}"),
                ArgShape::TagPointerPlus8 => assert_eq!(arg_rcx, "act+0x8", "idx {index}"),
                ArgShape::None | ArgShape::PayloadLoads { .. } => {
                    assert_ne!(arg_rcx, "act", "idx {index}");
                    assert_ne!(arg_rcx, "act+0x8", "idx {index}");
                }
            }
        }
    }

    assert_eq!(seen_routers.len(), 6, "all 6 compiled routers must be covered");
    for (router, indices) in &seen_routers {
        assert_eq!(indices.len(), 92, "{router} must cover all 92 action arms");
    }
    assert_eq!(FLAG_50_GATE_MASK, 0x501d);
    assert_eq!(ROUTER_ARMS.len(), 92);
}

#[test]
fn section_g_inner_router_guards_match_emulated_node115() {
    let (_, g, _, _) = load_rows();
    assert_eq!(g.len(), 66, "expected 66 Section G inner-router guard vectors");

    let mut seen_routers = BTreeSet::new();
    for row in &g {
        assert_eq!(row.len(), 10, "Section G row column count");
        let router = &row[1];
        let index: usize = row[2].parse().unwrap();
        let input = &row[4];
        let status = &row[6];
        let callee = &row[7];
        let out_byte0 = parse_hex_u64(&row[8]) as u8;
        let out_code = parse_hex_u64(&row[9]) as u16;

        assert_eq!(status, "ok");
        seen_routers.insert(router.clone());

        let (mut b9a, mut evm, mut word61) = (0u8, 1u8, 0u64);
        if let Some(v) = input.strip_prefix("word=") {
            word61 = parse_hex_u64(v);
        } else if let Some(v) = input.strip_prefix("b9a=") {
            b9a = v.parse().unwrap();
        } else if let Some(v) = input.strip_prefix("evm=") {
            evm = v.parse().unwrap();
        } else {
            assert_eq!(input, "default");
        }

        let rust_outcome = check_timed_router_arm_guard(index, b9a, evm, word61);
        match rust_outcome {
            TimedRouterGuardOutcome::ImmediateOk { tag_byte } => {
                assert_eq!(tag_byte, ENVELOPE_OK_BYTE);
                assert_eq!(out_byte0, tag_byte, "{router} idx {index} {input}");
                assert_eq!(callee, "-");
            }
            TimedRouterGuardOutcome::InlineError { tag_byte, code } => {
                assert_eq!(tag_byte, ENVELOPE_ERR_BYTE);
                assert_eq!(out_byte0, tag_byte, "{router} idx {index} {input}");
                assert_eq!(out_code, code, "{router} idx {index} {input}");
                assert_eq!(callee, "-");
            }
            TimedRouterGuardOutcome::DispatchHandler => {
                assert_ne!(callee, "-", "{router} idx {index} {input} must call handler");
            }
            TimedRouterGuardOutcome::RecurseMultiSig => {
                panic!("unexpected RecurseMultiSig in Section G");
            }
        }
    }
    assert_eq!(seen_routers.len(), 3, "all 3 inner routers must be covered");
}

#[test]
fn section_b_wrapper_admission_and_prior_key_clones_match_emulated_node115() {
    let (_, _, b, _) = load_rows();
    assert_eq!(b.len(), 276, "expected 3 x 92 = 276 wrapper rows");

    let mut complete = 0usize;
    let mut residual = 0usize;
    let mut prior_key_verified = 0usize;

    let orig: Address = [0x11; 20];
    let ok_slot = {
        let mut s = [0u8; 0x70];
        s[..2].copy_from_slice(&ACTION_SUCCESS_TAG.to_le_bytes());
        s
    };
    let freeze_err_slot = {
        let mut s = [0x44; 0x70];
        s[..2].copy_from_slice(&0x0123u16.to_le_bytes());
        s
    };
    let adm_err_slot = {
        let mut s = [0x55; 0x70];
        s[..2].copy_from_slice(&0x0145u16.to_le_bytes());
        s
    };

    for row in &b {
        assert_eq!(row.len(), 13, "Section B row column count");
        let copy = &row[1];
        let index: usize = row[2].parse().unwrap();
        let status = &row[6];
        let handler_reached = &row[8];
        let dyn_gates = &row[10];
        let static_gates = &row[11];
        let class = &row[12];

        if class == "complete" {
            complete += 1;
            assert_eq!(status, "ok", "{copy} idx {index}");
            assert_eq!(
                dyn_gates, static_gates,
                "{copy} idx {index}: dynamic gates must match static Ok-compared callees"
            );
        } else {
            assert_eq!(class, "residual");
            residual += 1;
        }

        if PRIOR_KEY_CLONE_INDICES.contains(&index) {
            assert_eq!(class, "complete", "{copy} prior-key clone idx {index}");
            assert_eq!(handler_reached, "True", "{copy} prior-key clone idx {index}");
            prior_key_verified += 1;

            // Differential check of `run_prior_key_wrapper` across all 4 admission outcomes.
            let empty = BTreeSet::new();
            let mut sink_ran = false;
            let ok = run_prior_key_wrapper(
                orig,
                None,
                &[],
                &empty,
                |_| ok_slot,
                |_| ok_slot,
                |k| {
                    sink_ran = true;
                    k
                },
            );
            assert!(sink_ran);
            assert_eq!(
                ok,
                PriorKeyWrapperOutcome::Dispatched {
                    effective_key: orig,
                    output: orig
                }
            );

            // Freeze error (0x123) must suppress second check and handler sink.
            let mut check2_ran = false;
            let mut sink_ran = false;
            let f_err = run_prior_key_wrapper(
                orig,
                None,
                &[],
                &empty,
                |_| freeze_err_slot,
                |_| {
                    check2_ran = true;
                    ok_slot
                },
                |k| {
                    sink_ran = true;
                    k
                },
            );
            assert!(!check2_ran && !sink_ran);
            assert_eq!(
                f_err,
                PriorKeyWrapperOutcome::FirstCheckFailed {
                    tag_byte: ENVELOPE_ERR_BYTE,
                    error_tag: 0x0123,
                    payload: freeze_err_slot
                }
            );

            // Admission error (0x145) must suppress handler sink.
            let mut sink_ran = false;
            let a_err = run_prior_key_wrapper(
                orig,
                None,
                &[],
                &empty,
                |_| ok_slot,
                |_| adm_err_slot,
                |k| {
                    sink_ran = true;
                    k
                },
            );
            assert!(!sink_ran);
            assert_eq!(
                a_err,
                PriorKeyWrapperOutcome::SecondCheckFailed {
                    tag_byte: ENVELOPE_ERR_BYTE,
                    error_tag: 0x0145,
                    payload: adm_err_slot
                }
            );

            // Prior-key hit must reject with 0xf / 0x120 before either check runs.
            let mut prior = BTreeSet::new();
            prior.insert(orig);
            let (mut c1_ran, mut c2_ran) = (false, false);
            let p_err = run_prior_key_wrapper(
                orig,
                None,
                &[],
                &prior,
                |_| {
                    c1_ran = true;
                    ok_slot
                },
                |_| {
                    c2_ran = true;
                    ok_slot
                },
                |k| k,
            );
            assert!(!c1_ran && !c2_ran);
            assert_eq!(
                p_err,
                PriorKeyWrapperOutcome::PriorKeyRejected {
                    tag_byte: ENVELOPE_ERR_BYTE,
                    code: PRIOR_KEY_REJECT_CODE
                }
            );
        }
    }

    assert_eq!(complete, 260, "260 complete emulated wrappers");
    assert_eq!(residual, 16, "16 explicitly documented residual wrappers");
    assert_eq!(prior_key_verified, 30, "10 prior-key clones x 3 copies");
}

#[test]
fn section_c_negative_controls_all_passed() {
    let (_, _, _, c) = load_rows();
    assert_eq!(c.len(), 10, "expected 10 binary-mutation controls");
    for row in &c {
        assert_eq!(row[2], "pass", "control {:?} failed: {:?}", row[1], row[3]);
    }
}

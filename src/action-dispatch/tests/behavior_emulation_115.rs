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
//! - Section B (276 rows): all 3 copies x 92 outer-router entry wrappers (**276/276 = 100%
//!   complete, 0 residual** with populated state and native #115 helpers), verifying
//!   freeze-before-admission error rejection, prior-key clone gating (`run_prior_key_wrapper`),
//!   and dynamic vs static Ok-compared gates.
//! - Section P (68 rows): populated-state wrapper branch matrix covering accepting and rejecting
//!   paths of all 6 populated wrapper families (`23, 29, 65, 71, 82` across all 3 copies and `33`
//!   in the central copy), differentially cross-checked against Rust `SelectorState::select` and
//!   `Admission::handle`.
//! - Section C (16 rows): all 16 binary-mutation negative controls passed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use action_dispatch::{
    admission::{
        check_timed_router_arm_guard, run_prior_key_wrapper, PriorKeyWrapperOutcome,
        TimedRouterGuardOutcome, PRIOR_KEY_CLONE_INDICES, PRIOR_KEY_REJECT_CODE,
    },
    aliases::{AliasRow, AliasTable, Overrides},
    checks::{AdmissionKey, DexState, TradingState},
    router::{
        arm_for_tag, is_gated_by_flag_50, route_action, ArgShape, FLAG_50_GATE_MASK, ROUTER_ARMS,
        ROUTER_FEATURE_FLAG_ID,
    },
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
    set_referrer::Moment,
    transfers::Transfer,
};
use action_wire::{
    error_display::ACTION_SUCCESS_TAG,
    rmp_signable::{ENVELOPE_ERR_BYTE, ENVELOPE_OK_BYTE},
    Address,
};

type SectionRows = Vec<Vec<String>>;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-010-node115-dispatch-arm-emulation/vectors.tsv")
}

fn parse_hex_u64(s: &str) -> u64 {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16).unwrap_or_else(|e| panic!("bad hex {s:?}: {e}"))
}

fn load_rows() -> (
    SectionRows,
    SectionRows,
    SectionRows,
    SectionRows,
    SectionRows,
) {
    let text = fs::read_to_string(vectors_path()).expect("read vectors.tsv");
    let (mut a, mut g, mut b, mut p, mut c) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        if line.is_empty() || line.starts_with("section\t") {
            continue;
        }
        let cols: Vec<String> = line.split('\t').map(str::to_owned).collect();
        match cols[0].as_str() {
            "A" => a.push(cols),
            "G" => g.push(cols),
            "B" => b.push(cols),
            "P" => p.push(cols),
            "C" => c.push(cols),
            other => panic!("unexpected section {other:?}"),
        }
    }
    (a, g, b, p, c)
}

#[test]
fn section_a_all_six_routers_92_arms_match_emulated_node115() {
    let (a, _, _, _, _) = load_rows();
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
    let (_, g, _, _, _) = load_rows();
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
    let (_, _, b, _, _) = load_rows();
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

    assert_eq!(complete, 276, "276/276 complete emulated wrappers");
    assert_eq!(residual, 0, "zero residual wrappers");
    assert_eq!(prior_key_verified, 30, "10 prior-key clones x 3 copies");
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn populated_state(user: Address, prior: Address) -> TradingState {
    let mut state = TradingState::default();
    state.spot.frozen.resize(4, None);
    state.dexes.push(DexState::default());
    state.dexes.push(DexState {
        name: Some(b"xyz".to_vec()),
        ..Default::default()
    });
    state.users.insert(user, None);
    state.evm_users.insert(prior, 0x66);
    state.evm_users.insert(user, 0x77);
    state
}

fn populated_selector(sends_disabled: bool) -> SelectorState {
    let mut selector = SelectorState {
        sends_disabled,
        ..Default::default()
    };
    selector.token_names.insert(b"USDC".to_vec(), 0);
    selector.token_names.insert(b"PURR".to_vec(), 1);
    selector
}

#[test]
fn section_p_populated_wrapper_branches_match_emulated_node115() {
    let (_, _, _, p, _) = load_rows();
    assert_eq!(p.len(), 68, "expected 68 Section P populated-state branch vectors");

    let prior: Address = [0x05; 20];
    let user: Address = std::array::from_fn(|i| 0x11 + i as u8);
    let sub: Address = std::array::from_fn(|i| 0x31 + i as u8);
    let other: Address = [0x99; 20];
    let dest_hex = b"0x2222222222222222222222222222222222222222";
    let empty_overrides = BTreeMap::new();
    let empty_restricted = BTreeSet::new();

    for row in &p {
        assert_eq!(row.len(), 11, "Section P row column count");
        let copy = &row[1];
        let index: usize = row[2].parse().unwrap();
        let case = row[4].as_str();
        let expected = row[5].as_str();
        let status = &row[6];
        let reached = row[7] == "True";
        let out_byte0 = parse_hex_u64(&row[8]) as u8;
        let out_code = parse_hex_u64(&row[9]) as u16;
        let detail = row[10].as_str();

        assert_eq!(status, "ok", "{copy} idx {index} {case}");

        let mut state = populated_state(user, prior);
        let mut accounts = Default::default();
        let mut ctx = HandlerContext {
            now: Moment::new(719_166, 0, 0),
            token_decimals: BTreeMap::from([(0, 8), (1, 8)]),
            transfer_classes: BTreeMap::from([(user, 0), (sub, 0)]),
            ..Default::default()
        };

        match index {
            23 => {
                let mut raw = [0u8; 32];
                put_u64(&mut raw, 0, 0x86 + 23);
                match case {
                    "empty_set" => {}
                    "non_member" => {
                        ctx.validators.insert(prior);
                        ctx.validators.insert(other);
                    }
                    "member" => {
                        ctx.validators.insert(prior);
                        ctx.validators.insert(user);
                    }
                    _ => panic!("unexpected action 23 case {case}"),
                }
                let selector = populated_selector(false);
                let mut admission = Admission {
                    overrides: Overrides::Tree(&empty_overrides),
                    aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
                    restricted: &empty_restricted,
                    selector: &selector,
                    state: &mut state,
                    accounts: &mut accounts,
                };
                let res = admission.handle(
                    ActionView::inline(&raw),
                    user,
                    &ctx,
                    |_, _| panic!("unexpected lookup"),
                    |_| (),
                );
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(res, Err(DispatchError::Rejected(out_code)), "{copy} 23 {case}");
                } else {
                    assert_eq!(out_byte0, ENVELOPE_OK_BYTE);
                    assert!(reached);
                    assert_eq!(res, Ok(HandlerResult::Success), "{copy} 23 {case}");
                    assert!(accounts.validator_status.contains_key(&user));
                }
            }
            29 => {
                let mut raw = [0u8; 0x80];
                put_u64(&mut raw, 0, 0x86 + 29);
                put_u64(&mut raw, 8 + 16, dest_hex.len() as u64);
                put_u64(&mut raw, 0x38 + 16, 1);
                let (tok_bytes, tok_len, sends_dis) = match case {
                    "usdc" => (b"USDC".as_slice(), 4u64, false),
                    "purr" => (b"PURR".as_slice(), 4u64, false),
                    "unknown_token" => (b"NOPE".as_slice(), 4u64, false),
                    "len_101" => (b"USDC".as_slice(), 0x65u64, false),
                    "sends_disabled" => (b"USDC".as_slice(), 4u64, true),
                    _ => panic!("unexpected action 29 case {case}"),
                };
                let long_tok = [b'A'; 0x65];
                let slice_for_view = if tok_len == 0x65 { &long_tok[..] } else { tok_bytes };
                put_u64(&mut raw, 0x20 + 16, tok_len);
                let strings = [
                    (8, dest_hex.as_slice()),
                    (0x20, slice_for_view),
                    (0x38, b"1".as_slice()),
                ];
                let view = ActionView {
                    strings: &strings,
                    ..ActionView::inline(&raw)
                };
                let selector = populated_selector(sends_dis);
                let sel = selector.select(&view, &state, |_, _| panic!("unexpected lookup"));
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(sel, Err(DispatchError::Rejected(out_code)), "{copy} 29 {case}");
                } else {
                    assert!(reached);
                    let want_tok: usize = detail.strip_prefix("token=").unwrap().parse().unwrap();
                    assert_eq!(sel, Ok(BTreeSet::from([AdmissionKey::Token(want_tok)])), "{copy} 29 {case}");
                    let mut admission = Admission {
                        overrides: Overrides::Tree(&empty_overrides),
                        aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
                        restricted: &empty_restricted,
                        selector: &selector,
                        state: &mut state,
                        accounts: &mut accounts,
                    };
                    let res = admission.handle(
                        view,
                        user,
                        &ctx,
                        |_, _| panic!("unexpected lookup"),
                        |call| match call.arguments {
                            HandlerArgs::Transfer(Transfer::Spot { token, .. }) => token,
                            other => panic!("unexpected args {other:?}"),
                        },
                    );
                    assert_eq!(res, Ok(HandlerResult::Forwarded(want_tok)), "{copy} 29 {case}");
                }
            }
            33 => {
                let mut raw = [0u8; 0x60];
                put_u64(&mut raw, 0, 0x86 + 33);
                put_u64(&mut raw, 8 + 16, 4);
                put_u64(&mut raw, 0x20 + 16, 1);
                raw[0x38..0x4c].copy_from_slice(&sub);
                raw[0x4c] = 1;
                let strings = [(8, b"USDC".as_slice()), (0x20, b"1".as_slice())];
                let view = ActionView {
                    strings: &strings,
                    ..ActionView::inline(&raw)
                };
                let mut sends_dis = false;
                match case {
                    "sends_disabled" => sends_dis = true,
                    "sender_mode2_sub_default0" => {
                        ctx.transfer_classes.insert(user, 2);
                        ctx.transfer_classes.insert(sub, 0);
                    }
                    "sender_mode3_flag7b9_0" => {
                        ctx.transfer_classes.insert(user, 3);
                        ctx.flag_7b9 = false;
                    }
                    "sender_mode3_flag7b9_1" => {
                        ctx.transfer_classes.insert(user, 3);
                        ctx.flag_7b9 = true;
                    }
                    "sender_mode4_flag7b8_0" => {
                        ctx.transfer_classes.insert(user, 4);
                        ctx.flag_7b8 = false;
                    }
                    "sender_mode4_flag7b8_1" => {
                        ctx.transfer_classes.insert(user, 4);
                        ctx.flag_7b8 = true;
                    }
                    "sub_mode3_flag7b9_0" => {
                        ctx.transfer_classes.insert(user, 0);
                        ctx.transfer_classes.insert(sub, 3);
                        ctx.flag_7b9 = false;
                    }
                    "sub_mode4_flag7b8_1" => {
                        ctx.transfer_classes.insert(user, 0);
                        ctx.transfer_classes.insert(sub, 4);
                        ctx.flag_7b8 = true;
                    }
                    _ => panic!("unexpected action 33 case {case}"),
                }
                let selector = populated_selector(sends_dis);
                let alias_rows = [AliasRow { hash: 0, key: sub, target: user }];
                let mut admission = Admission {
                    overrides: Overrides::Tree(&empty_overrides),
                    aliases: AliasTable { rows: &alias_rows, controls: &[], buckets: &[], seeds: [0; 2] },
                    restricted: &empty_restricted,
                    selector: &selector,
                    state: &mut state,
                    accounts: &mut accounts,
                };
                let res = admission.handle(
                    view,
                    user,
                    &ctx,
                    |_, _| panic!("unexpected lookup"),
                    |call| matches!(call.arguments, HandlerArgs::Transfer(Transfer::SubAccountSpot { .. })),
                );
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(res, Err(DispatchError::Rejected(out_code)), "{copy} 33 {case}");
                } else {
                    assert_eq!(out_byte0, ENVELOPE_OK_BYTE);
                    assert!(reached);
                    assert_eq!(res, Ok(HandlerResult::Forwarded(true)), "{copy} 33 {case}");
                }
            }
            65 => {
                let mut raw = [0u8; 12];
                put_u64(&mut raw, 0, 0x86 + 65);
                let payload_byte = match case {
                    "evm_disabled" => {
                        ctx.evm_enabled = false;
                        1u8
                    }
                    "evm_enabled_noop2" => {
                        ctx.evm_enabled = true;
                        2u8
                    }
                    "evm_enabled_write1" => {
                        ctx.evm_enabled = true;
                        1u8
                    }
                    _ => panic!("unexpected action 65 case {case}"),
                };
                raw[8] = payload_byte;
                let selector = populated_selector(false);
                let mut admission = Admission {
                    overrides: Overrides::Tree(&empty_overrides),
                    aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
                    restricted: &empty_restricted,
                    selector: &selector,
                    state: &mut state,
                    accounts: &mut accounts,
                };
                let res = admission.handle(
                    ActionView::inline(&raw),
                    user,
                    &ctx,
                    |_, _| panic!("unexpected lookup"),
                    |_| (),
                );
                let mut parts = detail.split(',');
                let emu_s0 = parse_hex_u64(parts.next().unwrap().strip_prefix("slot0=").unwrap()) as u8;
                let emu_s1 = parse_hex_u64(parts.next().unwrap().strip_prefix("slot1=").unwrap()) as u8;
                assert_eq!(state.evm_users[&prior], emu_s0, "{copy} 65 {case} slot0");
                assert_eq!(state.evm_users[&user], emu_s1, "{copy} 65 {case} slot1");
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(res, Err(DispatchError::Rejected(out_code)), "{copy} 65 {case}");
                } else {
                    assert_eq!(out_byte0, ENVELOPE_OK_BYTE);
                    assert_eq!(reached, expected == "ok");
                    assert_eq!(res, Ok(HandlerResult::Success), "{copy} 65 {case}");
                }
            }
            71 => {
                let mut raw = [0u8; 0x68];
                put_u64(&mut raw, 0, 0x86 + 71);
                let (from, to, tok) = match case {
                    "both_dex_some" => (Some(0usize), Some(1usize), 0usize),
                    "both_dex_none" => (None, None, 3usize),
                    "source_dex_oob" => (Some(2usize), None, 0usize),
                    "dest_dex_oob" => (None, Some(2usize), 0usize),
                    "token_oob" => (None, None, 4usize),
                    _ => panic!("unexpected action 71 case {case}"),
                };
                put_u64(&mut raw, 8, u64::from(from.is_some()));
                put_u64(&mut raw, 16, from.unwrap_or(0) as u64);
                put_u64(&mut raw, 24, u64::from(to.is_some()));
                put_u64(&mut raw, 32, to.unwrap_or(0) as u64);
                put_u64(&mut raw, 40, tok as u64);
                let view = ActionView::inline(&raw);
                let selector = populated_selector(false);
                let sel = selector.select(&view, &state, |_, _| panic!("unexpected lookup"));
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(sel, Err(DispatchError::Rejected(out_code)), "{copy} 71 {case}");
                } else {
                    assert_eq!(out_byte0, ENVELOPE_OK_BYTE);
                    assert!(reached);
                    let mut want_keys = BTreeSet::from([AdmissionKey::Token(tok)]);
                    if let Some(d) = from {
                        want_keys.insert(AdmissionKey::Dex(d));
                    }
                    if let Some(d) = to {
                        want_keys.insert(AdmissionKey::Dex(d));
                    }
                    assert_eq!(sel, Ok(want_keys), "{copy} 71 {case}");
                    let mut admission = Admission {
                        overrides: Overrides::Tree(&empty_overrides),
                        aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
                        restricted: &empty_restricted,
                        selector: &selector,
                        state: &mut state,
                        accounts: &mut accounts,
                    };
                    let res = admission.handle(
                        view,
                        user,
                        &ctx,
                        |_, _| panic!("unexpected lookup"),
                        |call| match call.arguments {
                            HandlerArgs::Transfer(Transfer::Asset { from, to, token, .. }) => {
                                (from, to, token)
                            }
                            other => panic!("unexpected args {other:?}"),
                        },
                    );
                    assert_eq!(res, Ok(HandlerResult::Forwarded((from, to, tok))), "{copy} 71 {case}");
                }
            }
            82 => {
                let mut raw = [0u8; 41];
                put_u64(&mut raw, 0, 0x86 + 82);
                put_u64(&mut raw, 32, 1_000_000_000);
                let long_dex = [b'x'; 0x65];
                let (dex_slice, dex_len) = match case {
                    "named_xyz" => (b"xyz".as_slice(), 3u64),
                    "empty_main" => (b"".as_slice(), 0u64),
                    "unknown_dex" => (b"nope".as_slice(), 4u64),
                    "len_101" => (&long_dex[..], 0x65u64),
                    _ => panic!("unexpected action 82 case {case}"),
                };
                put_u64(&mut raw, 24, dex_len);
                let strings = [(8, dex_slice)];
                let view = ActionView {
                    strings: &strings,
                    ..ActionView::inline(&raw)
                };
                let selector = populated_selector(false);
                let sel = selector.select(&view, &state, |_, _| panic!("unexpected lookup"));
                if expected == "err" {
                    assert_eq!(out_byte0, ENVELOPE_ERR_BYTE);
                    assert!(!reached);
                    assert_eq!(sel, Err(DispatchError::Rejected(out_code)), "{copy} 82 {case}");
                } else {
                    assert!(reached);
                    let want_dex: usize = match detail {
                        "key=(2,1)" => 1,
                        "key=(2,0)" => 0,
                        other => panic!("unexpected action 82 detail {other:?}"),
                    };
                    assert_eq!(sel, Ok(BTreeSet::from([AdmissionKey::Dex(want_dex)])), "{copy} 82 {case}");
                    let mut admission = Admission {
                        overrides: Overrides::Tree(&empty_overrides),
                        aliases: AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] },
                        restricted: &empty_restricted,
                        selector: &selector,
                        state: &mut state,
                        accounts: &mut accounts,
                    };
                    let res = admission.handle(
                        view,
                        user,
                        &ctx,
                        |_, _| panic!("unexpected lookup"),
                        |call| match call.arguments {
                            HandlerArgs::Hip3LiquidatorTransfer { dex, .. } => dex,
                            other => panic!("unexpected args {other:?}"),
                        },
                    );
                    if want_dex == 0 {
                        // Outer wrapper selects Dex(0) and calls the handler, which then rejects root dex 0.
                        assert_eq!(res, Err(DispatchError::Rejected(0x156)), "{copy} 82 {case}");
                    } else {
                        assert_eq!(res, Ok(HandlerResult::Forwarded(want_dex)), "{copy} 82 {case}");
                    }
                }
            }
            other => panic!("unexpected Section P action index {other}"),
        }
    }
}

#[test]
fn section_c_negative_controls_all_passed() {
    let (_, _, _, _, c) = load_rows();
    assert_eq!(c.len(), 16, "expected 16 binary-mutation controls");
    for row in &c {
        assert_eq!(row[2], "pass", "control {:?} failed: {:?}", row[1], row[3]);
    }
}

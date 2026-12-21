//! Differential integration tests cross-checking every emulated node #115 vector
//! of `0x5a07ec0` / `0x5a08720` (plus real #115 callees `0x5a03fa0`, `0x5a046f0`,
//! `0x457cf60` -> BLAKE3, `0x1567ad0`, and `0x1563fc0`) in
//! `research/work-items/RE-009-i3923-eob-root-selector-emulation-115/vectors.jsonl`
//! directly against `src/node115-abci/src/engine.rs`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use node115_abci::abci_hash::ReductionNode;
use node115_abci::engine::{
    AbciEngine, CalendarHourError, ChainName, CheckpointExecutionError, CheckpointKind,
    EndOfBlockSelectorEnv, EndOfBlockSelectorError, PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK,
    PeriodicCleanupDecision, RootPlan, RootPlanError, VisorAbciStateSnapshot, calendar_hour_115,
    evaluate_periodic_abci_cleanup,
};
use node115_abci::state::{
    AbciState, CheckpointClocks, ClockWords, ReplayInitializer, RestoredState,
};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-009-i3923-eob-root-selector-emulation-115/vectors.jsonl")
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for vectors.jsonl
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected json object, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing key {key}"))
    }
    fn opt(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj().get(key)
    }
    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::Int(v) => *v,
            other => panic!("expected u64, got {other:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            JsonVal::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected str, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(v) => v,
            other => panic!("expected array, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self) -> JsonVal {
        self.skip_ws();
        match self.bytes[self.pos] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                JsonVal::Null
            }
            b'0'..=b'9' => self.parse_u64(),
            other => panic!("unexpected byte {} at {}", other as char, self.pos),
        }
    }

    fn parse_u64(&mut self) -> JsonVal {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        JsonVal::Int(s.parse().unwrap())
    }

    fn parse_str(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.bytes[self.pos] != b'"' {
            if self.bytes[self.pos] == b'\\' {
                self.pos += 1;
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported escape \\{}", other as char),
                }
            } else {
                out.push(self.bytes[self.pos] as char);
                self.pos += 1;
            }
        }
        self.pos += 1;
        out
    }

    fn parse_arr(&mut self) -> JsonVal {
        assert_eq!(self.bytes[self.pos], b'[');
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes[self.pos] == b']' {
            self.pos += 1;
            return JsonVal::Arr(items);
        }
        loop {
            items.push(self.parse_val());
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or ']' in array, got {}", other as char),
            }
        }
        JsonVal::Arr(items)
    }

    fn parse_obj(&mut self) -> JsonVal {
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.skip_ws();
            assert_eq!(self.bytes[self.pos], b':');
            self.pos += 1;
            let v = self.parse_val();
            map.insert(k, v);
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or '}}' in obj, got {}", other as char),
            }
        }
        JsonVal::Obj(map)
    }
}

fn parse_json_line(line: &str) -> JsonVal {
    let mut p = Parser::new(line);
    let v = p.parse_val();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing json bytes");
    v
}

// ---------------------------------------------------------------------------
// Fixture generators matching verify.py verbatim
// ---------------------------------------------------------------------------

fn digest_for(seed: u64) -> [u8; 32] {
    std::array::from_fn(|i| (seed.wrapping_mul(37).wrapping_add((i as u64) * 19).wrapping_add(11)) as u8)
}

fn payload_for(kind: &str) -> Vec<u8> {
    match kind {
        "empty" => vec![],
        "one" => vec![0x42],
        "state12" => b"\x81\xa6height\xcd\x27\x10".to_vec(),
        "len63" => (0usize..63).map(|i| (i * 7 + 3) as u8).collect(),
        "len64" => (0usize..64).map(|i| (i * 11 + 5) as u8).collect(),
        "len65" => (0usize..65).map(|i| (i * 13 + 1) as u8).collect(),
        "len128" => (0usize..128).map(|i| (i * 17 + 9) as u8).collect(),
        "len1025" => (0usize..1025).map(|i| (i * 29 + 7) as u8).collect(),
        other => panic!("unknown payload kind {other}"),
    }
}

fn hex_decode_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn clock_from_json(v: &JsonVal) -> ClockWords {
    let a = v.as_arr();
    assert_eq!(a.len(), 3);
    ClockWords {
        date_word: a[0].as_u64() as u32,
        seconds: a[1].as_u64() as u32,
        nanos: a[2].as_u64() as u32,
    }
}

fn u64_vec(v: &JsonVal) -> Vec<u64> {
    v.as_arr().iter().map(JsonVal::as_u64).collect()
}

fn build_engine(case: &JsonVal) -> AbciEngine {
    let height = case.get("height").as_u64();
    let initial_height = case.get("initial_height").as_u64();
    let hardfork_version = case.get("hardfork_version").as_u64();
    let freeze_tag = case.get("freeze_tag").as_u64() as u32;
    let freeze_height = case.get("freeze_height").as_u64();
    let cadence = case.get("cadence").as_u64();
    let mode = case.get("mode").as_u64() as u32;
    let consensus = clock_from_json(case.get("consensus_time"));
    let last = clock_from_json(case.get("last"));
    let daily_tar = case.get("daily_flag").as_u64() != 0;

    let hardfork = (freeze_tag == 1).then_some(freeze_height);
    let mut state = AbciState::new(
        RestoredState {
            checkpoint_path: PathBuf::from(height.to_string()),
            height,
            round: 500,
            loader_seq: hardfork_version,
            copied_round: 500,
            replay_initializer: ReplayInitializer {
                initial_height,
                initial_round: 500,
            },
        },
        cadence,
        hardfork,
    );
    state.clocks = Some(CheckpointClocks {
        current: consensus,
        previous: consensus,
    });

    let mut engine = AbciEngine::new(state)
        .with_root_context_mode(mode)
        .with_evm_maintenance_state(last, daily_tar);
    for k in u64_vec(case.get("init_raw_keys")) {
        engine.local_raw_history.insert(k, digest_for(k & 0xff));
    }
    for k in u64_vec(case.get("init_linked_keys")) {
        engine
            .linked_history
            .insert(k, digest_for(k.wrapping_add(77) & 0xff));
    }
    engine
}

#[test]
fn all_171_emulated_node115_eob_root_selector_vectors_match_engine_rs() {
    let text = std::fs::read_to_string(vectors_path())
        .expect("vectors.jsonl must exist in RE-009-i3923-eob-root-selector-emulation-115");

    let mut total = 0usize;
    let mut ok_count = 0usize;
    let mut panic_count = 0usize;
    let mut trap_count = 0usize;
    let mut capture_restored_checked = 0usize;

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        total += 1;
        let row = parse_json_line(line);
        let case = row.get("case");
        let obs = row.get("observed");
        let cid = case.get("id").as_str();
        let height = case.get("height").as_u64();
        let raw_seed = case.get("raw_seed").as_u64();
        let payload_kind = case.get("payload_kind").as_str();
        let spawn_err = case.get("spawn_err").as_bool();
        let init_arc = case.get("init_arc").as_u64();

        let env = EndOfBlockSelectorEnv {
            now: clock_from_json(case.get("now")),
            chain_tag: case.get("chain_tag").as_u64() as u8,
            aws_name: case.get("aws_name").as_u64() as u8,
        };

        let mut engine = build_engine(case);
        let raw_digest = digest_for(raw_seed);
        let ser_bytes = payload_for(payload_kind);
        let obs_outcome = obs.get("outcome").as_str();

        // OS thread spawn failure & Arc::clone strong-count overflow are host runtime aborts
        // outside logical AbciEngine; verify pre-abort root_plan + histories still agree.
        if spawn_err || init_arc == (1u64 << 63) {
            let plan = engine.root_plan(height).expect("plan succeeds before host abort");
            assert_eq!(plan, RootPlan::Skip, "{cid}");
            if spawn_err {
                panic_count += 1;
                assert_eq!(obs_outcome, "panic", "{cid}");
                assert_eq!(
                    obs.get("panic").get("msg").as_str(),
                    "failed to spawn thread",
                    "{cid}"
                );
                assert_eq!(
                    engine.check_evm_maintenance_due(env.now),
                    Ok(Some(engine.daily_evm_tar)),
                    "{cid}: spawn_err path must be reached only when maintenance is due"
                );
            } else {
                trap_count += 1;
                assert_eq!(obs_outcome, "trap", "{cid}");
                assert!(obs.get("trap").as_str().contains("ud2"), "{cid}");
            }
            continue;
        }

        let res = engine.select_end_of_block_root(
            env,
            |_| raw_digest,
            |_, _| ser_bytes.clone(),
        );

        match obs_outcome {
            "ok" => {
                ok_count += 1;
                let report = res.unwrap_or_else(|e| panic!("{cid}: expected Ok, got {e:?}"));
                let obs_raw_keys = u64_vec(obs.get("raw_history_keys"));
                let obs_lnk_keys = u64_vec(obs.get("linked_history_keys"));
                let rust_raw_keys: Vec<u64> = engine.local_raw_history.keys().copied().collect();
                let rust_lnk_keys: Vec<u64> = engine.linked_history.keys().copied().collect();
                assert_eq!(rust_raw_keys, obs_raw_keys, "{cid}: local_raw_history keys mismatch");
                assert_eq!(rust_lnk_keys, obs_lnk_keys, "{cid}: linked_history keys mismatch");
                assert_eq!(
                    engine.local_raw_history.get(&height) == Some(&raw_digest),
                    obs.get("raw_history_has_current").as_bool(),
                    "{cid}: local_raw_history current digest mismatch"
                );
                assert_eq!(
                    engine.last_evm_maintenance_time,
                    clock_from_json(obs.get("last_after")),
                    "{cid}: last_evm_maintenance_time mismatch"
                );

                // Verify EVM maintenance spawn decision & daily_tar flag
                let obs_spawn = obs.opt("spawn_daily_flag").map(|v| v.as_u64() != 0);
                assert_eq!(
                    report.evm_maintenance_daily_tar, obs_spawn,
                    "{cid}: evm maintenance trigger mismatch"
                );

                // Verify sret Option<LinkedCheckpoint> + linked digest + cleanup + visor snapshot
                let sret_tag = obs.get("sret_tag").as_str();
                if sret_tag == "some" {
                    let obs_ckpt = obs.get("checkpoint");
                    let ckpt = report
                        .checkpoint
                        .as_ref()
                        .unwrap_or_else(|| panic!("{cid}: expected Some(LinkedCheckpoint)"));
                    let obs_kind = match obs_ckpt.get("kind").as_str() {
                        "freeze" => CheckpointKind::Freeze,
                        "periodic" => CheckpointKind::Periodic,
                        other => panic!("{cid}: unexpected kind {other}"),
                    };
                    assert_eq!(report.plan, RootPlan::Checkpoint(obs_kind), "{cid}");
                    assert_eq!(ckpt.kind, obs_kind, "{cid}");
                    assert_eq!(ckpt.height, obs_ckpt.get("height").as_u64(), "{cid}");
                    assert_eq!(
                        ckpt.serialized_state.len() as u64,
                        obs_ckpt.get("serialized_len").as_u64(),
                        "{cid}"
                    );
                    assert_eq!(
                        ckpt.raw_digest,
                        hex_decode_32(obs_ckpt.get("raw_digest").as_str()),
                        "{cid}: raw_digest mismatch"
                    );
                    assert_eq!(
                        ckpt.linked_digest,
                        hex_decode_32(obs_ckpt.get("linked_digest").as_str()),
                        "{cid}: bit-exact #115 BLAKE3 linked_digest mismatch"
                    );
                    assert_eq!(
                        engine.linked_history.get(&height) == Some(&ckpt.linked_digest),
                        obs.get("linked_history_has_current").as_bool(),
                        "{cid}: linked_history current digest mismatch"
                    );

                    // Verify post-checkpoint hour>=2 daily cleanup gate (0x5a080be..0x5a081e0 + 0x1563fc0)
                    let obs_events: Vec<&str> =
                        obs.get("events").as_arr().iter().map(JsonVal::as_str).collect();
                    let obs_removed = obs_events.contains(&"remove_dir");
                    let cleanup = report.periodic_cleanup.expect("checkpoint must evaluate cleanup");
                    assert_eq!(
                        cleanup == PeriodicCleanupDecision::EligibleForRemoval,
                        obs_removed,
                        "{cid}: periodic cleanup removal mismatch ({cleanup:?})"
                    );
                    if calendar_hour_115(env.now.seconds).unwrap() < 2 {
                        assert!(matches!(
                            cleanup,
                            PeriodicCleanupDecision::SkippedBeforeHourTwo { .. }
                        ));
                    }

                    // Verify exact 64-byte visor_abci_state snapshot (0x5a081e0..0x5a08250)
                    let obs_v = obs.get("visor");
                    let expected_visor = VisorAbciStateSnapshot {
                        scheduled_freeze_height: (obs_v.get("freeze_tag").as_u64() == 1)
                            .then_some(obs_v.get("freeze_height").as_u64()),
                        hardfork_version: obs_v.get("hardfork_version").as_u64(),
                        initial_height: obs_v.get("initial_height").as_u64(),
                        height: obs_v.get("height").as_u64(),
                        consensus_time: clock_from_json(obs_v.get("consensus_time")),
                        wall_clock_time: clock_from_json(obs_v.get("wall_clock_time")),
                    };
                    assert_eq!(
                        report.visor_snapshot,
                        Some(expected_visor),
                        "{cid}: visor_abci_state snapshot mismatch"
                    );
                } else {
                    assert_eq!(sret_tag, "none", "{cid}");
                    assert!(report.checkpoint.is_none(), "{cid}");
                    assert!(report.periodic_cleanup.is_none(), "{cid}");
                    assert!(report.visor_snapshot.is_none(), "{cid}");
                    let obs_events: Vec<&str> =
                        obs.get("events").as_arr().iter().map(JsonVal::as_str).collect();
                    if obs_events.contains(&"compute_raw") {
                        assert_eq!(report.plan, RootPlan::RawOnly, "{cid}");
                        assert_eq!(report.raw_digest, Some(raw_digest), "{cid}");
                    } else {
                        assert_eq!(report.plan, RootPlan::Skip, "{cid}");
                        assert!(report.raw_digest.is_none(), "{cid}");
                    }
                }

                // Also cross-check existing AbciEngine::capture_restored_checkpoint on the same state!
                let mut e2 = build_engine(case);
                e2.state.inner.replay_initializer.initial_height = height;
                let pub_res = e2
                    .capture_restored_checkpoint(
                        |_| ReductionNode::Leaf(raw_digest),
                        |_, kind| {
                            assert_eq!(
                                report.checkpoint.as_ref().map(|c| c.kind),
                                Some(kind),
                                "{cid}: capture_restored_checkpoint kind mismatch"
                            );
                            Ok(ser_bytes.clone())
                        },
                        |_, _| 1,
                    )
                    .unwrap_or_else(|e| panic!("{cid}: capture_restored_checkpoint failed: {e:?}"));
                match (&report.plan, pub_res) {
                    (RootPlan::Skip, None) => {}
                    (RootPlan::RawOnly, Some(p)) => {
                        assert!(p.checkpoint.is_none(), "{cid}");
                        assert_eq!(
                            e2.local_raw_history.keys().copied().collect::<Vec<_>>(),
                            obs_raw_keys,
                            "{cid}: capture_restored_checkpoint raw_history keys"
                        );
                    }
                    (RootPlan::Checkpoint(kind), Some(p)) => {
                        let c = p.checkpoint.expect("expected checkpoint");
                        assert_eq!(c.kind, *kind, "{cid}");
                        assert_eq!(c.height, height, "{cid}");
                        assert_eq!(
                            e2.local_raw_history.keys().copied().collect::<Vec<_>>(),
                            obs_raw_keys,
                            "{cid}"
                        );
                        assert_eq!(
                            e2.linked_history.keys().copied().collect::<Vec<_>>(),
                            obs_lnk_keys,
                            "{cid}"
                        );
                    }
                    other => panic!("{cid}: capture_restored_checkpoint mismatch: {other:?}"),
                }
                capture_restored_checked += 1;
            }
            "panic" => {
                panic_count += 1;
                let err = res.expect_err(&format!("{cid}: expected Err on #115 panic"));
                let p = obs.get("panic");
                let site = p.get("site_rel").as_str();
                match site {
                    "selector+0x6b6" | "selector+0x6cf" => {
                        let expected_freeze = case.get("freeze_height").as_u64();
                        assert_eq!(
                            err,
                            EndOfBlockSelectorError::Plan(RootPlanError::PastFreeze {
                                height,
                                freeze: expected_freeze,
                            }),
                            "{cid}"
                        );
                        assert_eq!(
                            engine.root_plan(height),
                            Err(RootPlanError::PastFreeze {
                                height,
                                freeze: expected_freeze,
                            }),
                            "{cid}"
                        );
                        let mut e2 = build_engine(case);
                        e2.state.inner.replay_initializer.initial_height = height;
                        assert!(matches!(
                            e2.capture_restored_checkpoint(
                                |_| panic!("must not capture on PastFreeze"),
                                |_, _| panic!("must not serialize on PastFreeze"),
                                |_, _| panic!()
                            ),
                            Err(CheckpointExecutionError::Plan(RootPlanError::PastFreeze { .. }))
                        ));
                    }
                    "0x1567b20" => {
                        assert!(
                            matches!(
                                err,
                                EndOfBlockSelectorError::CalendarHour(
                                    CalendarHourError::U8Overflow { .. }
                                )
                            ),
                            "{cid}: got {err:?}"
                        );
                    }
                    "0x1567b71" => {
                        let bad_hour = p.get("bad_hour").as_u64() as u8;
                        assert_eq!(
                            err,
                            EndOfBlockSelectorError::CalendarHour(CalendarHourError::OutOfRange {
                                hour: bad_hour
                            }),
                            "{cid}"
                        );
                    }
                    other => panic!("{cid}: unexpected panic site {other}"),
                }
                // Verify exact side-effect state on panic matches #115!
                assert_eq!(
                    engine.local_raw_history.keys().copied().collect::<Vec<_>>(),
                    u64_vec(obs.get("raw_history_keys")),
                    "{cid}: post-panic raw_history mismatch"
                );
                assert_eq!(
                    engine.linked_history.keys().copied().collect::<Vec<_>>(),
                    u64_vec(obs.get("linked_history_keys")),
                    "{cid}: post-panic linked_history mismatch"
                );
                assert_eq!(
                    engine.last_evm_maintenance_time,
                    clock_from_json(obs.get("last_after")),
                    "{cid}: post-panic last_evm_maintenance_time mismatch"
                );
            }
            "trap" => {
                trap_count += 1;
                let trap = obs.get("trap").as_str();
                assert!(trap.starts_with("division by zero"), "{cid}: {trap}");
                assert_eq!(
                    res,
                    Err(EndOfBlockSelectorError::Plan(RootPlanError::ZeroInterval)),
                    "{cid}"
                );
                assert_eq!(engine.root_plan(height), Err(RootPlanError::ZeroInterval), "{cid}");
                let mut e2 = build_engine(case);
                e2.state.inner.replay_initializer.initial_height = height;
                assert!(matches!(
                    e2.capture_restored_checkpoint(
                        |_| panic!("must not capture on ZeroInterval"),
                        |_, _| panic!(),
                        |_, _| panic!()
                    ),
                    Err(CheckpointExecutionError::Plan(RootPlanError::ZeroInterval))
                ));
            }
            other => panic!("{cid}: unexpected outcome {other}"),
        }
    }

    assert_eq!(total, 171, "expected all 171 emulated #115 vectors");
    assert_eq!(ok_count, 151);
    assert_eq!(panic_count, 14);
    assert_eq!(trap_count, 6);
    assert_eq!(capture_restored_checked, 151);
}

#[test]
fn calendar_hour_115_and_cleanup_gate_match_exact_115_boundaries() {
    // 0x1567ad0 boundaries: 0..90_000 -> 0..=24, 90_000..921_600 -> OutOfRange(25..=255), >= 921_600 -> U8Overflow
    assert_eq!(calendar_hour_115(0), Ok(0));
    assert_eq!(calendar_hour_115(3599), Ok(0));
    assert_eq!(calendar_hour_115(3600), Ok(1));
    assert_eq!(calendar_hour_115(86_399), Ok(23));
    assert_eq!(calendar_hour_115(86_400), Ok(24));
    assert_eq!(calendar_hour_115(89_999), Ok(24));
    assert_eq!(
        calendar_hour_115(90_000),
        Err(CalendarHourError::OutOfRange { hour: 25 })
    );
    assert_eq!(
        calendar_hour_115(921_599),
        Err(CalendarHourError::OutOfRange { hour: 255 })
    );
    assert_eq!(
        calendar_hour_115(921_600),
        Err(CalendarHourError::U8Overflow {
            seconds_of_day: 921_600
        })
    );
    assert_eq!(
        calendar_hour_115(u32::MAX),
        Err(CalendarHourError::U8Overflow {
            seconds_of_day: u32::MAX
        })
    );

    // Exhaustive 256-tag aws_name sweep against #115 bitmask 0x2000800a1 at 0x1563fe7
    let now_h2 = ClockWords {
        date_word: 20260102,
        seconds: 7200,
        nanos: 0,
    };
    for chain in ChainName::ALL {
        for aws in 0..=u8::MAX {
            let exempt =
                aws <= 0x21 && ((PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK >> aws) & 1) != 0;
            let expected = if chain == ChainName::Testnet && !exempt {
                PeriodicCleanupDecision::EligibleForRemoval
            } else {
                PeriodicCleanupDecision::SkippedByGate
            };
            assert_eq!(
                evaluate_periodic_abci_cleanup(now_h2, chain.tag(), aws),
                Ok(expected),
                "chain={chain:?} aws={aws}"
            );
        }
    }
}

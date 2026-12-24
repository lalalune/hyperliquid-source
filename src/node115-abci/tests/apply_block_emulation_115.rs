//! Differential integration tests cross-checking every emulated node #115 vector
//! of `AbciEngine::apply_block` (`0x5a04e40..0x5a065f8`) in
//! `research/work-items/RE-009-i3923-apply-block-emulation-115/vectors.jsonl`
//! directly against `node115_abci::apply_block_115`.
//! Additional traces from `RE-009-node115-abci-fast-application` cover the
//! monitored sibling at 0x5a06600 and both bodies' cleanup edges.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use node115_abci::apply_block_115::{
    ACTION_ARC_DATA_OFFSET, ActionMapState, ApplyBlockCallEvent115, ApplyBlockEngine115,
    ApplyBlockHooks115, ApplyBlockInput115, ApplyBlockPanic115, ApplyBlockReturn115,
    ApplyBlockStep115, BAD_ABCI_STATE_PATH, BAD_EVM_DB_PATH, EndBlockHookOutput,
    EngineWatermarkMode, HeaderActionRow, HistoryMapRepr, IndexedHeaderRow,
    LINE_ENGINE_ACTION_COUNT_EQ, LINE_ENGINE_DIGEST_MISMATCH, LINE_ENGINE_FEATURES_OK,
    LINE_ENGINE_NOT_FROZEN, LINE_ENGINE_PARENT_ROUND_EQ, LINE_ENGINE_PARENT_TIME_EQ,
    LINE_ENGINE_REPLAY_HEIGHT_EQ, LINE_ENGINE_ROUND_ADVANCES, LINE_EXCHANGE_FREEZE_INVARIANT,
    MergedActionEntry, PreparedActionInput, QUORUM_TIME_FORMAT, QUORUM_WARN_MESSAGE,
    QuorumEntry115, REPLAY_CONTEXT_MODE, REQUIRED_CHAIN_TAG, ReplacedActionVec, SplitOffHookOutput,
    StepCheckpoint115, TimedApplyBlockHooks115, VecDequeSearchResult, apply_block_115,
    apply_block_timed_115,
};
use node115_abci::state::ClockWords;

const EXPECTED_VECTORS: usize = 76;
const EXPECTED_OK: usize = 56;
const EXPECTED_PANICKED: usize = 20;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-009-i3923-apply-block-emulation-115/vectors.jsonl")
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

    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::Int(v) => *v,
            other => panic!("expected u64, got {other:?}"),
        }
    }

    fn as_opt_u64(&self) -> Option<u64> {
        match self {
            JsonVal::Null => None,
            JsonVal::Int(v) => Some(*v),
            other => panic!("expected opt u64, got {other:?}"),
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
                    b'/' => out.push('/'),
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
        let mut out = Vec::new();
        self.skip_ws();
        if self.bytes[self.pos] == b']' {
            self.pos += 1;
            return JsonVal::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return JsonVal::Arr(out);
                }
                other => panic!("expected , or ], got {}", other as char),
            }
        }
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
                    return JsonVal::Obj(map);
                }
                other => panic!("expected , or }}, got {}", other as char),
            }
        }
    }
}

fn parse_json(line: &str) -> JsonVal {
    let mut p = Parser::new(line);
    let v = p.parse_val();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing bytes in json line");
    v
}

fn parse_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2, "hex length mismatch for {N} bytes");
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn fixed_bytes<const N: usize>(tag: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (tag as usize)
            .wrapping_mul(53)
            .wrapping_add(i.wrapping_mul(7))
            .wrapping_add(11) as u8;
    }
    out
}

// ---------------------------------------------------------------------------
// Fixture deserialization & deterministic mock hooks
// ---------------------------------------------------------------------------

fn parse_raw_hash_mode(val: &JsonVal) -> EngineWatermarkMode {
    match val {
        JsonVal::Str(s) if s == "none" => EngineWatermarkMode::None,
        JsonVal::Str(s) if s == "replay" => EngineWatermarkMode::Replay,
        JsonVal::Int(v) => EngineWatermarkMode::Some(*v),
        other => panic!("unexpected raw_hash_mode: {other:?}"),
    }
}

fn parse_history_map(val: &JsonVal) -> HistoryMapRepr {
    match val.get("kind").as_str() {
        "btree" => {
            let tree_kind = val.get("tree_kind").as_str();
            let has_root = tree_kind != "null";
            let height = match tree_kind {
                "two_level" => 1,
                "three_level" => 2,
                _ => 0,
            };
            let mut entries = BTreeMap::new();
            for row in val.get("entries").as_arr() {
                let pair = row.as_arr();
                entries.insert(pair[0].as_u64(), parse_hex::<32>(pair[1].as_str()));
            }
            HistoryMapRepr::BTree {
                has_root,
                height,
                entries,
            }
        }
        "vecdeque" => {
            let cap = val.get("cap").as_u64();
            let head = val.get("head").as_u64();
            let mut entries = Vec::new();
            for row in val.get("entries").as_arr() {
                let pair = row.as_arr();
                entries.push((pair[0].as_u64(), parse_hex::<32>(pair[1].as_str())));
            }
            HistoryMapRepr::VecDeque { cap, head, entries }
        }
        other => panic!("unexpected history map kind: {other}"),
    }
}

fn parse_action_map_state(val: &JsonVal) -> ActionMapState {
    match val.get("kind").as_str() {
        "empty_btree" => ActionMapState::EmptyBTree,
        "non_empty_btree" => ActionMapState::NonEmptyBTree {
            root: val.get("root").as_u64(),
            height: val.get("height").as_u64(),
            len: val.get("len").as_u64(),
        },
        "vecdeque" => ActionMapState::VecDeque {
            cap: val.get("cap").as_u64(),
            ptr: val.get("ptr").as_u64(),
            head: val.get("head").as_u64(),
            len: val.get("len").as_u64(),
        },
        other => panic!("unexpected action map state kind: {other}"),
    }
}

fn parse_quorum_entries(arr: &[JsonVal]) -> Vec<QuorumEntry115> {
    arr.iter()
        .map(|row| QuorumEntry115 {
            height: row.get("height").as_u64(),
            metadata: parse_hex::<64>(row.get("metadata").as_str()),
            digest: parse_hex::<32>(row.get("digest").as_str()),
        })
        .collect()
}

fn parse_post_history_map(val: &JsonVal) -> HistoryMapRepr {
    match val.get("kind").as_str() {
        "btree" => {
            let has_root = val.get("has_root").as_bool();
            let height = val.get("height").as_u64();
            let mut entries = BTreeMap::new();
            for row in val.get("entries").as_arr() {
                let pair = row.as_arr();
                entries.insert(pair[0].as_u64(), parse_hex::<32>(pair[1].as_str()));
            }
            HistoryMapRepr::BTree {
                has_root,
                height,
                entries,
            }
        }
        "vecdeque" => {
            let cap = val.get("cap").as_u64();
            let head = val.get("head").as_u64();
            let mut entries = Vec::new();
            for row in val.get("entries").as_arr() {
                let pair = row.as_arr();
                entries.push((pair[0].as_u64(), parse_hex::<32>(pair[1].as_str())));
            }
            HistoryMapRepr::VecDeque { cap, head, entries }
        }
        other => panic!("unexpected post history map kind: {other}"),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum RecordedHookCall {
    Step(ApplyBlockStep115, StepCheckpoint115),
    BeginBlock {
        clock_words: ClockWords,
        round: u64,
        is_replay: bool,
    },
    AllocOk {
        bytes: u64,
    },
    ApplyActions {
        inputs: Vec<PreparedActionInput>,
    },
    ZipActionResults {
        indexed_headers: Vec<IndexedHeaderRow>,
        result_len: u64,
    },
    MapInsert {
        key: u64,
        value: [u8; 56],
    },
    AfterActions {
        map_state: ActionMapState,
    },
    EndBlock {
        is_replay: bool,
    },
    WarnQuorumAllocCap {
        heights: Vec<u64>,
    },
    VecDequeSearch {
        entries: Vec<(u64, [u8; 32])>,
        height: u64,
    },
    SaveBadAbciState {
        evm_db_path: String,
        state_path: String,
        flag: u32,
    },
    SplitOffRawHistory {
        current: HistoryMapRepr,
        cutoff: u64,
    },
    SplitOffDigestHistory {
        current: HistoryMapRepr,
        cutoff: u64,
    },
    PostApplyBlock,
}

struct VectorHooks<'a> {
    mask: u8,
    observer_words: [u64; 4],
    clock_id: Option<u32>,
    inject: Option<&'a str>,
    split_locally: bool,
    case: &'a JsonVal,
    alloc_idx: u64,
    insert_idx: usize,
    recorded: Vec<RecordedHookCall>,
}

impl<'a> VectorHooks<'a> {
    fn new(case: &'a JsonVal) -> Self {
        Self {
            case,
            mask: 0,
            observer_words: [0, 1 << 63, (1 << 63) + 2, 1],
            clock_id: None,
            inject: None,
            split_locally: false,
            alloc_idx: 0,
            insert_idx: 0,
            recorded: Vec::new(),
        }
    }

    fn boundary(&self, name: &str) {
        if self.inject == Some(name) {
            std::panic::panic_any("injected hook unwind");
        }
    }
}

const START: StepCheckpoint115 = StepCheckpoint115 {
    seconds: 0x644332211,
    nanos: 321_987_654,
};

impl TimedApplyBlockHooks115 for VectorHooks<'_> {
    fn start_clock(&mut self, clock_id: u32) -> StepCheckpoint115 {
        self.boundary("clock");
        assert!(self.clock_id.replace(clock_id).is_none());
        assert!(self.recorded.is_empty());
        START
    }

    fn observer_word(&self) -> u64 {
        // Check the actual preceding hook, even when the observer is absent.
        let index = match self.recorded.last().unwrap() {
            RecordedHookCall::BeginBlock { .. } => 0,
            RecordedHookCall::ApplyActions { .. } => 1,
            RecordedHookCall::EndBlock { .. } => 2,
            RecordedHookCall::PostApplyBlock => 3,
            other => panic!("unexpected observer read after {other:?}"),
        };
        if self.mask & (1 << index) == 0 {
            (1 << 63) + 1
        } else {
            self.observer_words[index]
        }
    }

    fn record_step(&mut self, step: ApplyBlockStep115, checkpoint: &mut StepCheckpoint115) {
        self.boundary(["step1", "step2", "step3", "step4"][step as usize - 1]);
        self.recorded
            .push(RecordedHookCall::Step(step, *checkpoint));
        checkpoint.seconds = START.seconds + step as u64;
        checkpoint.nanos = START.nanos + 7 * step as u32;
    }
}

impl ApplyBlockHooks115 for VectorHooks<'_> {
    fn begin_block(
        &mut self,
        engine: &mut ApplyBlockEngine115,
        clock_words: ClockWords,
        round: u64,
        is_replay: bool,
    ) -> [u8; 24] {
        self.boundary("begin");
        self.recorded.push(RecordedHookCall::BeginBlock {
            clock_words,
            round,
            is_replay,
        });
        if let Some(h) = self.case.get("begin_set_height").as_opt_u64() {
            engine.state_height = h;
        }
        fixed_bytes::<24>(0x11)
    }

    fn alloc_ok(&mut self, bytes: u64) -> bool {
        self.recorded.push(RecordedHookCall::AllocOk { bytes });
        let idx = self.alloc_idx;
        self.alloc_idx += 1;
        self.case.get("fail_alloc_index").as_opt_u64() != Some(idx)
    }

    fn apply_actions(&mut self, inputs: &[PreparedActionInput]) -> u64 {
        self.boundary("actions");
        self.recorded.push(RecordedHookCall::ApplyActions {
            inputs: inputs.to_vec(),
        });
        self.case.get("action_result_len").as_u64()
    }

    fn zip_action_results(
        &mut self,
        indexed_headers: &[IndexedHeaderRow],
        result_len: u64,
    ) -> Vec<Option<MergedActionEntry>> {
        self.boundary("zip");
        self.recorded.push(RecordedHookCall::ZipActionResults {
            indexed_headers: indexed_headers.to_vec(),
            result_len,
        });
        self.case
            .get("merged_items")
            .as_arr()
            .iter()
            .map(|item| match item {
                JsonVal::Null => None,
                obj => Some(MergedActionEntry {
                    key: obj.get("key").as_u64(),
                    value: parse_hex::<56>(obj.get("value").as_str()),
                }),
            })
            .collect()
    }

    fn map_insert(
        &mut self,
        map_state: &mut ActionMapState,
        key: u64,
        value: &[u8; 56],
    ) -> Option<ReplacedActionVec> {
        self.boundary("insert");
        self.recorded
            .push(RecordedHookCall::MapInsert { key, value: *value });
        *map_state = parse_action_map_state(self.case.get("map_c_final"));
        let reps = self.case.get("replaced_vecs").as_arr();
        let idx = self.insert_idx;
        self.insert_idx += 1;
        let rep = reps.get(idx)?;
        match rep {
            JsonVal::Null => None,
            obj => Some(ReplacedActionVec {
                cap: obj.get("cap").as_u64(),
                len: obj.get("len").as_u64(),
            }),
        }
    }

    fn after_actions(&mut self, map_state: ActionMapState) -> [u8; 24] {
        self.boundary("after");
        self.recorded
            .push(RecordedHookCall::AfterActions { map_state });
        fixed_bytes::<24>(0x22)
    }

    fn end_block(
        &mut self,
        engine: &mut ApplyBlockEngine115,
        is_replay: bool,
    ) -> EndBlockHookOutput {
        self.boundary("end");
        self.recorded.push(RecordedHookCall::EndBlock { is_replay });
        if let Some(h) = self.case.get("end_set_height").as_opt_u64() {
            engine.state_height = h;
        }
        if let Some(d) = self.case.get("end_reset_tls_depth").as_opt_u64() {
            engine.tls_block_depth = d;
        }
        EndBlockHookOutput {
            prefix: fixed_bytes::<24>(0x33),
            raw_quorum: parse_quorum_entries(self.case.get("raw_quorum").as_arr()),
            digest_quorum: parse_quorum_entries(self.case.get("digest_quorum").as_arr()),
        }
    }

    fn raw_quorum_once_pending(&self) -> bool {
        self.case.get("once_raw").as_bool()
    }

    fn warn_logger_once_pending(&self) -> bool {
        self.case.get("once_warn").as_bool()
    }

    fn warn_quorum_alloc_cap(&mut self, heights: &[u64]) -> Option<u64> {
        self.recorded.push(RecordedHookCall::WarnQuorumAllocCap {
            heights: heights.to_vec(),
        });
        self.case.get("warn_alloc_cap").as_opt_u64()
    }

    fn vecdeque_search(
        &mut self,
        entries: &[(u64, [u8; 32])],
        height: u64,
    ) -> VecDequeSearchResult {
        self.boundary("search");
        self.recorded.push(RecordedHookCall::VecDequeSearch {
            entries: entries.to_vec(),
            height,
        });
        if let JsonVal::Obj(ov) = self.case.get("vecdeque_search_override")
            && let Some(val) = ov.get(&height.to_string())
        {
            return match val.as_opt_u64() {
                Some(idx) => VecDequeSearchResult::Found(idx),
                None => VecDequeSearchResult::NotFound,
            };
        }
        match entries.iter().position(|(h, _)| *h == height) {
            Some(idx) => VecDequeSearchResult::Found(idx as u64),
            None => VecDequeSearchResult::NotFound,
        }
    }

    fn save_bad_abci_state(&mut self, evm_db_path: &str, state_path: &str, flag: u32) -> u64 {
        self.boundary("save");
        self.recorded.push(RecordedHookCall::SaveBadAbciState {
            evm_db_path: evm_db_path.to_string(),
            state_path: state_path.to_string(),
            flag,
        });
        self.case.get("save_bad_cap").as_u64()
    }

    fn split_off_raw_history(
        &mut self,
        current: &mut HistoryMapRepr,
        cutoff: u64,
    ) -> SplitOffHookOutput {
        self.boundary("raw");
        self.recorded.push(RecordedHookCall::SplitOffRawHistory {
            current: current.clone(),
            cutoff,
        });
        if self.split_locally {
            return current.split_known_shape(cutoff).unwrap();
        }
        SplitOffHookOutput {
            kept: parse_history_map(self.case.get("raw_history_after")),
            btree_drain_steps: self.case.get("raw_btree_drain_steps").as_u64(),
        }
    }

    fn split_off_digest_history(
        &mut self,
        current: &mut HistoryMapRepr,
        cutoff: u64,
    ) -> SplitOffHookOutput {
        self.boundary("digest");
        self.recorded.push(RecordedHookCall::SplitOffDigestHistory {
            current: current.clone(),
            cutoff,
        });
        if self.split_locally {
            return current.split_known_shape(cutoff).unwrap();
        }
        SplitOffHookOutput {
            kept: parse_history_map(self.case.get("digest_history_after")),
            btree_drain_steps: self.case.get("digest_btree_drain_steps").as_u64(),
        }
    }

    fn post_apply_block(&mut self, engine: &mut ApplyBlockEngine115) -> [u8; 128] {
        self.boundary("post");
        self.recorded.push(RecordedHookCall::PostApplyBlock);
        match self.case.get("post_set_freeze") {
            JsonVal::Null => {}
            JsonVal::Str(s) if s == "none" => engine.freeze_height = None,
            JsonVal::Int(v) => engine.freeze_height = Some(*v),
            other => panic!("unexpected post_set_freeze: {other:?}"),
        }
        fixed_bytes::<128>(0x44)
    }
}

fn expected_hook_calls_from_events(
    events: &[ApplyBlockCallEvent115],
    init_raw_history: &HistoryMapRepr,
    init_digest_history: &HistoryMapRepr,
) -> Vec<RecordedHookCall> {
    let mut out = Vec::new();
    for ev in events {
        match ev {
            ApplyBlockCallEvent115::RecordStep { step, checkpoint } => {
                out.push(RecordedHookCall::Step(*step, *checkpoint))
            }
            ApplyBlockCallEvent115::BeginBlock {
                clock_words,
                round,
                is_replay,
            } => out.push(RecordedHookCall::BeginBlock {
                clock_words: *clock_words,
                round: *round,
                is_replay: *is_replay,
            }),
            ApplyBlockCallEvent115::Alloc { bytes } => {
                out.push(RecordedHookCall::AllocOk { bytes: *bytes });
            }
            ApplyBlockCallEvent115::ApplyActions { inputs } => {
                out.push(RecordedHookCall::ApplyActions {
                    inputs: inputs.clone(),
                });
            }
            ApplyBlockCallEvent115::ZipActionResults {
                indexed_headers,
                result_len,
            } => out.push(RecordedHookCall::ZipActionResults {
                indexed_headers: indexed_headers.clone(),
                result_len: *result_len,
            }),
            ApplyBlockCallEvent115::MapInsert { key, value } => {
                out.push(RecordedHookCall::MapInsert {
                    key: *key,
                    value: *value,
                });
            }
            ApplyBlockCallEvent115::AfterActions { map_state, .. } => {
                out.push(RecordedHookCall::AfterActions {
                    map_state: *map_state,
                });
            }
            ApplyBlockCallEvent115::EndBlock { is_replay } => {
                out.push(RecordedHookCall::EndBlock {
                    is_replay: *is_replay,
                });
            }
            ApplyBlockCallEvent115::WarnQuorum { heights } => {
                out.push(RecordedHookCall::WarnQuorumAllocCap {
                    heights: heights.clone(),
                });
            }
            ApplyBlockCallEvent115::VecDequeSearch { height, .. } => {
                let entries = match init_digest_history {
                    HistoryMapRepr::VecDeque { entries, .. } => entries.clone(),
                    HistoryMapRepr::BTree { .. } => {
                        panic!("vecdeque_search expected VecDeque digest_history")
                    }
                };
                out.push(RecordedHookCall::VecDequeSearch {
                    entries,
                    height: *height,
                });
            }
            ApplyBlockCallEvent115::SaveBadAbciState {
                evm_db_path,
                state_path,
                flag,
            } => out.push(RecordedHookCall::SaveBadAbciState {
                evm_db_path: (*evm_db_path).to_string(),
                state_path: (*state_path).to_string(),
                flag: *flag,
            }),
            ApplyBlockCallEvent115::SplitOffRawHistory { cutoff } => {
                out.push(RecordedHookCall::SplitOffRawHistory {
                    current: init_raw_history.clone(),
                    cutoff: *cutoff,
                });
            }
            ApplyBlockCallEvent115::SplitOffDigestHistory { cutoff } => {
                out.push(RecordedHookCall::SplitOffDigestHistory {
                    current: init_digest_history.clone(),
                    cutoff: *cutoff,
                });
            }
            ApplyBlockCallEvent115::PostApplyBlock => {
                out.push(RecordedHookCall::PostApplyBlock);
            }
            _ => {}
        }
    }
    out
}

fn parse_expected_event(val: &JsonVal) -> ApplyBlockCallEvent115 {
    match val.get("op").as_str() {
        "entry_clock" => ApplyBlockCallEvent115::EntryClock {
            clock_id: val.get("clock_id").as_u64() as u32,
        },
        "tls_depth_inc" => ApplyBlockCallEvent115::TlsDepthInc {
            before: val.get("before").as_u64(),
            after: val.get("after").as_u64(),
        },
        "begin_block" => {
            let cw = val.get("clock_words").as_arr();
            ApplyBlockCallEvent115::BeginBlock {
                clock_words: ClockWords {
                    date_word: cw[0].as_u64() as u32,
                    seconds: cw[1].as_u64() as u32,
                    nanos: cw[2].as_u64() as u32,
                },
                round: val.get("round").as_u64(),
                is_replay: val.get("is_replay").as_bool(),
            }
        }
        "alloc" => ApplyBlockCallEvent115::Alloc {
            bytes: val.get("bytes").as_u64(),
        },
        "drop_payload_iter" => ApplyBlockCallEvent115::DropPayloadIter {
            processed: val.get("processed").as_u64(),
        },
        "apply_actions" => ApplyBlockCallEvent115::ApplyActions {
            inputs: val
                .get("inputs")
                .as_arr()
                .iter()
                .map(|row| {
                    let pw = row.get("payload_words").as_arr();
                    PreparedActionInput {
                        data_ptr: row.get("data_ptr").as_u64(),
                        payload_words: [pw[0].as_u64(), pw[1].as_u64(), pw[2].as_u64()],
                    }
                })
                .collect(),
        },
        "zip_action_results" => ApplyBlockCallEvent115::ZipActionResults {
            indexed_headers: val
                .get("indexed_headers")
                .as_arr()
                .iter()
                .map(|row| IndexedHeaderRow {
                    index: row.get("index").as_u64(),
                    prefix: parse_hex::<32>(row.get("prefix").as_str()),
                })
                .collect(),
            result_len: val.get("result_len").as_u64(),
        },
        "map_insert" => ApplyBlockCallEvent115::MapInsert {
            key: val.get("key").as_u64(),
            value: parse_hex::<56>(val.get("value").as_str()),
        },
        "drop_replaced_elem" => ApplyBlockCallEvent115::DropReplacedElem {
            index: val.get("index").as_u64(),
        },
        "dealloc_replaced_vec" => ApplyBlockCallEvent115::DeallocReplacedVec {
            bytes: val.get("bytes").as_u64(),
        },
        "drop_merged_iter" => ApplyBlockCallEvent115::DropMergedIter {
            consumed: val.get("consumed").as_u64(),
        },
        "after_actions" => ApplyBlockCallEvent115::AfterActions {
            iter_tag: val.get("iter_tag").as_u64(),
            map_state: parse_action_map_state(val.get("map_state")),
        },
        "end_block" => ApplyBlockCallEvent115::EndBlock {
            is_replay: val.get("is_replay").as_bool(),
        },
        "tls_depth_dec" => ApplyBlockCallEvent115::TlsDepthDec {
            before: val.get("before").as_u64(),
            after: val.get("after").as_u64(),
        },
        "once_raw_quorum" => ApplyBlockCallEvent115::OnceRawQuorum,
        "utc_now_warn" => ApplyBlockCallEvent115::UtcNowWarn,
        "once_warn_logger" => ApplyBlockCallEvent115::OnceWarnLogger,
        "warn_quorum" => ApplyBlockCallEvent115::WarnQuorum {
            heights: val
                .get("heights")
                .as_arr()
                .iter()
                .map(JsonVal::as_u64)
                .collect(),
        },
        "dealloc_warn_timestamp" => ApplyBlockCallEvent115::DeallocWarnTimestamp {
            bytes: val.get("bytes").as_u64(),
        },
        "record_quorum_digest" => ApplyBlockCallEvent115::RecordQuorumDigest {
            height: val.get("height").as_u64(),
            digest: parse_hex::<32>(val.get("digest").as_str()),
        },
        "dealloc_quorum_heights" => ApplyBlockCallEvent115::DeallocQuorumHeights {
            bytes: val.get("bytes").as_u64(),
        },
        "vecdeque_search" => ApplyBlockCallEvent115::VecDequeSearch {
            height: val.get("height").as_u64(),
            result: match val.get("found").as_opt_u64() {
                Some(idx) => VecDequeSearchResult::Found(idx),
                None => VecDequeSearchResult::NotFound,
            },
        },
        "save_bad_abci_state" => {
            assert_eq!(val.get("evm_db_path").as_str(), BAD_EVM_DB_PATH);
            assert_eq!(val.get("state_path").as_str(), BAD_ABCI_STATE_PATH);
            ApplyBlockCallEvent115::SaveBadAbciState {
                evm_db_path: BAD_EVM_DB_PATH,
                state_path: BAD_ABCI_STATE_PATH,
                flag: val.get("flag").as_u64() as u32,
            }
        }
        "dealloc_save_bad_result" => ApplyBlockCallEvent115::DeallocSaveBadResult {
            bytes: val.get("bytes").as_u64(),
        },
        "split_off_raw_history" => ApplyBlockCallEvent115::SplitOffRawHistory {
            cutoff: val.get("cutoff").as_u64(),
        },
        "drain_raw_history_btree" => ApplyBlockCallEvent115::DrainRawHistoryBTree {
            steps: val.get("steps").as_u64(),
        },
        "dealloc_raw_history_deque" => ApplyBlockCallEvent115::DeallocRawHistoryDeque {
            bytes: val.get("bytes").as_u64(),
        },
        "split_off_digest_history" => ApplyBlockCallEvent115::SplitOffDigestHistory {
            cutoff: val.get("cutoff").as_u64(),
        },
        "drain_digest_history_btree" => ApplyBlockCallEvent115::DrainDigestHistoryBTree {
            steps: val.get("steps").as_u64(),
        },
        "dealloc_digest_history_deque" => ApplyBlockCallEvent115::DeallocDigestHistoryDeque {
            bytes: val.get("bytes").as_u64(),
        },
        "post_apply_block" => ApplyBlockCallEvent115::PostApplyBlock,
        other => panic!("unexpected event op: {other}"),
    }
}

fn parse_expected_panic(val: &JsonVal) -> ApplyBlockPanic115 {
    match val.get("kind").as_str() {
        "freeze_height_below_state" => ApplyBlockPanic115::FreezeHeightBelowState {
            freeze_height: val.get("freeze_height").as_u64(),
            state_height: val.get("state_height").as_u64(),
        },
        "state_frozen" => ApplyBlockPanic115::StateFrozen {
            height: val.get("height").as_u64(),
        },
        "non_advancing_round" => ApplyBlockPanic115::NonAdvancingRound {
            round: val.get("round").as_u64(),
            parent_round: val.get("parent_round").as_u64(),
        },
        "parent_round_mismatch" => ApplyBlockPanic115::ParentRoundMismatch {
            state_round: val.get("state_round").as_u64(),
            parent_round: val.get("parent_round").as_u64(),
        },
        "parent_time_mismatch" => {
            let st = val.get("state_time").as_arr();
            let pt = val.get("parent_time").as_arr();
            ApplyBlockPanic115::ParentTimeMismatch {
                state_time: (st[0].as_u64(), st[1].as_u64()),
                parent_time: (pt[0].as_u64(), pt[1].as_u64()),
            }
        }
        "action_count_mismatch" => ApplyBlockPanic115::ActionCountMismatch {
            header_actions: val.get("header_actions").as_u64(),
            payload_actions: val.get("payload_actions").as_u64(),
        },
        "features_not_ok" => ApplyBlockPanic115::FeaturesNotOk {
            actual: val.get("actual").as_u64() as u8,
        },
        "alloc_error" => ApplyBlockPanic115::AllocError {
            align: val.get("align").as_u64(),
            size: val.get("size").as_u64(),
        },
        "replay_height_mismatch" => ApplyBlockPanic115::ReplayHeightMismatch {
            state_height: val.get("state_height").as_u64(),
            replay_counter: val.get("replay_counter").as_u64(),
        },
        "digest_mismatch" => ApplyBlockPanic115::DigestMismatch {
            quorum_height: val.get("quorum_height").as_u64(),
            computed_digest: parse_hex::<32>(val.get("computed_digest").as_str()),
            quorum_digest: parse_hex::<32>(val.get("quorum_digest").as_str()),
            state_height: val.get("state_height").as_u64(),
        },
        other => panic!("unexpected panic kind: {other}"),
    }
}

fn parse_expected_return(val: &JsonVal) -> ApplyBlockReturn115 {
    ApplyBlockReturn115 {
        begin_block_out: parse_hex::<24>(val.get("begin_block_out").as_str()),
        action_summary_out: parse_hex::<24>(val.get("action_summary_out").as_str()),
        end_block_prefix: parse_hex::<24>(val.get("end_block_prefix").as_str()),
        end_block_raw_quorum_len: val.get("end_block_raw_quorum_len").as_u64(),
        end_block_digest_quorum_len: val.get("end_block_digest_quorum_len").as_u64(),
        post_apply_out: parse_hex::<128>(val.get("post_apply_out").as_str()),
        freeze_changed: val.get("freeze_changed").as_bool(),
    }
}

fn fixture(case: &JsonVal) -> (ApplyBlockEngine115, ApplyBlockInput115) {
    let st_t = case.get("state_time").as_arr();
    let pt_t = case.get("parent_time").as_arr();
    let cw = case.get("clock_words").as_arr();

    let engine = ApplyBlockEngine115 {
        raw_hash_mode: parse_raw_hash_mode(case.get("raw_hash_mode")),
        digest_watermark: case.get("digest_wm").as_opt_u64(),
        state_height: case.get("state_height").as_u64(),
        state_round: case.get("state_round").as_u64(),
        state_parent_time: (st_t[0].as_u64(), st_t[1].as_u64()),
        freeze_height: case.get("freeze_height").as_opt_u64(),
        feature_tag: case.get("feature_tag").as_u64() as u8,
        replay_counter: case.get("replay_counter").as_u64(),
        tls_block_depth: case.get("tls_depth").as_u64(),
        raw_history: parse_history_map(case.get("raw_history")),
        digest_history: parse_history_map(case.get("digest_history")),
    };

    let header_rows = case
        .get("header_rows")
        .as_arr()
        .iter()
        .map(|r| HeaderActionRow {
            prefix: parse_hex::<32>(r.get("prefix").as_str()),
            arc_ptr: r.get("arc_ptr").as_u64(),
        })
        .collect();

    let payload_rows = case
        .get("payload_rows")
        .as_arr()
        .iter()
        .map(|r| match r {
            JsonVal::Null => None,
            arr => {
                let a = arr.as_arr();
                Some([a[0].as_u64(), a[1].as_u64(), a[2].as_u64()])
            }
        })
        .collect();

    let input = ApplyBlockInput115 {
        round: case.get("round").as_u64(),
        parent_round: case.get("parent_round").as_u64(),
        parent_time: (pt_t[0].as_u64(), pt_t[1].as_u64()),
        clock_words: ClockWords {
            date_word: cw[0].as_u64() as u32,
            seconds: cw[1].as_u64() as u32,
            nanos: cw[2].as_u64() as u32,
        },
        header_action_count: case.get("header_action_count").as_u64(),
        payload_action_count: case.get("payload_action_count").as_u64(),
        header_rows,
        payload_rows,
    };

    (engine, input)
}

fn traces(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../research/work-items/RE-009-node115-abci-fast-application")
            .join(name),
    )
    .expect("read apply traces")
}

#[test]
fn apply_block_emulation_115_vectors_match_rust_reconstruction() {
    check_vectors(None, &BTreeMap::new());
}

#[test]
fn monitored_application_matches_all_observer_transitions() {
    let raw = traces("samples.tsv");
    let mut records = BTreeMap::new();
    for row in raw.lines().skip(1) {
        let mut cols = row.split('\t');
        let case = cols.next().unwrap();
        let mask = cols.next().unwrap().parse::<u8>().unwrap();
        let values = cols.next().unwrap();
        assert!(cols.next().is_none());
        assert!(records.insert((case, mask), values).is_none());
    }
    assert_eq!(records.len(), 16 * EXPECTED_VECTORS);
    for mask in 0..16 {
        check_vectors(Some(mask), &records);
    }
}

fn insert_samples(events: &mut Vec<ApplyBlockCallEvent115>, trace: &str) {
    if trace == "-" {
        return;
    }
    for sample in trace.split(',') {
        let mut words = sample.split(':');
        let at = words.next().unwrap().parse().unwrap();
        let step = match words.next().unwrap() {
            "1" => ApplyBlockStep115::BeginBlock,
            "2" => ApplyBlockStep115::DeliverSignedActions,
            "3" => ApplyBlockStep115::EndBlock,
            "4" => ApplyBlockStep115::Commit,
            other => panic!("bad step {other}"),
        };
        let checkpoint = StepCheckpoint115 {
            seconds: words.next().unwrap().parse().unwrap(),
            nanos: words.next().unwrap().parse().unwrap(),
        };
        assert!(words.next().is_none());
        events.insert(at, ApplyBlockCallEvent115::RecordStep { step, checkpoint });
    }
}

#[test]
fn hook_unwind_releases_only_live_depth_guards() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let raw = std::fs::read_to_string(vectors_path()).unwrap();
    let records: Vec<_> = raw.lines().map(parse_json).collect();
    let cases: BTreeMap<_, _> = records
        .iter()
        .map(|r| {
            let c = r.get("case");
            (c.get("id").as_str(), c)
        })
        .collect();
    let mut checked = [0, 0];
    for row in traces("unwind.tsv").lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let [entry, _site, cid, hook, depth, _cleanup] = cols.as_slice() else {
            panic!("bad row {row}")
        };
        // Native-only drop glue and panic helpers have no Rust hook.
        if *hook == "-" {
            continue;
        }
        let monitored = match *entry {
            "5a04e40" => false,
            "5a06600" => true,
            _ => panic!("unexpected body {entry}"),
        };
        let case = cases[cid];
        let (mut engine, input) = fixture(case);
        let mut hooks = VectorHooks::new(case);
        hooks.inject = Some(hook);
        hooks.mask = 15;
        let result = catch_unwind(AssertUnwindSafe(|| {
            if monitored {
                apply_block_timed_115(&mut engine, &input, &mut hooks)
            } else {
                apply_block_115(&mut engine, &input, &mut hooks)
            }
        }));
        let exception = result.expect_err("missed hook");
        assert_eq!(
            exception.downcast_ref::<&str>(),
            Some(&"injected hook unwind"),
            "{row}"
        );
        assert_eq!(
            engine.tls_block_depth,
            depth.parse::<u64>().unwrap(),
            "{row}"
        );
        checked[monitored as usize] += 1;
    }
    assert_eq!(checked, [48, 83]);
}

fn check_vectors(mask: Option<u8>, records: &BTreeMap<(&str, u8), &str>) {
    let raw = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let mut checked = 0usize;
    let mut ok_count = 0usize;
    let mut panic_count = 0usize;

    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let rec = parse_json(line);
        let case = rec.get("case");
        let obs = rec.get("observed");
        let cid = case.get("id").as_str();

        let (mut engine, input) = fixture(case);
        if mask.is_none() && cid == "b01_empty_block_normal" {
            check_pruning_after_demotion(case, engine.clone(), &input);
            check_tree_pruning(case, engine.clone(), &input);
        }

        let init_raw_history = engine.raw_history.clone();
        let init_digest_history = engine.digest_history.clone();

        let mut hooks = VectorHooks::new(case);
        let outcome = if let Some(active) = mask {
            hooks.mask = active;
            apply_block_timed_115(&mut engine, &input, &mut hooks)
        } else {
            apply_block_115(&mut engine, &input, &mut hooks)
        };
        assert_eq!(hooks.clock_id, mask.map(|_| 1), "{cid}");

        // Verify result or exact panic
        match obs.get("outcome").as_str() {
            "ok" => {
                ok_count += 1;
                let expected_ret = parse_expected_return(obs.get("ret"));
                assert_eq!(
                    outcome.result,
                    Ok(expected_ret),
                    "return struct mismatch on {cid}"
                );
            }
            "panicked" => {
                panic_count += 1;
                let expected_panic = parse_expected_panic(obs.get("panic"));
                assert_eq!(
                    outcome.result,
                    Err(expected_panic),
                    "panic mismatch on {cid}"
                );
            }
            other => panic!("unexpected outcome {other} on {cid}"),
        }

        // Verify ALL 11 ApplyBlockEngine115 post-state fields
        let post_st_t = obs.get("post_state_time").as_arr();
        assert_eq!(
            engine.raw_hash_mode,
            parse_raw_hash_mode(obs.get("post_raw_hash_mode")),
            "post_raw_hash_mode mismatch on {cid}"
        );
        assert_eq!(
            engine.digest_watermark,
            obs.get("post_digest_wm").as_opt_u64(),
            "post_digest_wm mismatch on {cid}"
        );
        assert_eq!(
            engine.state_height,
            obs.get("post_state_height").as_u64(),
            "post_state_height mismatch on {cid}"
        );
        assert_eq!(
            engine.state_round,
            obs.get("post_state_round").as_u64(),
            "post_state_round mismatch on {cid}"
        );
        assert_eq!(
            engine.state_parent_time,
            (post_st_t[0].as_u64(), post_st_t[1].as_u64()),
            "post_state_time mismatch on {cid}"
        );
        assert_eq!(
            engine.freeze_height,
            obs.get("post_freeze_height").as_opt_u64(),
            "post_freeze_height mismatch on {cid}"
        );
        assert_eq!(
            engine.feature_tag,
            obs.get("post_feature_tag").as_u64() as u8,
            "post_feature_tag mismatch on {cid}"
        );
        assert_eq!(
            engine.tls_block_depth,
            obs.get("post_tls_depth").as_u64(),
            "post_tls_depth mismatch on {cid}"
        );
        assert_eq!(
            engine.replay_counter,
            obs.get("post_replay_counter").as_u64(),
            "post_replay_counter mismatch on {cid}"
        );
        assert_eq!(
            engine.raw_history,
            parse_post_history_map(obs.get("post_raw_history")),
            "post_raw_history mismatch on {cid}"
        );
        assert_eq!(
            engine.digest_history,
            parse_post_history_map(obs.get("post_digest_history")),
            "post_digest_history mismatch on {cid}"
        );

        // Verify every single ordered callee event and all its arguments
        let mut expected_events: Vec<ApplyBlockCallEvent115> = obs
            .get("events")
            .as_arr()
            .iter()
            .map(parse_expected_event)
            .collect();
        if let Some(mask) = mask {
            insert_samples(&mut expected_events, records[&(cid, mask)]);
        }
        assert_eq!(
            outcome.events, expected_events,
            "event trace mismatch on {cid}"
        );

        // Independently verify every argument actually delivered to ApplyBlockHooks115 callbacks
        let expected_hook_calls = expected_hook_calls_from_events(
            &expected_events,
            &init_raw_history,
            &init_digest_history,
        );
        assert_eq!(
            hooks.recorded, expected_hook_calls,
            "hook callback args mismatch on {cid}"
        );

        // RE-009-node115-abci-fast-application, b01 mask 15. All ones
        // is not the absent word, so all four sites record a step.
        if mask == Some(15) && cid == "b01_empty_block_normal" {
            let (mut state, input) = fixture(case);
            let mut maximum = VectorHooks::new(case);
            maximum.mask = 15;
            maximum.observer_words = [u64::MAX; 4];
            let observed = apply_block_timed_115(&mut state, &input, &mut maximum);
            assert_eq!(observed, outcome);
            assert_eq!(state, engine);
            assert_eq!(maximum.recorded, hooks.recorded);
        }

        checked += 1;
    }

    assert_eq!(checked, EXPECTED_VECTORS, "vector count mismatch");
    assert_eq!(ok_count, EXPECTED_OK, "ok count mismatch");
    assert_eq!(panic_count, EXPECTED_PANICKED, "panicked count mismatch");
}

#[test]
fn apply_block_115_constants_and_helpers_match_binary_anchors() {
    assert_eq!(REQUIRED_CHAIN_TAG, 3);
    assert_eq!(REPLAY_CONTEXT_MODE, 2);
    assert_eq!(ACTION_ARC_DATA_OFFSET, 0x10);
    assert_eq!(BAD_EVM_DB_PATH, "/tmp/evm_db_bad_abci_digest");
    assert_eq!(BAD_ABCI_STATE_PATH, "/tmp/abci_state_bad_abci_digest.rmp");
    assert_eq!(QUORUM_WARN_MESSAGE, "new abci digests reached quorum");
    assert_eq!(QUORUM_TIME_FORMAT, "%Y-%m-%dT%H:%M:%S%.3fZ");
    assert_eq!(LINE_EXCHANGE_FREEZE_INVARIANT, 607);
    assert_eq!(LINE_ENGINE_NOT_FROZEN, 168);
    assert_eq!(LINE_ENGINE_ROUND_ADVANCES, 169);
    assert_eq!(LINE_ENGINE_PARENT_ROUND_EQ, 170);
    assert_eq!(LINE_ENGINE_PARENT_TIME_EQ, 171);
    assert_eq!(LINE_ENGINE_ACTION_COUNT_EQ, 172);
    assert_eq!(LINE_ENGINE_FEATURES_OK, 175);
    assert_eq!(LINE_ENGINE_REPLAY_HEIGHT_EQ, 262);
    assert_eq!(LINE_ENGINE_DIGEST_MISMATCH, 431);

    assert_eq!(ActionMapState::EmptyBTree.into_iter_tag(), 0);
    assert_eq!(
        ActionMapState::NonEmptyBTree {
            root: 1,
            height: 0,
            len: 1
        }
        .into_iter_tag(),
        1
    );
    assert_eq!(
        ActionMapState::VecDeque {
            cap: 0,
            ptr: 8,
            head: 0,
            len: 0
        }
        .into_iter_tag(),
        2
    );

    let mut mode = EngineWatermarkMode::Replay;
    assert!(mode.is_replay());
    mode.observe_max(999);
    assert_eq!(mode, EngineWatermarkMode::Replay);
}

fn check_pruning_after_demotion(
    case: &JsonVal,
    mut engine: ApplyBlockEngine115,
    input: &ApplyBlockInput115,
) {
    let tree = |n: u64| HistoryMapRepr::BTree {
        has_root: true,
        height: 1,
        entries: (0..n).map(|k| (k, [k as u8; 32])).collect(),
    };
    engine.raw_history = tree(50);
    engine.digest_history = tree(50);
    engine.raw_hash_mode = EngineWatermarkMode::Some(30);
    engine.digest_watermark = Some(18);
    let mut hooks = VectorHooks::new(case);
    hooks.split_locally = true;
    let out = apply_block_115(&mut engine, input, &mut hooks);
    out.result.unwrap();
    use ApplyBlockCallEvent115::*;
    assert!(
        out.events.ends_with(&[
            SplitOffRawHistory { cutoff: 31 },
            DeallocRawHistoryDeque { bytes: 1240 },
            SplitOffDigestHistory { cutoff: 19 },
            DeallocDigestHistoryDeque { bytes: 760 },
            PostApplyBlock,
        ]),
        "{:?}",
        out.events
    );
    for (map, start) in [(engine.raw_history, 31u64), (engine.digest_history, 19)] {
        assert_eq!(
            map,
            HistoryMapRepr::VecDeque {
                cap: 50 - start,
                head: 0,
                entries: (start..50).map(|k| (k, [k as u8; 32])).collect()
            }
        );
    }
}

#[test]
fn history_split_boundaries() {
    for cutoff in [18, 32] {
        let mut tree = HistoryMapRepr::BTree {
            has_root: true,
            height: 1,
            entries: (0..50).map(|k| (k, [0; 32])).collect(),
        };
        let before = tree.clone();
        assert!(tree.split_to_deques(cutoff).is_none());
        assert_eq!(tree, before);
    }
    let mut ring = HistoryMapRepr::VecDeque {
        cap: 4,
        head: 3,
        entries: vec![(1, [1; 32]), (2, [2; 32]), (u64::MAX, [3; 32])],
    };
    let split = ring.split_to_deques(u64::MAX).unwrap();
    assert_eq!(
        ring,
        HistoryMapRepr::VecDeque {
            cap: 4,
            head: 3,
            entries: vec![(1, [1; 32]), (2, [2; 32])]
        }
    );
    assert_eq!(
        split.kept,
        HistoryMapRepr::VecDeque {
            cap: 1,
            head: 0,
            entries: vec![(u64::MAX, [3; 32])]
        }
    );
}

fn history_tree(start: u64, end: u64, height: u64) -> HistoryMapRepr {
    HistoryMapRepr::BTree {
        has_root: true,
        height,
        entries: (start..end).map(|k| (k, [k as u8; 32])).collect(),
    }
}

fn check_tree_pruning(case: &JsonVal, mut engine: ApplyBlockEngine115, input: &ApplyBlockInput115) {
    engine.raw_history = history_tree(0, 64, 1);
    engine.digest_history = history_tree(0, 63, 1);
    engine.raw_hash_mode = EngineWatermarkMode::Some(31);
    engine.digest_watermark = Some(32);
    let mut hooks = VectorHooks::new(case);
    hooks.split_locally = true;
    let out = apply_block_115(&mut engine, input, &mut hooks);
    out.result.unwrap();
    use ApplyBlockCallEvent115::*;
    assert!(out.events.ends_with(&[
        SplitOffRawHistory { cutoff: 32 },
        DrainRawHistoryBTree { steps: 32 },
        SplitOffDigestHistory { cutoff: 33 },
        DrainDigestHistoryBTree { steps: 33 },
        PostApplyBlock,
    ]));
    assert_eq!(engine.raw_history, history_tree(32, 64, 1));
    assert_eq!(
        engine.digest_history,
        HistoryMapRepr::VecDeque {
            cap: 30,
            head: 0,
            entries: (33..63).map(|k| (k, [k as u8; 32])).collect(),
        }
    );
}

#[test]
fn shallow_history_split() {
    for n in [32, 63, 64, 70] {
        for at in 0..=n {
            let expected = |a, b| {
                if b - a >= 32 {
                    history_tree(a, b, 1)
                } else {
                    HistoryMapRepr::VecDeque {
                        cap: b - a,
                        head: 0,
                        entries: (a..b).map(|k| (k, [k as u8; 32])).collect(),
                    }
                }
            };
            let mut prefix = history_tree(0, n, 1);
            let split = prefix.split_known_shape(at).unwrap();
            assert_eq!(prefix, expected(0, at));
            assert_eq!(split.kept, expected(at, n));
            assert_eq!(split.btree_drain_steps, if at <= 31 { 0 } else { at });
        }
    }
}

#[test]
fn height_two_partitions() {
    for n in [144, 200, 300, 400] {
        for cut in 0..=n {
            let mut prefix = history_tree(0, n, 2);
            let unresolved = |len| (71..=143).contains(&len);
            let split = prefix.split_known_shape(cut);
            if unresolved(cut) || unresolved(n - cut) {
                assert!(split.is_none());
                assert_eq!(prefix, history_tree(0, n, 2));
                continue;
            }
            let split = split.unwrap();
            assert_eq!(split.btree_drain_steps, if cut >= 32 { cut } else { 0 });
            for (map, start, end) in [(prefix, 0, cut), (split.kept, cut, n)] {
                let len = end - start;
                if len < 32 {
                    assert_eq!(
                        map,
                        HistoryMapRepr::VecDeque {
                            cap: len,
                            head: 0,
                            entries: (start..end).map(|k| (k, [k as u8; 32])).collect(),
                        }
                    );
                } else {
                    assert_eq!(map, history_tree(start, end, if len < 71 { 1 } else { 2 }));
                }
            }
        }
    }
}

#[test]
fn history_leaf_occupancy() {
    // Same 167 rows. A cut at separator 12 (key 83) leaves it on the right.
    for (cut, a, b) in [(83, 1, 2), (84, 2, 1)] {
        let mut tree = history_tree(0, 167, 2);
        assert!(tree.split_known_shape(cut).is_none());
        let out = tree.split_with_leaf_counts(cut, &[6; 24]).unwrap();
        assert_eq!(tree, history_tree(0, cut, a));
        assert_eq!(out.kept, history_tree(cut, 167, b));
        assert_eq!(out.btree_drain_steps, cut);

        let mut dense = history_tree(0, 167, 2);
        let out = dense.split_with_leaf_counts(cut, &[11; 14]).unwrap();
        assert_eq!(dense, history_tree(0, cut, 1));
        assert_eq!(out.kept, history_tree(cut, 167, 1));
    }
    for bad in [&[4; 24][..], &[12; 24], &[6; 23], &[6; 25], &[]] {
        let mut tree = history_tree(0, 167, 2);
        assert!(tree.split_with_leaf_counts(83, bad).is_none());
        assert_eq!(tree, history_tree(0, 167, 2));
    }
}

#[test]
fn history_suffix_repair() {
    // At cut 2 the first leaf has four keys, so 4+1+6 fits.
    // At cut 1 it has five and needs one key from the neighbor.
    for (cut, expected, count) in [
        (0, [6, 6], 24),
        (1, [6, 5], 24),
        (2, [11, 6], 23),
        (6, [7, 6], 23),
        (7, [6, 6], 23),
    ] {
        let mut leaves = vec![6; 24];
        let mut tree = history_tree(0, 167, 2);
        let first = tree.split_tracking_suffix(cut, &mut leaves).unwrap();
        assert_eq!(first.kept, history_tree(cut, 167, 2));
        assert_eq!(leaves.len(), count);
        assert_eq!(leaves[..2], expected);
        let mut tree = first.kept;
        let second = tree.split_tracking_suffix(84, &mut leaves).unwrap();
        assert_eq!(second.kept, history_tree(84, 167, 1));
        assert!(leaves.is_empty());
    }
    let mut tree = history_tree(0, 167, 2);
    let mut invalid = vec![6; 24];
    invalid[0] = 4;
    invalid[1] = 8;
    let original = invalid.clone();
    assert!(tree.split_tracking_suffix(83, &mut invalid).is_none());
    assert_eq!(tree, history_tree(0, 167, 2));
    assert_eq!(invalid, original);
    let mut leaves = vec![6; 24];
    let out = tree.split_tracking_suffix(u64::MAX, &mut leaves).unwrap();
    assert!(leaves.is_empty());
    assert_eq!(out.btree_drain_steps, 167);
}

#[test]
fn history_tree_write() {
    for slot in 0..=11 {
        let mut leaves = vec![11; 12];
        let mut tree = history_tree(0, 144, 1);
        let key = 132 + slot;
        if let HistoryMapRepr::BTree { entries, .. } = &mut tree {
            entries.remove(&key);
        }
        assert_eq!(tree.write_tree_row(key, [key as u8; 32], &mut leaves), Some(None));
        assert_eq!(tree, history_tree(0, 144, 2));
        let expected = match slot {
            0..=4 | 6 => [5, 6],
            _ => [6, 5],
        };
        assert_eq!(leaves[11..], expected);
        let shape = leaves.clone();
        assert_eq!(tree.write_tree_row(11, [42; 32], &mut leaves), Some(Some([11; 32])));
        assert_eq!(leaves, shape);
    }
    for n in [77, 78] {
        let mut leaves = vec![11; n];
        let end = n as u64 * 12 - 1;
        let mut tree = history_tree(0, end, 2);
        if n == 78 {
            assert_eq!(tree.write_tree_row(end, [0; 32], &mut leaves), None);
            assert_eq!(tree, history_tree(0, end, 2));
            assert_eq!(leaves, vec![11; n]);
        } else {
            assert_eq!(tree.write_tree_row(end, [0; 32], &mut leaves), Some(None));
            assert_eq!(leaves[n - 1..], [6, 5]);
        }
    }
}

#[test]
fn history_tree_retention() {
    let mut tree = history_tree(0, 49, 1);
    let mut leaves = vec![6, 6, 6, 6, 6, 6, 7];
    assert_eq!(tree.publish_tree_row(49, [49; 32], &mut leaves), Some((None, None)));
    assert_eq!(tree.publish_tree_row(50, [50; 32], &mut leaves), Some((None, Some(1))));
    assert_eq!(tree, history_tree(1, 51, 1));
    assert_eq!(leaves, [6, 5, 6, 6, 6, 6, 9]);
    // A new minimum is itself discarded. The suffix still undergoes repair.
    assert_eq!(tree.publish_tree_row(0, [0; 32], &mut leaves), Some((None, Some(1))));
    assert_eq!(tree, history_tree(1, 51, 1));
    assert_eq!(leaves, [6, 5, 6, 6, 6, 6, 9]);
    let mut tree = history_tree(0, 167, 2);
    let mut leaves = vec![6; 24];
    assert_eq!(
        tree.publish_tree_row(166, [99; 32], &mut leaves),
        Some((Some([166; 32]), Some(117)))
    );
    assert_eq!(leaves, [8, 6, 6, 6, 6, 6, 6]);
    assert_eq!(tree.publish_tree_row(166, [166; 32], &mut leaves), Some((Some([99; 32]), None)));
    assert_eq!(tree, history_tree(117, 167, 1));
}

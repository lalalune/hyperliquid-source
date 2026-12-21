//! Differential integration tests cross-checking every emulated node #115 vector
//! of `tracker_record_vote` twins `0x27606d0` / `0x2760bc0` (and companion
//! `0x27605d0` / `0x27604d0`) in
//! `research/work-items/RE-009-i3923-tracker-record-vote-emulation-115/vectors.jsonl`
//! directly against `src/node115-abci/src/hash_signature_tracker`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use node115_abci::checkpoint_replay_fixture::{
    ACTION_TAG_ABCI_DIGEST_VOTE, ExternalDigestVote, SupportContext,
};
use node115_abci::digest_vote_admission::{Candidate, HeightEntry};
use node115_abci::hash_signature_tracker::{
    HashSignatureTracker, TRACKER_RECORD_ERR_UNAUTHORIZED_TAG, TRACKER_RECORD_OK_TAG,
    TrackerRecordTwin, TrackerRecordVoteError, TrackerRecordVoteHooks, TrackerVoteCallEvent,
    TrackerVoteMessage, TrackerVoteRecord, TrackerVoteReport,
};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../research/work-items/RE-009-i3923-tracker-record-vote-emulation-115/vectors.jsonl",
    )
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
    fn as_opt_str(&self) -> Option<&str> {
        match self {
            JsonVal::Null => None,
            JsonVal::Str(s) => Some(s),
            other => panic!("expected opt str, got {other:?}"),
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
// Deterministic fixture generators matching verify.py verbatim
// ---------------------------------------------------------------------------

fn msg_hash() -> [u8; 32] {
    std::array::from_fn(|i| (0x31usize.wrapping_mul(i).wrapping_add(5)) as u8)
}

fn preset_boundary_hash() -> [u8; 32] {
    std::array::from_fn(|i| (0x67usize.wrapping_mul(i).wrapping_add(0x19)) as u8)
}

fn check_key() -> [u8; 32] {
    std::array::from_fn(|i| (0x9Dusize.wrapping_add(11 * i)) as u8)
}

fn sig_bytes() -> [u8; 64] {
    std::array::from_fn(|i| (0x5Ausize.wrapping_add(3 * i)) as u8)
}

fn block_payload_for(kind: &str) -> [u8; 0x48] {
    match kind {
        "a" => std::array::from_fn(|i| (0x21usize.wrapping_mul(i).wrapping_add(1)) as u8),
        "b" => std::array::from_fn(|i| (0x53usize.wrapping_mul(i).wrapping_add(0x17)) as u8),
        other => panic!("unknown block_kind {other}"),
    }
}

fn addr20(n: u64) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0] = (0x10u64.wrapping_add(n.wrapping_mul(7))) as u8;
    out[1] = 0xA0;
    out[2] = n as u8;
    for j in 0..17 {
        out[3 + j] = (n.wrapping_mul(13).wrapping_add((j as u64).wrapping_mul(29))) as u8;
    }
    out
}

fn old_hash_for(kind: &str) -> [u8; 32] {
    let mut h = msg_hash();
    match kind {
        "same" => h,
        "diff_b0" => {
            h[0] ^= 0x80;
            h
        }
        "diff_b15" => {
            h[15] ^= 0x01;
            h
        }
        "diff_b16" => {
            h[16] ^= 0x40;
            h
        }
        "diff_b31" => {
            h[31] ^= 0x01;
            h
        }
        other => panic!("unknown old_kind {other}"),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode_exact<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

struct CaseHooks {
    pred: bool,
    signer: Option<[u8; 20]>,
    check_tag: u16,
    prior_cap: Option<u64>,
    old_hash: Option<[u8; 32]>,
    once: bool,
    prune_cap: u64,
}

impl TrackerRecordVoteHooks for CaseHooks {
    fn predicate(&mut self, _flag: u32, _signature: &[u8; 64]) -> bool {
        self.pred
    }

    fn recover_signer(&mut self, _signature: &[u8; 64]) -> Option<[u8; 20]> {
        self.signer
    }

    fn check_key(&mut self, _signature: &[u8; 64]) -> Result<[u8; 32], u16> {
        if self.check_tag == TRACKER_RECORD_OK_TAG {
            Ok(check_key())
        } else {
            Err(self.check_tag)
        }
    }

    fn prior_lookup(&mut self, _height: u64, _hash: &[u8; 32]) -> Option<u64> {
        self.prior_cap
    }

    fn insert_vote(
        &mut self,
        _height: u64,
        _hash: &[u8; 32],
        _record: TrackerVoteRecord,
        _block_payload: &[u8; 0x48],
    ) -> Option<[u8; 32]> {
        self.old_hash
    }

    fn once_pending(&self) -> bool {
        self.once
    }

    fn prune_returned_cap(&mut self, _cutoff: u64) -> u64 {
        self.prune_cap
    }
}

fn event_to_canonical(ev: &TrackerVoteCallEvent) -> String {
    match ev {
        TrackerVoteCallEvent::Predicate { flag } => format!("predicate:{flag}"),
        TrackerVoteCallEvent::Recover => "recover".to_string(),
        TrackerVoteCallEvent::Check => "check".to_string(),
        TrackerVoteCallEvent::DropCheckErr => "drop_check".to_string(),
        TrackerVoteCallEvent::PriorLookup { height, hash } => {
            format!("prior:{height}:{}", hex_encode(hash))
        }
        TrackerVoteCallEvent::Report { code, line } => format!("report:{code}:{line}"),
        TrackerVoteCallEvent::DeallocPrior { bytes, .. } => format!("dealloc_prior:{bytes}"),
        TrackerVoteCallEvent::Insert {
            height,
            hash,
            record,
            block_payload,
        } => {
            let chk_tag = u8::from(record.checked_key.is_some());
            let chk_hex = record
                .checked_key
                .map(|k| hex_encode(&k))
                .unwrap_or_else(|| "none".to_string());
            let who_tag = u8::from(record.member_signer.is_some());
            let who_hex = record
                .member_signer
                .map(|a| hex_encode(&a))
                .unwrap_or_else(|| "none".to_string());
            format!(
                "insert:{height}:{}:{chk_tag}:{chk_hex}:{who_tag}:{who_hex}:{}",
                hex_encode(hash),
                hex_encode(block_payload)
            )
        }
        TrackerVoteCallEvent::OnceInit => "once".to_string(),
        TrackerVoteCallEvent::ScheduleInsert { height, line } => {
            format!("schedule_insert:{height}:{line}")
        }
        TrackerVoteCallEvent::PruneBelow { cutoff, line } => {
            format!("prune_below:{cutoff}:{line}")
        }
        TrackerVoteCallEvent::DeallocPruned { bytes, .. } => format!("dealloc_pruned:{bytes}"),
        TrackerVoteCallEvent::DropOld => "drop_old".to_string(),
    }
}

fn json_event_to_canonical(ev: &JsonVal) -> String {
    let arr = ev.as_arr();
    match arr[0].as_str() {
        "predicate" => format!("predicate:{}", arr[1].as_u64()),
        "recover" => "recover".to_string(),
        "check" => "check".to_string(),
        "drop_check" => "drop_check".to_string(),
        "prior" => format!("prior:{}:{}", arr[1].as_u64(), arr[2].as_str()),
        "report" => format!("report:{}:{}", arr[1].as_u64(), arr[2].as_u64()),
        "dealloc_prior" => format!("dealloc_prior:{}", arr[1].as_u64()),
        "insert" => format!(
            "insert:{}:{}:{}:{}:{}:{}:{}",
            arr[1].as_u64(),
            arr[2].as_str(),
            arr[3].as_u64(),
            arr[4].as_opt_str().unwrap_or("none"),
            arr[5].as_u64(),
            arr[6].as_opt_str().unwrap_or("none"),
            arr[7].as_str(),
        ),
        "once" => "once".to_string(),
        "schedule_insert" => format!("schedule_insert:{}:{}", arr[1].as_u64(), arr[2].as_u64()),
        "prune_below" => format!("prune_below:{}:{}", arr[1].as_u64(), arr[2].as_u64()),
        "dealloc_pruned" => format!("dealloc_pruned:{}", arr[1].as_u64()),
        "drop_old" => "drop_old".to_string(),
        other => panic!("unexpected json event {other}"),
    }
}

fn verify_one_twin(case: &JsonVal, obs: &JsonVal, twin: TrackerRecordTwin) {
    let cid = case.get("id").as_str();
    assert_eq!(obs.get("outcome").as_str(), "ok", "{cid} {twin:?}");

    let mut tracker = HashSignatureTracker::new();
    tracker.max_watermark = case.get("init_wm").as_u64();
    tracker.seal_marker = case.get("sealed").as_u64() != 0;
    tracker.boundary_digest = case
        .get("init_boundary_digest")
        .as_bool()
        .then(preset_boundary_hash);

    let msg = TrackerVoteMessage {
        height: case.get("height").as_u64(),
        hash: msg_hash(),
        signature: sig_bytes(),
        block_payload: block_payload_for(case.get("block_kind").as_str()),
        flag: case.get("flag").as_u64() as u32,
    };
    let validators: BTreeSet<[u8; 20]> = case
        .get("members")
        .as_arr()
        .iter()
        .map(|v| addr20(v.as_u64()))
        .collect();
    let boundary = case.get("boundary").as_u64();

    let mut hooks = CaseHooks {
        pred: case.get("pred").as_u64() != 0,
        signer: case.get("signer").as_opt_u64().map(addr20),
        check_tag: case.get("check_tag").as_u64() as u16,
        prior_cap: case.get("prior_cap").as_opt_u64(),
        old_hash: case.get("old_kind").as_opt_str().map(old_hash_for),
        once: case.get("once").as_u64() != 0,
        prune_cap: case.get("prune_cap").as_u64(),
    };

    let out = tracker.record_vote_115(twin, &msg, &validators, boundary, &mut hooks);

    // 1. Wire discriminant & bool result parity
    let obs_word = obs.get("out_word").as_u64() as u16;
    match out.result {
        Ok(replaced) => {
            assert_eq!(obs_word, TRACKER_RECORD_OK_TAG, "{cid} {twin:?}");
            assert_eq!(
                obs.get("out_flag").as_opt_u64(),
                Some(u64::from(replaced)),
                "{cid} {twin:?}"
            );
        }
        Err(err) => {
            assert_eq!(err, TrackerRecordVoteError::Unauthorized, "{cid} {twin:?}");
            assert_eq!(obs_word, err.wire_tag(), "{cid} {twin:?}");
            assert_eq!(
                obs_word, TRACKER_RECORD_ERR_UNAUTHORIZED_TAG,
                "{cid} {twin:?}"
            );
            assert_eq!(obs.get("out_flag").as_opt_u64(), None, "{cid} {twin:?}");
        }
    }

    // 2. Tracker post-state parity (+0x80 watermark, +0x90 seal_marker, +0x91..+0xb2 boundary_digest)
    assert_eq!(
        tracker.max_watermark,
        obs.get("watermark").as_u64(),
        "{cid} {twin:?}: watermark mismatch"
    );
    assert_eq!(
        tracker.seal_marker,
        obs.get("sealed").as_u64() != 0,
        "{cid} {twin:?}: sealed mismatch"
    );
    let obs_bd = obs
        .get("boundary_digest")
        .as_opt_str()
        .map(hex_decode_exact::<32>);
    assert_eq!(
        tracker.boundary_digest, obs_bd,
        "{cid} {twin:?}: boundary_digest mismatch"
    );
    assert_eq!(
        u64::from(tracker.boundary_digest.is_some()),
        obs.get("boundary_digest_tag").as_u64(),
        "{cid} {twin:?}: boundary_digest_tag mismatch"
    );

    // 3. Reports parity (including twin-specific report code 10 vs 11 and line 107 / 123)
    let obs_reports: Vec<TrackerVoteReport> = obs
        .get("reports")
        .as_arr()
        .iter()
        .map(|r| {
            let a = r.as_arr();
            TrackerVoteReport {
                code: a[0].as_u64() as u32,
                line: a[1].as_u64() as u32,
            }
        })
        .collect();
    assert_eq!(out.reports, obs_reports, "{cid} {twin:?}: reports mismatch");

    // 4. Exact ordered call-event parity (predicate, recover, check, drop_check, prior, report,
    //    dealloc_prior, insert [54-byte record + 0x48-byte block], once, schedule_insert,
    //    prune_below, dealloc_pruned, drop_old)
    let rust_events: Vec<String> = out.events.iter().map(event_to_canonical).collect();
    let obs_events: Vec<String> = obs
        .get("events")
        .as_arr()
        .iter()
        .map(json_event_to_canonical)
        .collect();
    assert_eq!(
        rust_events, obs_events,
        "{cid} {twin:?}: ordered callee trace mismatch"
    );

    // 5. Outcome metadata parity (prune_cutoff and sealed_now)
    let obs_prune_cutoff = obs.get("events").as_arr().iter().find_map(|ev| {
        let a = ev.as_arr();
        (a[0].as_str() == "prune_below").then(|| a[1].as_u64())
    });
    assert_eq!(
        out.prune_cutoff, obs_prune_cutoff,
        "{cid} {twin:?}: prune_cutoff mismatch"
    );
    let expected_sealed_now = matches!(out.result, Ok(true)) && msg.height == boundary;
    assert_eq!(
        out.sealed_now, expected_sealed_now,
        "{cid} {twin:?}: sealed_now mismatch"
    );
}

#[test]
fn all_emulated_node115_tracker_record_vote_vectors_match_both_twins() {
    let text = std::fs::read_to_string(vectors_path())
        .expect("vectors.jsonl must exist in RE-009-i3923-tracker-record-vote-emulation-115");

    let mut total = 0usize;
    let mut ok_true = 0usize;
    let mut ok_false = 0usize;
    let mut err_unauth = 0usize;

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        total += 1;
        let row = parse_json_line(line);
        let case = row.get("case");
        let obs_a = row.get("observed_twin_a");
        let obs_b = row.get("observed_twin_b");

        verify_one_twin(case, obs_a, TrackerRecordTwin::TwinA);
        verify_one_twin(case, obs_b, TrackerRecordTwin::TwinB);

        match obs_a.get("out_word").as_u64() as u16 {
            TRACKER_RECORD_ERR_UNAUTHORIZED_TAG => err_unauth += 1,
            TRACKER_RECORD_OK_TAG if obs_a.get("out_flag").as_opt_u64() == Some(1) => ok_true += 1,
            TRACKER_RECORD_OK_TAG => ok_false += 1,
            other => panic!("unexpected out_word {other:#x}"),
        }
    }

    assert_eq!(total, 77, "expected all 77 emulated #115 vectors");
    assert!(ok_true > 0 && ok_false > 0 && err_unauth > 0);
}

#[test]
fn schedule_selection_clears_boundary_digest_only_on_matching_seal_target() {
    let support = SupportContext {
        weights_32: BTreeMap::from([([1; 32], 1)]),
        fraction_20: 0.0,
        eligible_20: BTreeSet::from([[1; 20]]),
        stored_total_20: 1,
    };

    // 1. record_vote path: matching watermark (not height) preserves boundary_digest;
    //    matching transitioning height sets seal_marker = true and clears boundary_digest = None.
    let mut t = HashSignatureTracker::new();
    t.max_watermark = 100;
    t.boundary_digest = Some(preset_boundary_hash());
    let non_matching_vote = ExternalDigestVote {
        action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
        height: 7,
        digest: msg_hash(),
        voter_32: Some(([1; 32], true)),
        voter_20: Some(([1; 20], true)),
    };
    let r1 = t
        .record_vote(&non_matching_vote, &support, Some(100))
        .expect("valid vote tag");
    assert!(r1.selected_transition);
    assert!(!r1.sealed_now);
    assert!(!t.seal_marker);
    assert_eq!(t.boundary_digest, Some(preset_boundary_hash()));

    let matching_vote = ExternalDigestVote {
        action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
        height: 50_001,
        digest: msg_hash(),
        voter_32: Some(([1; 32], true)),
        voter_20: Some(([1; 20], true)),
    };
    let r2 = t
        .record_vote(&matching_vote, &support, Some(50_001))
        .expect("valid vote tag");
    assert!(r2.selected_transition);
    assert!(r2.sealed_now);
    assert!(t.seal_marker);
    assert_eq!(t.boundary_digest, None);

    // 2. recheck_candidates_with_seal_target path: same atomic clear on matching seal_target.
    let mut t2 = HashSignatureTracker::new();
    t2.max_watermark = 200;
    t2.boundary_digest = Some(preset_boundary_hash());
    let cand = Candidate {
        keys32: BTreeSet::from([[1; 32]]),
        keys20: BTreeSet::from([[1; 20]]),
    };
    t2.snapshot.insert(
        42,
        HeightEntry {
            selected: None,
            candidates: BTreeMap::from([(msg_hash(), cand.clone())]),
        },
    );
    assert_eq!(
        t2.recheck_candidates_with_seal_target(&support, Some(200)),
        vec![42]
    );
    assert!(!t2.seal_marker);
    assert_eq!(t2.boundary_digest, Some(preset_boundary_hash()));

    t2.snapshot.insert(
        50_042,
        HeightEntry {
            selected: None,
            candidates: BTreeMap::from([(msg_hash(), cand)]),
        },
    );
    assert_eq!(
        t2.recheck_candidates_with_seal_target(&support, Some(50_042)),
        vec![50_042]
    );
    assert!(t2.seal_marker);
    assert_eq!(t2.boundary_digest, None);
}

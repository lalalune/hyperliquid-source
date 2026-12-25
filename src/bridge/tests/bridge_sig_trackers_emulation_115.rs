#![forbid(unsafe_code)]
//! Differential tests proving exact behavioral parity between
//! `bridge::sig_trackers_115` (and `bridge::raw_signature_tracker`) and offline
//! x86-64 emulation of `#115` Bridge Signature Tracker Pair (`0x368b9d0` Epoch
//! tracker and `0x368c5b0` Withdrawal tracker).
//!
//! Reads every vector from
//! `research/work-items/RE-011-i3917-bridge-sig-trackers-emulation-115/vectors.jsonl`
//! and cross-checks every step, decision, diagnostic report, outstanding-vote
//! check, quorum check count, post-loop sample/free trigger, and resulting
//! tracker state.

use std::collections::{BTreeMap, BTreeSet};

use bridge::raw_signature_tracker::{RawSignatureTracker, VoteAuthority, VoteEntry, VoteStep};
use bridge::sig_trackers_115::{
    should_sample_post_loop, EpochSigTracker115, SigTrackerAuthority, SigTrackerEntry,
    SigTrackerStep, SigValidatorKey, SigVotedValue, WithdrawalSigTracker115,
    SIG_TRACKER_EPOCH_END_VA, SIG_TRACKER_EPOCH_ENTRY_VA, SIG_TRACKER_EPOCH_RESULT_BYTES,
    SIG_TRACKER_LOCATION_LINE, SIG_TRACKER_MISSING_EPOCH_CODE, SIG_TRACKER_NO_DECISION_SENTINEL,
    SIG_TRACKER_OUTSTANDING_VOTE_LIMIT, SIG_TRACKER_POST_LOOP_DOUBLE_BOUND,
    SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE, SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT,
    SIG_TRACKER_QUORUM_WRAPPER_VA, SIG_TRACKER_WITHDRAWAL_END_VA, SIG_TRACKER_WITHDRAWAL_ENTRY_VA,
    SIG_TRACKER_WITHDRAWAL_RESULT_BYTES,
};
use bridge::BridgeRequestKey;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-011-i3917-bridge-sig-trackers-emulation-115/vectors.jsonl"
);

// ---------------------------------------------------------------------------
// Minimal dependency-free JSON parser for vectors.jsonl
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected object, got {other:?}"),
        }
    }

    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Json::Int(n) => u64::try_from(*n).expect("negative integer where u64 expected"),
            other => panic!("expected int, got {other:?}"),
        }
    }

    fn as_u16(&self) -> u16 {
        u16::try_from(self.as_u64()).expect("u16 overflow")
    }

    fn as_u8(&self) -> u8 {
        u8::try_from(self.as_u64()).expect("u8 overflow")
    }

    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    fn get(&self, key: &str) -> &Json {
        self.obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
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

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "unexpected byte at {}", self.pos);
        self.pos += 1;
    }

    fn parse_val(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => Json::Int(self.parse_int()),
            c => panic!("unexpected JSON byte {c:#x} at {}", self.pos),
        }
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported JSON escape {other:#x}"),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> i64 {
        self.skip_ws();
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .parse::<i64>()
            .unwrap()
    }

    fn parse_arr(&mut self) -> Json {
        self.expect(b'[');
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.parse_val());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                c => panic!("expected ',' or ']' in array, got {c:#x}"),
            }
        }
    }

    fn parse_obj(&mut self) -> Json {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            let key = self.parse_str();
            self.expect(b':');
            let val = self.parse_val();
            map.insert(key, val);
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                c => panic!("expected ',' or '}}' in object, got {c:#x}"),
            }
        }
    }
}

fn parse_json(line: &str) -> Json {
    let mut p = Parser::new(line);
    let v = p.parse_val();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
    v
}

// ---------------------------------------------------------------------------
// Deterministic encodings shared with verify.py
// ---------------------------------------------------------------------------

fn vkey(id: u16) -> SigValidatorKey {
    let mut out = [0x5a; 32];
    out[0] = (id >> 8) as u8;
    out[31] = (id & 0xff) as u8;
    out
}

fn vkey_id(key: &SigValidatorKey) -> u16 {
    ((key[0] as u16) << 8) | (key[31] as u16)
}

fn val_bytes(v: u16) -> SigVotedValue {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    let mut out = [hi; 32];
    out[31] = lo;
    out
}

fn val_id(val: &SigVotedValue) -> u16 {
    ((val[0] as u16) << 8) | (val[31] as u16)
}

fn addr_bytes(a: u16) -> [u8; 20] {
    let hi = (a >> 8) as u8;
    let lo = (a & 0xff) as u8;
    let mut out = [hi; 20];
    out[19] = lo;
    out
}

fn wkey(addr: u16, word: u64) -> BridgeRequestKey {
    BridgeRequestKey {
        address: addr_bytes(addr),
        word,
    }
}

struct VectorAuthority {
    active_epoch: u64,
    epochs: BTreeMap<u64, BTreeMap<SigValidatorKey, u64>>,
}

impl VectorAuthority {
    fn from_json(row: &Json) -> Self {
        let active_epoch = row.get("active_epoch").as_u64();
        let mut epochs = BTreeMap::new();
        for ep in row.get("epochs").arr() {
            let epoch_num = ep.get("epoch").as_u64();
            let mut voters = BTreeMap::new();
            for v in ep.get("voters").arr() {
                voters.insert(vkey(v.get("id").as_u16()), v.get("stake").as_u64());
            }
            epochs.insert(epoch_num, voters);
        }
        Self {
            active_epoch,
            epochs,
        }
    }

    fn quorum(&self, voters: &BTreeSet<SigValidatorKey>) -> bool {
        let Some(snap) = self.epochs.get(&self.active_epoch) else {
            return false;
        };
        let total: u128 = snap.values().map(|&s| u128::from(s)).sum();
        let signed: u128 = voters
            .iter()
            .filter_map(|k| snap.get(k))
            .map(|&s| u128::from(s))
            .sum();
        signed * 3 > total * 2
    }
}

impl SigTrackerAuthority for VectorAuthority {
    fn active_member(&self, voter: &SigValidatorKey) -> Option<bool> {
        let snap = self.epochs.get(&self.active_epoch)?;
        Some(snap.contains_key(voter))
    }

    fn has_quorum(&self, voters: &BTreeSet<SigValidatorKey>) -> bool {
        self.quorum(voters)
    }
}

impl VoteAuthority for VectorAuthority {
    fn active_member(&self, voter: &SigValidatorKey) -> Option<bool> {
        let snap = self.epochs.get(&self.active_epoch)?;
        Some(snap.contains_key(voter))
    }

    fn has_quorum(&self, voters: &BTreeSet<SigValidatorKey>) -> bool {
        self.quorum(voters)
    }
}

fn parse_call_voter(call: &Json) -> Option<SigValidatorKey> {
    let v = call.get("voter");
    if v.is_null() {
        return None;
    }
    match v {
        Json::Int(_) => Some(vkey(v.as_u16())),
        Json::Obj(_) => {
            if v.get("tag").as_u8() == 1 {
                Some(vkey(v.get("id").as_u16()))
            } else {
                None
            }
        }
        other => panic!("unexpected call.voter: {other:?}"),
    }
}

fn step_name<V>(step: &SigTrackerStep<V>) -> &'static str {
    match step {
        SigTrackerStep::MissingVoter => "MissingVoter",
        SigTrackerStep::MissingEpoch => "MissingEpoch",
        SigTrackerStep::NotMember => "NotMember",
        SigTrackerStep::ConflictsWithDecided => "ConflictsWithDecided",
        SigTrackerStep::OutstandingLimit(_) => "OutstandingLimit",
        SigTrackerStep::LateVote => "LateVote",
        SigTrackerStep::AlreadyQuorate => "AlreadyQuorate",
        SigTrackerStep::Pending => "Pending",
        SigTrackerStep::Decided { .. } => "Decided",
    }
}

fn legacy_step_name(step: &VoteStep) -> &'static str {
    match step {
        VoteStep::MissingVoter => "MissingVoter",
        VoteStep::MissingEpoch => "MissingEpoch",
        VoteStep::NotMember => "NotMember",
        VoteStep::ConflictsWithDecided => "ConflictsWithDecided",
        VoteStep::OutstandingLimit(_) => "OutstandingLimit",
        VoteStep::LateVote => "LateVote",
        VoteStep::AlreadyQuorate => "AlreadyQuorate",
        VoteStep::Pending => "Pending",
        VoteStep::Decided { .. } => "Decided",
    }
}

#[test]
fn all_emulated_115_bridge_sig_tracker_vectors_match() {
    let mut epoch_count = 0usize;
    let mut withdrawal_count = 0usize;

    for raw_line in VECTORS_JSONL.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let row = parse_json(line);
        let vid = row.get("id").as_str();
        let tracker_kind = row.get("tracker").as_str();
        let auth = VectorAuthority::from_json(&row);
        let call = row.get("call");
        let voter = parse_call_voter(call);
        let post_loop_alloc_cap = if row.get("post_loop_alloc_cap").is_null() {
            None
        } else {
            Some(row.get("post_loop_alloc_cap").as_u64())
        };

        let exp_step = row.get("expected_step").as_str();
        let exp_sentinel = row.get("expected_result_sentinel").as_bool();
        let exp_reports: Vec<u16> = row
            .get("expected_missing_epoch_reports")
            .arr()
            .iter()
            .map(Json::as_u16)
            .collect();
        let exp_outstanding: Option<u64> = if row.get("expected_outstanding_checked").is_null() {
            None
        } else {
            Some(row.get("expected_outstanding_checked").as_u64())
        };
        let exp_qchecks = row.get("expected_quorum_checks").as_u8();
        let exp_pl_trig = row.get("expected_post_loop_triggered").as_bool();
        let exp_pl_samp = row.get("expected_post_loop_sampled").as_u64() as usize;
        let exp_pl_freed = row.get("expected_post_loop_freed_bytes").as_u64();
        let exp_entry_voters: Vec<u16> = row
            .get("expected_entry_voters")
            .arr()
            .iter()
            .map(Json::as_u16)
            .collect();
        let exp_outer_len = row.get("expected_outer_len").as_u64() as usize;

        match tracker_kind {
            "epoch" => {
                epoch_count += 1;
                let mut tracker = EpochSigTracker115::default();
                for ent in row.get("entries").arr() {
                    let k = ent.get("key").as_u64();
                    let decided = ent.get("decided").as_bool().then_some(());
                    let mut votes = BTreeMap::new();
                    for vrec in ent.get("votes").arr() {
                        let set: BTreeSet<SigValidatorKey> = vrec
                            .get("voters")
                            .arr()
                            .iter()
                            .map(|x| vkey(x.as_u16()))
                            .collect();
                        votes.insert((), set);
                    }
                    tracker
                        .entries
                        .insert(k, SigTrackerEntry { decided, votes });
                }
                if !row.get("filler_entries").is_null() {
                    let f = row.get("filler_entries");
                    let count = f.get("count").as_u64();
                    let start_key = f.get("start_key").as_u64();
                    let fv = vkey(f.get("voter").as_u16());
                    let fdec = f.get("decided").as_bool().then_some(());
                    for i in 0..count {
                        let mut votes = BTreeMap::new();
                        votes.insert((), BTreeSet::from([fv]));
                        tracker.entries.insert(
                            start_key + i,
                            SigTrackerEntry {
                                decided: fdec,
                                votes,
                            },
                        );
                    }
                }

                let key = call.get("key").as_u64();
                let outcome = tracker.update_epoch_115(key, voter, &auth, post_loop_alloc_cap);

                assert_eq!(step_name(&outcome.step), exp_step, "{vid}: step mismatch");
                if let SigTrackerStep::OutstandingLimit(held) = &outcome.step {
                    assert_eq!(
                        Some(*held),
                        exp_outstanding,
                        "{vid}: OutstandingLimit payload mismatch"
                    );
                }
                assert_eq!(
                    outcome.step.is_no_decision_sentinel(),
                    exp_sentinel,
                    "{vid}: sentinel mismatch"
                );
                assert_eq!(
                    outcome.missing_epoch_reports, exp_reports,
                    "{vid}: missing_epoch_reports mismatch"
                );
                assert_eq!(
                    outcome.outstanding_checked, exp_outstanding,
                    "{vid}: outstanding_checked mismatch"
                );
                assert_eq!(
                    outcome.quorum_checks, exp_qchecks,
                    "{vid}: quorum_checks mismatch"
                );
                assert_eq!(
                    outcome.post_loop_triggered, exp_pl_trig,
                    "{vid}: post_loop_triggered mismatch"
                );
                assert_eq!(
                    outcome.post_loop_sampled, exp_pl_samp,
                    "{vid}: post_loop_sampled mismatch"
                );
                assert_eq!(
                    outcome.post_loop_freed_bytes, exp_pl_freed,
                    "{vid}: post_loop_freed_bytes mismatch"
                );
                assert_eq!(
                    tracker.entries.len(),
                    exp_outer_len,
                    "{vid}: outer_len mismatch"
                );

                // Check 64-byte result image qword 0 and zeroed disposal lanes
                let img64 = outcome.step.result_image_64();
                assert_eq!(img64.len(), SIG_TRACKER_EPOCH_RESULT_BYTES);
                assert_eq!(&img64[8..], &[0u8; 56], "{vid}: image64 tail not zeroed");
                let q0 = u64::from_le_bytes(img64[..8].try_into().unwrap());
                assert_eq!(
                    q0 == SIG_TRACKER_NO_DECISION_SENTINEL,
                    exp_sentinel,
                    "{vid}"
                );

                if row.get("expected_decision").is_null() {
                    assert!(
                        outcome.step.decision().is_none(),
                        "{vid}: unexpected decision"
                    );
                } else {
                    let dec = row.get("expected_decision");
                    let exp_dv: Vec<u16> =
                        dec.get("voters").arr().iter().map(Json::as_u16).collect();
                    match &outcome.step {
                        SigTrackerStep::Decided { voters, value: () } => {
                            let got: Vec<u16> = voters.iter().map(vkey_id).collect();
                            assert_eq!(got, exp_dv, "{vid}: decided voters mismatch");
                            assert_eq!(q0, voters.len() as u64, "{vid}: image64 count mismatch");
                        }
                        other => panic!("{vid}: expected Decided, got {other:?}"),
                    }
                }

                // Check post-call entry state
                let exp_dec = row.get("expected_entry_decided");
                match tracker.entries.get(&key) {
                    None => {
                        assert!(exp_dec.is_null(), "{vid}: entry missing unexpectedly");
                        assert!(exp_entry_voters.is_empty(), "{vid}");
                    }
                    Some(ent) => {
                        match ent.decided {
                            None => assert_eq!(exp_dec.as_str(), "none", "{vid}"),
                            Some(()) => assert_eq!(exp_dec.as_str(), "unit", "{vid}"),
                        }
                        let got_voters: Vec<u16> = ent
                            .votes
                            .get(&())
                            .map(|s| s.iter().map(vkey_id).collect())
                            .unwrap_or_default();
                        assert_eq!(got_voters, exp_entry_voters, "{vid}: entry voters mismatch");
                    }
                }
            }
            "withdrawal" => {
                withdrawal_count += 1;
                let mut tracker = WithdrawalSigTracker115::default();
                let mut legacy = RawSignatureTracker::default();

                for ent in row.get("entries").arr() {
                    let k = wkey(ent.get("key_addr").as_u16(), ent.get("key_word").as_u64());
                    let decided = if ent.get("decided_val").is_null() {
                        None
                    } else {
                        Some(val_bytes(ent.get("decided_val").as_u16()))
                    };
                    let mut votes = BTreeMap::new();
                    for vrec in ent.get("votes").arr() {
                        let v = val_bytes(vrec.get("val").as_u16());
                        let set: BTreeSet<SigValidatorKey> = vrec
                            .get("voters")
                            .arr()
                            .iter()
                            .map(|x| vkey(x.as_u16()))
                            .collect();
                        votes.insert(v, set);
                    }
                    tracker.entries.insert(
                        k.clone(),
                        SigTrackerEntry {
                            decided,
                            votes: votes.clone(),
                        },
                    );
                    legacy.entries.insert(k, VoteEntry { decided, votes });
                }
                if !row.get("filler_entries").is_null() {
                    let f = row.get("filler_entries");
                    let count = f.get("count").as_u64();
                    let start_key = f.get("start_key").as_u64();
                    let fv = vkey(f.get("voter").as_u16());
                    let fval = val_bytes(f.get("val").as_u16());
                    let fdec = f.get("decided").as_bool().then_some(fval);
                    for i in 0..count {
                        let k = wkey(0x7070, start_key + i);
                        let mut votes = BTreeMap::new();
                        votes.insert(fval, BTreeSet::from([fv]));
                        tracker.entries.insert(
                            k.clone(),
                            SigTrackerEntry {
                                decided: fdec,
                                votes: votes.clone(),
                            },
                        );
                        legacy.entries.insert(
                            k,
                            VoteEntry {
                                decided: fdec,
                                votes,
                            },
                        );
                    }
                }

                let key = wkey(call.get("key_addr").as_u16(), call.get("key_word").as_u64());
                let val = val_bytes(call.get("val").as_u16());
                let outcome =
                    tracker.update_withdrawal_115(&key, val, voter, &auth, post_loop_alloc_cap);
                let legacy_step = legacy.vote(&key, val, voter, &auth);

                // Cross-check both sig_trackers_115 AND legacy RawSignatureTracker
                assert_eq!(step_name(&outcome.step), exp_step, "{vid}: step mismatch");
                assert_eq!(
                    legacy_step_name(&legacy_step),
                    exp_step,
                    "{vid}: legacy RawSignatureTracker step mismatch"
                );
                if let SigTrackerStep::OutstandingLimit(held) = &outcome.step {
                    assert_eq!(
                        Some(*held),
                        exp_outstanding,
                        "{vid}: OutstandingLimit payload mismatch"
                    );
                }
                if let VoteStep::OutstandingLimit(held) = &legacy_step {
                    assert_eq!(
                        Some(*held),
                        exp_outstanding,
                        "{vid}: legacy OutstandingLimit payload mismatch"
                    );
                }
                assert_eq!(
                    outcome.step.is_no_decision_sentinel(),
                    exp_sentinel,
                    "{vid}: sentinel mismatch"
                );
                assert_eq!(
                    outcome.missing_epoch_reports, exp_reports,
                    "{vid}: missing_epoch_reports mismatch"
                );
                assert_eq!(
                    outcome.outstanding_checked, exp_outstanding,
                    "{vid}: outstanding_checked mismatch"
                );
                assert_eq!(
                    outcome.quorum_checks, exp_qchecks,
                    "{vid}: quorum_checks mismatch"
                );
                assert_eq!(
                    outcome.post_loop_triggered, exp_pl_trig,
                    "{vid}: post_loop_triggered mismatch"
                );
                assert_eq!(
                    outcome.post_loop_sampled, exp_pl_samp,
                    "{vid}: post_loop_sampled mismatch"
                );
                assert_eq!(
                    outcome.post_loop_freed_bytes, exp_pl_freed,
                    "{vid}: post_loop_freed_bytes mismatch"
                );
                assert_eq!(
                    tracker.entries.len(),
                    exp_outer_len,
                    "{vid}: outer_len mismatch"
                );
                assert_eq!(
                    legacy.entries.len(),
                    exp_outer_len,
                    "{vid}: legacy outer_len mismatch"
                );

                // Check 96-byte result image parity with legacy result_image()
                let img96 = outcome.step.result_image_96();
                assert_eq!(img96.len(), SIG_TRACKER_WITHDRAWAL_RESULT_BYTES);
                assert_eq!(
                    img96,
                    legacy_step.result_image(),
                    "{vid}: result_image_96 mismatch"
                );
                assert_eq!(
                    &img96[8..64],
                    &[0u8; 56],
                    "{vid}: image96 disposal lanes not zeroed"
                );
                let q0 = u64::from_le_bytes(img96[..8].try_into().unwrap());
                assert_eq!(
                    q0 == SIG_TRACKER_NO_DECISION_SENTINEL,
                    exp_sentinel,
                    "{vid}"
                );

                if row.get("expected_decision").is_null() {
                    assert!(
                        outcome.step.decision().is_none(),
                        "{vid}: unexpected decision"
                    );
                    assert!(
                        legacy_step.decision().is_none(),
                        "{vid}: unexpected legacy decision"
                    );
                    assert_eq!(
                        &img96[64..],
                        &[0u8; 32],
                        "{vid}: image96 undecided value lane not zeroed"
                    );
                } else {
                    let dec = row.get("expected_decision");
                    let exp_dv: Vec<u16> =
                        dec.get("voters").arr().iter().map(Json::as_u16).collect();
                    let exp_val = dec.get("value").as_u16();
                    match &outcome.step {
                        SigTrackerStep::Decided { voters, value } => {
                            let got: Vec<u16> = voters.iter().map(vkey_id).collect();
                            assert_eq!(got, exp_dv, "{vid}: decided voters mismatch");
                            assert_eq!(val_id(value), exp_val, "{vid}: decided value mismatch");
                            assert_eq!(&img96[64..], value, "{vid}: image96 value lane mismatch");
                        }
                        other => panic!("{vid}: expected Decided, got {other:?}"),
                    }
                    match &legacy_step {
                        VoteStep::Decided { voters, value } => {
                            let got: Vec<u16> = voters.iter().map(vkey_id).collect();
                            assert_eq!(got, exp_dv, "{vid}: legacy decided voters mismatch");
                            assert_eq!(
                                val_id(value),
                                exp_val,
                                "{vid}: legacy decided value mismatch"
                            );
                        }
                        other => panic!("{vid}: expected legacy Decided, got {other:?}"),
                    }
                }

                // Check post-call entry state (and full parity with legacy RawSignatureTracker)
                let exp_dec = row.get("expected_entry_decided");
                match (tracker.entries.get(&key), legacy.entries.get(&key)) {
                    (None, None) => {
                        assert!(exp_dec.is_null(), "{vid}: entry missing unexpectedly");
                        assert!(exp_entry_voters.is_empty(), "{vid}");
                    }
                    (Some(ent), Some(leg_ent)) => {
                        assert_eq!(
                            ent.decided, leg_ent.decided,
                            "{vid}: legacy entry decided mismatch"
                        );
                        assert_eq!(
                            ent.votes, leg_ent.votes,
                            "{vid}: legacy entry votes mismatch"
                        );
                        match ent.decided {
                            None => assert_eq!(exp_dec.as_str(), "none", "{vid}"),
                            Some(dv) => assert_eq!(val_id(&dv), exp_dec.as_u16(), "{vid}"),
                        }
                        let got_voters: Vec<u16> = ent
                            .votes
                            .get(&val)
                            .map(|s| s.iter().map(vkey_id).collect())
                            .unwrap_or_default();
                        assert_eq!(got_voters, exp_entry_voters, "{vid}: entry voters mismatch");
                    }
                    (lhs, rhs) => panic!(
                        "{vid}: legacy entry presence mismatch: tracker={lhs:?} vs legacy={rhs:?}"
                    ),
                }
            }
            other => panic!("unknown tracker kind {other:?}"),
        }
    }

    assert_eq!(epoch_count, 22, "expected 22 Entry A (0x368b9d0) vectors");
    assert_eq!(
        withdrawal_count, 25,
        "expected 25 Entry B (0x368c5b0) vectors"
    );
}

#[test]
fn verified_115_constants_and_post_loop_threshold_boundaries() {
    assert_eq!(SIG_TRACKER_EPOCH_ENTRY_VA, 0x0368_b9d0);
    assert_eq!(SIG_TRACKER_EPOCH_END_VA, 0x0368_c5ab);
    assert_eq!(SIG_TRACKER_EPOCH_END_VA - SIG_TRACKER_EPOCH_ENTRY_VA, 3_035);

    assert_eq!(SIG_TRACKER_WITHDRAWAL_ENTRY_VA, 0x0368_c5b0);
    assert_eq!(SIG_TRACKER_WITHDRAWAL_END_VA, 0x0368_d379);
    assert_eq!(
        SIG_TRACKER_WITHDRAWAL_END_VA - SIG_TRACKER_WITHDRAWAL_ENTRY_VA,
        3_529
    );

    assert_eq!(SIG_TRACKER_QUORUM_WRAPPER_VA, 0x0368_72c0);
    assert_eq!(SIG_TRACKER_NO_DECISION_SENTINEL, 0x8000_0000_0000_0001);
    assert_eq!(SIG_TRACKER_OUTSTANDING_VOTE_LIMIT, 0x0897);
    assert_eq!(SIG_TRACKER_POST_LOOP_DOUBLE_BOUND, 0x0899);
    assert_eq!(SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE, 0x044c);
    assert_eq!(SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT, 10);
    assert_eq!(SIG_TRACKER_MISSING_EPOCH_CODE, 0x009b);
    assert_eq!(SIG_TRACKER_LOCATION_LINE, 231);

    // Exact boundary of `test rax,rax; setns cl; lea (rax,rax),rdx; cmp 0x899,rdx; setb dl; test dl,cl`
    assert!(!should_sample_post_loop(0));
    assert!(!should_sample_post_loop(
        SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE
    ));
    assert!(should_sample_post_loop(
        SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE + 1
    ));
    assert!(should_sample_post_loop(1u64 << 63));
    assert!(should_sample_post_loop(u64::MAX));
}

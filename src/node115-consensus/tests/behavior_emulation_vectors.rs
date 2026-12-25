//! Differential replay of all 161 live-emulated node #115 consensus vectors
//! (`research/work-items/RE-008-node115-consensus-behavior-emulation/vectors.tsv`)
//! plus real secp256k1 invalid-signature / tampered-payload recovery checks.
//!
//! No private keys, no signature generation, no node execution, no network I/O.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use node115_consensus::nested_certificate::{
    sigmap::{SigMap, SigRow, Signature},
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
    Certificate, Context, StakeSetProvider,
};
use node115_consensus::*;

const VECTORS_TSV: &str =
    include_str!("../../../research/work-items/RE-008-node115-consensus-behavior-emulation/vectors.tsv");

fn parse_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd hex length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_hex_20(hex: &str) -> Address {
    parse_hex(hex).try_into().unwrap()
}

fn parse_hex_32(hex: &str) -> [u8; 32] {
    parse_hex(hex).try_into().unwrap()
}

fn parse_u8_hex(s: &str) -> u8 {
    u8::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).unwrap()
}

fn make_sig(byte: u8) -> Signature {
    let mut s = [byte; 65];
    s[64] = 27;
    s
}

fn make_cert(round: u64, _stake_round: u64, pair: [u64; 2], sigs: SigMap) -> Certificate {
    let is_genesis = round == pair[1] && sigs.is_empty();
    let hash = if is_genesis { [0; 32] } else { [0x55; 32] };
    let f38 = if is_genesis { round } else { round.saturating_sub(1).max(pair[1]) };
    let f40 = pair[1];
    Certificate {
        sigs,
        pair,
        f30: round,
        f38,
        f40,
        hash,
    }
}

struct MockStakes {
    present: bool,
    set: StakeSet,
    queried: RefCell<Vec<u64>>,
}

impl MockStakes {
    fn new(present: bool, rows: &[(Address, u64)]) -> Self {
        let stakes = StakeMap::tree(rows.iter().copied());
        let validators: BTreeSet<Address> = rows.iter().map(|(a, _)| *a).collect();
        let validator_count = validators.len() as u64;
        Self {
            present,
            set: StakeSet {
                stakes,
                validators,
                validator_count,
            },
            queried: RefCell::new(Vec::new()),
        }
    }
}

impl StakeSetProvider for MockStakes {
    fn stake_set(&self, _ctx: &Context, round: u64) -> Option<&StakeSet> {
        self.queried.borrow_mut().push(round);
        if self.present {
            Some(&self.set)
        } else {
            None
        }
    }
}

struct MockPrims {
    recovered: Option<Address>,
    vote_recovered: Option<Address>,
    calls: Cell<usize>,
}

impl SignaturePrimitives for MockPrims {
    fn digest(&self, _variant: u64, _frame: &VoteFrame) -> [u8; 32] {
        [0x11; 32]
    }
    fn recover(&self, _sig: &Signature, digest: &[u8; 32]) -> Option<Address> {
        self.calls.set(self.calls.get() + 1);
        if *digest == [0x11; 32] {
            self.vote_recovered
        } else {
            self.recovered
        }
    }
}

impl AdmissionPrimitives for MockPrims {
    fn digest_payload(&self, variant: u64, _payload: &[u8]) -> [u8; 32] {
        [variant as u8 + 0x20; 32]
    }
}

struct MockRules {
    tag: u8,
    calls: Cell<usize>,
}

impl BlockRules<u64> for MockRules {
    type Error = u8;
    fn validate_block(&self, _block: &u64) -> Result<(), u8> {
        self.calls.set(self.calls.get() + 1);
        if self.tag == 0x2e {
            Ok(())
        } else {
            Err(self.tag)
        }
    }
}

struct MockProposer {
    result: Result<Address, u8>,
    queried_round: Cell<u64>,
}

impl BlockProposerProvider for MockProposer {
    type Error = u8;
    fn proposer_for_block(&self, block_round: u64, _stake_round: u64) -> Result<Address, u8> {
        self.queried_round.set(block_round);
        self.result
    }
}

#[test]
fn replay_all_161_emulated_node115_consensus_vectors() {
    let mut count = 0usize;
    let mut quorum_n = 0usize;
    let mut wire_n = 0usize;
    let mut admit_block_b_n = 0usize;
    let mut admit_block_a_n = 0usize;
    let mut admit_timeout_n = 0usize;
    let mut block_rules_n = 0usize;
    let mut verify_tc_n = 0usize;
    let mut jailed_n = 0usize;
    let mut local_timeout_n = 0usize;

    for line in VECTORS_TSV.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "bad row: {line}");
        let (kind, case, inp, status, out) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        assert_eq!(status, "ok", "{kind}/{case}");
        count += 1;

        match kind {
            "quorum_u128" => {
                quorum_n += 1;
                let parts: Vec<&str> = inp.split(':').collect();
                let subset: u64 = parts[1].parse().unwrap();
                let total: u64 = parts[2].parse().unwrap();
                let expected = out == "1";
                assert_eq!(
                    has_strict_two_thirds_quorum_u128(subset, total),
                    expected,
                    "quorum_u128/{case}"
                );
            }
            "wire_vote" => {
                wire_n += 1;
                let parts: Vec<&str> = inp.split(':').collect();
                let voter = parse_hex_20(parts[0]);
                let nums: Vec<u64> = parts[1].split(',').map(|x| x.parse().unwrap()).collect();
                let block_hash = parse_hex_32(parts[2]);
                let payload = VoteSigningPayload {
                    voter,
                    hardfork_version: nums[0],
                    hardfork_round: nums[1],
                    round: nums[2],
                    parent_round: nums[3],
                    validator_set_round: nums[4],
                    block_hash,
                };
                assert_eq!(
                    payload.encode_signing_bytes().unwrap(),
                    parse_hex(out),
                    "wire_vote/{case}"
                );
            }
            "wire_timeout" => {
                wire_n += 1;
                let parts: Vec<&str> = inp.split(':').collect();
                let signer = parse_hex_20(parts[0]);
                let nums: Vec<u64> = parts[1].split(',').map(|x| x.parse().unwrap()).collect();
                let payload = TimeoutSigningPayload {
                    signer,
                    hardfork_version: nums[0],
                    hardfork_round: nums[1],
                    timeout_round: nums[2],
                    high_qc_round: nums[3],
                };
                assert_eq!(
                    payload.encode_signing_bytes().unwrap(),
                    parse_hex(out),
                    "wire_timeout/{case}"
                );
            }
            "wire_peer" => {
                wire_n += 1;
                let parts: Vec<&str> = inp.split(':').collect();
                let payload = PeerMsgSigningPayload {
                    addr1: parse_hex_20(parts[0]),
                    addr2: parse_hex_20(parts[1]),
                    code: parts[2].parse().unwrap(),
                    value: parts[3].parse().unwrap(),
                };
                assert_eq!(
                    payload.encode_signing_bytes().unwrap(),
                    parse_hex(out),
                    "wire_peer/{case}"
                );
            }
            "admit_block_b" => {
                admit_block_b_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let t18_abs = p[0] == "1";
                let ta8_abs = p[1] == "1";
                let r18: u64 = p[2].parse().unwrap();
                let r20: u64 = p[3].parse().unwrap();
                let ra8: u64 = p[4].parse().unwrap();
                let stake_tag = parse_u8_hex(p[5]);
                let sig_ok = p[6] == "1";
                let rules_tag = parse_u8_hex(p[7]);

                let env = BlockEnvelope {
                    primary_cert_round: if t18_abs { None } else { Some(r18) },
                    secondary_cert_round: if ta8_abs { None } else { Some(ra8) },
                    primary_absent_round: r20,
                };
                let proposer = [0x11; 20];
                let stakes = MockStakes::new(stake_tag == 0x2e, &[(proposer, 100)]);
                let prims = MockPrims {
                    recovered: if sig_ok { Some(proposer) } else { None },
                    vote_recovered: Some(proposer),
                    calls: Cell::new(0),
                };
                let rules = MockRules {
                    tag: rules_tag,
                    calls: Cell::new(0),
                };
                let ctx = Context {
                    pair: [115, 0],
                    quorum_fraction_bits: 0,
                };
                let res = admit_signed_block(
                    SignedBlockInput {
                        envelope: env,
                        proposer,
                        signature: make_sig(1),
                        payload_digest_message: vec![],
                        block: 42u64,
                    },
                    &ctx,
                    &stakes,
                    &prims,
                    &rules,
                );
                let outcome = match res {
                    Ok(42) => "ok".to_string(),
                    Ok(_) => unreachable!(),
                    Err(BlockAdmissionError::MissingStakeSet { .. }) => "err:0x28".to_string(),
                    Err(BlockAdmissionError::InvalidSigner) => "err:0x1".to_string(),
                    Err(BlockAdmissionError::BlockRulesRejected(t)) => format!("err:{t:#x}"),
                };
                let got = format!(
                    "{outcome}:q={}:sig={}:rules={}",
                    stakes.queried.borrow()[0],
                    prims.calls.get(),
                    rules.calls.get()
                );
                assert_eq!(got, out, "admit_block_b/{case}");
            }
            "admit_block_a" => {
                admit_block_a_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let stake_tag = parse_u8_hex(p[0]);
                let member_found = p[1] == "1";
                let rec_ok = p[2] == "1";
                let rec_addr = if p[3] == "none" {
                    None
                } else {
                    Some(parse_hex_20(p[3]))
                };
                let rules_tag = parse_u8_hex(p[4]);
                let mut proposer = [0u8; 20];
                for (i, b) in proposer.iter_mut().enumerate() {
                    *b = 0x10 + i as u8;
                }
                let rows = if member_found {
                    vec![(proposer, 100)]
                } else {
                    vec![([0xEE; 20], 100)]
                };
                let stakes = MockStakes::new(stake_tag == 0x2e, &rows);
                let prims = MockPrims {
                    recovered: if rec_ok { rec_addr } else { None },
                    vote_recovered: None,
                    calls: Cell::new(0),
                };
                let rules = MockRules {
                    tag: rules_tag,
                    calls: Cell::new(0),
                };
                let ctx = Context {
                    pair: [115, 0],
                    quorum_fraction_bits: 0,
                };
                let res = admit_signed_block(
                    SignedBlockInput {
                        envelope: BlockEnvelope {
                            primary_cert_round: None,
                            secondary_cert_round: None,
                            primary_absent_round: 500,
                        },
                        proposer,
                        signature: make_sig(0x5A),
                        payload_digest_message: vec![],
                        block: 7u64,
                    },
                    &ctx,
                    &stakes,
                    &prims,
                    &rules,
                );
                let tag: u8 = match res {
                    Ok(_) => 0x2e,
                    Err(BlockAdmissionError::MissingStakeSet { .. }) => 0x28,
                    Err(BlockAdmissionError::InvalidSigner) => 0x01,
                    Err(BlockAdmissionError::BlockRulesRejected(t)) => t,
                };
                let got = format!("tag={tag:#x}:rules={}", rules.calls.get());
                assert_eq!(got, out, "admit_block_a/{case}");
            }
            "admit_timeout" => {
                admit_timeout_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let stake_tag = parse_u8_hex(p[0]);
                let sig_ok = p[1] == "1";
                let hf_v: u64 = p[2].parse().unwrap();
                let hf_r: u64 = p[3].parse().unwrap();
                let ctx_v: u64 = p[4].parse().unwrap();
                let ctx_r: u64 = p[5].parse().unwrap();
                let hqc_r: u64 = p[6].parse().unwrap();
                let to_r: u64 = p[7].parse().unwrap();
                let nested_tag = parse_u8_hex(p[8]);

                let mut signer = [0u8; 20];
                for (i, b) in signer.iter_mut().enumerate() {
                    *b = 0x30 + i as u8;
                }
                let other = [0x99; 20];
                let sigs = if (nested_tag == 0x2e || nested_tag == 0x07 || nested_tag == 0x02) && hqc_r > ctx_r {
                    SigMap::tree([SigRow {
                        key: signer,
                        sig: make_sig(1),
                    }])
                } else if nested_tag == 0x2c {
                    SigMap::tree([SigRow {
                        key: other,
                        sig: make_sig(1),
                    }])
                } else {
                    SigMap::empty_ring()
                };
                let high_qc = make_cert(hqc_r, 777, [ctx_v, ctx_r], sigs);
                let stake_rows: Vec<(Address, u64)> = if nested_tag == 0x07 {
                    vec![(signer, 100), ([0xEE; 20], 900)]
                } else {
                    vec![(signer, 100)]
                };
                let stakes = MockStakes::new(stake_tag == 0x2e, &stake_rows);
                let prims = MockPrims {
                    recovered: if sig_ok { Some(signer) } else { None },
                    vote_recovered: if nested_tag == 0x02 {
                        None
                    } else {
                        Some(signer)
                    },
                    calls: Cell::new(0),
                };
                let ctx = Context {
                    pair: [ctx_v, ctx_r],
                    quorum_fraction_bits: 0,
                };
                let res = admit_signed_timeout(
                    SignedTimeoutInput {
                        hardfork_pair: [hf_v, hf_r],
                        timeout_round: to_r,
                        signer,
                        signature: make_sig(0x66),
                        high_qc,
                    },
                    &ctx,
                    &stakes,
                    &prims,
                );
                let got_outcome = match res {
                    Ok(_) => "ok".to_string(),
                    Err(TimeoutAdmissionError::MissingStakeSet { .. }) => "err:0x28".to_string(),
                    Err(TimeoutAdmissionError::InvalidSigner) => "err:0x1".to_string(),
                    Err(TimeoutAdmissionError::HardforkMismatch { .. }) => "err:0x0".to_string(),
                    Err(TimeoutAdmissionError::RoundOrderInvalid { .. }) => "err:0xa".to_string(),
                    Err(TimeoutAdmissionError::NestedCertificateRejected(o)) => {
                        format!("err:{:#x}", o.tag().unwrap())
                    }
                };
                let expected_outcome = out.split(":nested=").next().unwrap();
                assert_eq!(got_outcome, expected_outcome, "admit_timeout/{case}");
            }
            "block_rules" => {
                block_rules_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let bkind = p[0];
                let parent_r: u64 = p[1].parse().unwrap();
                let agg_r: u64 = p[2].parse().unwrap();
                let tx_count: usize = p[3].parse().unwrap();
                let dup_idx: isize = p[4].parse().unwrap();
                let prop_tag = parse_u8_hex(p[5]);
                let prop_match = p[6] == "1";
                let nqc_tag = parse_u8_hex(p[7]);
                let ntc_tag = parse_u8_hex(p[8]);

                let mut proposer = [0u8; 20];
                for (i, b) in proposer.iter_mut().enumerate() {
                    *b = 0x20 + i as u8;
                }
                let mut wrong_prop = proposer;
                wrong_prop[19] ^= 0xFF;

                let mut tx_hashes = Vec::with_capacity(tx_count);
                for i in 0..tx_count {
                    let mut h = [0u8; 32];
                    let v = if dup_idx >= 0 && i == dup_idx as usize {
                        0u64
                    } else {
                        i as u64
                    };
                    h[..8].copy_from_slice(&v.to_le_bytes());
                    tx_hashes.push(h);
                }

                let ctx = Context {
                    pair: [115, 0],
                    quorum_fraction_bits: 0,
                };
                let ok_sigs = SigMap::tree([SigRow {
                    key: proposer,
                    sig: make_sig(1),
                }]);
                let qc_sigs = if nqc_tag == 0x07 {
                    SigMap::tree([SigRow {
                        key: [0xBB; 20],
                        sig: make_sig(2),
                    }])
                } else {
                    ok_sigs.clone()
                };
                let justification = match bkind {
                    "qc" => BlockJustification::Qc(make_cert(parent_r, 300, ctx.pair, qc_sigs)),
                    "tc" | "tc_agg" => {
                        let tc_sigs = if ntc_tag == 0x0b {
                            vec![TcSignatureEntry {
                                signer: proposer,
                                high_qc_round: 9,
                                signature: make_sig(2),
                            }]
                        } else {
                            vec![TcSignatureEntry {
                                signer: proposer,
                                high_qc_round: 10,
                                signature: make_sig(2),
                            }]
                        };
                        let tc = VerifiableTimeoutCertificate {
                            high_qc: make_cert(10, 300, ctx.pair, ok_sigs.clone()),
                            round: parent_r,
                            signatures: tc_sigs,
                        };
                        let extra_qc = if bkind == "tc_agg" {
                            Some(make_cert(agg_r, 300, ctx.pair, qc_sigs))
                        } else {
                            None
                        };
                        BlockJustification::Tc { tc, extra_qc }
                    }
                    _ => unreachable!(),
                };
                let block = ConsensusBlock {
                    proposer,
                    tx_hashes,
                    justification,
                };
                let prop_provider = MockProposer {
                    result: if prop_tag == 0x2e {
                        Ok(if prop_match { proposer } else { wrong_prop })
                    } else {
                        Err(prop_tag)
                    },
                    queried_round: Cell::new(0),
                };
                let br_stakes: Vec<(Address, u64)> = if nqc_tag == 0x07 {
                    vec![(proposer, 800), ([0xBB; 20], 200)]
                } else {
                    vec![(proposer, 100)]
                };
                let stakes = MockStakes::new(true, &br_stakes);
                let prims = MockPrims {
                    recovered: if ntc_tag == 0x09 { None } else { Some(proposer) },
                    vote_recovered: if nqc_tag == 0x07 && bkind == "qc" {
                        Some([0xBB; 20])
                    } else {
                        Some(proposer)
                    },
                    calls: Cell::new(0),
                };
                let res = verify_block_rules(&block, &ctx, &prop_provider, &stakes, &prims);
                let tag_and_extra = match res {
                    Ok(()) => "tag=0x2e".to_string(),
                    Err(BlockRuleError::ProposerLookup(e)) => format!("tag={e:#x}"),
                    Err(BlockRuleError::UnexpectedProposer { .. }) => "tag=0xd".to_string(),
                    Err(BlockRuleError::TooManyTxHashes { count }) => {
                        format!("tag=0x29:qr={}:len={count}", prop_provider.queried_round.get())
                    }
                    Err(BlockRuleError::DuplicateTxHash(h)) => {
                        let d = u64::from_le_bytes(h[..8].try_into().unwrap());
                        format!("tag=0x2a:qr={}:dup={d}", prop_provider.queried_round.get())
                    }
                    Err(BlockRuleError::ExtraQcOutOfRange { .. }) => "tag=0xc".to_string(),
                    Err(BlockRuleError::QcRejected(o)) => {
                        format!("tag={:#x}", o.tag().unwrap())
                    }
                    Err(BlockRuleError::TcRejected(e)) => {
                        format!("tag={:#x}", e.tag().unwrap())
                    }
                };
                let got = if tag_and_extra.contains(":qr=") {
                    tag_and_extra
                } else {
                    format!("{tag_and_extra}:qr={}", prop_provider.queried_round.get())
                };
                assert_eq!(got, out, "block_rules/{case}");
            }
            "verify_tc" => {
                verify_tc_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let stake_tag = parse_u8_hex(p[0]);
                let signers_known = p[1] == "1";
                let sr_str = p[2].trim_start_matches('[').trim_end_matches(']');
                let sig_rounds: Vec<u64> = if sr_str.is_empty() {
                    vec![]
                } else {
                    sr_str.split(',').map(|x| x.parse().unwrap()).collect()
                };
                let hqc_r: u64 = p[3].parse().unwrap();
                let tc_r: u64 = p[4].parse().unwrap();
                let quorum_ok = p[5] == "1";
                let nested_tag = parse_u8_hex(p[6]);
                let inner_tag = parse_u8_hex(p[7]);

                let ctx = Context {
                    pair: [115, 0],
                    quorum_fraction_bits: 0,
                };
                let mut stake_rows = if sig_rounds.len() == 1 && quorum_ok { vec![([1u8; 20], 100)] } else { vec![([1u8; 20], 40), ([2u8; 20], 40), ([3u8; 20], 20)] };
                if !quorum_ok {
                    stake_rows.push(([0xEE; 20], 900));
                }
                if !signers_known {
                    stake_rows.retain(|(a, _)| *a != [1u8; 20]);
                }
                let hqc_sigs = if nested_tag == 0x2e && hqc_r > 0 {
                    SigMap::tree([
                        SigRow {
                            key: [1u8; 20],
                            sig: make_sig(1),
                        },
                        SigRow {
                            key: [2u8; 20],
                            sig: make_sig(2),
                        },
                    ])
                } else if nested_tag == 0x07 {
                    SigMap::tree([SigRow {
                        key: [3u8; 20],
                        sig: make_sig(3),
                    }])
                } else if nested_tag == 0x2c {
                    SigMap::tree([SigRow {
                        key: [0xDD; 20],
                        sig: make_sig(1),
                    }])
                } else {
                    SigMap::empty_ring()
                };
                let tc = VerifiableTimeoutCertificate {
                    high_qc: make_cert(hqc_r, 400, ctx.pair, hqc_sigs),
                    round: tc_r,
                    signatures: sig_rounds
                        .iter()
                        .enumerate()
                        .map(|(idx, &sr)| TcSignatureEntry {
                            signer: [(idx + 1) as u8; 20],
                            high_qc_round: sr,
                            signature: make_sig((idx + 1) as u8),
                        })
                        .collect(),
                };
                struct PerSignerPrims {
                    fail_timeout_sig: bool,
                }
                impl SignaturePrimitives for PerSignerPrims {
                    fn digest(&self, _variant: u64, _frame: &VoteFrame) -> [u8; 32] {
                        [0x11; 32]
                    }
                    fn recover(&self, sig: &Signature, digest: &[u8; 32]) -> Option<Address> {
                        if *digest == [0x11; 32] {
                            Some([sig[0]; 20])
                        } else if self.fail_timeout_sig {
                            None
                        } else {
                            Some([sig[0]; 20])
                        }
                    }
                }
                impl AdmissionPrimitives for PerSignerPrims {
                    fn digest_payload(&self, _v: u64, _p: &[u8]) -> [u8; 32] {
                        [0x22; 32]
                    }
                }
                let stakes = MockStakes::new(stake_tag == 0x2e, &stake_rows);
                let prims = PerSignerPrims {
                    fail_timeout_sig: inner_tag == 0x09,
                };
                let res = verify_timeout_certificate(&tc, &ctx, &stakes, &prims);
                let got_tag = match res {
                    Ok(()) => 0x2e,
                    Err(e) => e.tag().unwrap(),
                };
                let expected_tag = parse_u8_hex(
                    out.split(':')
                        .next()
                        .unwrap()
                        .strip_prefix("tag=")
                        .unwrap(),
                );
                assert_eq!(got_tag, expected_tag, "verify_tc/{case}");
            }
            "jailed_lookup" => {
                jailed_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let base_warn: u64 = p[0].parse().unwrap();
                let exec_r: u64 = p[1].parse().unwrap();
                let base_jailed: u64 = p[2].parse().unwrap();
                let query_r: u64 = p[3].parse().unwrap();
                let found = p[4] == "1";

                let (eff, warned) =
                    jailed_validators_query_round(base_warn, exec_r, base_jailed, query_r);
                let mut hist = JailedHistory::new(base_warn, exec_r, base_jailed);
                if found {
                    hist.insert_snapshot(0, BTreeSet::new());
                }
                let tag: u8 = match hist.lookup(query_r) {
                    Ok(o) => {
                        assert_eq!(o.query_round, eff);
                        assert_eq!(o.warned_high_round, warned);
                        0x2e
                    }
                    Err(e) => {
                        assert_eq!(e.requested_round, query_r);
                        0x28
                    }
                };
                let got = format!("tag={tag:#x}:eff={eff}:warn={}", u8::from(warned));
                assert_eq!(got, out, "jailed_lookup/{case}");
            }
            "local_timeout" => {
                local_timeout_n += 1;
                let p: Vec<&str> = inp.split(':').collect();
                let has_tc = p[1] == "1";
                let init_len: usize = p[2].parse().unwrap();
                let plan = local_timeout_broadcast_plan(has_tc);
                let expected_len = init_len + plan.len();
                let tags: Vec<&str> = plan
                    .iter()
                    .map(|k| match k {
                        OutboundMessageKind::Vote => "0x8000000000000001",
                        OutboundMessageKind::LocalTimeout => "0x8000000000000002",
                        OutboundMessageKind::LastTimeoutCertificate => "0x8000000000000003",
                        OutboundMessageKind::CommittedBlock(_) => "0x8000000000000000",
                        OutboundMessageKind::BlockRequest { .. } => "0x8000000000000007",
                    })
                    .collect();
                assert!(
                    out.contains(&format!("flag=1:len={expected_len}:tags={}:", tags.join(","))),
                    "local_timeout/{case}: got tags={tags:?}, out={out}"
                );
            }
            other => panic!("unexpected vector kind: {other}"),
        }
    }

    assert_eq!(count, 161, "must replay all 161 vectors");
    assert_eq!(quorum_n, 28);
    assert_eq!(wire_n, 24);
    assert_eq!(admit_block_b_n, 14);
    assert_eq!(admit_block_a_n, 26);
    assert_eq!(admit_timeout_n, 14);
    assert_eq!(block_rules_n, 21);
    assert_eq!(verify_tc_n, 14);
    assert_eq!(jailed_n, 14);
    assert_eq!(local_timeout_n, 6);
}

#[test]
fn real_secp256k1_invalid_signature_and_tampered_payload_rejections() {
    // Public secp256k1 recovery verifier (`verification_primitives`) only.
    // Exercises real ECDSA recovery rejection modes (zeroed sig, flipped r/s,
    // wrong signer, tampered payload round, and forged TC) with ZERO private keys.
    let prims = verification_primitives();
    let signer: Address = [0x11; 20];
    let stakes = MockStakes::new(true, &[(signer, 100)]);
    let ctx = Context {
        pair: [115, 0],
        quorum_fraction_bits: 0,
    };

    // 1. Zeroed signature (r=0, s=0) -> secp256k1 rejects -> InvalidSigner before block rules
    let zero_sig: Signature = [0u8; 65];
    let rules = MockRules {
        tag: 0x2e,
        calls: Cell::new(0),
    };
    let res = admit_signed_block(
        SignedBlockInput {
            envelope: BlockEnvelope {
                primary_cert_round: None,
                secondary_cert_round: None,
                primary_absent_round: 100,
            },
            proposer: signer,
            signature: zero_sig,
            payload_digest_message: vec![0xAA; 16],
            block: 1u64,
        },
        &ctx,
        &stakes,
        &prims,
        &rules,
    );
    assert_eq!(res, Err(BlockAdmissionError::InvalidSigner));
    assert_eq!(rules.calls.get(), 0);

    // 2. Non-matching synthetic curve-point signature -> rejected across timeout & TC
    let mut synthetic_sig = [0x12u8; 65];
    synthetic_sig[32..64].fill(0x34);
    synthetic_sig[64] = 27;

    assert_eq!(
        admit_signed_timeout(
            SignedTimeoutInput {
                hardfork_pair: ctx.pair,
                timeout_round: 51,
                signer,
                signature: synthetic_sig,
                high_qc: make_cert(50, 100, ctx.pair, SigMap::empty_ring()),
            },
            &ctx,
            &stakes,
            &prims,
        ),
        Err(TimeoutAdmissionError::InvalidSigner)
    );

    // 3. Bit-flipped r/s and tampered payload round against recovered public signer
    let to_payload = TimeoutSigningPayload {
        signer,
        hardfork_version: ctx.pair[0],
        hardfork_round: ctx.pair[1],
        timeout_round: 1,
        high_qc_round: 0,
    };
    let to_wire = to_payload.encode_signing_bytes().unwrap();
    let to_digest = prims.digest_payload(admission::DIGEST_VARIANT_TIMEOUT, &to_wire[1..]);
    if let Some(recovered) = prims.recover(&synthetic_sig, &to_digest) {
        let mut flipped_r = synthetic_sig;
        flipped_r[0] ^= 0x01;
        assert_ne!(prims.recover(&flipped_r, &to_digest), Some(recovered));

        let mut flipped_s = synthetic_sig;
        flipped_s[32] ^= 0x01;
        assert_ne!(prims.recover(&flipped_s, &to_digest), Some(recovered));

        let mut tampered_payload = to_payload;
        tampered_payload.timeout_round = 2;
        let tampered_wire = tampered_payload.encode_signing_bytes().unwrap();
        let tampered_digest = prims.digest_payload(admission::DIGEST_VARIANT_TIMEOUT, &tampered_wire[1..]);
        assert_ne!(prims.recover(&synthetic_sig, &tampered_digest), Some(recovered));
    }

    // 4. TimeoutCertificate with bad secp256k1 signature -> InvalidTimeoutSignature (tag 0x09)
    let tc = VerifiableTimeoutCertificate {
        high_qc: make_cert(0, 100, ctx.pair, SigMap::empty_ring()),
        round: 1,
        signatures: vec![TcSignatureEntry {
            signer,
            high_qc_round: 0,
            signature: synthetic_sig,
        }],
    };
    assert_eq!(
        verify_timeout_certificate(&tc, &ctx, &stakes, &prims),
        Err(TcVerifyError::InvalidTimeoutSignature(signer))
    );
}

//! Synthetic recovery boundary for the #115 timeout handler.
use node115_consensus::{
    nested_certificate::{
        sigmap::SigMap,
        signer::{SignaturePrimitives, VoteFrame},
        stake::{StakeMap, StakeSet},
    },
    *,
};
const CTX: Context = Context {
    pair: [7, 250],
    quorum_fraction_bits: 0.5f64.to_bits(),
};
const A: Address = [1; 20];
const B: Address = [2; 20];

struct Fixture(StakeSet);
impl Fixture {
    fn new() -> Self {
        Self(StakeSet {
            stakes: StakeMap::tree([(A, 3), (B, 1)]),
            validators: [A, B].into(),
            validator_count: 2,
        })
    }
}
impl StakeSetProvider for Fixture {
    fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
        (round == 250).then_some(&self.0)
    }
}
impl ProposerProvider for Fixture {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some(A)
    }
}
impl SignaturePrimitives for Fixture {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        unreachable!()
    }
    fn recover(&self, signature: &[u8; 65], _: &[u8; 32]) -> Option<Address> {
        Some(signature[..20].try_into().unwrap())
    }
}
impl AdmissionPrimitives for Fixture {
    fn digest_payload(&self, _: u64, _: &[u8]) -> [u8; 32] {
        [0; 32]
    }
}

fn input(signer: Address, round: u64) -> SignedTimeoutInput {
    let mut signature = [0; 65];
    signature[..20].copy_from_slice(&signer);
    SignedTimeoutInput {
        signer,
        signature,
        timeout_round: round,
        hardfork_pair: CTX.pair,
        high_qc: Certificate {
            sigs: SigMap::empty_ring(),
            pair: CTX.pair,
            f30: 250,
            f38: 250,
            f40: 250,
            hash: [0; 32],
        },
    }
}

#[test]
fn timeout_caps_by_local_round_only_after_qc_fails_to_advance() {
    let f = Fixture::new();
    for (current, remote, old, expected) in [
        (251, u64::MAX, 0, 251),
        (900, 400, 300, 400),
        (900, 400, 950, 950),
        (u64::MAX, u64::MAX, 0, u64::MAX),
    ] {
        let mut state = RoundState::new(A, current);
        let mut votes = HotStuffVoteState::default();
        if old != 0 {
            votes.signer_rounds.insert(A, old);
        }
        let msg = input(A, remote);
        let out = votes
            .record_signed_timeout(&mut state, msg.clone(), &CTX, &f, &f, &f)
            .unwrap()
            .unwrap();
        assert!(out.updated_highest_qc && !out.advance.advanced);
        assert_eq!(votes.signer_rounds[&A], expected);
        assert_eq!(state.timeouts, vec![msg.into()]);
    }
    let mut state = RoundState::new(A, 250);
    state.timeouts.push(input(B, 300).into());
    let mut votes = HotStuffVoteState::default();
    let out = votes
        .record_signed_timeout(&mut state, input(A, 400), &CTX, &f, &f, &f)
        .unwrap()
        .unwrap();
    assert!(out.advance.advanced);
    assert_eq!(state.round, 251);
    assert!(state.timeouts.is_empty() && votes.signer_rounds.is_empty());
}

#[test]
fn prefilter_precedes_admission_and_replacement_is_strict() {
    let f = Fixture::new();
    let mut state = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    let mut bad = input(A, 900);
    bad.signature[19] ^= 1;
    assert_eq!(
        votes.record_signed_timeout(&mut state, bad.clone(), &CTX, &f, &f, &f),
        Err(TimeoutAdmissionError::InvalidSigner)
    );
    assert!(
        votes.highest_qc.is_none() && votes.signer_rounds.is_empty() && state.timeouts.is_empty()
    );
    for key in [B, A] {
        votes
            .record_signed_timeout(&mut state, input(key, 400), &CTX, &f, &f, &f)
            .unwrap();
    }
    for round in [249, 250] {
        bad.high_qc.f30 = round;
        assert_eq!(
            votes.record_signed_timeout(&mut state, bad.clone(), &CTX, &f, &f, &f),
            Ok(None)
        );
    }
    assert_eq!(votes.signer_rounds[&A], 400);
    state.timeouts[0].high_qc_round = 249;
    state.timeouts[0].high_qc.f30 = 249;
    let msg = input(A, 501);
    votes
        .record_signed_timeout(&mut state, msg.clone(), &CTX, &f, &f, &f)
        .unwrap();
    assert_eq!(state.timeouts, vec![msg.into(), input(B, 400).into()]);
    assert_eq!(votes.signer_rounds[&A], 500);
    assert_eq!(votes.signer_rounds[&B], 400);
}

use node115_consensus::voting::{TimeoutHandlerError, TimeoutHandlerOutcome};

#[test]
fn handler_amplifies_once_before_count_quorum_and_builds_local_tc() {
    use TimeoutHandlerOutcome::*;
    let f = Fixture::new();
    let mut state = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    let first = votes
        .handle_signed_timeout(&mut state, input(A, 501), &CTX, &f, &f, &f)
        .unwrap();
    let Checked { check, .. } = first else {
        panic!()
    };
    assert!(check.amplified_local_timeout && !check.quorum_reached);
    assert!(state.timed_out_this_round);
    let outbound = state.outbound.clone();
    assert!(!outbound.is_empty());
    assert_eq!(
        votes.handle_signed_timeout(&mut state, input(A, 502), &CTX, &f, &f, &f),
        Ok(Ignored)
    );
    let second = votes
        .handle_signed_timeout(&mut state, input(B, 900), &CTX, &f, &f, &f)
        .unwrap();
    let Checked { check, .. } = second else {
        panic!()
    };
    assert!(!check.amplified_local_timeout && check.quorum_reached && check.should_try_propose);
    assert_eq!(state.outbound, outbound);
    assert_eq!(state.round, 501);
    assert!(state.timeouts.is_empty() && !state.timed_out_this_round);
    let tc: VerifiableTimeoutCertificate = state.last_tc.unwrap().into();
    assert_eq!(tc.round, 500);
    assert_eq!(
        tc.signatures.iter().map(|s| s.signer).collect::<Vec<_>>(),
        [A, B]
    );
    assert_eq!(votes.signer_rounds[&B], 500);
    assert_eq!(votes.signer_rounds[&A], 500);
}

#[test]
fn handler_keeps_store_on_last_tied_stake_lookup_failure() {
    let f = Fixture::new();
    let mut state = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    // A sorts before existing B. B wins the tie even though A arrived last.
    let mut old = input(B, 500);
    old.high_qc.f40 = 249;
    state.timeouts.push(old.into());
    assert_eq!(
        votes.handle_signed_timeout(&mut state, input(A, 500), &CTX, &f, &f, &f),
        Err(TimeoutHandlerError::Stake(
            TimeoutStakeError::MissingStakeSet { round: 249 }
        ))
    );
    assert_eq!(state.timeouts.len(), 2);
    assert_eq!(votes.signer_rounds[&A], 500);
    assert!(state.outbound.is_empty() && state.last_tc.is_none());
}

#[test]
fn handler_distinguishes_stake_boundaries_and_qc_short_circuit() {
    use TimeoutHandlerOutcome::*;
    let mut f = Fixture::new();
    let ctx = Context {
        quorum_fraction_bits: 0,
        ..CTX
    };
    for (a, b, amplify, quorum) in [
        (1, 2, false, false),
        (2, 1, true, false),
        (3, 1, true, true),
        (u64::MAX - 1, 1, false, true),
        (u64::MAX - 2, 1, true, true),
    ] {
        f.0.stakes = StakeMap::tree([(A, a), (B, b)]);
        let mut state = RoundState::new(A, 500);
        let mut votes = HotStuffVoteState::default();
        let result = votes
            .handle_signed_timeout(&mut state, input(A, 500), &ctx, &f, &f, &f)
            .unwrap();
        let Checked { check, .. } = result else {
            panic!()
        };
        assert_eq!(
            (check.amplified_local_timeout, check.quorum_reached),
            (amplify, quorum)
        );
        assert_eq!(state.last_tc.is_some(), quorum);
    }
    let mut state = RoundState::new(A, 250);
    let mut votes = HotStuffVoteState::default();
    assert!(matches!(
        votes.handle_signed_timeout(&mut state, input(A, 500), &ctx, &f, &f, &f),
        Ok(QcAdvanced(_))
    ));
    assert_eq!(state.round, 251);
    assert!(state.outbound.is_empty() && state.last_tc.is_none());
}

struct Schedule(u64, u64, Result<Address, u8>);
impl ProposerProvider for Schedule {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some(A)
    }
}
impl BlockProposerProvider for Schedule {
    type Error = u8;
    fn proposer_for_block(&self, round: u64, stake: u64) -> Result<Address, u8> {
        assert_eq!((round, stake), (self.0, self.1));
        self.2
    }
}

#[test]
fn proposal_refresh_precedes_both_round_loads_and_skips_equal_tc() {
    let f = Fixture::new();
    let mut state = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    let mut old = input(A, 500).high_qc;
    old.f40 = 17;
    votes.process_certificate(&mut state, &f, old.clone());
    state.last_tc = select_highest_qc_timeout(499, &[input(A, 499).into()]);
    assert_eq!(
        votes.proposal_guards(&mut state, 0, &CTX, &f, &Schedule(500, 17, Ok(A))),
        TryProposeDecision::StakeLookupFailed { stake_round: 17 }
    );
    assert!(state.last_tc.is_some());
    let mut newer = input(A, 701);
    newer.high_qc.f30 = 700;
    state.last_tc = select_highest_qc_timeout(701, &[newer.into()]);
    assert_eq!(
        votes.proposal_guards(&mut state, 500, &CTX, &f, &Schedule(701, 250, Ok(A))),
        TryProposeDecision::Propose
    );
    assert!(state.last_tc.is_none());
    assert_eq!(state.round, 701);
    assert_eq!(votes.certified_blocks.get(&700), Some(&[0; 32]));
}

#[test]
fn proposal_uses_stake_keys_only_after_leader_and_unsigned_watermark() {
    use TryProposeDecision::*;
    let mut f = Fixture::new();
    f.0.stakes = StakeMap::tree([(B, 1)]);
    let mut state = RoundState::new(A, u64::MAX);
    let mut votes = HotStuffVoteState::default();
    votes.process_certificate(&mut state, &f, input(A, 500).high_qc);
    let mut other = A;
    other[19] ^= 1;
    for (leader, last, expected) in [
        (Err(40), u64::MAX, ProposerLookupFailed(40)),
        (Ok(other), u64::MAX, NotLeader { leader: other }),
        (
            Ok(A),
            u64::MAX,
            AlreadyProposedForRound {
                last_proposed_round: u64::MAX,
            },
        ),
        (Ok(A), u64::MAX - 1, SelfNotInStakeSet),
    ] {
        assert_eq!(
            votes.proposal_guards(&mut state, last, &CTX, &f, &Schedule(u64::MAX, 250, leader)),
            expected
        );
    }
    state.round = 0;
    assert_eq!(
        votes.proposal_guards(&mut state, 0, &CTX, &f, &Schedule(0, 250, Ok(A))),
        AlreadyProposedForRound {
            last_proposed_round: 0
        }
    );
}

#[test]
fn zero_hash_compares_both_state_rounds() {
    use AncestorChainOutcome::*;
    for (committed, anchor, ok) in [
        (0, 0, true),
        (0, 1, false),
        (8, 7, false),
        (8, 8, true),
        (8, 9, false),
        (u64::MAX, u64::MAX, true),
    ] {
        let votes = HotStuffVoteState {
            committed_round: committed,
            zero_hash_round: anchor,
            ..Default::default()
        };
        assert_eq!(
            votes.collect_uncommitted_ancestors([0; 32]),
            if ok {
                Complete {
                    ancestor_tx_hashes: vec![],
                }
            } else {
                MissingBlock([0; 32])
            }
        );
    }
}

#[test]
fn timeout_to_proposal_uses_retained_qc_and_reports_deeper_missing_hash() {
    use node115_consensus::voting::ProposalStep::*;
    let f = Fixture::new();
    let schedule = Schedule(501, 250, Ok(A));
    let mut rounds = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    let first = votes
        .handle_timeout_and_proposal(&mut rounds, input(A, 501), &CTX, &f, &f, &schedule, 0)
        .unwrap();
    assert_eq!(first.1, NotScheduled);
    let mut retained = input(A, 500).high_qc;
    retained.f30 = 400;
    retained.hash = [7; 32];
    votes.process_certificate(&mut rounds, &schedule, retained.clone());
    let mut missing = [0; 32];
    missing[31] = 1;
    votes.pending_blocks.insert(
        retained.hash,
        PendingBlockHeader {
            block_hash: retained.hash,
            parent_hash: missing,
            parent_round: 399,
            block_round: 400,
            validator_set_round: 250,
            time: round_progression::packed_from_unix_nanos(50_654_321),
            tx_hashes: vec![[8; 32], [9; 32], [8; 32]],
        },
    );
    for (last, parent, expected) in [
        (
            501,
            missing,
            GuardRejected(TryProposeDecision::AlreadyProposedForRound {
                last_proposed_round: 501,
            }),
        ),
        (
            500,
            missing,
            RequestAncestor {
                hash: missing,
                argument: 5,
            },
        ),
        (
            500,
            [0; 32],
            AncestorsReady {
                excluded: [[8; 32], [9; 32]].into(),
            },
        ),
    ] {
        let mut v = votes.clone();
        v.pending_blocks
            .get_mut(&retained.hash)
            .unwrap()
            .parent_hash = parent;
        let mut r = rounds.clone();
        let (_, step) = v
            .handle_timeout_and_proposal(&mut r, input(B, 900), &CTX, &f, &f, &schedule, last)
            .unwrap();
        v.excluded_batches.insert([10; 32]);
        let mut mark = last;
        let rows = [([8; 32], u64::MAX), ([10; 32], u64::MAX), ([11; 32], 5_000_000)];
        use node115_consensus::voting::proposal_order::{ProposalBatch, ProposalOrderKey};
        let mut batches = vec![ProposalBatch {
            size: 1,
            auxiliary: 0,
            hash: [12; 32],
            key: ProposalOrderKey(0, 0, 0),
        }];
        batches.extend(rows.map(|(hash, size)| ProposalBatch {
            hash,
            size,
            auxiliary: u64::MAX,
            key: ProposalOrderKey(-1, u32::MAX, 0),
        }));
        let result = step.select_batches(&v, batches, r.round, &mut mark, 1);
        if matches!(expected, AncestorsReady { .. }) {
            assert_eq!(result, Some(vec![[11; 32]]));
            assert_eq!(mark, 501);
        } else {
            assert_eq!(result, None);
            assert_eq!(mark, last);
        }
        assert_eq!(step, expected);
        assert_eq!(r.round, 501);
        let previous = r.last_tc.clone().unwrap();
        assert_eq!(previous.high_qc.hash, [0; 32]);
        let block = v.proposal_after_selection(&mut r, result);
        if matches!(expected, AncestorsReady { .. }) {
            assert!(
                r.last_tc.is_none(),
                "constructed proposal must consume the retained TC"
            );
            let proposal = block.unwrap();
            assert_eq!(
                proposal.time,
                round_progression::packed_from_unix_nanos(51_654_321)
            );
            assert_eq!(
                proposal.block,
                ConsensusBlock {
                    proposer: A,
                    tx_hashes: vec![[11; 32]],
                    justification: BlockJustification::Tc {
                        tc: previous.into(),
                        extra_qc: Some(retained.clone()),
                    },
                }
            );
        } else {
            assert_eq!(block, None);
            assert_eq!(r.last_tc, Some(previous));
        }
    }
}

#[test]
fn proposal_order_uses_unsigned_ties_and_preserves_equal_keys() {
    use node115_consensus::voting::proposal_order::{
        ProposalBatch, ProposalOrderKey, order_proposal_batches,
    };
    for len in [2, 20, 21, 65, 101] {
        let mut rows = (0..len)
            .map(|id| ProposalBatch {
                hash: [id; 32],
                size: u64::from(255 - id),
                auxiliary: u64::from(id),
                key: match id % 4 {
                    0 => ProposalOrderKey(1, u32::MAX, 0),
                    1 => ProposalOrderKey(1, 0, u32::MAX),
                    2 => ProposalOrderKey(i32::MIN, u32::MAX, u32::MAX),
                    _ => ProposalOrderKey(1, 0, 1),
                },
            })
            .collect::<Vec<_>>();
        let expected = [2, 3, 1, 0]
            .into_iter()
            .flat_map(|start| rows.iter().skip(start).step_by(4).cloned())
            .collect::<Vec<_>>();
        order_proposal_batches(&mut rows);
        assert_eq!(rows, expected);
    }
}

#[test]
fn proposal_justification_uses_saturating_successors_and_strict_extra_qc() {
    use voting::{ProposalStep, StoredQc};
    let ready = ProposalStep::<()>::AncestorsReady {
        excluded: Default::default(),
    };
    #[derive(PartialEq)]
    enum Path {
        Direct,
        Recovery,
        Extra,
        Stop,
    }
    use Path::*;
    let max = u64::MAX;
    // (current round, local QC, retained TC, TC's QC, expected justification)
    for (round, local, timeout, high, expected) in [
        (501, 500, None, 0, Direct),
        (501, 500, Some(500), 250, Direct),
        (501, 400, Some(500), 400, Recovery),
        (501, 401, Some(500), 400, Extra),
        (501, 400, Some(499), 250, Stop),
        (501, 400, Some(501), 250, Stop),
        (501, 400, None, 0, Stop),
        (max, max, Some(max), 250, Direct),
        (max, max - 2, Some(max), 250, Extra),
    ] {
        let mut rounds = RoundState::new(A, round);
        rounds.clock = (round_progression::PACKED_UNIX_EPOCH.0, 12, 987_654_321);
        let mut qc = input(A, round).high_qc;
        qc.f30 = local;
        let mut votes = HotStuffVoteState::default();
        votes.highest_qc = Some(StoredQc::Full(qc.clone()));
        let previous = timeout.and_then(|t| {
            let mut msg = input(B, t);
            msg.high_qc.f30 = high;
            msg.high_qc.f40 = 123;
            select_highest_qc_timeout(t, &[msg.into()])
        });
        rounds.last_tc = previous.clone();
        let mut mark = round - 1;
        let selected = ready.select_batches(&votes, vec![], round, &mut mark, 1);
        let block = votes.proposal_after_selection(&mut rounds, selected);
        assert_eq!(mark, round);
        assert_eq!(votes.highest_certificate(), Some(&qc));
        if expected == Stop {
            assert_eq!(block, None);
            assert_eq!(rounds.last_tc, previous);
            continue;
        }
        let proposal = block.unwrap();
        assert_eq!(
            proposal.time,
            (round_progression::PACKED_UNIX_EPOCH.0, 13, 37_654_321)
        );
        let block = proposal.block;
        assert_eq!(block.block_round(), round);
        assert!(block.tx_hashes.is_empty() && rounds.last_tc.is_none());
        let justification = if expected == Direct {
            BlockJustification::Qc(qc)
        } else {
            BlockJustification::Tc {
                tc: previous.unwrap().into(),
                extra_qc: (expected == Extra).then_some(qc),
            }
        };
        assert_eq!(block.justification, justification);
    }
}

#[test]
fn proposal_missing_parent_time_preserves_tc_after_watermark() {
    use voting::{ProposalStep, StoredQc};
    let mut votes = HotStuffVoteState::default();
    let mut rounds = RoundState::new(A, 501);
    rounds.last_tc = select_highest_qc_timeout(500, &[input(B, 500).into()]);
    let mut qc = input(A, 500).high_qc;
    qc.f30 = 500;
    qc.hash[31] = 1;
    votes.highest_qc = Some(StoredQc::Full(qc));
    let ready = ProposalStep::<()>::AncestorsReady {
        excluded: Default::default(),
    };
    let previous = rounds.clone();
    let mut mark = 499;
    let selected = ready.select_batches(&votes, vec![], rounds.round, &mut mark, 1);
    assert_eq!(votes.proposal_after_selection(&mut rounds, selected), None);
    assert_eq!(mark, 501);
    assert_eq!(rounds, previous);

    // A present record with a zero date takes the same exit at 0x2e14d54.
    let hash = votes.highest_certificate().unwrap().hash;
    votes.pending_blocks.insert(
        hash,
        PendingBlockHeader {
            block_hash: hash,
            parent_hash: GENESIS_HASH,
            parent_round: 499,
            block_round: 500,
            validator_set_round: 250,
            time: (0, 12, 34),
            tx_hashes: vec![],
        },
    );
    let mut mark = 499;
    let selected = ready.select_batches(&votes, vec![], rounds.round, &mut mark, 1);
    assert!(
        votes
            .proposal_after_selection(&mut rounds, selected)
            .is_none()
    );
    assert_eq!(mark, 501);
    assert_eq!(rounds, previous);
}

#[test]
fn primary_expiry_replays_timeout_and_retained_tc_in_builder_order() {
    use OutboundMessageKind::{LastTimeoutCertificate, LocalTimeout};
    let cases = include_str!(
        "../../../research/work-items/RE-008-consensus-timeout-flow-115/rust-cases.tsv"
    );
    let mut checked = 0;
    for row in cases.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        if cols[7] != "return" {
            continue; // Successful timer reset is the boundary of this transition.
        }
        let mut state = RoundState::new(A, 501);
        state.timeout_counter = cols[0].parse().unwrap();
        state.timed_out_this_round = cols[1] == "1";
        if cols[2] == "1" {
            state.last_tc = select_highest_qc_timeout(500, &[input(B, 500).into()]);
        }
        let retained = state.last_tc.clone();
        let clock = (state.clock.0, 42, 123);
        state.on_primary_timer_expiry(clock);

        assert_eq!(state.clock, clock);
        assert_eq!(
            state.timeout_counter,
            cols[8].parse::<u64>().unwrap(),
            "{row}"
        );
        assert_eq!(state.timed_out_this_round, cols[9] == "1", "{row}");
        assert!(state.primary_timer_enabled);
        assert_eq!(state.last_tc, retained);
        let mut expected = Vec::new();
        for _ in 0..cols[10].parse::<usize>().unwrap() {
            expected.push(LocalTimeout);
            if retained.is_some() {
                expected.push(LastTimeoutCertificate);
            }
        }
        assert_eq!(
            state.outbound.len(),
            cols[11].parse::<usize>().unwrap(),
            "{row}"
        );
        assert_eq!(state.outbound, expected, "{row}");
        checked += 1;
    }
    assert_eq!(checked, 99);
}

#[test]
fn primary_expiry_after_amplification_waits_one_tick_to_repeat() {
    use OutboundMessageKind::{LastTimeoutCertificate, LocalTimeout};
    let f = Fixture::new();
    let mut state = RoundState::new(A, 501);
    state.last_tc = select_highest_qc_timeout(500, &[input(B, 500).into()]);
    HotStuffVoteState::default()
        .handle_signed_timeout(&mut state, input(A, 501), &CTX, &f, &f, &f)
        .unwrap();
    let pair = [LocalTimeout, LastTimeoutCertificate];
    assert_eq!(state.outbound, pair);
    state.on_primary_timer_expiry(state.clock);
    assert_eq!(state.outbound, pair);
    state.on_primary_timer_expiry(state.clock);
    assert_eq!(state.outbound, pair.repeat(2));
    assert_eq!(state.round, 501);
    assert_eq!(state.timeouts.len(), 1);
}

#[test]
fn leader_expiry_allows_an_empty_proposal_only_after_the_guards() {
    use voting::ProposalStep::{AncestorsReady, GuardRejected, RequestAncestor};
    let f = Fixture::new();
    let clock = round_progression::packed_from_unix_nanos(20_000_000_123);
    for (leader, last, hash, expected) in [
        (
            A,
            250,
            [0; 32],
            AncestorsReady {
                excluded: Default::default(),
            },
        ),
        (
            B,
            250,
            [0; 32],
            GuardRejected(TryProposeDecision::NotLeader { leader: B }),
        ),
        (
            A,
            251,
            [0; 32],
            GuardRejected(TryProposeDecision::AlreadyProposedForRound {
                last_proposed_round: 251,
            }),
        ),
        (
            A,
            250,
            [9; 32],
            RequestAncestor {
                hash: [9; 32],
                argument: 5,
            },
        ),
    ] {
        let mut votes = HotStuffVoteState::default();
        let mut rounds = RoundState::new(A, 250);
        let mut qc = input(A, 251).high_qc;
        qc.hash = hash;
        votes.process_certificate(&mut rounds, &f, qc);
        assert!(rounds.leader_timer_enabled && !rounds.secondary_timeout_flag);
        rounds.timeout_counter = 7;
        let mut mark = last;
        let (step, proposal) = votes.handle_leader_timer_expiry(
            &mut rounds,
            clock,
            &CTX,
            &f,
            &Schedule(251, 250, Ok(leader)),
            &mut mark,
            vec![],
        );
        assert_eq!(step, expected);
        assert_eq!(rounds.clock, clock);
        assert!(!rounds.leader_timer_enabled && rounds.secondary_timeout_flag);
        assert!(rounds.primary_timer_enabled && !rounds.timed_out_this_round);
        assert_eq!(rounds.timeout_counter, 7);
        assert!(rounds.outbound.is_empty());
        if matches!(step, AncestorsReady { .. }) {
            assert_eq!(mark, 251);
            let proposal = proposal.unwrap();
            assert!(proposal.block.tx_hashes.is_empty());
            assert_eq!(proposal.time, (clock.0, 20, 50_000_123));
        } else {
            assert_eq!(mark, last);
            assert!(proposal.is_none());
        }
    }
}

#[test]
fn leader_expiry_refresh_can_clear_empty_permission_and_rearm() {
    use voting::proposal_order::{ProposalBatch, ProposalOrderKey};
    let f = Fixture::new();
    let clock = round_progression::packed_from_unix_nanos(20_000_000_123);
    // A QC exactly at the current round advances it inside try_propose.
    // The refreshed state still permits a nonempty, time-eligible prefix.
    for (nanos, eligible) in [(122, false), (123, true)] {
        let mut votes = HotStuffVoteState::default();
        let mut rounds = RoundState::new(A, 250);
        votes.process_certificate(&mut rounds, &f, input(A, 251).high_qc);
        let mut newer = input(B, 252);
        newer.high_qc.f30 = 251;
        rounds.last_tc = select_highest_qc_timeout(252, &[newer.into()]);
        let mut mark = 250;
        let row = ProposalBatch {
            size: 1,
            auxiliary: 0,
            hash: [8; 32],
            key: ProposalOrderKey(clock.0, 10, nanos),
        };
        let (step, proposal) = votes.handle_leader_timer_expiry(
            &mut rounds,
            clock,
            &CTX,
            &f,
            &Schedule(252, 250, Ok(A)),
            &mut mark,
            vec![row],
        );
        assert!(matches!(step, voting::ProposalStep::AncestorsReady { .. }));
        assert_eq!(rounds.round, 252);
        assert_eq!(rounds.min_vote_time, clock);
        assert!(rounds.last_tc.is_none());
        assert!(rounds.leader_timer_enabled && !rounds.secondary_timeout_flag);
        assert_eq!(mark, if eligible { 252 } else { 250 });
        assert_eq!(
            proposal.map(|p| p.block.tx_hashes),
            eligible.then(|| vec![[8; 32]])
        );
    }
}

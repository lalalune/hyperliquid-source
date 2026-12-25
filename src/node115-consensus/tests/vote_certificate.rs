use node115_consensus::round_progression::packed_from_unix_nanos;
use node115_consensus::{
    Address, BlockJustification, BlockProposerProvider, Certificate, ConsensusBlock,
    HotStuffVoteState, PendingBlockHeader, RoundState, TryVoteOutcome,
    VerifiableTimeoutCertificate,
    nested_certificate::{
        history::{Rounds, StakeHistory},
        sigmap::SigMap,
        stake::{StakeMap, StakeSet},
    },
};

fn qc(round: u64, previous: u64, fallback: u64, hash: u8) -> Certificate {
    Certificate {
        sigs: SigMap::empty_ring(),
        pair: [8, 9],
        f30: round,
        f38: previous,
        f40: fallback,
        hash: [hash; 32],
    }
}

fn block(justification: BlockJustification) -> ConsensusBlock {
    ConsensusBlock {
        proposer: [7; 20],
        tx_hashes: vec![[8; 32]],
        justification,
    }
}

fn recovery(extra_qc: Option<Certificate>) -> ConsensusBlock {
    block(BlockJustification::Tc {
        tc: VerifiableTimeoutCertificate {
            high_qc: qc(2001, 1999, 100, 3),
            round: 3000,
            signatures: vec![],
        },
        extra_qc,
    })
}

#[test]
fn timeout_round_is_independent_of_parent_hash_and_stake_source() {
    for (extra, hash, lookup) in [
        (None, 3, 100),
        (Some(qc(2011, 2010, 99, 4)), 4, 2010),
        (Some(qc(2012, 2010, 98, 5)), 5, 98),
    ] {
        let header =
            PendingBlockHeader::from_block(&recovery(extra), [6; 32], packed_from_unix_nanos(17));
        assert_eq!((header.parent_round, header.block_round), (3000, 3001));
        assert_eq!(header.parent_hash, [hash; 32]);
        assert_eq!(header.validator_set_round, lookup);
        assert_eq!(header.tx_hashes, vec![[8; 32]]);
    }
}

#[test]
fn adjacent_round_comparison_saturates() {
    for (round, prev, expected) in [
        (u64::MAX, u64::MAX, u64::MAX),
        (0, u64::MAX, 17),
        (u64::MAX, u64::MAX - 1, u64::MAX - 1),
    ] {
        let b = block(BlockJustification::Qc(qc(round, prev, 17, 2)));
        let h = PendingBlockHeader::from_block(&b, [6; 32], packed_from_unix_nanos(5));
        assert_eq!(h.validator_set_round, expected);
        assert_eq!(h.block_round, b.block_round());
    }
}

struct Leader;
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, round: u64, lookup: u64) -> Result<Address, ()> {
        assert_eq!((round, lookup), (2013, 2010));
        Ok([7; 20])
    }
}

#[test]
fn adjacent_qc_drives_both_membership_and_routing() {
    let b = block(BlockJustification::Qc(qc(2011, 2010, 100, 0)));
    assert_eq!(b.stake_lookup_round(), 100);
    let header = PendingBlockHeader::from_block(&b, [6; 32], packed_from_unix_nanos(5));
    let mut state = HotStuffVoteState::default();
    state.pending_blocks.insert(header.block_hash, header);
    state.local_tx_sizes.insert([8; 32], 1);
    let snapshot = StakeSet {
        stakes: StakeMap::tree([([1; 20], 1)]),
        validators: Default::default(),
        validator_count: 1,
    };
    let history = StakeHistory::new(Rounds::tree([(1810, snapshot)]), 10, 0, 0);
    let vote = state.try_vote(&mut RoundState::<u64>::new([1; 20], 2012), &history, &Leader);
    assert!(matches!(
        vote,
        TryVoteOutcome::VoteEmitted {
            block_round: 2012,
            ..
        }
    ));
    assert_eq!(history.warnings.get(), 1);
}

impl node115_consensus::ProposerProvider for Leader {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some([7; 20])
    }
}

#[test]
fn proposal_receipt_processes_only_the_selected_qc_before_storage() {
    let direct = qc(2011, 2010, 99, 2);
    let primary = qc(2001, 1999, 100, 3);
    let stale = qc(2009, 2008, 98, 4);
    let current = qc(2011, 2010, 97, 5);
    for (proposal, selected, next) in [
        (block(BlockJustification::Qc(direct.clone())), direct, 2012),
        (recovery(None), primary, 2011),
        (recovery(Some(stale.clone())), stale, 2011),
        (recovery(Some(current.clone())), current, 2012),
    ] {
        let mut state = HotStuffVoteState::default();
        let mut rounds = RoundState::new([1; 20], 2011);
        let retained = node115_consensus::BuiltTimeoutCertificate {
            round: 2010,
            high_qc_round: 2005,
            high_qc: qc(2005, 2004, 96, 6),
            signers: vec![],
        };
        rounds.last_tc = Some(retained.clone());
        let outcome = state
            .process_admitted_proposal(&mut rounds, &Leader, &proposal, |state, received| {
                assert_eq!(received, &proposal);
                assert_eq!(state.highest_certificate(), Some(&selected));
                assert_eq!(state.certified_blocks.len(), 1);
                assert_eq!(state.certified_blocks[&selected.f30], selected.hash);
                assert!(state.signer_rounds.is_empty());
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(rounds.round, next);
        assert_eq!(outcome.advance.advanced, next == 2012);
        assert_eq!(rounds.last_tc, (next == 2011).then_some(retained));
        assert_eq!(state.signer_rounds[&proposal.proposer], next);
    }
}

#[test]
fn proposal_receipt_storage_failure_keeps_qc_but_skips_proposer_update() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::new([1; 20], 2011);
    let selected = qc(2011, 2010, 97, 5);
    let proposal = recovery(Some(selected.clone()));
    let result = state.process_admitted_proposal(&mut rounds, &Leader, &proposal, |_, _| Err(1));
    assert_eq!(result.unwrap_err(), 1);
    assert_eq!(state.highest_certificate(), Some(&selected));
    assert_eq!(rounds.round, 2012);
    assert!(state.signer_rounds.is_empty());

    state.signer_rounds.insert(proposal.proposer, 2020);
    state
        .process_admitted_proposal(&mut rounds, &Leader, &proposal, |_, _| Ok::<_, ()>(()))
        .unwrap();
    assert_eq!(state.signer_rounds[&proposal.proposer], 2020);
}

#[test]
fn proposal_receipt_records_an_older_parent_without_replacing_the_local_qc() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::new([1; 20], 3010);
    let local = qc(3009, 3008, 100, 6);
    state.process_certificate(&mut rounds, &Leader, local.clone());
    let proposal = recovery(Some(qc(2011, 2010, 97, 5)));
    let outcome = state
        .process_admitted_proposal(&mut rounds, &Leader, &proposal, |_, _| Ok::<_, ()>(()))
        .unwrap();
    assert!(!outcome.updated_highest_qc);
    assert_eq!(state.highest_certificate(), Some(&local));
    assert_eq!(state.certified_blocks[&2011], [5; 32]);
    assert_eq!(state.signer_rounds[&proposal.proposer], 3001);
}

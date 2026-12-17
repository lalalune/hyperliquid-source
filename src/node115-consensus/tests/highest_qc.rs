use node115_consensus::{
    Address, BuiltTimeoutCertificate, Certificate, HotStuffVoteState, ProposerProvider, RoundState,
    nested_certificate::sigmap::{SigMap, SigRow},
};

struct Leader;
impl ProposerProvider for Leader {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some([1; 20])
    }
}

fn qc(round: u64, marker: u8) -> Certificate {
    let row = SigRow {
        key: [marker; 20],
        sig: [marker; 65],
    };
    let mut hash = [0; 32];
    hash[31] = marker;
    Certificate {
        sigs: if marker == 1 {
            SigMap::tree([row])
        } else {
            SigMap::ring(vec![row], 0, 1).unwrap()
        },
        pair: [marker as u64, 77],
        f30: round,
        f38: 19,
        f40: 99,
        hash,
    }
}

#[test]
fn retention_and_round_advance_have_distinct_thresholds() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<Certificate>::new([1; 20], 10);
    rounds.timed_out_this_round = true;
    rounds.last_tc = Some(BuiltTimeoutCertificate {
        round: 9,
        high_qc_round: 6,
        high_qc: qc(6, 3),
        signers: vec![],
    });
    let first = qc(8, 1);
    let out = state.process_certificate(&mut rounds, &Leader, first.clone());
    assert!(out.updated_highest_qc && !out.advance.advanced);
    assert_eq!(state.highest_certificate(), Some(&first));
    assert!(rounds.timed_out_this_round && rounds.last_tc.is_some());

    let lower = qc(7, 3);
    let out = state.process_certificate(&mut rounds, &Leader, lower.clone());
    assert!(!out.updated_highest_qc && !out.advance.advanced);
    assert_eq!(state.certified_blocks[&7], lower.hash);
    let mut alternate = qc(8, 2);
    alternate.hash = first.hash;
    let out = state.process_certificate(&mut rounds, &Leader, alternate);
    assert!(out.equivocation_alert.is_none() && !out.updated_highest_qc);
    let out = state.process_certificate(&mut rounds, &Leader, qc(8, 2));
    assert_eq!(out.equivocation_alert.unwrap().existing_hash, first.hash);
    assert_eq!(state.highest_certificate(), Some(&first));

    let next = qc(10, 2);
    let out = state.process_certificate(&mut rounds, &Leader, next.clone());
    assert!(out.updated_highest_qc && out.advance.advanced);
    assert_eq!(state.highest_certificate(), Some(&next));
    assert_eq!(rounds.round, 11);
    assert!(!rounds.timed_out_this_round && rounds.last_tc.is_none());
}

#[test]
fn maximum_round_repeats_advance_without_replacing_payload() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<Certificate>::new([1; 20], u64::MAX);
    let first = qc(u64::MAX, 1);
    state.process_certificate(&mut rounds, &Leader, first.clone());
    let out = state.process_certificate(&mut rounds, &Leader, qc(u64::MAX, 2));
    assert!(!out.updated_highest_qc && out.advance.advanced);
    assert!(out.equivocation_alert.is_some());
    assert_eq!(rounds.round, u64::MAX);
    assert_eq!(state.highest_certificate(), Some(&first));
}

#[test]
fn summary_replacement_cannot_leave_stale_signatures() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<u64>::new([1; 20], 1);
    let full = qc(2, 1);
    state.process_certificate(&mut rounds, &Leader, full.clone());
    for round in [2, 3] {
        let summary = node115_consensus::QcSummary {
            round,
            block_hash: full.hash,
        };
        let out = state.process_qc(&mut rounds, &Leader, summary);
        assert_eq!(out.updated_highest_qc, round == 3);
        assert_eq!(state.highest_certificate().is_some(), round == 2);
        assert_eq!(state.highest_qc.as_ref().unwrap().summary(), summary);
    }
}

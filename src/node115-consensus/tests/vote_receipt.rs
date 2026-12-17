//! #115 event arm 0x2e0b61c. Admission is a synthetic, observable boundary.
use node115_consensus::{
    HotStuffVoteState, RoundState, VoteSigningPayload, round_progression::PACKED_UNIX_EPOCH,
};
use std::collections::BTreeMap;

fn vote(round: u64) -> VoteSigningPayload {
    VoteSigningPayload {
        voter: [7; 20],
        hardfork_version: 1,
        hardfork_round: 0,
        round,
        parent_round: 6,
        validator_set_round: 4,
        block_hash: [9; 32],
    }
}

#[test]
fn stale_vote_skips_admission_except_before_the_same_round_cutoff() {
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<u64>::new([1; 20], 10);
    rounds.last_voted_round = 9;
    let date = PACKED_UNIX_EPOCH.0;
    let mut times = BTreeMap::from([(10, (date, 1, 0))]);
    let v = vote(8);
    rounds.clock = (date, 1, 9_999_999);
    let skip =
        |_: &VoteSigningPayload| -> Result<(), ()> { panic!("stale vote reached admission") };
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, skip),
        Ok(None)
    );
    times.insert(8, (date, 0, 990_000_000));
    rounds.clock.2 += 1;
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, skip),
        Ok(None)
    );
    assert!(state.signer_rounds.is_empty());

    rounds.clock.2 -= 1;
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, |_| Err(45)),
        Err(45)
    );
    assert!(state.signer_rounds.is_empty());
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, |_| Ok::<_, ()>(())),
        Ok(Some(4))
    );
    assert_eq!(state.signer_rounds[&v.voter], 8);
}

#[test]
fn admission_precedes_signer_update_then_last_vote_guard() {
    let times = BTreeMap::new();
    let mut rounds = RoundState::<u64>::new([1; 20], 10);
    // Deliberately separate the two floors to observe the second branch in isolation.
    rounds.last_voted_round = 11;
    let mut state = HotStuffVoteState::default();
    let v = vote(10);
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, |_| Err(1)),
        Err(1)
    );
    assert!(state.signer_rounds.is_empty());
    let admit = |_: &VoteSigningPayload| Ok::<_, ()>(());
    assert_eq!(
        state.admit_vote_receipt(&rounds, &v, &times, admit),
        Ok(None)
    );
    assert_eq!(state.signer_rounds[&v.voter], 10);

    state.signer_rounds.clear();
    assert_eq!(
        state.admit_vote_receipt(&rounds, &vote(11), &times, admit),
        Ok(Some(4))
    );
    assert_eq!(state.signer_rounds[&v.voter], 10);
    state.signer_rounds.insert(v.voter, 1 << 63);
    assert_eq!(
        state.admit_vote_receipt(&rounds, &vote(u64::MAX), &times, admit),
        Ok(Some(4))
    );
    assert_eq!(state.signer_rounds[&v.voter], 1 << 63);
}

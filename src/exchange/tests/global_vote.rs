use exchange::{
    action_wire::user::nested::{global::GlobalVote, outcome::OutcomeOperation},
    global_vote::{listed_addresses, VoteError},
    orchestrator::Exchange,
    Address,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

fn store(signers: &[(Address, u64)]) -> SnapshotStore {
    let mut store = SnapshotStore::new(11);
    store.insert_snapshot(EpochSnapshot {
        epoch: 11,
        entries: signers
            .iter()
            .enumerate()
            .map(|(i, &(signer, stake))| ValidatorEntry {
                key: [1 + i as u8; 32],
                signer,
                stake,
                hot_address: [0; 20],
            })
            .collect(),
    });
    store
}

#[test]
fn stake_is_strict_and_listed_votes_can_arrive_first() {
    let mut ex = Exchange::new();
    let signers = store(&[([1; 20], 2), ([2; 20], 1)]);
    let action = GlobalVote::zz(false);
    for caller in [listed_addresses(3)[0], [1; 20], [1; 20]] {
        assert_eq!(
            ex.vote_global(3, &signers, caller, &action, |_, _| panic!()),
            Ok(false)
        );
    }
    let pending = ex.global_votes.pending(&action).unwrap().unwrap();
    assert_eq!(pending.listed.len(), 1);
    assert_eq!(pending.validators.len(), 1);
    assert_eq!(
        ex.vote_global(3, &signers, [2; 20], &action, |state, selected| {
            assert!(state.global_votes.is_empty());
            assert_eq!(*selected, action);
            Ok(())
        }),
        Ok(true)
    );
}

#[test]
fn four_exceptions_still_require_validator_quorum() {
    for action in [
        GlobalVote::l(vec![]),
        GlobalVote::G(43),
        GlobalVote::zz(true),
        GlobalVote::LL(OutcomeOperation::SetSubDeployers(vec![])),
    ] {
        let mut ex = Exchange::new();
        let signers = store(&[([1; 20], 1)]);
        assert_eq!(
            ex.vote_global(
                2,
                &signers,
                listed_addresses(2)[0],
                &action,
                |_, _| panic!()
            ),
            Ok(false)
        );
        let mut ex = Exchange::new();
        assert_eq!(
            ex.vote_global(2, &signers, [1; 20], &action, |_, _| Ok(())),
            Ok(true)
        );
    }
}

#[test]
fn a_dual_role_caller_resolves_and_removes_competing_votes_even_on_error() {
    let mut ex = Exchange::new();
    let both = listed_addresses(0)[4];
    let signers = store(&[(both, 1)]);
    let other = GlobalVote::m(31);
    let chosen = GlobalVote::m(32);
    assert_eq!(
        ex.vote_global(0, &signers, listed_addresses(0)[0], &other, |_, _| panic!()),
        Ok(false)
    );
    assert_eq!(
        ex.vote_global(0, &signers, both, &chosen, |state, action| {
            assert!(state.global_votes.is_empty());
            assert_eq!(action, &chosen);
            Err(0x158)
        }),
        Err(VoteError::Action(0x158))
    );
    assert!(ex.global_votes.is_empty());
}

#[test]
fn listed_membership_is_chain_specific_and_a_missing_epoch_cannot_select() {
    let mut ex = Exchange::new();
    let empty = SnapshotStore::new(11);
    let action = GlobalVote::G(22);
    for caller in [[0; 20], listed_addresses(2)[0]] {
        assert_eq!(
            ex.vote_global(3, &empty, caller, &action, |_, _| panic!()),
            Err(VoteError::Unauthorized)
        );
    }
    assert!(ex.global_votes.is_empty());
    assert_eq!(
        ex.vote_global(3, &empty, listed_addresses(3)[1], &action, |_, _| panic!()),
        Ok(false)
    );
    let pending = ex.global_votes.pending(&action).unwrap().unwrap();
    assert!(pending.validators.is_empty());
    assert_eq!(pending.listed.len(), 1);
}

#[test]
fn changing_weights_does_not_replay_an_already_supported_candidate() {
    let mut ex = Exchange::new();
    let action = GlobalVote::G(8);
    let before = store(&[([1; 20], 2), ([2; 20], 1)]);
    let after = store(&[([1; 20], 3), ([2; 20], 1)]);
    assert_eq!(
        ex.vote_global(3, &before, [1; 20], &action, |_, _| panic!()),
        Ok(false)
    );
    assert_eq!(
        ex.vote_global(3, &after, [2; 20], &action, |_, _| panic!()),
        Ok(false)
    );
    assert_eq!(
        ex.global_votes
            .pending(&action)
            .unwrap()
            .unwrap()
            .validators
            .len(),
        2
    );
}

#[test]
fn voter_limit_is_per_identity_and_only_for_new_candidates() {
    let mut ex = Exchange::new();
    let signers = store(&[([1; 20], 1)]);
    for value in 0..=2200 {
        let action = GlobalVote::m(value);
        assert_eq!(
            ex.vote_global(3, &signers, [1; 20], &action, |_, _| panic!()),
            Ok(false)
        );
        assert_eq!(
            ex.global_votes.pending(&action).unwrap().is_some(),
            value < 2200
        );
    }
    let last = GlobalVote::m(2200);
    assert_eq!(
        ex.vote_global(3, &signers, listed_addresses(3)[0], &last, |_, _| panic!()),
        Ok(false)
    );
    assert_eq!(
        ex.vote_global(3, &signers, [1; 20], &last, |_, _| Ok(())),
        Ok(true)
    );
}

//! VoteEthFinalizedWithdrawal decisions of the node #115 raw signature
//! tracker (0x368c5b0). The authority uses the staking crate's reconstruction
//! of 0x36c7f70 / 0x422e0f0 (strict 3 * signers > 2 * total stake).
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use bridge::raw_signature_tracker::{
    RawSignatureTracker, ValidatorKey, VoteAuthority, VoteEntry, VoteStep, NO_DECISION_SENTINEL,
    OUTSTANDING_VOTE_LIMIT,
};
use bridge::state::lookup_fresh_withdrawal;
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

struct Staking<'a>(&'a SnapshotStore);

impl VoteAuthority for Staking<'_> {
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool> {
        let snapshot = self.0.snapshot_for_epoch(self.0.active_epoch).ok()?;
        Some(snapshot.signer_for_key(voter).is_some())
    }

    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool {
        // 0x36c7f70 reports 0x9b and returns false for an absent epoch.
        self.0
            .active_epoch_has_quorum(voters.iter().copied())
            .unwrap_or(false)
    }
}

fn vkey(n: u8) -> ValidatorKey {
    let mut key = [0x5a; 32];
    key[31] = n;
    key
}

fn store(stakes: &[u64]) -> SnapshotStore {
    let mut store = SnapshotStore::new(7);
    store.insert_snapshot(EpochSnapshot {
        epoch: 7,
        entries: stakes
            .iter()
            .enumerate()
            .map(|(i, &stake)| ValidatorEntry {
                key: vkey(i as u8 + 1),
                signer: [i as u8 + 1; 20],
                hot_address: [i as u8 + 0x81; 20],
                stake,
            })
            .collect(),
    });
    store
}

fn wkey(n: u64) -> BridgeRequestKey {
    BridgeRequestKey {
        address: [0x11; 20],
        word: n,
    }
}

const HASH_X: [u8; 32] = [0xa1; 32];
const HASH_Y: [u8; 32] = [0xb2; 32];

#[test]
fn decision_needs_a_strict_two_thirds_stake_crossing() {
    // Four equal stakes: 2 of 4 fails (6 > 8 false), 3 of 4 passes (9 > 8).
    let staking = store(&[1, 1, 1, 1]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    assert_eq!(
        tracker.vote(&wkey(1), HASH_X, Some(vkey(1)), &authority),
        VoteStep::Pending
    );
    assert_eq!(
        tracker.vote(&wkey(1), HASH_X, Some(vkey(2)), &authority),
        VoteStep::Pending
    );
    let step = tracker.vote(&wkey(1), HASH_X, Some(vkey(3)), &authority);
    assert_eq!(
        step,
        VoteStep::Decided {
            voters: BTreeSet::from([vkey(1), vkey(2), vkey(3)]),
            value: HASH_X,
        }
    );
    assert_eq!(tracker.entries[&wkey(1)].decided, Some(HASH_X));

    // Three equal stakes: exactly two thirds is not enough.
    let staking = store(&[5, 5, 5]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    tracker.vote(&wkey(2), HASH_X, Some(vkey(1)), &authority);
    assert_eq!(
        tracker.vote(&wkey(2), HASH_X, Some(vkey(2)), &authority),
        VoteStep::Pending
    );
    assert!(tracker
        .vote(&wkey(2), HASH_X, Some(vkey(3)), &authority)
        .decision()
        .is_some());

    // Stake, not head count: one heavy validator decides alone.
    let staking = store(&[100, 1, 1]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    assert_eq!(
        tracker
            .vote(&wkey(3), HASH_Y, Some(vkey(1)), &authority)
            .decision(),
        Some(&HASH_Y)
    );
}

#[test]
fn repeated_votes_and_split_values_do_not_combine() {
    let staking = store(&[1, 1, 1, 1]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    for _ in 0..3 {
        assert_eq!(
            tracker.vote(&wkey(9), HASH_X, Some(vkey(1)), &authority),
            VoteStep::Pending
        );
    }
    assert_eq!(tracker.entries[&wkey(9)].votes[&HASH_X].len(), 1);
    assert_eq!(
        tracker.vote(&wkey(9), HASH_Y, Some(vkey(2)), &authority),
        VoteStep::Pending
    );
    assert_eq!(
        tracker.vote(&wkey(9), HASH_Y, Some(vkey(3)), &authority),
        VoteStep::Pending
    );
    // A validator may hold votes on several values of one key.
    let step = tracker.vote(&wkey(9), HASH_Y, Some(vkey(1)), &authority);
    assert_eq!(step.decision(), Some(&HASH_Y));
    assert_eq!(
        tracker.entries[&wkey(9)].votes[&HASH_X],
        BTreeSet::from([vkey(1)])
    );
}

#[test]
fn guards_before_the_entry_leave_state_untouched() {
    let staking = store(&[1, 1, 1]);
    let mut tracker = RawSignatureTracker::default();
    tracker.vote(&wkey(1), HASH_X, Some(vkey(1)), &Staking(&staking));
    let before = tracker.clone();

    assert_eq!(
        tracker.vote(&wkey(1), HASH_X, None, &Staking(&staking)),
        VoteStep::MissingVoter
    );
    assert_eq!(
        tracker.vote(&wkey(1), HASH_X, Some(vkey(9)), &Staking(&staking)),
        VoteStep::NotMember
    );
    let mut moved = staking.clone();
    moved.active_epoch = 8;
    assert_eq!(
        tracker.vote(&wkey(1), HASH_X, Some(vkey(2)), &Staking(&moved)),
        VoteStep::MissingEpoch
    );
    assert_eq!(tracker, before);
    for step in [
        VoteStep::MissingVoter,
        VoteStep::NotMember,
        VoteStep::MissingEpoch,
    ] {
        assert_eq!(step.result_image()[..8], NO_DECISION_SENTINEL.to_le_bytes());
    }
}

#[test]
fn decided_entries_reject_other_values_and_accept_late_votes() {
    let staking = store(&[1, 1, 1, 1]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    tracker.entries.insert(
        wkey(4),
        VoteEntry {
            decided: Some(HASH_X),
            votes: BTreeMap::from([(HASH_X, BTreeSet::from([vkey(1), vkey(2), vkey(3)]))]),
        },
    );
    let before = tracker.clone();
    assert_eq!(
        tracker.vote(&wkey(4), HASH_Y, Some(vkey(4)), &authority),
        VoteStep::ConflictsWithDecided
    );
    assert_eq!(tracker, before);
    assert_eq!(
        tracker.vote(&wkey(4), HASH_X, Some(vkey(4)), &authority),
        VoteStep::LateVote
    );
    assert_eq!(tracker.entries[&wkey(4)].votes[&HASH_X].len(), 4);
    assert_eq!(tracker.entries[&wkey(4)].decided, Some(HASH_X));
}

#[test]
fn an_already_quorate_set_records_without_deciding() {
    // The stake check reads the current epoch, so an undecided set can be
    // quorate before the next vote (for example after a stake change).
    let staking = store(&[10, 1, 1]);
    let authority = Staking(&staking);
    let mut tracker = RawSignatureTracker::default();
    tracker.entries.insert(
        wkey(5),
        VoteEntry {
            decided: None,
            votes: BTreeMap::from([(HASH_X, BTreeSet::from([vkey(1)]))]),
        },
    );
    assert_eq!(
        tracker.vote(&wkey(5), HASH_X, Some(vkey(2)), &authority),
        VoteStep::AlreadyQuorate
    );
    assert_eq!(tracker.entries[&wkey(5)].decided, None);
    assert_eq!(tracker.entries[&wkey(5)].votes[&HASH_X].len(), 2);
}

#[test]
fn outstanding_vote_limit_applies_only_to_new_pairs() {
    let staking = store(&[1, 1, 1, 1]);
    let authority = Staking(&staking);
    let voter = vkey(1);
    let filled = |n: u64| {
        let mut tracker = RawSignatureTracker::default();
        for i in 0..n {
            tracker.entries.insert(
                wkey(1000 + i),
                VoteEntry {
                    decided: None,
                    votes: BTreeMap::from([(HASH_X, BTreeSet::from([voter]))]),
                },
            );
        }
        tracker
    };

    let mut at_limit = filled(OUTSTANDING_VOTE_LIMIT);
    assert_eq!(at_limit.outstanding_votes(&voter), 0x897);
    assert_eq!(
        at_limit.vote(&wkey(1), HASH_X, Some(voter), &authority),
        VoteStep::Pending
    );
    assert_eq!(at_limit.outstanding_votes(&voter), 0x898);

    let mut over = filled(OUTSTANDING_VOTE_LIMIT + 1);
    let before = over.clone();
    assert_eq!(
        over.vote(&wkey(1), HASH_X, Some(voter), &authority),
        VoteStep::OutstandingLimit(0x898)
    );
    // A new value on an existing key is also a new pair.
    assert_eq!(
        over.vote(&wkey(1000), HASH_Y, Some(voter), &authority),
        VoteStep::OutstandingLimit(0x898)
    );
    assert_eq!(over, before);
    // An existing (key, value) pair skips the count.
    assert_eq!(
        over.vote(&wkey(1000), HASH_X, Some(voter), &authority),
        VoteStep::Pending
    );
    // Other validators are counted separately.
    assert_eq!(
        over.vote(&wkey(1), HASH_X, Some(vkey(2)), &authority),
        VoteStep::Pending
    );

    // Votes on a decided value are not outstanding; other values still are.
    let mut decided = filled(OUTSTANDING_VOTE_LIMIT + 1);
    decided.entries.get_mut(&wkey(1000)).unwrap().decided = Some(HASH_X);
    assert_eq!(decided.outstanding_votes(&voter), 0x897);
    decided
        .entries
        .get_mut(&wkey(1000))
        .unwrap()
        .votes
        .insert(HASH_Y, BTreeSet::from([voter]));
    assert_eq!(decided.outstanding_votes(&voter), 0x898);
}

fn lookup_image(validator: ValidatorKey) -> [u8; 112] {
    let mut image = [0xee; 112];
    image[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    image[2..34].copy_from_slice(&validator);
    image
}

#[test]
fn finalized_withdrawal_vote_runs_followups_once() {
    let staking = store(&[1, 1, 1, 1]);
    let authority = Staking(&staking);
    let key = BridgeRequestKey {
        address: [0x42; 20],
        word: 0x0102_0304,
    };
    let amount = 25_000_000u64;
    let recipient = [0x24; 20];
    let mut requests = WithdrawalMutationState {
        requests: Default::default(),
        aggregate: u64::MAX,
    };
    assert_eq!(
        apply_bridge_request_mutation(
            &mut requests,
            key.clone(),
            WithdrawalMutationRequest { amount, recipient },
        ),
        WithdrawalMutationStop::AfterAggregateStore
    );
    // Input layout read by 0x44d7b10: hash, nonce, amount, user, destination.
    let mut input = [0u8; 88];
    input[..32].copy_from_slice(&HASH_X);
    input[32..40].copy_from_slice(&key.word.to_le_bytes());
    input[40..48].copy_from_slice(&amount.to_le_bytes());
    input[48..68].copy_from_slice(&key.address);
    input[68..88].copy_from_slice(&recipient);

    let mut tracker = RawSignatureTracker::default();
    let mut finished = Vec::new();
    for (n, decides) in [(1, false), (2, false), (3, true)] {
        let handoff = lookup_fresh_withdrawal(&requests, &input, || lookup_image(vkey(n))).unwrap();
        let mut output = [0x55; 112];
        let order = RefCell::new(Vec::new());
        let step = handoff.vote_and_finish(
            &mut tracker,
            &authority,
            |k| {
                order.borrow_mut().push("owner+0x80");
                requests.requests.remove(k);
            },
            |k| {
                order.borrow_mut().push("owner+0x1a0");
                finished.push(k.clone());
            },
            &mut output,
        );
        assert_eq!(output[..3], [0xa2, 0x01, u8::from(decides)]);
        if decides {
            assert_eq!(step.decision(), Some(&HASH_X));
            assert_eq!(output[3..35], HASH_X);
            assert_eq!(order.take(), ["owner+0x80", "owner+0x1a0"]);
            assert!(!tracker.entries.contains_key(&key));
        } else {
            assert_eq!(step, VoteStep::Pending);
            assert_eq!(output[3..], [0x55; 109]);
            assert!(order.take().is_empty());
            assert_eq!(tracker.entries[&key].votes[&HASH_X].len(), n as usize);
        }
    }
    assert_eq!(finished, [key]);
    assert!(requests.requests.is_empty());
    // Once finalized, the request is gone and a further vote misses (0x94).
    let late = lookup_fresh_withdrawal(&requests, &input, || lookup_image(vkey(4)));
    assert_eq!(late.unwrap_err().result_word(), 0x94);
}

#[test]
fn handoff_with_zero_tag_reaches_no_voter() {
    let staking = store(&[1]);
    let mut tracker = RawSignatureTracker::default();
    let mut requests = WithdrawalMutationState {
        requests: Default::default(),
        aggregate: 10,
    };
    let key = wkey(77);
    apply_bridge_request_mutation(
        &mut requests,
        key.clone(),
        WithdrawalMutationRequest {
            amount: 1,
            recipient: [3; 20],
        },
    );
    let mut input = [0u8; 88];
    input[32..40].copy_from_slice(&key.word.to_le_bytes());
    input[40..48].copy_from_slice(&1u64.to_le_bytes());
    input[48..68].copy_from_slice(&key.address);
    input[68..88].copy_from_slice(&[3; 20]);
    let mut handoff = lookup_fresh_withdrawal(&requests, &input, || lookup_image(vkey(1))).unwrap();
    // 0x44d7dcb always stores tag 1; a zeroed tag models the native None arm.
    handoff.tagged_lookup[0] = 0;
    let mut output = [0; 112];
    let step = handoff.vote_and_finish(
        &mut tracker,
        &Staking(&staking),
        |_| panic!("no decision"),
        |_| panic!("no decision"),
        &mut output,
    );
    assert_eq!(step, VoteStep::MissingVoter);
    assert_eq!(output[..3], [0xa2, 0x01, 0x00]);
    assert!(tracker.entries.is_empty());
}

use node115_staking::snapshot::{
    history::{HistoryRows, StakeHistory},
    membership::{SignerError, StakeRow, StakingView},
};
use node115_staking::{
    ActiveValidatorStake, DelegationState, JailingAction, JailingError, JailingTime,
    RegisteredValidator, ValidatorLifecycleState, ValidatorProfileInput,
};

const NOW: JailingTime = JailingTime::new(719164, 123, 0);
const PEER: JailingAction = JailingAction::VoteToJail {
    target: [13; 20],
    jail_until: NOW,
};

fn profiles() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in 1..=3 {
        state.validators.insert(
            [id; 20],
            RegisteredValidator {
                profile: ValidatorProfileInput {
                    signer: [10 + id; 20],
                    node_ip: [8, 8, 8, id],
                    name: "v".into(),
                    description: "test".into(),
                    commission_bps: 0,
                    disable_delegations: false,
                },
                registered_at: NOW,
                last_signer_or_ip_change: NOW,
                total_delegated: 0,
            },
        );
    }
    state
}

fn stake(amount: u64) -> ActiveValidatorStake {
    ActiveValidatorStake {
        epoch_min_stake: amount,
        current_stake: 100,
    }
}

#[test]
fn fallback_admits_self_but_cannot_manufacture_a_peer_vote() {
    let mut state = profiles();
    let d = DelegationState {
        active_stakes: [([1; 20], stake(7))].into(),
        ..Default::default()
    };
    let history = StakeHistory {
        anchor: 1,
        rows: HistoryRows::Ring([(1801, StakeRow::default())].into()),
    };
    let mut view = StakingView {
        history: &history,
        clock: 2000,
        delegations: &d,
        live_limit: Some(1),
    };
    let original = state.clone();
    view.apply_signer_action(&mut state, [11; 20], NOW, PEER)
        .unwrap();
    assert_eq!(state, original);
    view.apply_signer_action(&mut state, [11; 20], NOW, JailingAction::SelfJail)
        .unwrap();
    assert!(state.jailed_signers.contains(&[11; 20]));
    view.clock = 2001;
    let before = state.clone();
    assert_eq!(
        view.apply_signer_action(&mut state, [11; 20], NOW, JailingAction::ManualUnjail),
        Err(SignerError::NotMember)
    );
    assert_eq!(before, state);
}

#[test]
fn historical_limit_overrides_live_and_zero_weight_is_a_member() {
    let mut state = profiles();
    let d = DelegationState::default();
    let row = |limit| StakeRow {
        limit,
        active: [([1; 20], stake(5)), ([2; 20], stake(0))].into(),
    };
    let history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Tree(
            [(0, row(Some(0))), (1800, row(Some(1))), (1801, row(None))].into(),
        ),
    };
    let mut view = StakingView {
        history: &history,
        clock: 1999,
        delegations: &d,
        live_limit: Some(0),
    };
    assert!(!view.contains_signer(&state, &[11; 20]));
    view.clock = 2000;
    assert!(view.contains_signer(&state, &[11; 20]));
    assert!(!view.contains_signer(&state, &[12; 20]));
    view.clock += 1;
    view.apply_signer_action(&mut state, [12; 20], NOW, PEER)
        .unwrap();
    assert_eq!(state.jail_votes[&[13; 20]][&[12; 20]], NOW);
    view.apply_signer_action(&mut state, [11; 20], NOW, PEER)
        .unwrap();
    assert_eq!(state.jailed_until[&[13; 20]], NOW);
    assert!(state.jail_votes.is_empty());
}

#[test]
fn allowlist_names_owners_and_resolves_current_signer_before_manual_errors() {
    let mut state = profiles();
    state.permissionless = false;
    state.allowlist = [[0; 20], [1; 20]].into();
    let history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Tree(Default::default()),
    };
    let d = DelegationState::default();
    let view = StakingView {
        history: &history,
        clock: 0,
        delegations: &d,
        live_limit: None,
    };
    let mut changed = [11; 20];
    changed[19] ^= 1;
    state.validators.get_mut(&[1; 20]).unwrap().profile.signer = changed;
    state.retired_signers.extend([changed, [11; 20]]);
    for signer in [[0; 20], [1; 20], [11; 20], [12; 20]] {
        let err = view
            .apply_signer_action(&mut state, signer, NOW, JailingAction::ManualUnjail)
            .unwrap_err();
        assert_eq!(err, SignerError::NotMember);
        assert_eq!(err.status_code(), 0x99);
    }
    assert_eq!(
        view.apply_signer_action(&mut state, changed, NOW, JailingAction::ManualUnjail),
        Err(SignerError::Action(JailingError::Disabled))
    );
}

#[test]
fn captured_minima_and_limit_drive_admission_until_replacement_or_eviction() {
    let state = profiles();
    let mut live = DelegationState {
        active_stakes: [([1; 20], stake(7)), ([2; 20], stake(3))].into(),
        ..Default::default()
    };
    let mut history = StakeHistory {
        anchor: 5,
        rows: HistoryRows::Ring(Default::default()),
    };
    history.capture(5, Some(1), &live, 1);
    live.active_stakes.remove(&[1; 20]);
    let admitted = |history: &StakeHistory<StakeRow>, id| {
        StakingView {
            history,
            clock: 5,
            delegations: &live,
            live_limit: None,
        }
        .contains_signer(&state, &[id; 20])
    };
    assert!(admitted(&history, 11));
    assert!(!admitted(&history, 12));
    history.capture(5, Some(0), &live, 1);
    assert!(!admitted(&history, 11));
    assert!(!admitted(&history, 12));
    history.capture(6, Some(0), &live, 1);
    assert!(admitted(&history, 12));
}

#[test]
fn rotation_and_unregister_use_the_tail_but_release_only_on_a_newer_resolved_key() {
    use node115_staking::snapshot::membership::HistoryPolicy;
    let mut state = profiles();
    let live = DelegationState::default();
    let mut history = StakeHistory {
        anchor: 1,
        rows: HistoryRows::Tree(Default::default()),
    };
    state
        .unregister_validator_with_history([1; 20], Some(&history))
        .unwrap();
    assert_eq!(state.retired_signer_rounds[&[11; 20]], 0);
    history.capture(1, None, &live, 4);
    history.capture(1801, None, &live, 4);
    let mut profile = state.validators[&[2; 20]].profile.clone();
    profile.signer = [22; 20];
    state
        .patch_profile_with_history(NOW, [2; 20], profile.clone().into(), true, Some(&history))
        .unwrap();
    assert_eq!(state.retired_signer_rounds[&[12; 20]], 1801);
    state.jailed_until.insert([12; 20], NOW);
    let tick =
        |history: &mut StakeHistory<StakeRow>, state: &mut ValidatorLifecycleState, clock| {
            history.tick_retirements(
                state,
                HistoryPolicy {
                    interval: 1,
                    capacity: 4,
                },
                1802,
                clock,
                None,
                &live,
            );
        };
    tick(&mut history, &mut state, 2001);
    assert!(!state.jailed_signers.contains(&[11; 20]));
    assert!(state.jailed_signers.contains(&[12; 20]));
    profile.signer = [12; 20];
    assert!(state.change_profile(NOW, [2; 20], profile.clone()).is_err());
    tick(&mut history, &mut state, 2002);
    assert!(!state.jailed_signers.contains(&[12; 20]));
    assert_eq!(state.jailed_until[&[12; 20]], NOW);
    state.change_profile(NOW, [2; 20], profile).unwrap();
}

#[test]
fn reward_snapshot_uses_the_pre_capture_row_and_its_own_cap() {
    let state = profiles();
    let live = DelegationState {
        active_stakes: [([3; 20], stake(99))].into(),
        ..Default::default()
    };
    let row = |limit| StakeRow {
        limit,
        active: [
            ([1; 20], stake(8)),
            (
                [2; 20],
                ActiveValidatorStake {
                    epoch_min_stake: 3,
                    current_stake: 200,
                },
            ),
        ]
        .into(),
    };
    for tree in [false, true] {
        let pairs = [(10, row(None)), (1810, row(Some(1))), (1812, row(Some(0)))];
        let mut history = StakeHistory {
            anchor: 10,
            rows: if tree {
                HistoryRows::Tree(pairs.into())
            } else {
                HistoryRows::Ring(pairs.into())
            },
        };
        let select = |history: &StakeHistory<StakeRow>, clock| {
            StakingView {
                history,
                clock,
                delegations: &live,
                live_limit: Some(0),
            }
            .reward_snapshot(&state)
        };

        let before = select(&history, 2009).unwrap();
        assert_eq!(before.round, 10);
        assert_eq!(before.active_signers, [[11; 20], [12; 20]].into());
        for clock in [2010, 2011] {
            let at = select(&history, clock).unwrap();
            assert_eq!(at.round, 1810);
            assert_eq!(at.active_signers, [[11; 20]].into());
            assert_eq!(at.current_total, Some(300));
            assert_eq!(at.minimum_stakes, [([1; 20], 8), ([2; 20], 3)].into());
        }
        let capped = select(&history, 2012).unwrap();
        assert_eq!(capped.round, 1812);
        assert!(capped.active_signers.is_empty());
        assert_eq!(capped.current_total, Some(300));

        // Capture evicts the eligible predecessor. A later read cannot
        // stand in for staging, even though live stake is available.
        history.capture(2012, None, &live, 1);
        assert!(select(&history, 2012).is_none());
        assert_eq!(
            select(&history, 2212).unwrap().active_signers,
            [[13; 20]].into()
        );
    }
}

#[test]
fn reward_snapshot_distinguishes_missing_empty_and_overflow() {
    let state = profiles();
    let mut live = DelegationState::default();
    let mut history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Ring(Default::default()),
    };
    history.capture(1801, None, &live, 2);
    live.active_stakes.insert([1; 20], stake(4));
    live.active_stakes.insert(
        [2; 20],
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: u64::MAX,
        },
    );
    history.capture(1802, None, &live, 2);
    let select = |clock| {
        StakingView {
            history: &history,
            clock,
            delegations: &live,
            live_limit: None,
        }
        .reward_snapshot(&state)
    };
    assert!(select(2000).is_none());
    let empty = select(2001).unwrap();
    assert_eq!(empty.current_total, Some(0));
    assert!(empty.minimum_stakes.is_empty());
    let overflow = select(2002).unwrap();
    assert_eq!(overflow.current_total, None);
    assert_eq!(overflow.active_signers, [[11; 20], [12; 20]].into());
}

/// #115 CSigner 0x2b70940, signer-history-dispatch/target.log. A vote
/// remains recorded when its signer leaves, but loses its quorum weight.
#[test]
fn pending_vote_across_history_wrap_and_signer_removal() {
    let time = JailingTime::new(738_000, 43_200, 500);
    let target = [13; 20];
    let vote = JailingAction::VoteToJail {
        target,
        jail_until: time,
    };
    let row = |owners: &[u8]| StakeRow {
        limit: None,
        active: owners.iter().map(|&id| ([id; 20], stake(1))).collect(),
    };
    let history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Ring(
            [(1800, row(&[1, 2])), (1801, row(&[2, 3])), (1802, row(&[]))].into(),
        ),
    };
    let live = DelegationState {
        active_stakes: row(&[1]).active,
        ..Default::default()
    };
    let mut view = StakingView {
        history: &history,
        clock: 0,
        delegations: &live,
        live_limit: None,
    };
    let mut state = profiles();
    for (clock, signer, admitted, pending) in [
        (1999, 11, true, &[][..]),
        (1999, 12, false, &[]),
        (2000, 11, true, &[11]),
        (2001, 11, false, &[11]),
        (2001, 12, true, &[11, 12]),
        (2002, 11, false, &[11, 12]),
    ] {
        view.clock = clock;
        let before = state.clone();
        let status = view.apply_signer_action(&mut state, [signer; 20], time, vote);
        if admitted {
            assert_eq!(status, Ok(()));
        } else {
            assert_eq!(status, Err(SignerError::NotMember));
            assert_eq!(state, before);
        }
        if pending.is_empty() {
            assert!(state.jail_votes.is_empty());
        } else {
            let votes = pending.iter().map(|&id| ([id; 20], time)).collect();
            assert_eq!(state.jail_votes, [(target, votes)].into());
        }
        assert!(state.jailed_signers.is_empty());
        assert!(state.jailed_until.is_empty());
    }

    // Both signers still carry weight if both calls resolve round 1800.
    let mut control = profiles();
    view.clock = 2000;
    for id in [11, 12] {
        view.apply_signer_action(&mut control, [id; 20], time, vote)
            .unwrap();
    }
    assert!(control.jail_votes.is_empty());
    assert!(control.jailed_signers.contains(&target));
    assert_eq!(control.jailed_until[&target], time);
}

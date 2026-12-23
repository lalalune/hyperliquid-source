use node115_staking::{
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::ExecutionStakeRow,
    },
    *,
};
use std::collections::BTreeSet;
fn history() -> StakeHistory<ExecutionStakeRow> {
    StakeHistory {
        anchor: 500,
        rows: HistoryRows::Ring(Default::default()),
    }
}
fn live() -> DelegationState {
    let mut live = DelegationState::default();
    live.active_stakes.insert(
        [1; 20],
        ActiveValidatorStake {
            current_stake: 5,
            epoch_min_stake: 4,
        },
    );
    live
}

#[test]
fn capture_preserves_both_lanes_and_projects_against_later_profiles() {
    let mut h = history();
    let mut d = live();
    let mut members = BTreeSet::from([[1; 20], [7; 20]]);
    h.capture_execution(0, None, &d, &members, 8);
    members.clear();
    h.capture_execution(1, Some(0), &d, &members, 8);
    d.active_stakes.clear();
    h.capture_execution(2, None, &d, &BTreeSet::from([[9; 20]]), 8);
    let mut state = ValidatorLifecycleState::default();
    state.validators.insert(
        [1; 20],
        RegisteredValidator {
            profile: ValidatorProfileInput {
                signer: [8; 20],
                node_ip: [8; 4],
                name: "v".into(),
                description: String::new(),
                commission_bps: 0,
                disable_delegations: false,
            },
            registered_at: Default::default(),
            last_signer_or_ip_change: Default::default(),
            total_delegated: 0,
        },
    );
    let rows = h.execution_updates(None, &state, &d);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, 1);
    assert!(rows[0].1.weights.is_empty() && rows[0].1.members.is_empty());
    assert_eq!(rows[1].0, 0);
    assert_eq!(rows[1].1.members, BTreeSet::from([[8; 20], [7; 20]]));
    assert_eq!(rows[1].1.weights[&[8; 20]], 1000);
    assert_eq!(h.execution_updates(Some(0), &state, &d), rows[..1]);
    assert!(h.execution_updates(Some(1), &state, &d).is_empty());
}
#[test]
fn tree_replacement_and_eviction_preserve_descending_unsigned_order() {
    let mut h = history();
    let d = live();
    let state = ValidatorLifecycleState::default();
    for round in (0..70).rev() {
        h.capture_execution(u64::MAX - round, None, &d, &BTreeSet::new(), 65);
    }
    assert!(matches!(h.rows, HistoryRows::Tree(_)));
    h.capture_execution(
        u64::MAX - 1,
        None,
        &DelegationState::default(),
        &BTreeSet::new(),
        65,
    );
    let updates = h.execution_updates(Some(u64::MAX - 3), &state, &d);
    assert_eq!(
        updates.iter().map(|r| r.0).collect::<Vec<_>>(),
        [u64::MAX, u64::MAX - 2]
    );
    assert_eq!(h.execution_updates(None, &state, &d).len(), 64);
    h.capture_execution(1, None, &d, &BTreeSet::new(), 31);
    assert!(matches!(h.rows, HistoryRows::Ring(_)));
    assert_eq!(h.execution_updates(None, &state, &d).len(), 30);
    h.capture_execution(1, None, &d, &BTreeSet::new(), 0);
    assert!(h.execution_updates(None, &state, &d).is_empty());
}

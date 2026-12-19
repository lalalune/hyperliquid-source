use node115_staking::delegation::StakingChain;
use node115_staking::governance::{
    GovernanceState, ProposalKind, PROPOSAL_MIN_DELEGATED_STAKE,
};
use node115_staking::jailing::JailingTime;

fn t(days: i32, secs: u32) -> JailingTime {
    JailingTime::new(days, secs, 0)
}

#[test]
fn gov_vote_reports_false_boost_when_overflow_guard_skips_4x() {
    let mut state = GovernanceState::new();
    let pid = [0x42; 32];
    let proposer = [0x01; 20];
    let voter = [0x02; 20];

    state
        .propose(
            StakingChain::Mainnet,
            t(10, 0),
            pid,
            proposer,
            "HIP-overflow".into(),
            "Verify long_term_boost_applied accuracy under 4x overflow guard".into(),
            PROPOSAL_MIN_DELEGATED_STAKE,
            10_000_000_000,
            ProposalKind::Kind0,
        )
        .unwrap();

    // Active long-term lockup: now < lockup_end.
    state.long_term_lockup_until.insert(voter, Some(t(50, 0)));

    // Stake at the exact 2^62 overflow boundary: apply_long_term_vote_boost returns weight unchanged.
    let overflow_stake = 1u64 << 62;
    let out = state
        .gov_vote(t(10, 10), pid, voter, 1, overflow_stake)
        .unwrap();

    assert_eq!(out.weight, overflow_stake);
    assert!(
        !out.long_term_boost_applied,
        "overflow guard skipped 4x boost, so long_term_boost_applied must be false"
    );
    assert!(!out.expired_lockup_cleared);
}

#[test]
fn gov_vote_reports_effective_lockup_when_existing_lockup_exceeds_proposal_end() {
    let mut state = GovernanceState::new();
    let pid = [0x43; 32];
    let proposer = [0x01; 20];
    let voter = [0x03; 20];

    let short_end = state
        .propose(
            StakingChain::Mainnet,
            t(10, 0),
            pid,
            proposer,
            "HIP-lockup".into(),
            "Verify lockup_extended_to reflects max(existing, proposal.end_time)".into(),
            PROPOSAL_MIN_DELEGATED_STAKE,
            10_000_000_000,
            ProposalKind::Kind0, // 1-day window -> t(11, 0)
        )
        .unwrap();
    assert_eq!(short_end, t(11, 0));

    // Voter already has a longer delegation lockup (e.g., from an earlier 6-day proposal).
    let existing_lockup = t(20, 0);
    state.delegation_lockup_until.insert(voter, existing_lockup);

    let out = state.gov_vote(t(10, 5), pid, voter, 1, 5_000).unwrap();

    assert_eq!(state.delegation_lockup_until[&voter], existing_lockup);
    assert_eq!(
        out.lockup_extended_to, existing_lockup,
        "lockup_extended_to must report the voter's effective lockup (max(existing, proposal.end_time)), not a shorter proposal end_time"
    );
}

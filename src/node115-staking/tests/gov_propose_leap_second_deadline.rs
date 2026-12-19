use node115_staking::{
    GovernanceState, JailingTime, PROPOSAL_MIN_DELEGATED_STAKE, ProposalKind, StakingChain,
    VoteError, validate_proposal_creation,
};

#[test]
fn proposal_creation_consumes_leap_second_like_cooldown_deadline() {
    // Testnet short window = 120s. At a leap-second timestamp (nanos >= 1e9),
    // chrono's checked add (0x162a9a0 / JailingTime::cooldown_deadline) consumes
    // the leap second once so end_time.nanos = 500_000_000, not 1_500_000_000.
    let leap_now = JailingTime::new(739_000, 86_399, 1_500_000_000);
    let expected = leap_now.add_seconds(120);
    assert_eq!(expected, JailingTime::new(739_001, 119, 500_000_000));

    let end = validate_proposal_creation(
        StakingChain::Testnet,
        leap_now,
        "title",
        "description",
        PROPOSAL_MIN_DELEGATED_STAKE,
        false,
        0,
        false,
    )
    .unwrap();
    assert_eq!(end, expected);

    // Final representable date with leap second: adding 120s lands on (95_745_399, 86_399, 500_000_000)
    // without overflowing the date, so it must NOT be falsely clamped to PROPOSAL_END_FALLBACK.
    let last_day_leap = JailingTime::new(95_745_399, 86_279, 1_500_000_000);
    let last_day_end = validate_proposal_creation(
        StakingChain::Testnet,
        last_day_leap,
        "title",
        "description",
        PROPOSAL_MIN_DELEGATED_STAKE,
        false,
        0,
        false,
    )
    .unwrap();
    assert_eq!(last_day_end, JailingTime::new(95_745_399, 86_399, 500_000_000));

    // End-to-end through GovernanceState::propose + gov_vote: a vote 100ms past the true
    // deadline must be rejected with VotingEnded rather than accepted during a bogus leap second.
    let mut gov = GovernanceState::new();
    let id = [0x11; 32];
    let proposer = [0x01; 20];
    let voter = [0x02; 20];
    let stored_end = gov
        .propose(
            StakingChain::Testnet,
            leap_now,
            id,
            proposer,
            "title".into(),
            "description".into(),
            PROPOSAL_MIN_DELEGATED_STAKE,
            10_000_000_000,
            ProposalKind::Kind0,
        )
        .unwrap();
    assert_eq!(stored_end, expected);
    assert_eq!(
        gov.gov_vote(
            JailingTime::new(739_001, 119, 600_000_000),
            id,
            voter,
            1,
            1_000,
        ),
        Err(VoteError::VotingEnded)
    );
}

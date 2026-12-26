//! RE-010 #3914. Cap boundaries using the three #115 owner comparisons.
#![forbid(unsafe_code)]

use l1_shared::agent_tracker::{AgentTracker, NamedApprovalOutcome, UNLIMITED_EXTRA_AGENT_OWNERS};
use l1_shared::agent_wire::{AgentTimestamp, ExtraAgent};

#[test]
fn named_agent_cap_only_exempts_the_three_inline_nonce_keys() {
    use l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES;

    // #115 reads the same keys as 16 + 4 bytes at 0x3be761e and
    // as two aligned comparison operands at 0x4228356.
    let table =
        include_bytes!("../../../research/work-items/RE-010-i3914-agent-owner-table/owners.bin");
    assert_eq!(UNLIMITED_EXTRA_AGENT_OWNERS.as_flattened(), table);
    assert_eq!(
        &EXPANDED_WINDOW_ADDRESSES[16..],
        &UNLIMITED_EXTRA_AGENT_OWNERS
    );
    let now = AgentTimestamp::from_ymd_hms_nano(2025, 3, 15, 10, 0, 0, 0).unwrap();
    let check_cap = |owner, exempt: bool| {
        let mut tracker = AgentTracker::new();
        for i in 0..4 {
            let agent = ExtraAgent {
                name: format!("agent-{i}"),
                valid_until: None,
                address: [i + 1; 20],
            };
            let expected = if i == 3 && !exempt {
                NamedApprovalOutcome::TooManyExtraAgents { max_allowed: 3 }
            } else {
                NamedApprovalOutcome::Approved
            };
            assert_eq!(tracker.approve_named(owner, now, agent, 0), expected);
        }
        let count = if exempt { 4 } else { 3 };
        assert_eq!(tracker.user_to_extra_agents[0].1.len(), count);
        assert_eq!(tracker.agent_to_user.len(), count);
    };
    for (i, owner) in EXPANDED_WINDOW_ADDRESSES.into_iter().enumerate() {
        check_cap(owner, i >= 16);
    }
    for owner in UNLIMITED_EXTRA_AGENT_OWNERS {
        for i in 0..20 {
            let mut altered = owner;
            altered[i] ^= 1;
            check_cap(altered, false);
        }
    }
}

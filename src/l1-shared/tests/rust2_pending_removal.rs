use std::collections::BTreeSet;

use l1_shared::agent_tracker::{AgentTracker, PrimaryApprovalOutcome};
use l1_shared::agent_wire::{AgentTimestamp, MainAgent};

#[test]
fn two_displacements_in_grace_window_both_expire() {
    let owner = [0x11; 20];
    let (a1, a2, a3) = ([0x22; 20], [0x33; 20], [0x44; 20]);
    let mut tracker = AgentTracker::new();
    // a1 -> a2 at t=0 schedules a1 for t+6s; a2 -> a3 one second later
    // schedules a2. The second schedule must not drop a1's removal.
    for (second, address) in [(0, a1), (1, a2), (2, a3)] {
        let now = AgentTimestamp::from_ymd_hms_nano(2025, 1, 2, 0, 0, second, 0).unwrap();
        assert_eq!(
            tracker.approve_primary(
                owner,
                now,
                MainAgent {
                    valid_until: None,
                    address,
                },
            ),
            PrimaryApprovalOutcome::Approved
        );
    }
    assert_eq!(tracker.pending_for_owner(&owner).map(|s| s.len()), Some(2));

    let after_both = AgentTimestamp::from_ymd_hms_nano(2025, 1, 2, 0, 0, 8, 0).unwrap();
    tracker.expire_pending(after_both, &BTreeSet::new());
    assert_eq!(tracker.user_for_agent(&a1), None);
    assert_eq!(tracker.user_for_agent(&a2), None);
    assert_eq!(tracker.user_for_agent(&a3), Some(owner));
}

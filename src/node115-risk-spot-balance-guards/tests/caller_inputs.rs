#[path = "../main.rs"]
mod guards;

use guards::{spot_available_caller, SpotClearinghouse, SpotGuardError};
use node115_risk_spot_balance_guards::caller_inputs::{entry_request, lookup_user};

#[test]
fn selected_entries_feed_available_guard() {
    let sc = SpotClearinghouse {
        head: [0; 0x370],
        user_states: 0,
    };
    let token = 7;
    let (user, wei) = entry_request(token, [], opaque::report_invariant);
    assert_eq!(spot_available_caller(&sc, &user, token, wei), 0);
    let mut reports = Vec::new();
    let (user, total) = entry_request(token, [u64::MAX, 0, 1, 0, 2], |kind| reports.push(kind));
    assert_eq!((total, reports), (u64::MAX, vec![0, 0]));
    assert_eq!(
        spot_available_caller(&sc, &user, token, total),
        SpotGuardError::InsufficientAvailable as u64
    );
}

#[test]
fn mapped_zero_is_distinct_from_absence() {
    let original = 0x1234;
    let mapped = lookup_user(original, Some(0));
    let absent = lookup_user(original, None);
    assert_eq!((mapped[0], absent[0]), (0x31, 0x30));
    assert_eq!(mapped[1..], [0; 19]);
    assert_eq!(absent[12..], original.to_be_bytes());
}

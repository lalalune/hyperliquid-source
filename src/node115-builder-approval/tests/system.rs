#[path = "../system.rs"]
mod system;
use node115_builder_approval::{Address, Users};
use system::{approve_system, SystemError};

const NO_ROOT: Option<fn(&Address) -> i64> = None;

#[test]
fn invalid_word_and_removal_bypass_missing_root() {
    let mut users = Users::new();
    let user = [7; 20];
    let mut payload = [0xff; 28];
    assert_eq!(SystemError::InvalidNumber(u64::MAX).status(), 0x154);
    assert_eq!(
        approve_system(&mut users, user, &payload, NO_ROOT),
        Err(SystemError::InvalidNumber(u64::MAX))
    );
    assert!(users.is_empty());
    payload[..8].fill(0);
    assert_eq!(approve_system(&mut users, user, &payload, NO_ROOT), Ok(()));
    assert!(users[&user].is_empty());
}

#[test]
#[should_panic(expected = "missing first root")]
fn valid_nonzero_needs_root() {
    let mut payload = [0; 28];
    payload[0] = 1;
    let _ = approve_system(&mut Users::new(), [7; 20], &payload, NO_ROOT);
}

#[test]
fn balance_failure_precedes_writer_count_rejection() {
    let mut users = Users::new();
    let user = [7; 20];
    users.insert(user, (0..11).map(|i| ([i; 20], 90)).collect());
    let before = users.clone();
    let mut payload = [0; 28];
    payload[0] = 1;
    for (amount, error) in [
        (99_999_999, SystemError::InsufficientBuilderBalance),
        (100_000_000, SystemError::TooMany),
    ] {
        assert_eq!(
            approve_system(&mut users, user, &payload, Some(|_: &Address| amount)),
            Err(error)
        );
        assert_eq!(users, before);
    }
}

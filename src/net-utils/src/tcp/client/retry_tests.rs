use super::*;
use std::{cell::Cell, time::Duration};

#[test]
fn initial_success_checks_arguments_and_resets_drops_without_a_cutoff() {
    let mut worker = Outbound::new((Ipv4Addr::LOCALHOST, 0).into(), String::new());
    worker.drop_item();
    let checks = Cell::new(0);
    worker.connected(Instant::now(), || {
        checks.set(checks.get() + 1);
        ""
    });
    assert_eq!(checks.get(), 1);
    assert!(worker.connected_before);
    assert_eq!(worker.reject_before, None);
    assert_eq!(worker.dropped(), 0);
}

#[test]
fn recovery_rearms_first_failure_check_before_sampling_time() {
    let mut worker = Outbound::new((Ipv4Addr::LOCALHOST, 0).into(), String::new());
    let checks = Cell::new(0);
    let arguments = || {
        checks.set(checks.get() + 1);
        ""
    };
    let first = Instant::now();
    let second = first + Duration::from_secs(2);
    let recovery = second + Duration::from_secs(2);
    worker.failed(
        || {
            assert_eq!(checks.get(), 1);
            first
        },
        arguments,
    );
    worker.drop_item();
    worker.failed(|| second, || panic!("repeat failure checked arguments"));
    assert_eq!(worker.failed_at, Some(second));
    worker.drop_item();

    worker.connected(recovery, arguments);
    assert_eq!(checks.get(), 2);
    assert_eq!(worker.failed_at, None);
    assert_eq!(worker.reject_before, Some(recovery));
    assert_eq!(worker.dropped(), 0);

    worker.failed(|| recovery, arguments);
    assert_eq!(checks.get(), 3);
    assert_eq!(worker.failed_at, Some(recovery));
}

#[test]
fn recovery_checks_arguments_before_committing_the_reset() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut worker = Outbound::new((Ipv4Addr::LOCALHOST, 0).into(), String::new());
    let first = Instant::now();
    worker.failed(|| first, || "");
    worker.drop_item();
    let result = catch_unwind(AssertUnwindSafe(|| {
        worker.connected(first + Duration::from_secs(2), || panic!("cache poisoned"));
    }));
    assert!(result.is_err());
    assert_eq!(worker.failed_at, Some(first));
    assert!(!worker.connected_before);
    assert_eq!(worker.reject_before, None);
    assert_eq!(worker.dropped(), 1);
}

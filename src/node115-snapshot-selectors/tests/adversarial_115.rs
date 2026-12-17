use node115_snapshot_selectors::{
    ExitPrefix, OuterPath, WrapperKind, WorkerAdmission, mode_gate_opens, outer_selection,
    selected_exit_prefix, worker_admission,
};

const ALL: u64 = 1 << 63;
const SPECIAL: u64 = ALL + 1;

#[test]
fn worker_admission_exact_all_and_101_boundaries() {
    assert_eq!(worker_admission(ALL, 0), WorkerAdmission::AllCollection);
    assert_eq!(worker_admission(ALL, 101), WorkerAdmission::AllCollection);
    assert_eq!(worker_admission(ALL, u64::MAX), WorkerAdmission::AllCollection);

    assert_eq!(worker_admission(0, 0), WorkerAdmission::Explicit);
    assert_eq!(worker_admission(ALL - 1, 100), WorkerAdmission::Explicit);
    assert_eq!(worker_admission(SPECIAL, 100), WorkerAdmission::Explicit);

    assert_eq!(worker_admission(0, 101), WorkerAdmission::LimitExit);
    assert_eq!(worker_admission(SPECIAL, 101), WorkerAdmission::LimitExit);
    assert_eq!(worker_admission(u64::MAX, u64::MAX), WorkerAdmission::LimitExit);
}

#[test]
fn outer_selection_masks_mode_to_low_u32_and_routes_special_and_workers() {
    let high_only = 1u64 << 32;
    let sel = outer_selection(WrapperKind::First, SPECIAL, 0, high_only);
    assert_eq!(sel.path, OuterPath::Special);
    assert_eq!(sel.normalized_mode, 0);

    let sel_nonzero = outer_selection(WrapperKind::Second, SPECIAL, 0xff, high_only | 7);
    assert_eq!(sel_nonzero.path, OuterPath::Special);
    assert_eq!(sel_nonzero.normalized_mode, 1);

    assert_eq!(
        outer_selection(WrapperKind::First, ALL, 1, 0).path,
        OuterPath::Worker0
    );
    assert_eq!(
        outer_selection(WrapperKind::First, ALL, 0, 1).path,
        OuterPath::Worker2
    );
    assert_eq!(
        outer_selection(WrapperKind::Second, 0, 1, 0).path,
        OuterPath::Worker3
    );
    assert_eq!(
        outer_selection(WrapperKind::Second, 0, 0, 1).path,
        OuterPath::Worker1
    );
}

#[test]
fn mode_gate_and_selected_exit_prefix_exact_boundaries() {
    assert!(!mode_gate_opens(0));
    assert!(mode_gate_opens(1));
    assert!(!mode_gate_opens(2));
    assert!(!mode_gate_opens((1u64 << 32) | 1));

    assert_eq!(selected_exit_prefix(265), ExitPrefix::OtherUnclosedRoute);
    assert_eq!(selected_exit_prefix(266), ExitPrefix::KnownSelectedReturn);
    assert_eq!(selected_exit_prefix(351), ExitPrefix::KnownSelectedReturn);
    assert_eq!(selected_exit_prefix(352), ExitPrefix::OtherUnclosedRoute);
    assert_eq!(selected_exit_prefix(u16::MAX), ExitPrefix::OtherUnclosedRoute);
}

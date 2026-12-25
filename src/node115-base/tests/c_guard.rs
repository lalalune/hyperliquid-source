//! `base/src/c_guard.rs` as inlined in node #115 `0x1544b00`, the log-settings configure payload.
//! Expectations come from that body, the initializer `0x150c1e0`, the template `0x43565c`
//! ("{}, {}"), the literal `0x466fc5` and the c_guard.rs locations 25:9, 27:13, 31:9 and 32:9.
use node115_base::guards::{CGuard, CGUARD_MAX_SETS};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn panic_text(f: impl FnOnce()) -> String {
    let err = catch_unwind(AssertUnwindSafe(f)).expect_err("expected a panic");
    err.downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap()
}

#[test]
fn initial_state_matches_initializer_0x150c1e0() {
    let g: CGuard<Option<u32>> = CGuard::new(None);
    assert_eq!((g.get(), g.n_set(), g.is_frozen()), (&None, 0, false));
    let d: CGuard<Option<u32>> = CGuard::default();
    assert_eq!((d.get(), d.n_set(), d.is_frozen()), (&None, 0, false));
}

#[test]
fn equal_sets_return_before_any_check() {
    // 0x1544f2e..0x1544f71: both None, or equal payloads, skip the frozen, count and limit checks.
    let mut g = CGuard::<Option<String>>::new(None);
    g.freeze();
    g.set(None);
    assert_eq!(g.n_set(), 0);

    let mut g = CGuard::new(None);
    g.set(Some("a".to_string()));
    g.freeze();
    for _ in 0..1000 {
        g.set(Some("a".to_string()));
    }
    assert_eq!((g.get().as_deref(), g.n_set()), (Some("a"), 1));
}

#[test]
fn first_changing_set_stores_and_counts() {
    // 0x1544fab: count 0 drops the old value, moves the new one in, then counts it.
    let mut g = CGuard::new(None);
    g.set(Some(7u8));
    assert_eq!((g.get(), g.n_set()), (&Some(7), 1));
}

#[test]
fn frozen_guard_rejects_a_change_with_count_and_value() {
    // 0x1544f7e/0x154518b: panic_fmt("{}, {:?}", n_set, val) at c_guard.rs:25:9.
    let mut g = CGuard::<Option<u8>>::new(None);
    g.freeze();
    assert_eq!(panic_text(|| g.set(Some(1))), "0, None");

    let mut g = CGuard::new(None);
    g.set(Some(3u8));
    g.freeze();
    assert_eq!(panic_text(|| g.set(Some(4))), "1, Some(3)");
}

#[test]
fn later_change_fails_assert_eq_with_both_values() {
    // 0x1545200: assert_failed(Eq, &val, &self.val, "{:?}, {:?}") at c_guard.rs:27:13.
    let mut g = CGuard::new(None);
    g.set(Some(3u8));
    let text = panic_text(|| g.set(Some(4)));
    assert!(text.contains("assertion `left == right` failed: Some(4), Some(3)"), "{text}");
    assert!(text.contains("left: Some(4)") && text.contains("right: Some(3)"), "{text}");

    // Clearing back to None is also a change.
    let mut g = CGuard::new(None);
    g.set(Some(3u8));
    let text = panic_text(|| g.set(None));
    assert!(text.contains("None, Some(3)"), "{text}");
}

#[test]
fn a_failed_set_leaves_the_guard_unchanged() {
    let mut g = CGuard::new(None);
    g.set(Some(3u8));
    let _ = panic_text(|| g.set(Some(4)));
    assert_eq!((g.get(), g.n_set()), (&Some(3), 1));
}

#[test]
fn limit_constant_matches_the_compiled_comparison() {
    // `cmp rcx, 0x64; jae` on the count before the increment. Unreachable through set, see the
    // type documentation.
    assert_eq!(CGUARD_MAX_SETS, 0x64);
}

#[test]
fn negative_controls_reject_onceloc_like_semantics() {
    // The replaced model panicked on any second set. #115 accepts an equal second set.
    let mut g = CGuard::new(None);
    g.set(Some(1u8));
    assert!(catch_unwind(AssertUnwindSafe(|| g.set(Some(1)))).is_ok());
    // A model without the frozen flag would accept this first change.
    let mut g = CGuard::<Option<u8>>::new(None);
    g.freeze();
    assert!(catch_unwind(AssertUnwindSafe(|| g.set(Some(1)))).is_err());
}

#[test]
fn guard_holds_a_plain_value() {
    // The value type is T itself (Option<LogSettings> in #115), so any PartialEq + Debug value works.
    let mut g = CGuard::new(0u32);
    g.set(0);
    assert_eq!((g.get(), g.n_set()), (&0, 0));
    g.set(5);
    assert_eq!((g.get(), g.n_set()), (&5, 1));
    let text = panic_text(|| g.set(6));
    assert!(text.contains("assertion `left == right` failed: 6, 5"), "{text}");
}

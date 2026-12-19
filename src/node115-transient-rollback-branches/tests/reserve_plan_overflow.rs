use node115_transient_rollback_branches::rehash::reserve::{Plan, plan};

#[test]
fn plan_returns_overflow_for_max_mask() {
    assert_eq!(plan(usize::MAX, 0, 0, 1), Plan::Overflow);
}

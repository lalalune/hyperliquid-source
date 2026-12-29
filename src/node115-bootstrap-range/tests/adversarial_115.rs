//! Adversarial and #115 boundary tests for `node115-bootstrap-range`.
use node115_bootstrap_range::{after_consumed_chunk, plan, FollowingChunk, Plan};

#[test]
fn span_guard_exact_30000_boundary() {
    assert_eq!(
        plan(1_000, 31_000),
        Plan::Window { first: 1_000, last: 1_099 }
    );
    assert_eq!(plan(1_000, 31_001), Plan::SpanExit);
    assert_eq!(plan(0, 30_000), Plan::Window { first: 0, last: 99 });
    assert_eq!(plan(0, 30_001), Plan::SpanExit);
}

#[test]
fn reversed_and_single_round_windows() {
    assert_eq!(plan(42, 42), Plan::Window { first: 42, last: 42 });
    assert_eq!(plan(43, 42), Plan::ReversedContinuation);
    assert_eq!(plan(u64::MAX, 0), Plan::ReversedContinuation);
}

#[test]
fn u64_max_saturation_in_plan_and_following_chunk() {
    let near_max = u64::MAX - 10;
    assert_eq!(
        plan(near_max, u64::MAX),
        Plan::Window { first: near_max, last: u64::MAX }
    );
    assert_eq!(
        after_consumed_chunk(u64::MAX - 2, u64::MAX, 0),
        FollowingChunk::More { first: u64::MAX - 1, last: u64::MAX }
    );
    assert_eq!(
        after_consumed_chunk(500, 500, 500),
        FollowingChunk::Complete
    );
    assert_eq!(
        after_consumed_chunk(500, 500, 499),
        FollowingChunk::BaselineMismatch { observed: 499, target: 500 }
    );
}

#[test]
fn consumed_chunk_at_u64_max_target_completes() {
    assert_eq!(
        after_consumed_chunk(u64::MAX, u64::MAX, u64::MAX),
        FollowingChunk::Complete
    );
    assert_eq!(
        after_consumed_chunk(u64::MAX, u64::MAX, u64::MAX - 1),
        FollowingChunk::BaselineMismatch {
            observed: u64::MAX - 1,
            target: u64::MAX
        }
    );
}

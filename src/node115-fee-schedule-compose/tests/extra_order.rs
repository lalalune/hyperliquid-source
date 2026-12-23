#[path = "../src/extra.rs"]
mod extra;

use extra::ExtraRows;
use node115_fee_schedule_compose::{evaluate, Outcome, Schedule};

#[test]
fn extra_row_order_changes_the_sum_gate() {
    use std::collections::{BTreeMap, VecDeque};

    let half = f64::EPSILON / 2.0;
    let mut ring = VecDeque::with_capacity(3);
    ring.push_back(([0; 20], 0.0));
    ring.push_back(([3; 20], 1.0));
    ring.pop_front();
    ring.push_back(([1; 20], half));
    ring.push_back(([2; 20], half));
    assert!(!ring.as_slices().1.is_empty());
    let tree: BTreeMap<_, _> = ring.iter().copied().collect();

    // Each half rounds away after 1.0, but together they form one ulp.
    for (mut rows, keys, expected) in [
        (ExtraRows::Ring(ring.iter()), [3, 1, 2], Outcome::Passed),
        (ExtraRows::Tree(tree.iter()), [1, 2, 3], Outcome::Rejected),
    ] {
        let values = keys.map(|key| {
            let (k, v) = rows.next().unwrap();
            assert_eq!(k, &[key; 20]);
            *v
        });
        assert_eq!(rows.next(), None);
        let schedule = Schedule {
            extra_values: &values,
            seeds: [0.0; 4],
            tiers: &[],
            secondary: &[],
            stake_pairs: &[],
            ranges: [0.0, 1.0],
        };
        let mut calls = 0;
        let result = evaluate(&schedule, |_, _, _| {
            calls += 1;
            true
        });
        assert_eq!(result, expected);
        assert_eq!(calls, if expected == Outcome::Passed { 2 } else { 0 });
    }
}

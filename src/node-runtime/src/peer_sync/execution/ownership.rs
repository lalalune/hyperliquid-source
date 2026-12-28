//! Compare the ordered clone and release calls even when the final state is identical.
use super::merge;
use std::cell::RefCell;

const CASES: &str = include_str!(
    "../../../../../research/work-items/RE-012-node115-gossip-nv-execution/cases.jsonl"
);
const EVENTS: &str =
    include_str!("../../../../../research/work-items/RE-012-i3927-history-ownership/events.jsonl");

type Rows = Vec<(u64, i64)>;
type Update = (Rows, Rows, u64);
type Case = (
    Update,
    Vec<Update>,
    usize,
    usize,
    Vec<Update>,
    serde::de::IgnoredAny,
);

struct Snapshot<'a> {
    token: i64,
    events: &'a RefCell<Vec<i64>>,
}

impl Clone for Snapshot<'_> {
    fn clone(&self) -> Self {
        self.events.borrow_mut().push(self.token);
        Self { ..*self }
    }
}

impl Drop for Snapshot<'_> {
    fn drop(&mut self) {
        self.events.borrow_mut().push(-self.token);
    }
}

#[test]
fn history_clone_and_release_order() {
    assert_eq!(CASES.lines().count(), EVENTS.lines().count());
    for (i, (case, expected)) in CASES.lines().zip(EVENTS.lines()).enumerate() {
        let ((j, s, _), updates, ..): Case = serde_json::from_str(case).unwrap();
        let expected: Vec<i64> = serde_json::from_str(expected).unwrap();
        let events = RefCell::new(Vec::new());
        let track = |(round, token)| {
            (
                round,
                Snapshot {
                    token,
                    events: &events,
                },
            )
        };
        let mut jailed = j.into_iter().map(track).collect();
        let mut stakes = s.into_iter().map(track).collect();
        let mut observed = Vec::new();
        for (j, s, _) in updates {
            let j: Vec<_> = j.into_iter().map(track).collect();
            let s: Vec<_> = s.into_iter().map(track).collect();
            // Exclude the preceding update's channel-owned inputs.
            events.borrow_mut().clear();
            merge(&mut jailed, &j, Clone::clone);
            merge(&mut stakes, &s, Clone::clone);
            observed.append(&mut events.borrow_mut());
        }
        assert_eq!(observed, expected, "execution schedule {i}");
    }
}

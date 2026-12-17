//! Result and release order of the vote decision wrapper.
use bridge::vote_decision::*;
use std::cell::RefCell;
use std::rc::Rc;

type Log = Rc<RefCell<Vec<&'static str>>>;

struct Released(&'static str, Log);
impl Drop for Released {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0);
    }
}

struct Table {
    decision: Option<u8>,
    log: Log,
}

impl VoteTable for Table {
    type Key = u64;
    type Value = u8;
    type Voter = &'static str;
    type History = u32;
    type First = Released;
    type Second = Released;
    fn record(
        &mut self,
        key: &u64,
        value: &u8,
        voter: &&'static str,
        history: &u32,
        count: u64,
    ) -> Option<(Released, Released, u8)> {
        assert_eq!((*key, *value, *voter, *history, count), (5, 6, "voter", 7, 1));
        self.log.borrow_mut().push("record");
        let part = |name| Released(name, self.log.clone());
        self.decision.map(|value| (part("first"), part("second"), value))
    }
}

fn run(decision: Option<u8>) -> (Option<(u64, u8)>, Vec<&'static str>) {
    let log = Log::default();
    let mut table = Table { decision, log: log.clone() };
    let result = vote(&mut table, &5, &6, &"voter", &7, 1);
    let seen = log.borrow().clone();
    (result, seen)
}

#[test]
fn undecided_vote_reports_nothing_and_releases_nothing() {
    assert_eq!(run(None), (None, vec!["record"]));
}

#[test]
fn decision_returns_the_recorded_value_not_the_submitted_one() {
    assert_eq!(run(Some(9)).0, Some((5, 9)));
}

#[test]
fn decision_releases_both_maps_once_in_order() {
    assert_eq!(run(Some(9)).1, ["record", "first", "second"]);
}

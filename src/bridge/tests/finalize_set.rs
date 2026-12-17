//! Order and failure behavior of the 0x44d7f10 state step.
use bridge::finalize_set::*;
use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq)]
enum Failure {
    Signer,
    Check,
    Recorded,
    Mismatch,
}

type Members = Vec<(u8, u64)>;
type Set = EpochSet<Members>;

struct History {
    epoch: u64,
    member: Option<[u8; 32]>,
    recorded: Result<Set, Failure>,
    log: RefCell<Vec<String>>,
}

impl History {
    fn note(&self, what: String) {
        self.log.borrow_mut().push(what);
    }
}

#[derive(Default)]
struct Store {
    decides: bool,
    log: Vec<String>,
}

impl SetFinalizationStore for Store {
    type History = History;
    type Members = Members;
    type Error = Failure;
    fn active_epoch(history: &History) -> u64 {
        history.epoch
    }
    fn validator(history: &History, _: &[u8; 20], epoch: u64) -> Result<[u8; 32], Failure> {
        history.note(format!("signer@{epoch}"));
        history.member.ok_or(Failure::Signer)
    }
    fn check(set: &Set) -> Result<(), Failure> {
        if set.validators.is_empty() { Err(Failure::Check) } else { Ok(()) }
    }
    fn recorded_set(history: &History, epoch: u64) -> Result<Set, Failure> {
        history.note(format!("recorded@{epoch}"));
        history.recorded.clone()
    }
    fn set_mismatch() -> Failure {
        Failure::Mismatch
    }
    fn vote(&mut self, epoch: u64, validator: [u8; 32], history: &History) -> Option<u64> {
        assert_eq!(validator, [9; 32]);
        self.log.push(format!("vote {epoch} active {}", history.epoch));
        self.decides.then_some(epoch)
    }
    fn activate(history: &mut History, epoch: u64) {
        history.note(format!("activate {epoch}"));
        history.epoch = epoch;
    }
    fn prune_signatures(&mut self, epoch: u64) {
        self.log.push(format!("prune {epoch}"));
    }
}

fn set(epoch: u64) -> Set {
    EpochSet { validators: vec![(1, 10), (2, 20)], epoch }
}

fn history(active: u64, recorded: Set) -> History {
    History { epoch: active, member: Some([9; 32]), recorded: Ok(recorded), log: RefCell::default() }
}

fn run(store: &mut Store, set: Set, history: &mut History) -> Result<(), Failure> {
    vote_finalized_validator_set(store, SetFinalizationAction { set }, &[3; 20], history)
}

#[test]
fn signer_failure_precedes_every_other_check() {
    let (mut store, mut h) = (Store::default(), history(4, set(5)));
    h.member = None;
    let empty = EpochSet { validators: vec![], epoch: 5 };
    assert_eq!(run(&mut store, empty, &mut h), Err(Failure::Signer));
    assert_eq!(*h.log.borrow(), ["signer@4"]);
}

#[test]
fn set_check_precedes_the_recorded_lookup() {
    let (mut store, mut h) = (Store::default(), history(4, set(5)));
    let empty = EpochSet { validators: vec![], epoch: 5 };
    assert_eq!(run(&mut store, empty, &mut h), Err(Failure::Check));
    assert_eq!(*h.log.borrow(), ["signer@4"]);
}

#[test]
fn lookup_failure_is_returned_unchanged() {
    let (mut store, mut h) = (Store::default(), history(4, set(5)));
    h.recorded = Err(Failure::Recorded);
    assert_eq!(run(&mut store, set(5), &mut h), Err(Failure::Recorded));
    assert_eq!(*h.log.borrow(), ["signer@4", "recorded@5"]);
}

#[test]
fn members_and_epoch_must_both_match() {
    let mut other = set(5);
    other.validators[1].1 += 1;
    for recorded in [other, set(6)] {
        let (mut store, mut h) = (Store { decides: true, ..Store::default() }, history(4, recorded));
        assert_eq!(run(&mut store, set(5), &mut h), Err(Failure::Mismatch));
        assert!(store.log.is_empty());
        assert_eq!(h.epoch, 4);
    }
}

#[test]
fn active_and_older_epochs_are_accepted_without_a_vote() {
    for epoch in [3, 4] {
        let (mut store, mut h) = (Store { decides: true, ..Store::default() }, history(4, set(epoch)));
        assert_eq!(run(&mut store, set(epoch), &mut h), Ok(()));
        assert!(store.log.is_empty());
        assert_eq!(h.epoch, 4);
    }
}

#[test]
fn undecided_vote_keeps_the_epoch() {
    let (mut store, mut h) = (Store::default(), history(4, set(u64::MAX)));
    assert_eq!(run(&mut store, set(u64::MAX), &mut h), Ok(()));
    assert_eq!(store.log, [format!("vote {} active 4", u64::MAX)]);
    assert_eq!(h.epoch, 4);
}

#[test]
fn decision_advances_the_epoch_then_prunes() {
    let (mut store, mut h) = (Store { decides: true, ..Store::default() }, history(4, set(7)));
    assert_eq!(run(&mut store, set(7), &mut h), Ok(()));
    assert_eq!(store.log, ["vote 7 active 4", "prune 7"]);
    assert_eq!(*h.log.borrow(), ["signer@4", "recorded@7", "activate 7"]);
    assert_eq!(h.epoch, 7);
}

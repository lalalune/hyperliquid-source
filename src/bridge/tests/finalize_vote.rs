//! Order and failure behavior of the 0x44d7b10 state step.
use bridge::finalize_vote::*;
use bridge::finalized_withdrawal::AMOUNT_LIMIT;
use std::cell::RefCell;

#[derive(Debug, PartialEq)]
enum Failure {
    Amount(u64),
    Missing,
    Signer,
}

struct History {
    member: Option<[u8; 32]>,
    lookups: RefCell<u32>,
}

#[derive(Default)]
struct Store {
    pending: Vec<(WithdrawalKey, WithdrawalTerms)>,
    decision: Option<(WithdrawalKey, [u8; 32])>,
    log: RefCell<Vec<String>>,
}

impl Store {
    fn note(&self, what: &str, key: &WithdrawalKey) {
        self.log.borrow_mut().push(format!("{what} {}", key.nonce));
    }
}

impl FinalizationStore for Store {
    type History = History;
    type Time = u64;
    type Error = Failure;
    type Replaced = ();
    fn amount_out_of_range(amount: u64) -> Failure {
        Failure::Amount(amount)
    }
    fn missing_request() -> Failure {
        Failure::Missing
    }
    fn validator(history: &History, _: &[u8; 20]) -> Result<[u8; 32], Failure> {
        *history.lookups.borrow_mut() += 1;
        history.member.ok_or(Failure::Signer)
    }
    fn is_pending(&self, key: WithdrawalKey, terms: WithdrawalTerms) -> bool {
        self.note("pending", &key);
        self.pending.contains(&(key, terms))
    }
    fn vote(
        &mut self,
        key: &WithdrawalKey,
        hash: &[u8; 32],
        validator: [u8; 32],
        _: &History,
    ) -> Option<(WithdrawalKey, [u8; 32])> {
        assert_eq!((hash, validator), (&[7; 32], [9; 32]));
        self.note("vote", key);
        self.decision
    }
    fn remove_signatures(&mut self, key: &WithdrawalKey) {
        self.note("signatures", key);
    }
    fn remove_votes(&mut self, key: &WithdrawalKey) {
        self.note("votes", key);
    }
    fn finish(&mut self, key: &WithdrawalKey, time: &u64) {
        self.note(&format!("finish@{time}"), key);
    }
}

const ACTION: FinalizationAction = FinalizationAction {
    hash: [7; 32],
    nonce: 5,
    amount: AMOUNT_LIMIT - 1,
    user: [1; 20],
    destination: [2; 20],
};

fn store() -> Store {
    let key = WithdrawalKey { user: ACTION.user, nonce: ACTION.nonce };
    let terms = WithdrawalTerms { destination: ACTION.destination, amount: ACTION.amount };
    Store { pending: vec![(key, terms)], ..Store::default() }
}

fn run(store: &mut Store, action: &FinalizationAction, member: Option<[u8; 32]>) -> (Result<Option<[u8; 32]>, Failure>, u32) {
    let history = History { member, lookups: RefCell::new(0) };
    let result = vote_finalized_withdrawal(store, action, &[3; 20], &history, &11);
    let lookups = *history.lookups.borrow();
    (result, lookups)
}

#[test]
fn action_layout_matches_native_input() {
    assert_eq!(std::mem::size_of::<FinalizationAction>(), 88);
    assert_eq!(std::mem::offset_of!(FinalizationAction, nonce), 0x20);
    assert_eq!(std::mem::offset_of!(FinalizationAction, amount), 0x28);
    assert_eq!(std::mem::offset_of!(FinalizationAction, user), 0x30);
    assert_eq!(std::mem::offset_of!(FinalizationAction, destination), 0x44);
}

#[test]
fn keys_order_by_address_before_word() {
    let low = WithdrawalKey { user: [1; 20], nonce: u64::MAX };
    let high = WithdrawalKey { user: [2; 20], nonce: 0 };
    assert!(low < high);
    let low = WithdrawalTerms { destination: [1; 20], amount: u64::MAX };
    let high = WithdrawalTerms { destination: [2; 20], amount: 0 };
    assert!(low < high);
}

#[test]
fn amount_gate_precedes_signer_lookup() {
    for amount in [AMOUNT_LIMIT, u64::MAX] {
        let mut s = store();
        let action = FinalizationAction { amount, ..ACTION };
        assert_eq!(run(&mut s, &action, None), (Err(Failure::Amount(amount)), 0));
        assert!(s.log.borrow().is_empty());
    }
}

#[test]
fn signer_failure_precedes_pending_lookup() {
    let mut s = store();
    assert_eq!(run(&mut s, &ACTION, None), (Err(Failure::Signer), 1));
    assert!(s.log.borrow().is_empty());
}

#[test]
fn every_request_field_must_match_before_a_vote() {
    for action in [
        FinalizationAction { nonce: 6, ..ACTION },
        FinalizationAction { amount: 1, ..ACTION },
        FinalizationAction { user: [0; 20], ..ACTION },
        FinalizationAction { destination: [0; 20], ..ACTION },
    ] {
        let mut s = store();
        assert_eq!(run(&mut s, &action, Some([9; 32])).0, Err(Failure::Missing));
        assert_eq!(s.log.borrow().len(), 1);
    }
}

#[test]
fn undecided_vote_changes_no_other_table() {
    let mut s = store();
    assert_eq!(run(&mut s, &ACTION, Some([9; 32])).0, Ok(None));
    assert_eq!(*s.log.borrow(), ["pending 5", "vote 5"]);
}

#[test]
fn decision_supplies_the_key_and_hash_for_later_steps() {
    let mut s = store();
    // A distinct synthetic decision shows which value each step reads.
    s.decision = Some((WithdrawalKey { user: [4; 20], nonce: 8 }, [6; 32]));
    assert_eq!(run(&mut s, &ACTION, Some([9; 32])).0, Ok(Some([6; 32])));
    assert_eq!(
        *s.log.borrow(),
        ["pending 5", "vote 5", "signatures 8", "votes 8", "finish@11 8"]
    );
}

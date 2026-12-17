//! Node #115 arms 79 and 90. All address and action data here are synthetic.
use action_dispatch::{
    accounts::AccountState,
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    outcome::{Leg, Outcome, Owner, Question, Settlements, UserOutcome, Venue},
    selection::{
        ActionView, Admission,
        DispatchError::{self, *},
        HandlerArgs, HandlerContext,
        HandlerResult::{self, *},
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const ZERO: Address = [0; 20];
const OWNER: Address = [3; 20];
const USER: Address = [2; 20];
const ALIAS: Address = [1; 20];

struct Request<'a> {
    data: [u8; 0xc0],
    strings: Vec<(usize, &'a [u8])>,
    rows: Vec<u8>,
}

impl<'a> Request<'a> {
    fn new(op: u64, venue: &'a [u8]) -> Self {
        let mut request = Self {
            data: [0; 0xc0],
            strings: vec![],
            rows: vec![],
        };
        request.put(0, 0xe0);
        request.put(0x20, (1 << 63) | op);
        request.string(8, venue);
        request
    }
    fn put(&mut self, at: usize, value: u64) {
        let size = self.data.len();
        let slot = if at >= size {
            &mut self.rows[at - size..]
        } else {
            &mut self.data[at..]
        };
        slot[..8].copy_from_slice(&value.to_le_bytes());
    }
    fn string(&mut self, at: usize, value: &'a [u8]) {
        self.put(at + 16, value.len() as u64);
        self.strings.retain(|(i, _)| *i != at);
        self.strings.push((at, value));
    }
    fn edits(changes: &[(u8, u8, Address)]) -> Self {
        let mut r = Self::new(12, b"xy");
        r.put(0x38, changes.len() as u64);
        for (allowed, permission, user) in changes {
            r.rows.extend([*allowed, *permission]);
            r.rows.extend(user);
        }
        r
    }
    fn question(items: &[(u64, &'a [u8])]) -> Self {
        let mut r = Self::new(3, b"xy");
        r.put(0x58, 71);
        r.put(0x70, items.len() as u64);
        for &(id, price) in items {
            let at = r.data.len() + r.rows.len();
            r.rows.extend([0; 0x98]);
            r.put(at + 0x90, id);
            r.string(at, price);
        }
        r
    }
}

#[derive(Default)]
struct Exchange {
    accounts: AccountState,
    context: HandlerContext,
    selector: SelectorState,
    trading: TradingState,
}

impl Exchange {
    fn initialized() -> Self {
        let mut ex = Self::default();
        let state = &mut ex.accounts.outcomes;
        state.deployment_enabled = true;
        state.venues.insert(
            OWNER,
            Venue {
                name: b"xy".to_vec(),
                active: true,
                ..Default::default()
            },
        );
        for id in [7, 8, 9, 10] {
            state.outcomes.insert(
                id,
                Outcome {
                    owner: Owner::Deployed(OWNER),
                    ..Default::default()
                },
            );
            state.associations.insert(id, 71);
        }
        state.questions.insert(
            71,
            Question {
                fallback: 10,
                remaining: BTreeSet::from([7, 8, 9]),
                ..Default::default()
            },
        );
        ex.context.transfer_classes.extend([(OWNER, 2), (ZERO, 1)]);
        ex.trading.users.extend([(OWNER, None), (ALIAS, None)]);
        ex
    }

    fn call<'a>(
        &mut self,
        caller: Address,
        r: &'a Request<'_>,
    ) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
        Admission {
            accounts: &mut self.accounts,
            selector: &self.selector,
            state: &mut self.trading,
            restricted: &BTreeSet::new(),
            overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
        }
        .handle(
            ActionView {
                strings: &r.strings,
                rows: &r.rows,
                ..ActionView::inline(&r.data)
            },
            caller,
            &self.context,
            |_, _| unreachable!(),
            |call| {
                assert_eq!(call.original, caller);
                if caller == USER {
                    assert_eq!(call.effective, ALIAS);
                }
                call.arguments
            },
        )
    }

    fn batch<'a>(&mut self, caller: Address, r: &'a Request<'_>) -> Settlements<'a> {
        let Forwarded(HandlerArgs::SettleOutcomes(batch)) = self.call(caller, r).unwrap() else {
            panic!("bad continuation")
        };
        batch
    }
}

#[test]
fn venue_resolution_and_flag_precedence_use_distinct_keys() {
    let mut ex = Exchange::initialized();
    ex.accounts.outcomes.paused = true;
    ex.accounts.outcomes.deployment_enabled = false;
    ex.selector.sends_disabled = true;
    let mut r = Request::new(9, b"xy");
    r.put(0x18, 101);
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x108)));
    assert_eq!(ex.trading.users[&ALIAS], Some(true));
    ex.selector.sends_disabled = false;
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x158)));
    r.string(8, b"");
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0xef)));
    assert_eq!(ex.call(ZERO, &r), Err(OutcomeStatus(7)));
    r.string(8, b"XY");
    assert_eq!(ex.call(OWNER, &r), Err(OutcomeMessage("invalid venue")));
    r.string(8, b"xy");
    ex.accounts.outcomes.venues.insert(
        ALIAS,
        Venue {
            name: b"xy".to_vec(),
            ..Default::default()
        },
    );
    assert_eq!(ex.call(OWNER, &r), Err(OutcomeMessage("invalid venue")));
    ex.accounts.outcomes.venues.remove(&ALIAS);
    assert_eq!(ex.call(USER, &r), Err(Rejected(0xef)));
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("deployment disabled"))
    );
    ex.accounts.outcomes.deployment_enabled = true;
    ex.context.transfer_classes.insert(OWNER, 4);
    ex.context.flag_7b9 = true;
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0x185)));
    ex.context.flag_7b8 = true;
    assert_eq!(ex.call(OWNER, &r), Err(OutcomeStatus(7)));
    ex.accounts.outcomes.paused = false;
    ex.context.transfer_classes.insert(OWNER, 3);
    ex.context.flag_7b9 = false;
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0x185)));
    ex.context.transfer_classes.remove(&OWNER);
    assert_eq!(ex.call(OWNER, &r), Err(InvalidReference(0x3c)));
}

#[test]
fn named_venue_switch_rejects_canonical_only_operations_even_for_the_owner() {
    let mut ex = Exchange::initialized();
    for op in [0, 1, 4, 5, 6, 7, 8] {
        let mut r = Request::new(op, b"xy");
        assert_eq!(ex.call(OWNER, &r), Err(Rejected(0xef)));
        r.string(8, b"");
        if op == 4 || op == 6 {
            r.put(0x40, if op == 4 { 7 } else { 71 });
        }
        assert!(ex.call(ZERO, &r).is_ok());
    }
    let mut r = Request::new(13, b"xy");
    assert_eq!(ex.call(OWNER, &r), Err(InvalidOutcomeOp((1 << 63) + 13)));
    for value in [0, 1, i64::MAX as u64] {
        r.put(0x20, value);
        assert_eq!(ex.call(OWNER, &r), Err(Rejected(0xef)));
        r.string(8, b"");
        assert!(matches!(
            ex.call(ZERO, &r),
            Ok(Forwarded(HandlerArgs::OutcomeDeploy {
                deployer: ZERO,
                operation: 8,
                ..
            }))
        ));
        r.string(8, b"xy");
    }
}

#[test]
fn permissions_are_per_operation_and_never_allow_permission_administration() {
    for (permission, op) in [(0, 11), (1, 10), (2, 9)] {
        let mut ex = Exchange::initialized();
        let grant = Request::edits(&[(1, permission, USER)]);
        assert_eq!(ex.call(USER, &grant), Err(Rejected(0xef)));
        assert_eq!(ex.call(OWNER, &grant), Ok(Success));
        assert_eq!(ex.call(USER, &grant), Err(Rejected(0xef)));
        for index in 9..=11 {
            let r = Request::new(index, b"xy");
            if index == op {
                assert_eq!(
                    ex.call(USER, &r),
                    Ok(Forwarded(HandlerArgs::OutcomeDeploy {
                        deployer: OWNER,
                        operation: op as u8,
                        body: &r.data[0x20..]
                    }))
                );
            } else {
                assert_eq!(ex.call(USER, &r), Err(Rejected(0xef)));
            }
        }
        assert_eq!(
            ex.call(OWNER, &Request::edits(&[(0, permission, USER)])),
            Ok(Success)
        );
        assert_eq!(ex.call(USER, &Request::new(op, b"xy")), Err(Rejected(0xef)));
    }
}

#[test]
fn permission_batch_checks_pairs_then_final_sizes_before_commit() {
    let mut ex = Exchange::initialized();
    let initial = Request::edits(&[(1, 0, USER), (1, 0, ALIAS), (1, 0, OWNER), (1, 1, USER)]);
    assert_eq!(ex.call(OWNER, &initial), Ok(Success));
    let before = ex.accounts.outcomes.venues.clone();
    let edits = Request::edits(&[(1, 0, ZERO), (0, 1, USER), (1, 1, USER)]);
    assert_eq!(
        ex.call(OWNER, &edits),
        Err(OutcomeMessage("duplicate sub-deployer"))
    );
    assert_eq!(ex.accounts.outcomes.venues, before);
    let edits = Request::edits(&[(1, 0, ZERO), (0, 1, USER)]);
    assert_eq!(
        ex.call(OWNER, &edits),
        Err(OutcomeMessage("too many sub-deployers"))
    );
    assert_eq!(ex.accounts.outcomes.venues, before);
    let edits = Request::edits(&[(1, 0, ZERO), (0, 0, USER)]);
    assert_eq!(ex.call(OWNER, &edits), Ok(Success));
    assert_eq!(
        ex.accounts.outcomes.venues[&OWNER].sub_deployers[&0],
        BTreeSet::from([ALIAS, OWNER, ZERO])
    );
    let mut broken = Request::edits(&[(1, 5, ZERO)]);
    assert_eq!(ex.call(OWNER, &broken), Err(InvalidRows));
    broken.rows.pop();
    assert_eq!(ex.call(OWNER, &broken), Err(InvalidRows));
    broken.put(0x38, 101);
    assert_eq!(ex.call(OWNER, &broken), Err(Rejected(0x158)));
    let mut full = Request::edits(&(0..100).map(|i| (0, 4, [i; 20])).collect::<Vec<_>>());
    assert_eq!(ex.call(OWNER, &full), Ok(Success));
    full.string(8, b"");
    assert_eq!(ex.call(ZERO, &full), Err(Rejected(0xef)));
}

#[test]
fn registration_filters_primary_fallback_and_child_names_in_order() {
    let mut ex = Exchange::initialized();
    let reserved = Err(OutcomeMessage("name cannot start with the template prefix"));
    for op in [0, 1, 5] {
        let mut r = Request::new(op, b"");
        r.string(0x28, b"template:");
        assert_eq!(ex.call(ZERO, &r), reserved);
        r.put(0x38, 101);
        assert_eq!(ex.call(ZERO, &r), Err(Rejected(0x158)));
        for text in [
            b"template".as_slice(),
            b"Template:abc",
            b"x".repeat(100).as_slice(),
        ] {
            let mut other = Request::new(op, b"");
            other.string(0x28, text);
            assert!(matches!(ex.call(ZERO, &other), Ok(Forwarded(_))));
        }
    }
    let mut r = Request::new(1, b"");
    r.string(0x58, b"template:fallback");
    r.put(0x98, 101);
    assert_eq!(ex.call(ZERO, &r), reserved);
    r.string(0x58, b"x");
    assert_eq!(ex.call(ZERO, &r), Err(Rejected(0x158)));
    r.put(0x98, 2);
    assert_eq!(ex.call(ZERO, &r), Err(InvalidRows));
    r.rows.resize(0x60, 0);
    r.string(0xc0, b"template:child");
    r.put(0x100, 101);
    assert_eq!(ex.call(ZERO, &r), reserved);
    r.string(0xc0, b"abc");
    assert_eq!(ex.call(ZERO, &r), Err(Rejected(0x158)));
    r.string(0xf0, b"template:child");
    assert_eq!(ex.call(ZERO, &r), reserved);
}

#[test]
fn description_updates_check_record_before_limit_and_preserve_other_fields() {
    let mut ex = Exchange::initialized();
    let long = [b'A'; 3000];
    for (op, id, err) in [(4, 7, UnknownOutcome(44)), (6, 71, UnknownQuestion(44))] {
        let mut r = Request::new(op, b"");
        r.put(0x38, 3001);
        r.put(0x40, 44);
        assert_eq!(ex.call(ZERO, &r), Err(err));
        r.put(0x40, id);
        assert_eq!(ex.call(ZERO, &r), Err(Rejected(0x158)));
        r.string(0x28, &long);
        assert_eq!(ex.call(ZERO, &r), Ok(Success));
        r.put(0x38, 2999);
        assert_eq!(ex.call(ZERO, &r), Err(InvalidReference(0x28)));
    }
    assert_eq!(ex.accounts.outcomes.outcomes[&7].description, long);
    assert_eq!(ex.accounts.outcomes.questions[&71].description, long);
    assert_eq!(ex.accounts.outcomes.questions[&71].fallback, 10);
    let mut r = Request::new(4, b"");
    r.put(0x40, 7);
    r.string(0x28, b"template:");
    assert_eq!(ex.call(ZERO, &r), Ok(Success));
    assert_eq!(ex.accounts.outcomes.outcomes[&7].description, b"template:");
}

#[test]
fn record_ownership_and_absence_precede_permission_checks() {
    let mut ex = Exchange::initialized();
    let mut direct = Request::new(2, b"xy");
    direct.put(0xb8, 41);
    assert_eq!(ex.call(USER, &direct), Err(UnknownOutcome(41)));
    direct.put(0xb8, 7);
    for (owner, err) in [
        (Owner::Canonical, Rejected(0xef)),
        (Owner::Deployed(USER), Rejected(0xef)),
        (Owner::Unset, OutcomeStatus(8)),
    ] {
        ex.accounts.outcomes.outcomes.get_mut(&7).unwrap().owner = owner;
        assert_eq!(ex.call(OWNER, &direct), Err(err));
    }
    let mut group = Request::question(&[]);
    group.put(0x58, 42);
    assert_eq!(ex.call(USER, &group), Err(UnknownQuestion(42)));
    group.put(0x58, 71);
    let mut fallback = ex.accounts.outcomes.outcomes.remove(&10).unwrap();
    assert_eq!(ex.call(USER, &group), Err(OutcomeStatus(8)));
    fallback.owner = Owner::Unset;
    ex.accounts.outcomes.outcomes.insert(10, fallback);
    assert_eq!(ex.call(OWNER, &group), Err(Rejected(0xef)));
    ex.accounts.outcomes.outcomes.get_mut(&10).unwrap().owner = Owner::Deployed(OWNER);
    ex.accounts.outcomes.outcomes.get_mut(&7).unwrap().owner = Owner::Deployed(OWNER);
    assert_eq!(ex.call(USER, &direct), Err(Rejected(0xef)));
    assert_eq!(
        ex.call(OWNER, &Request::edits(&[(1, 3, USER)])),
        Ok(Success)
    );
    direct.string(0x28, b"0");
    assert_eq!(ex.batch(USER, &direct).deployer, OWNER);
    assert_eq!(ex.call(USER, &group), Err(Rejected(0xef)));
    assert_eq!(
        ex.call(OWNER, &Request::edits(&[(1, 4, USER), (0, 3, USER)])),
        Ok(Success)
    );
    assert_eq!(ex.call(USER, &direct), Err(Rejected(0xef)));
    assert_eq!(
        ex.call(USER, &group),
        Err(OutcomeMessage("question settlement must have a winner"))
    );
}

#[test]
fn settlement_checks_both_lengths_then_text_then_price_and_details() {
    let mut ex = Exchange::initialized();
    let mut r = Request::new(2, b"xy");
    r.put(0xb8, 7);
    r.string(0x58, b"bad");
    r.put(0x80, 3001);
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0x158)));
    r.string(0x70, b"bad");
    assert_eq!(ex.call(OWNER, &r), Err(OutcomeMessage("invalid name")));
    r.string(0x58, b"");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("invalid description"))
    );
    r.string(0x70, b"");
    r.string(0x88, b"Y");
    r.put(0xb0, 101);
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0x158)));
    r.string(0xa0, b"N");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("invalid side names"))
    );
    ex.accounts.outcomes.outcomes.get_mut(&7).unwrap().sides = [b"Y".to_vec(), b"N".to_vec()];
    r.string(0x28, b"oops");
    r.put(0x50, 3001);
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0xb0)));
    r.string(0x28, b"1.01");
    assert_eq!(ex.call(OWNER, &r), Err(Rejected(0x158)));
    r.string(0x40, b"x");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("details must be empty"))
    );
    r.string(0x40, b"");
    for price in [b"1.01".as_slice(), b"-0.5"] {
        r.string(0x28, price);
        assert_eq!(
            ex.call(OWNER, &r),
            Err(OutcomeMessage("invalid settlement price"))
        );
    }
    r.string(0x28, b"5e-1");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage(
            "question outcomes must be settled to exactly 0 or 1"
        ))
    );
    ex.accounts.outcomes.associations.remove(&7);
    let batch = ex.batch(OWNER, &r);
    assert_eq!(batch.items[0].fraction_bits, 0.5_f64.to_bits());
    assert_eq!(batch.items[0].details, b"template");
    ex.accounts.outcomes.outcomes.get_mut(&7).unwrap().owner = Owner::Canonical;
    r.string(8, b"");
    r.string(0x40, b"live");
    assert_eq!(ex.batch(ZERO, &r).items[0].details, b"live");
}

#[test]
fn fallback_is_automatic_and_only_the_last_named_outcome_can_win() {
    let mut ex = Exchange::initialized();
    let mut r = Request::new(2, b"xy");
    r.put(0xb8, 10);
    r.string(0x28, b"0");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("cannot settle fallback outcome"))
    );
    r.put(0xb8, 7);
    r.string(0x28, b"1");
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage(
            "cannot settle to 1 until all other outcomes are settled to 0"
        ))
    );
    ex.accounts.outcomes.associations.insert(7, 404);
    assert_eq!(ex.call(OWNER, &r), Err(OutcomeStatus(8)));
    ex.accounts.outcomes.associations.insert(7, 71);
    ex.accounts
        .outcomes
        .questions
        .get_mut(&71)
        .unwrap()
        .remaining = BTreeSet::from([7]);
    let batch = ex.batch(OWNER, &r);
    let mut calls = vec![];
    let mut restricted = BTreeSet::new();
    ex.accounts
        .outcomes
        .settle(
            batch,
            &mut restricted,
            |_, s| {
                calls.push((s.id, s.fraction_bits, s.details.to_vec()));
                0x25
            },
            |_, _| unreachable!(),
        )
        .unwrap();
    assert_eq!(
        calls,
        [
            (7, 1.0_f64.to_bits(), b"template".to_vec()),
            (10, 0, vec![])
        ]
    );
    assert!(restricted.is_empty());
}

#[test]
fn question_checks_all_rows_before_duplicate_detection_then_checks_sorted_ids() {
    let mut ex = Exchange::initialized();
    let invoke = |ex: &mut Exchange, items: &[(u64, &[u8])]| {
        ex.call(OWNER, &Request::question(items)).unwrap_err()
    };
    assert_eq!(
        invoke(&mut ex, &[(7, b"1"), (7, b"0"), (55, b"bad")]),
        UnknownOutcome(55)
    );
    assert_eq!(
        invoke(&mut ex, &[(7, b"1"), (7, b"0")]),
        OutcomeMessage("invalid settle outcomes")
    );
    assert_eq!(
        invoke(&mut ex, &[(10, b"1")]),
        OutcomeMessage("invalid question settlement outcome")
    );
    assert_eq!(
        invoke(&mut ex, &[(10, b"1"), (7, b".5")]),
        OutcomeMessage("question outcomes must be settled to exactly 0 or 1")
    );
    assert_eq!(
        invoke(&mut ex, &[(7, b"1"), (8, b"1")]),
        OutcomeMessage("invalid question settlement fraction")
    );
    assert_eq!(
        invoke(&mut ex, &[(7, b"0")]),
        OutcomeMessage("question settlement must have a winner")
    );
    assert_eq!(
        invoke(&mut ex, &[(7, b"1")]),
        OutcomeMessage("question settlement must include all remaining outcomes")
    );
    let mut group = Request::question(&[]);
    group.string(0x28, b"wrong");
    group.put(0x70, 101);
    assert_eq!(ex.call(OWNER, &group), Err(OutcomeMessage("invalid name")));
    group.string(0x28, b"");
    assert_eq!(ex.call(OWNER, &group), Err(Rejected(0x158)));
    group.put(0x70, 100);
    assert_eq!(ex.call(OWNER, &group), Err(InvalidRows));
}

#[test]
fn zeros_run_in_key_order_before_winner_then_fallback_and_stop_on_first_fault() {
    for fail in [None, Some(9), Some(7), Some(10)] {
        let mut ex = Exchange::initialized();
        let r = Request::question(&[(9, b"0"), (7, b"1"), (8, b"0")]);
        let batch = ex.batch(OWNER, &r);
        let mut calls = vec![];
        let mut restricted = BTreeSet::new();
        let mut log = vec![];
        let result = ex.accounts.outcomes.settle(
            batch,
            &mut restricted,
            |state, item| {
                calls.push(item.id);
                if fail == Some(item.id) {
                    return 0x24;
                }
                if item.id != 10 {
                    assert!(state
                        .questions
                        .get_mut(&71)
                        .unwrap()
                        .remaining
                        .remove(&item.id));
                }
                0x25
            },
            |state, code| log.push((state.paused, code)),
        );
        assert_eq!(
            calls,
            match fail {
                Some(9) => vec![8, 9],
                Some(7) => vec![8, 9, 7],
                _ => vec![8, 9, 7, 10],
            }
        );
        assert!(!ex.accounts.outcomes.questions[&71].remaining.contains(&8));
        if fail.is_some() {
            assert_eq!(result, Err(Rejected(0x155)));
            assert_eq!(restricted, BTreeSet::from([OWNER]));
            assert_eq!(log, [(true, 4)]);
            assert_eq!(ex.call(OWNER, &r), Err(OutcomeStatus(7)));
        } else {
            assert_eq!(result, Ok(()));
            assert!(restricted.is_empty() && log.is_empty());
        }
    }
}

#[test]
fn failure_for_zero_deployer_sets_pause_without_inserting_zero() {
    let mut ex = Exchange::initialized();
    let mut r = Request::new(2, b"");
    r.put(0xb8, 8);
    r.string(0x28, b"0");
    let batch = ex.batch(ZERO, &r);
    let mut restricted = BTreeSet::new();
    assert_eq!(
        ex.accounts.outcomes.settle(
            batch,
            &mut restricted,
            |_, _| 0xff,
            |s, n| assert!(s.paused && n == 4)
        ),
        Err(Rejected(0x155))
    );
    assert!(restricted.is_empty());
}

impl<'a> Request<'a> {
    fn user_action(op: u64, id: u64, amount: Option<&'a [u8]>) -> Self {
        let mut r = Request::new(0, b"");
        r.put(0, 0xd5);
        r.put(8, if op == 3 { 1 } else { (1 << 63) | op });
        if let Some(text) = amount {
            r.string(if op == 3 { 8 } else { 0x10 }, text);
        } else {
            r.put(0x10, 1 << 63);
            // Absent amounts bypass even the length load.
            r.put(0x20, u64::MAX);
        }
        if op == 3 {
            r.put(0x20, 71);
        }
        r.put(0x28, id);
        r
    }
}

impl Exchange {
    fn trading() -> Self {
        let mut ex = Self::initialized();
        ex.accounts.outcomes.user_enabled = true;
        for id in 7..=10 {
            let tokens = [id as usize * 2, id as usize * 2 + 1];
            ex.accounts.outcomes.outcomes.get_mut(&id).unwrap().tokens = tokens;
            for token in tokens {
                let index = ex.trading.spot.pairs.len();
                ex.trading.spot.pairs.push([token, 4]);
                ex.accounts
                    .outcomes
                    .token_spot_pairs
                    .insert(token, vec![index]);
                ex.context.token_decimals.insert(token, 2);
                ex.balance(token, 500, 100);
            }
        }
        ex.context.token_decimals.insert(4, 5);
        ex.balance(4, 1_000_000, 100_000);
        ex
    }
    fn balance(&mut self, token: usize, total: u64, hold: u64) {
        self.accounts
            .rewards
            .spot
            .user_states
            .entry(OWNER)
            .or_default()
            .insert(
                token,
                clearinghouse::spot_clearinghouse::SpotBalance {
                    total,
                    hold,
                    entry_ntl: 9,
                },
            );
    }
    fn user<'a>(&mut self, r: &'a Request<'_>) -> Result<Option<UserOutcome<'a>>, DispatchError> {
        match self.call(OWNER, r)? {
            Success => Ok(None),
            Forwarded(HandlerArgs::UserOutcome(order)) => Ok(Some(order)),
            other => panic!("unexpected result {other:?}"),
        }
    }
}

#[test]
fn user_outcome_checks_enabled_paused_override_and_precision_before_id() {
    let mut ex = Exchange::initialized();
    let mut r = Request::user_action(1, 77, Some(b"bad"));
    ex.accounts.outcomes.paused = true;
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x92)));
    ex.accounts.outcomes.user_enabled = true;
    assert_eq!(ex.call(USER, &r), Err(OutcomeStatus(7)));
    ex.accounts.outcomes.paused = false;
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x15)));
    assert_eq!(ex.user(&r), Err(Rejected(0xb0)));
    r.put(0x20, 101);
    assert_eq!(ex.user(&r), Err(Rejected(0x158)));
    r.put(0x20, 100);
    assert_eq!(ex.user(&r), Err(InvalidReference(0x10)));
    for (text, err) in [
        (b"0.01".as_slice(), Rejected(0x154)),
        (b"0.000001", Rejected(0xac)),
        (b"-1", Rejected(0xac)),
        (b"1e0", UnknownOutcome(77)),
        (b"0", UnknownOutcome(77)),
    ] {
        r.string(0x10, text);
        assert_eq!(ex.user(&r), Err(err));
    }
    r.put(8, (1 << 63) + 4);
    assert_eq!(ex.user(&r), Err(InvalidOutcomeOp((1 << 63) + 4)));
    assert_eq!(
        ex.user(&Request::user_action(1, 77, None)),
        Err(UnknownOutcome(77))
    );
    assert_eq!(
        ex.user(&Request::user_action(2, 77, None)),
        Err(UnknownQuestion(77))
    );
}

#[test]
fn split_checks_both_quotes_before_the_counter_and_holds_after_it() {
    let mut ex = Exchange::trading();
    let r = Request::user_action(0, 7, Some(b"9"));
    ex.trading.spot.pairs[0][1] = 3;
    assert_eq!(ex.user(&r), Err(OutcomeStatus(8)));
    ex.trading.spot.pairs[0][1] = 4;
    ex.accounts.outcomes.token_spot_pairs.insert(14, vec![0, 1]);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(8)));
    ex.accounts.outcomes.token_spot_pairs.insert(14, vec![0]);
    assert_eq!(ex.accounts.outcomes.split_count, 0);
    ex.balance(4, 1_000_000, 100_001);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(2)));
    assert_eq!(ex.accounts.outcomes.split_count, 0);
    ex.balance(4, 1_000_000, 100_000);
    assert_eq!(
        ex.user(&r),
        Ok(Some(UserOutcome::Split {
            debit: Leg {
                outcome: 7,
                token: 4,
                units: 900_000
            },
            credits: [14, 15].map(|token| Leg {
                outcome: 7,
                token,
                units: 900
            }),
        }))
    );
    ex.accounts.outcomes.split_count = u64::MAX;
    assert_eq!(
        ex.user(&Request::user_action(0, 10, Some(b"0"))),
        Err(OutcomeStatus(6))
    );
    assert_eq!(ex.accounts.outcomes.split_count, u64::MAX - 1);
    assert_eq!(
        ex.user(&Request::user_action(0, 7, Some(b"0"))),
        Err(OutcomeStatus(1))
    );
    ex.context.token_decimals.insert(4, 2);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(1)));
}

#[test]
fn class_two_takes_direct_split_but_class_four_can_require_the_account_path() {
    let mut ex = Exchange::trading();
    let r = Request::user_action(0, 7, Some(b"1"));
    ex.context.transfer_classes.insert(OWNER, 4);
    ex.context.flag_7b9 = true;
    ex.context.now = action_dispatch::set_referrer::Moment::new(719_163, 0, 0);
    ex.context.account_limits = Some(action_dispatch::account_windows::Limits {
        periods_ms: [1000, 5000],
        maxima: [2, 0],
    });
    assert_eq!(
        ex.user(&r),
        Ok(Some(UserOutcome::SplitWithAccountCheck {
            outcome: 7,
            quote: 4,
            amount: "1",
            class: 4
        }))
    );
    assert_eq!(ex.accounts.outcomes.split_count, 0);
    ex.context.flag_7b8 = true;
    assert!(matches!(ex.user(&r), Ok(Some(UserOutcome::Split { .. }))));
    ex.context.transfer_classes.insert(OWNER, 3);
    ex.context.flag_7b9 = false;
    assert!(matches!(
        ex.user(&r),
        Ok(Some(UserOutcome::SplitWithAccountCheck { .. }))
    ));
    assert_eq!(ex.user(&r), Err(Rejected(0x186)));
    assert_eq!(
        ex.accounts.windows.users[&OWNER].windows.map(|w| w.count),
        [3, 3]
    );
    assert_eq!(ex.accounts.windows.accepted, 2);
    ex.context.transfer_classes.insert(OWNER, 2);
    assert!(matches!(ex.user(&r), Ok(Some(UserOutcome::Split { .. }))));
    assert_eq!(ex.accounts.outcomes.split_count, 0);
}

#[test]
fn merge_without_amount_uses_minimum_free_units_but_explicit_zero_is_an_error() {
    let mut ex = Exchange::trading();
    ex.context.mode_b9a = 3;
    ex.balance(15, 701, 401);
    let all = Request::user_action(1, 7, None);
    let expected = UserOutcome::Merge {
        debits: [14, 15]
            .map(|token| Leg {
                outcome: 7,
                token,
                units: 300,
            })
            .to_vec(),
        credit: Leg {
            outcome: 7,
            token: 4,
            units: 300_000,
        },
        mode: 3,
    };
    assert_eq!(ex.user(&all), Ok(Some(expected.clone())));
    assert_eq!(
        ex.user(&Request::user_action(1, 7, Some(b"3"))),
        Ok(Some(expected))
    );
    assert_eq!(
        ex.user(&Request::user_action(1, 7, Some(b"4"))),
        Err(OutcomeStatus(3))
    );
    assert_eq!(
        ex.user(&Request::user_action(1, 7, Some(b"0"))),
        Err(OutcomeStatus(1))
    );
    ex.balance(14, 1, 2);
    assert_eq!(ex.user(&all), Ok(None));
    ex.balance(14, u64::MAX, 0);
    ex.balance(15, u64::MAX, 0);
    assert_eq!(ex.user(&all), Ok(Some(UserOutcome::Status(14))));
    ex.trading.spot.pairs[0][1] = 5;
    assert_eq!(ex.user(&all), Err(OutcomeStatus(8)));
}

#[test]
fn merge_question_collects_fallback_first_and_all_remaining_first_side_tokens() {
    let mut ex = Exchange::trading();
    ex.balance(18, 220, 20);
    ex.balance(15, 0, 0);
    let all = Request::user_action(2, 71, None);
    let expected = UserOutcome::Merge {
        debits: [10, 7, 8, 9]
            .map(|outcome| Leg {
                outcome,
                token: (outcome * 2) as usize,
                units: 200,
            })
            .to_vec(),
        credit: Leg {
            outcome: 10,
            token: 4,
            units: 200_000,
        },
        mode: 0,
    };
    assert_eq!(ex.user(&all), Ok(Some(expected.clone())));
    assert_eq!(
        ex.user(&Request::user_action(2, 71, Some(b"2"))),
        Ok(Some(expected))
    );
    assert_eq!(
        ex.user(&Request::user_action(2, 71, Some(b"3"))),
        Err(OutcomeStatus(3))
    );
    ex.trading.spot.pairs[6][1] = 1;
    assert_eq!(ex.user(&all), Ok(Some(UserOutcome::Status(15))));
    ex.balance(20, 0, 0);
    assert_eq!(ex.user(&all), Ok(None));
    ex.accounts.outcomes.outcomes.remove(&9);
    assert_eq!(ex.user(&all), Err(OutcomeStatus(8)));
}

#[test]
fn negate_excludes_selected_id_and_debits_only_its_second_token() {
    let mut ex = Exchange::trading();
    let mut r = Request::user_action(3, 8, Some(b"2"));
    ex.balance(16, 0, 0);
    ex.balance(17, 300, 100);
    assert_eq!(
        ex.user(&r),
        Ok(Some(UserOutcome::Negate {
            debit: Leg {
                outcome: 8,
                token: 17,
                units: 200
            },
            credits: [10, 7, 9]
                .map(|outcome| Leg {
                    outcome,
                    token: (outcome * 2) as usize,
                    units: 200
                })
                .to_vec(),
        }))
    );
    ex.balance(17, 300, 101);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(3)));
    r.put(0x28, 10);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(5)));
    ex.accounts.outcomes.outcomes.insert(55, Outcome::default());
    r.put(0x28, 55);
    assert_eq!(ex.user(&r), Err(OutcomeStatus(4)));
    r.put(0x28, 56);
    assert_eq!(ex.user(&r), Err(UnknownOutcome(56)));
    r.put(0x20, 57);
    assert_eq!(ex.user(&r), Err(UnknownQuestion(57)));
    r.string(8, b"1.1");
    assert_eq!(ex.user(&r), Err(Rejected(0x154)));
}

#[test]
fn user_outcome_internal_status_touches_caller_only_after_failure() {
    let mut ex = Exchange::trading();
    let mut restricted = BTreeSet::new();
    let mut events = vec![];
    let outcomes = &mut ex.accounts.outcomes;
    outcomes
        .finish_status(OWNER, 0x25, &mut restricted, |_, _| unreachable!())
        .unwrap();
    assert!(!outcomes.paused && restricted.is_empty());
    for status in [0, 14, 0x24, 0x26, 0xff] {
        assert_eq!(
            outcomes.finish_status(OWNER, status, &mut restricted, |state, code| events
                .push((state.paused, code))),
            Err(Rejected(0x155))
        );
    }
    assert_eq!(events, [(true, 4); 5]);
    assert_eq!(restricted, BTreeSet::from([OWNER]));
}

fn venue_request(name: Option<&[u8]>) -> Request<'_> {
    let mut r = Request::new(0, name.unwrap_or_default());
    r.put(0, 0xde);
    if name.is_none() {
        r.put(8, 1 << 63);
        r.put(24, u64::MAX);
    }
    r
}

#[test]
fn venue_name_precedes_the_sends_class_and_pause_guards() {
    let mut ex = Exchange::initialized();
    ex.selector.sends_disabled = true;
    let check = |ex: &mut Exchange, name: &[u8], error| {
        assert_eq!(ex.call(USER, &venue_request(Some(name))), Err(error));
    };
    check(&mut ex, &[b'x'; 101], Rejected(0x158));
    for name in [b"".as_slice(), b"x", b"abdef", "ééé".as_bytes()] {
        check(
            &mut ex,
            name,
            OutcomeMessage("venue name must be between 2 and 4 characters long"),
        );
    }
    for name in [
        "nyse", "cme", "hl", "hyp", "hkex", "lse", "krx", "sgx", "cboe", "ice", "usd", "eth",
        "btc", "sol", "xhlX", "ethx",
    ] {
        check(
            &mut ex,
            name.as_bytes(),
            OutcomeMessage("venue name cannot use canonical name"),
        );
    }
    for name in ["AB", "xy0", "a.aa", "É", "a{", "a`"] {
        check(
            &mut ex,
            name.as_bytes(),
            OutcomeMessage("venue name only accepts lower case characters"),
        );
    }
    check(&mut ex, b"az", Rejected(0x108));
    check(&mut ex, b"zzzz", Rejected(0x108));
    assert_eq!(ex.call(USER, &venue_request(None)), Err(Rejected(0x108)));
    ex.selector.sends_disabled = false;
    ex.accounts.outcomes.paused = true;
    ex.context.transfer_classes.insert(USER, 2);
    check(&mut ex, b"az", Rejected(0x180));
    ex.context.flag_7b9 = true;
    check(&mut ex, b"az", OutcomeStatus(7));
    ex.context.transfer_classes.insert(USER, 4);
    check(&mut ex, b"az", Rejected(0x180));
    assert_eq!(ex.call(USER, &venue_request(None)), Err(OutcomeStatus(7)));
    ex.context.flag_7b8 = true;
    ex.accounts.outcomes.paused = false;
    ex.accounts.outcomes.deployment_enabled = false;
    check(&mut ex, b"az", OutcomeMessage("deployment disabled"));
    ex.accounts.outcomes.deployment_enabled = true;
    ex.trading.users.insert(ZERO, None);
    ex.context.transfer_classes.remove(&ZERO);
    assert_eq!(
        ex.call(ZERO, &venue_request(Some(b"az"))),
        Err(OutcomeMessage("invalid outcome deployer"))
    );
    assert_eq!(ex.accounts.outcomes.venues.len(), 1);
}

#[test]
fn venue_occupancy_and_duplicate_names_include_inactive_entries() {
    use action_dispatch::checks::DexState;
    let mut ex = Exchange::initialized();
    ex.context.transfer_classes.extend([(USER, 1), (OWNER, 0)]);
    ex.accounts.outcomes.venues.get_mut(&OWNER).unwrap().active = false;
    ex.accounts.outcomes.venue_limit = 1;
    assert_eq!(
        ex.call(OWNER, &venue_request(Some(b"az"))),
        Err(OutcomeMessage("already activated"))
    );
    assert_eq!(
        ex.call(USER, &venue_request(Some(b"xy"))),
        Err(OutcomeMessage("invalid deployer"))
    );
    ex.accounts.outcomes.venue_limit = 2;
    ex.trading.dexes.push(DexState {
        name: Some(b"abc".to_vec()),
        ..Default::default()
    });
    ex.accounts.outcomes.other_names.insert(b"az".to_vec());
    for name in ["spot", "xy", "abc", "az"] {
        assert_eq!(
            ex.call(USER, &venue_request(Some(name.as_bytes()))),
            Err(OutcomeMessage("duplicate venue name"))
        );
    }
    assert_eq!(
        ex.call(USER, &venue_request(Some(b"abcd"))),
        Err(MissingStakeCounts(USER))
    );
    assert_eq!(ex.accounts.outcomes.venues.len(), 1);
}

#[test]
fn venue_stake_uses_original_owner_children_pending_and_checked_products() {
    use action_dispatch::{schedule_cancel::Volume, set_referrer::Moment};
    use node115_staking::link_staking_state::Link;
    use vaults::sub_account::ExistingSubAccount;
    let mut ex = Exchange::initialized();
    let r = venue_request(Some(b"az"));
    ex.context.transfer_classes.insert(USER, 0);
    ex.accounts.outcomes.venue_limit = 2;
    ex.accounts.staking_links.insert(
        USER,
        Link {
            tag: 2,
            peer: OWNER,
        },
    );
    ex.accounts.sub_accounts.children.insert(
        USER,
        vec![ExistingSubAccount {
            address: OWNER,
            label: "bar".into(),
        }],
    );
    ex.context.cancel_volumes.spot.insert(
        OWNER,
        Volume {
            scaled: 2_000_000_000,
            raw: u64::MAX,
        },
    );
    ex.context
        .cancel_volumes
        .spot
        .insert(USER, Volume { scaled: 1, raw: 0 });
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x118)));
    ex.accounts.staking_links.get_mut(&USER).unwrap().tag = 0;
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x119)));
    ex.context.cancel_volumes.spot.remove(&USER);
    ex.context.stake_counts.insert(USER, [u64::MAX, 0, 0, 0]);
    assert_eq!(ex.call(USER, &r), Err(Rejected(0xc5)));
    ex.context.stake_counts.insert(USER, [1, 1, 1, 0]);
    ex.accounts.staking.user_balances.insert(USER, 450_000);
    ex.accounts.staking.pending_withdrawals.insert(USER, 1);
    assert_eq!(ex.call(USER, &r), Err(Rejected(0x11a)));
    ex.accounts.staking.pending_withdrawals.clear();
    assert_eq!(ex.call(USER, &r), Err(MissingTime));
    assert!(!ex.accounts.outcomes.venues.contains_key(&USER));
    ex.context.now = Moment::new(719_163, 0, 0);
    assert_eq!(ex.call(USER, &r), Ok(Success));
    let venue = &ex.accounts.outcomes.venues[&USER];
    assert!(venue.active && venue.sub_deployers.is_empty());
    assert_eq!(venue.name, b"az");
    assert_eq!(venue.activated, ex.context.now);
    assert!(!ex.accounts.outcomes.venues.contains_key(&ALIAS));
    assert_eq!(ex.call(USER, &r), Err(OutcomeMessage("already activated")));
    // Arm 90 sees the new registration immediately.
    assert_eq!(ex.call(USER, &Request::new(0, b"az")), Err(Rejected(0xef)));
    let next = Request::new(9, b"az");
    assert!(matches!(
        ex.call(USER, &next),
        Ok(Forwarded(HandlerArgs::OutcomeDeploy { deployer: USER, .. }))
    ));
}

#[test]
fn venue_deactivation_is_strictly_after_183_days_and_keeps_the_registration() {
    use action_dispatch::set_referrer::Moment;
    let mut ex = Exchange::initialized();
    let r = venue_request(None);
    ex.context.transfer_classes.clear();
    ex.accounts.outcomes.deployment_enabled = false;
    assert_eq!(
        ex.call(USER, &r),
        Err(OutcomeMessage("not an outcome deployer"))
    );
    ex.accounts
        .outcomes
        .venues
        .get_mut(&OWNER)
        .unwrap()
        .activated = Moment::new(719_163, 86_399, 9);
    for (day, sec, ns) in [
        (719_345, 86_399, 99),
        (719_346, 86_398, 999_999_999),
        (719_346, 86_399, 9),
    ] {
        ex.context.now = Moment::new(day, sec, ns);
        assert_eq!(
            ex.call(OWNER, &r),
            Err(OutcomeMessage("min staking duration not met"))
        );
    }
    ex.context.now = Moment::new(719_346, 86_399, 10);
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("deployer has active outcomes"))
    );
    assert!(ex.accounts.outcomes.venues[&OWNER].active);
    ex.accounts.outcomes.outcomes.clear();
    ex.accounts.outcomes.outcomes.insert(
        0,
        Outcome {
            owner: Owner::Deployed(USER),
            ..Default::default()
        },
    );
    assert_eq!(ex.call(OWNER, &r), Ok(Success));
    let row = &ex.accounts.outcomes.venues[&OWNER];
    assert_eq!(row.name, b"xy");
    assert!(!row.active);
    assert_eq!(
        ex.call(OWNER, &r),
        Err(OutcomeMessage("not an active outcome deployer"))
    );
    assert_eq!(
        ex.call(OWNER, &Request::new(0, b"xy")),
        Err(OutcomeMessage("invalid venue"))
    );
}

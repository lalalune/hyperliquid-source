//! Compare the two normal-return projections with the detached #115 traces.
use action_dispatch::{
    action_wire::replay::{BlockClock, ExpiryUsage},
    aliases::{hash_address, AliasError, AliasRow, AliasTable},
    callers::{CallerState, Receipt, StreamAction, WrappedAction},
    selection::{ActionView, DispatchError},
};
use serde::Deserialize;
use std::{cell::RefCell, collections::BTreeMap};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-router-callers/cases.jsonl");

#[derive(Deserialize)]
struct Case {
    wrapped: bool,
    context: u8,
    expiry: Option<u64>,
    index: u64,
    count: u64,
    inner: u64,
    clock: (i32, u32, u32),
    result: u8,
    gate: u8,
    code: u16,
    sequence: Option<u64>,
    calls: u64,
    active: u8,
    initial: Option<u64>,
    alias: i8,
    n: usize,
    prefix: usize,
    expected: Trace,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Trace {
    events: Vec<String>,
    sequence: Option<u64>,
    calls: u64,
    active: u8,
    usage: Option<u64>,
    charged: bool,
}

fn state() -> CallerState {
    CallerState {
        sequence: None,
        dispatch_count: 0,
        dispatch_active: false,
        clock: BlockClock {
            date: 0xf6401a,
            seconds: 8,
            nanos: 999_999,
        },
        usage: BTreeMap::new(),
    }
}

fn run(c: &Case) -> Trace {
    let user = std::array::from_fn(|i| i as u8 + 1);
    let owner = std::array::from_fn(|i| i as u8 + 101);
    let context = (c.context == 1).then(|| std::array::from_fn(|i| i as u8));
    let mut s = CallerState {
        sequence: c.sequence,
        dispatch_count: c.calls,
        dispatch_active: c.active != 0,
        clock: BlockClock {
            date: c.clock.0,
            seconds: c.clock.1,
            nanos: c.clock.2,
        },
        ..state()
    };
    if let Some(weight) = c.initial {
        s.usage.insert(
            user,
            ExpiryUsage {
                weight,
                last_charge: None,
            },
        );
    }
    let mut bytes = [0; 240];
    bytes[..8].copy_from_slice(&(0x86 + c.index).to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&c.count.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&c.inner.to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&c.count.to_le_bytes());
    bytes[0x40..0x48].copy_from_slice(&c.count.to_le_bytes());
    if c.index == 68 {
        bytes[8] = 2;
    }
    let mut nested = [0; 240];
    nested[0] = 0x94;
    nested[0x18..0x20].copy_from_slice(&c.inner.to_le_bytes());
    let inner = ActionView::inline(&nested);
    let mut action = ActionView::inline(&bytes);
    if c.index == 52 {
        action.inner = Some(&inner);
    }
    let events = RefCell::new(Vec::new());
    let route = |s: &mut CallerState, key, a: ActionView<'_>| {
        assert_eq!(key, user);
        assert_eq!(a.bytes, bytes);
        events.borrow_mut().push(format!(
            "route {} {}",
            s.dispatch_count,
            u8::from(s.dispatch_active)
        ));
        if c.result == 15 {
            Err(DispatchError::Rejected(c.code))
        } else {
            Ok(c.result)
        }
    };
    if c.wrapped {
        let hash = hash_address(0, 0, &user);
        let rows = [
            AliasRow {
                hash,
                key: if c.alias > 0 { user } else { [0; 20] },
                target: owner,
            },
            AliasRow {
                hash: 0,
                key: [21; 20],
                target: [21; 20],
            },
        ];
        let mut controls = [0xff; 32];
        let k = (hash as usize) & 15;
        controls[k] = (hash >> 57) as u8;
        controls[k + 16] = controls[k];
        let aliases = AliasTable {
            rows: &rows[..c.alias.unsigned_abs() as usize],
            controls: &controls,
            buckets: &[0; 16],
            seeds: [0, 0],
        };
        let request = WrappedAction {
            user,
            action,
            flag: 5,
            words: [11, 22],
            context,
        };
        let settings = std::array::from_fn(|i| i as u8);
        let result = s.wrapped(
            request,
            &aliases,
            settings,
            |_, pre| {
                events.borrow_mut().push("gate".to_owned());
                assert_eq!(pre.effective, if c.alias > 0 { owner } else { user });
                assert_eq!(pre.request.user, user);
                assert_eq!(pre.request.action.bytes, bytes);
                assert_eq!(pre.request.words, [11, 22]);
                assert_eq!(pre.request.flag, 5);
                assert_eq!(pre.request.context, None);
                assert_eq!(pre.settings, settings);
                match c.gate {
                    16 => Err(DispatchError::Rejected(c.code)),
                    15 => Ok(None),
                    tag => Ok(Some(tag)),
                }
            },
            route,
        );
        events.borrow_mut().push(match result {
            Ok(tag) => format!("reply {tag} 0"),
            Err(DispatchError::Rejected(code)) => format!("reply 15 {code}"),
            Err(e) => panic!("{e:?}"),
        });
    } else {
        let mut output: Vec<_> = (0..c.prefix)
            .map(|_| Receipt {
                action,
                reply: 0xa5,
                user,
                metadata: [0xa5; 16],
                context: None,
            })
            .collect();
        let rows = (0..c.n).map(|i| StreamAction {
            action,
            expires_after: c.expiry,
            user,
            context,
            conversion: 5,
            metadata: [i as u8 + 73; 16],
        });
        s.append(rows, &mut output, route, |reply, flag| {
            assert_eq!(flag, 5);
            match reply {
                Ok(tag) => {
                    events.borrow_mut().push(format!("ok {tag}"));
                    tag
                }
                Err(DispatchError::Rejected(code)) => {
                    events.borrow_mut().push(format!("err {code}"));
                    15
                }
                Err(e) => panic!("{e:?}"),
            }
        });
        assert_eq!(output.len(), c.prefix + c.n);
        assert!(output[..c.prefix].iter().all(|r| r.reply == 0xa5));
        for (i, r) in output[c.prefix..].iter().enumerate() {
            assert_eq!(r.action.bytes, bytes);
            assert_eq!(r.user, user);
            assert_eq!(r.metadata, [i as u8 + 73; 16]);
            assert_eq!(r.context, context);
            assert_eq!(
                r.reply,
                if c.expected.events.iter().any(|e| e.starts_with("err ")) {
                    15
                } else {
                    c.result
                }
            );
        }
        events.borrow_mut().push("done".to_owned());
    }
    assert!(s.usage.keys().all(|k| *k == user));
    Trace {
        events: events.into_inner(),
        sequence: s.sequence,
        calls: s.dispatch_count,
        active: u8::from(s.dispatch_active),
        usage: s.usage.get(&user).map(|row| row.weight),
        charged: s
            .usage
            .get(&user)
            .is_some_and(|row| row.last_charge == Some(s.clock)),
    }
}

#[test]
fn caller_events_and_mutations_match_detached_machine_paths() {
    assert_eq!(CASES.lines().count(), 446);
    for (i, line) in CASES.lines().enumerate() {
        let case: Case = serde_json::from_str(line).unwrap();
        assert_eq!(run(&case), case.expected, "case {} {line}", i + 1);
    }
}

#[test]
fn only_expiry_needs_the_detached_inner_weight() {
    let mut s = state();
    let mut bytes = [0; 0x20];
    bytes[0] = 0xba;
    bytes[0x18] = 2;
    let nested = ActionView::inline(&bytes);
    let row = StreamAction {
        expires_after: Some(7_999),
        action: nested,
        user: [1; 20],
        metadata: [2; 16],
        conversion: 0,
        context: None,
    };
    let mut out = vec![];
    s.append(
        [
            row,
            StreamAction {
                expires_after: Some(8_000),
                ..row
            },
        ],
        &mut out,
        |_, _, _| Ok(()),
        |r, _| r,
    );
    assert_eq!(out[0].reply, Err(DispatchError::MissingInner));
    assert_eq!(out[1].reply, Ok(()));
    assert!(s.usage.is_empty());
    let order = ActionView::inline(&[0x94, 0, 0, 0, 0, 0, 0, 0]);
    let mut a = nested;
    a.inner = Some(&order);
    s.append(
        [StreamAction { action: a, ..row }],
        &mut out,
        |_, _, _| unreachable!(),
        |r, _| r,
    );
    assert_eq!(out[2].reply, Err(DispatchError::InvalidRows));
    assert!(s.usage.is_empty());
}

#[test]
fn invalid_alias_table_stops_before_the_context_short_return() {
    let mut s = state();
    let request = WrappedAction {
        user: [1; 20],
        action: ActionView::inline(&[]),
        flag: 0,
        words: [0, 0],
        context: Some([4; 32]),
    };
    let rows = [AliasRow {
        hash: 0,
        key: [0; 20],
        target: [0; 20],
    }; 2];
    let aliases = AliasTable {
        rows: &rows,
        controls: &[],
        buckets: &[],
        seeds: [0, 0],
    };
    let result: Result<(), _> = s.wrapped(
        request,
        &aliases,
        [0; 64],
        |_, _| unreachable!(),
        |_, _, _| unreachable!(),
    );
    assert_eq!(result, Err(DispatchError::Alias(AliasError::InvalidLayout)));
    assert_eq!(s.dispatch_count, 0);
}

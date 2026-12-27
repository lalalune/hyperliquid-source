// Synthetic callbacks for the static trace contract, compiled only under --test.
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static DROPS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

fn release(value: &mut Owned) {
    DROPS.with(|log| log.borrow_mut().push(value.0));
}

fn event(item: String) {
    EVENTS.with(|log| log.borrow_mut().push(item));
}

fn events() -> String {
    let rows = EVENTS.take();
    if rows.is_empty() {
        "-".into()
    } else {
        rows.join(",")
    }
}

fn weight(action: &Action) -> u64 {
    event("weight".into());
    action.rest[2]
}

fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply {
    assert_eq!(user.0, USER);
    event(format!("router.{}.{}", ex.dispatches, u8::from(ex.active)));
    if action.rest[3] != 0 {
        ex.dispatches = 17;
    }
    match action.rest[1] {
        14 => Ok(Success::A14),
        15 => Err(ActionError::Expired),
        100 => panic!("router"),
        101 | 103 => Ok(Success::A4(Some(ActionError::Payload(Owned(701))))),
        102 | 104 => Err(ActionError::Payload(Owned(702))),
        _ => unreachable!(),
    }
}

fn record(rec: &mut [u8; 0xb70], user: &User, n: u64, hash: &[u8; 32], action: &Action) {
    assert_eq!(user.0, USER);
    assert_eq!(hash, &[action.rest[0] as u8; 32]);
    rec[0] += 1;
    event(format!("record.{n}.{}", hash[0]));
    if matches!(action.rest[1], 101 | 102) {
        panic!("record");
    }
}

fn success_reply(result: Reply, flag: u8) -> Converted {
    if matches!(result, Ok(Success::A4(_))) {
        panic!("success callback");
    }
    assert!(matches!(result, Ok(Success::A14)));
    event(format!("ok.{flag}"));
    Converted::Unit
}

fn error_text(error: &ActionError, flag: u8) -> String {
    if matches!(error, ActionError::Payload(_)) {
        panic!("description callback");
    }
    assert!(matches!(error, ActionError::Expired));
    event(format!("error.{flag}"));
    "expired".into()
}

const USER: [u8; 20] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];

fn empty() -> Exchange {
    Exchange {
        sequence: None,
        _a: [0; 0x40],
        dispatches: 0,
        _b: [0; 8],
        clock: Clock::default(),
        _c: [0; 12],
        active: false,
        _d: [0; 0x7c0 - 0x79],
        recorder: [0; 0xb70],
        _d2: [0; 0x968 - 0x7c0],
        usage: IndexMap::default(),
    }
}

fn request(id: u64, mode: u64) -> Row {
    let mut rest = [0; 25];
    rest[0] = id;
    rest[1] = mode;
    Row {
        action: Action {
            kind: 0x86,
            owned: ActionPayload::List(vec![Owned(id)]),
            rest,
        },
        deadline: None,
        user: User(USER),
        meta: Meta(id - 1, u64::MAX - (id - 1)),
        flag: 0,
        context: Context {
            tag: 0,
            payload: [id as u8; 32],
        },
    }
}

fn prefix() -> Receipt {
    let row = request(99, 14);
    Receipt {
        handled: Handled {
            action: row.action,
            reply: Converted::Unit,
            user: row.user,
        },
        meta: row.meta,
        context: row.context,
    }
}

#[test]
fn interpreted_recording_traces() {
    let mut count = 0;
    for line in include_str!("traces.tsv").lines() {
        let parts: Vec<_> = line.split('\t').collect();
        assert_eq!(parts.len(), 21);
        let number = |i: usize| parts[i].parse::<u64>().unwrap();
        let optional = |i: usize| (parts[i] != "-").then(|| number(i));
        let n = number(0) as usize;
        let prior = number(1) as usize;
        let mut ex = empty();
        ex.clock = Clock {
            date: number(2) as i32,
            seconds: number(3) as u32,
            nanos: number(4) as u32,
        };
        ex.sequence = optional(9);
        ex.dispatches = number(10);
        ex.active = number(11) != 0;
        let key = UsageKey(USER);
        if let Some(old) = optional(12) {
            ex.usage.entry(key).or_default().weight = old;
        }
        let rows = (1..=n)
            .map(|i| {
                let mut row = request(i as u64, number(8));
                row.deadline = optional(5);
                row.context.tag = number(6) as u8;
                row.flag = number(7) as u8;
                row.action.rest[2] = number(13);
                row.action.rest[3] = number(14);
                row
            })
            .collect();
        let mut out: Vec<_> = (0..prior).map(|_| prefix()).collect();
        ex.append(rows, &mut out);
        assert_eq!(ex.sequence, optional(15), "{line}");
        assert_eq!(ex.dispatches, number(16), "{line}");
        assert_eq!(u64::from(ex.active), number(17), "{line}");
        assert_eq!(ex.usage.len(), usize::from(optional(18).is_some()));
        assert_eq!(ex.usage.get(&key).map(|v| v.weight), optional(18), "{line}");
        let stamped = ex.usage.get(&key).is_some_and(|v| {
            let c = v.charged;
            (c.date, c.seconds, c.nanos) == (ex.clock.date, ex.clock.seconds, ex.clock.nanos)
        });
        assert_eq!(u64::from(stamped), number(19), "{line}");
        assert_eq!(events(), parts[20], "{line}");
        assert_eq!(
            ex.recorder[0] as usize,
            parts[20].matches("record.").count()
        );
        assert_eq!(out.len(), n + prior);
        assert!(out[..prior].iter().all(|v| v.handled.action.rest[0] == 99));
        for (i, receipt) in out[prior..].iter().enumerate() {
            let id = 1 + i as u64;
            assert_eq!(
                (receipt.meta.0, receipt.meta.1),
                (id - 1, u64::MAX - (id - 1))
            );
            assert_eq!(receipt.context.tag, number(6) as u8);
            assert_eq!(receipt.context.payload, [id as u8; 32]);
            assert_eq!(receipt.handled.user.0, USER);
            assert_eq!(receipt.handled.action.rest[0], id);
            if parts[20].contains("error.") {
                assert!(matches!(&receipt.handled.reply, Converted::Failed(e) if e=="expired"));
            } else {
                assert!(matches!(receipt.handled.reply, Converted::Unit));
            }
        }
        count += 1;
    }
    assert_eq!(count, 109);
}

#[test]
fn unwind_boundaries_preserve_prefix_and_release_owned_payloads() {
    for mode in 100..=104 {
        let mut ex = empty();
        let mut out = vec![prefix()];
        let rows = vec![request(1, 14), request(2, mode), request(3, 14)];
        let _ = DROPS.take();
        let panic = catch_unwind(AssertUnwindSafe(|| ex.append(rows, &mut out))).unwrap_err();
        let point = match mode {
            100 => "router",
            101 | 102 => "record",
            103 => "success callback",
            _ => "description callback",
        };
        assert_eq!(panic.downcast_ref::<&str>(), Some(&point));
        assert_eq!(ex.sequence, Some(1));
        assert_eq!(ex.dispatches, 2);
        assert_eq!(ex.active, mode == 100);
        assert_eq!(ex.recorder[0], if mode == 100 { 1 } else { 2 });
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].handled.action.rest[0], 99);
        assert_eq!(out[1].handled.action.rest[0], 1);
        let expected = match mode {
            100 => vec![2, 3],
            101 | 103 => vec![701, 2, 3],
            _ => vec![702, 2, 3],
        };
        assert_eq!(DROPS.take(), expected);
        drop(out);
        assert_eq!(DROPS.take(), vec![99, 1]);
        events();
    }
}

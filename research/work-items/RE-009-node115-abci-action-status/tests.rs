//! Synthetic boundaries only. These tests never load or run the captured node.
use super::*;
use std::cell::RefCell;

const KEY: UsageKey = UsageKey([17; 20]);
const OWNER: UsageKey = UsageKey([18; 20]);
const DESCRIPTOR: UsageKey = UsageKey([19; 20]);

#[derive(Default)]
struct Trace {
    calls: Vec<&'static str>,
    reject_nonce: bool,
    fail_dispatch: bool,
    fail_message: bool,
    result: Option<(bool, usize)>,
    releases: Vec<u64>,
    weight: u64,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::new(Trace::default());
}

fn edit<T>(f: impl FnOnce(&mut Trace) -> T) -> T {
    TRACE.with(|t| f(&mut t.borrow_mut()))
}

pub(super) fn release(value: &mut Owned) {
    edit(|t| t.releases.push(value.0))
}

pub(super) fn debug_error(_: &ActionError, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("synthetic error")
}

pub(super) fn candidate(state: &[u64; (0x1078 - 0xd88) / 8]) -> Option<&Row> {
    edit(|t| t.calls.push("fallback"));
    static MATCH: Row = Row {
        key: KEY.0,
        owner: OWNER.0,
    };
    static MISS: Row = Row {
        key: DESCRIPTOR.0,
        owner: OWNER.0,
    };
    match state[0] {
        1 => Some(&MATCH),
        2 => Some(&MISS),
        _ => None,
    }
}

pub(super) fn lookup(_: &mut [u64; (0x4278 - 0x3af0) / 8], owner: &UsageKey) -> *mut u8 {
    assert!(owner == &OWNER);
    edit(|t| t.calls.push("lookup"));
    std::ptr::null_mut()
}

pub(super) fn check_nonce(
    _: *mut u8,
    clock: Clock,
    user: &UsageKey,
    nonce: u64,
    pending: Option<&u64>,
) -> Prior {
    assert!(user == &KEY && pending.is_none());
    assert_eq!((clock.millis(), nonce), (1000, 37));
    edit(|t| {
        t.calls.push("nonce");
        if t.reject_nonce {
            Err(ActionError::Payload(Owned(7)))
        } else {
            Ok(())
        }
    })
}

pub(super) fn weight(_: &Action) -> u64 {
    edit(|t| {
        t.calls.push("weight");
        t.weight
    })
}

pub(super) fn wrapped(
    _: *mut u8,
    user: &UsageKey,
    _: &Action,
    flag: bool,
    deadline: Option<u64>,
    context: Option<UsageKey>,
) -> Reply {
    assert!(user == &KEY && context == Some(DESCRIPTOR) && flag);
    assert!(deadline.is_none_or(|d| d >= 1000));
    edit(|t| {
        t.calls.push("wrapped");
        if t.fail_dispatch {
            Err(ActionError::Payload(Owned(8)))
        } else {
            Ok(Success::A1(Owned(9)))
        }
    })
}

pub(super) fn message(_: &Envelope) -> Result<Vec<u8>, ActionError> {
    edit(|t| {
        t.calls.push("message");
        if t.fail_message {
            Err(ActionError::Payload(Owned(10)))
        } else {
            Ok(vec![0; 123])
        }
    })
}

struct Audit;
impl Observer for Audit {
    fn other(&self) {
        unreachable!()
    }
    fn record_status(&self, inline: UsageKey, failed: bool, bytes: usize) {
        assert!(inline == KEY);
        edit(|t| {
            t.calls.push("observer");
            t.result = Some((failed, bytes));
        });
    }
}

fn fixture<const P: usize>() -> Exchange<P> {
    edit(|t| {
        *t = Trace {
            weight: 11,
            ..Trace::default()
        }
    });
    Exchange {
        head: [0; 0x60 / 8],
        clock: Clock {
            seconds: 1,
            nanos: 999_999,
            ..Clock::default()
        },
        pad: [0; P],
        usage: UsageMap::default(),
        gap0: [0; 0xb40 - 0x968 - 72],
        attempts: 0,
        successes: 0,
        gap1: [0; 0xd88 - 0xb50],
        fallback: [0; (0x1078 - 0xd88) / 8],
        allowed: BTreeSet::new(),
        gap2: [0; 0x3af0 - 0x1078 - 24],
        tracker: [0; (0x4278 - 0x3af0) / 8],
        observer: Some(Box::new(Audit)),
    }
}

fn env(deadline: Option<u64>) -> Envelope {
    Envelope {
        deadline,
        action: Action(std::cell::UnsafeCell::new([0; 30])),
        opaque: [0; 9],
        nonce: 37,
        who: None,
        flag: true,
    }
}

fn signed() -> Check {
    Ok(Signed {
        flag: 0,
        inline: KEY,
        other: UsageKey([21; 20]),
        owner: OWNER,
    })
}

fn exercise<const P: usize, const FAST: bool>(x: &mut Exchange<P>, d: Option<u64>) -> Reply {
    Engine(x).execute::<FAST>(&env(d), signed(), DESCRIPTOR)
}

fn failures<const P: usize, const FAST: bool>() {
    let mut x = fixture::<P>();
    let bad = Err(ActionError::Payload(Owned(5)));
    let reply = Engine(&mut x).execute::<FAST>(&env(None), bad, DESCRIPTOR);
    assert!(matches!(reply, Err(ActionError::Payload(Owned(5)))));
    drop(reply);
    edit(|t| {
        assert!(t.calls.is_empty());
        assert_eq!(t.releases, [5]);
    });

    x.allowed.insert(KEY.0);
    for tag in [0, 2] {
        x.fallback[0] = tag;
        assert!(matches!(
            exercise::<P, FAST>(&mut x, None),
            Err(ActionError::Unknown)
        ));
    }
    assert!(x.usage.is_empty() && x.attempts == 0 && x.successes == 0);
    x.fallback[0] = 1;
    edit(|t| t.reject_nonce = true);
    assert!(matches!(
        exercise::<P, FAST>(&mut x, Some(0)),
        Err(ActionError::Payload(Owned(7)))
    ));
    assert!(x.usage.is_empty() && x.attempts == 1 && x.successes == 0);
    edit(|t| {
        assert_eq!(
            t.calls,
            ["fallback", "fallback", "fallback", "lookup", "nonce"]
        );
        assert_eq!(t.releases, [5, 7]);
    });
}

fn allow_and_charge<const P: usize, const FAST: bool>() {
    let mut x = fixture::<P>();
    x.allowed.insert(DESCRIPTOR.0);
    assert!(exercise::<P, FAST>(&mut x, Some(1000)).is_ok());
    assert_eq!(x.usage[&KEY].weight, 11);
    assert_eq!(x.usage[&KEY].charged.nanos, 999_999);
    edit(|t| {
        assert_eq!(
            t.calls,
            ["lookup", "nonce", "weight", "wrapped", "message", "observer"]
        );
        assert_eq!(t.result, Some((false, 123)));
        assert_eq!(t.releases, [9]);
        t.calls.clear();
        t.fail_dispatch = true;
    });
    x.allowed.clear();
    assert!(matches!(
        exercise::<P, FAST>(&mut x, None),
        Err(ActionError::Payload(Owned(8)))
    ));
    assert_eq!(x.usage[&KEY].weight, 22);
    edit(|t| {
        assert_eq!(t.result, Some((true, 123)));
        assert_eq!(t.releases, [9, 8]);
        assert_eq!(
            t.calls,
            ["lookup", "nonce", "weight", "wrapped", "message", "observer"]
        );
        t.calls.clear();
        t.fail_dispatch = false;
        t.fail_message = true;
    });

    // With multiple keys, the hashed path should still bypass the fallback.
    x.usage.insert(OWNER, Usage::default());
    x.usage.get_mut(&KEY).unwrap().weight = u64::MAX - 5;
    x.observer = None;
    assert!(exercise::<P, FAST>(&mut x, None).is_ok());
    assert_eq!(x.usage[&KEY].weight, u64::MAX);
    assert_eq!(x.usage[&OWNER].weight, 0);
    assert_eq!((x.attempts, x.successes), (3, 3));
    edit(|t| assert_eq!(t.calls, ["lookup", "nonce", "weight", "wrapped"]));
}

fn expiry<const P: usize, const FAST: bool>() {
    let mut x = fixture::<P>();
    x.fallback[0] = 1;
    x.attempts = u64::MAX;
    x.successes = u64::MAX - 1;
    for (weight, expected) in [(11, 55), (u64::MAX / 5 + 1, u64::MAX)] {
        edit(|t| t.weight = weight);
        assert!(matches!(
            exercise::<P, FAST>(&mut x, Some(999)),
            Err(ActionError::Expired)
        ));
        assert_eq!(x.usage[&KEY].weight, expected);
        assert_eq!(x.usage[&KEY].charged.millis(), 1000);
        assert_eq!((x.attempts, x.successes), (u64::MAX, u64::MAX));
    }
    edit(|t| {
        assert_eq!(
            t.calls,
            ["fallback", "lookup", "nonce", "weight", "lookup", "nonce", "weight"]
        )
    });
}

fn unwind<const P: usize, const FAST: bool>() {
    let mut x = fixture::<P>();
    x.allowed.insert(DESCRIPTOR.0);
    edit(|t| t.fail_message = true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exercise::<P, FAST>(&mut x, None)
    }));
    assert!(result.is_err());
    edit(|t| {
        assert_eq!(t.calls, ["lookup", "nonce", "weight", "wrapped", "message"]);
        assert_eq!(t.releases, [10, 9]);
    });
}

#[test]
fn errors_short_circuit_all_three_layouts() {
    failures::<COMPACT, false>();
    failures::<COMPACT, true>();
    failures::<EXPANDED, true>();
}

#[test]
fn descriptor_singleton_and_many() {
    allow_and_charge::<COMPACT, false>();
    allow_and_charge::<COMPACT, true>();
    allow_and_charge::<EXPANDED, true>();
}

#[test]
fn strict_expiry_and_unsigned_saturation() {
    expiry::<COMPACT, false>();
    expiry::<COMPACT, true>();
    expiry::<EXPANDED, true>();
}

#[test]
fn encoding_failure_drops_error_then_reply() {
    unwind::<COMPACT, false>();
    unwind::<COMPACT, true>();
    unwind::<EXPANDED, true>();
}

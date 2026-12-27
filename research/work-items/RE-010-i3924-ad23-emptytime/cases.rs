// All inputs exist only in this test. None is an action encoding.
use super::*;
use chrono::{DateTime, TimeDelta};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
};

const ORIGINAL: User = [0x11; 20];
const SELECTED: User = [0x22; 20];
const FIRST: u64 = 0xa5a5;
const SEQUENCE: u64 = 0xbeef;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Trace {
    Select(u64, bool),
    Boundary(Event),
}
thread_local! {
    static TRACE: RefCell<Vec<Trace>>=const { RefCell::new(Vec::new()) };
}
fn record(mark: Trace) {
    TRACE.with_borrow_mut(|events| events.push(mark));
}
fn traces() -> Vec<Trace> {
    TRACE.take()
}
fn observe(e: Event) {
    record(Trace::Boundary(e));
}
fn choose(a: &Action, settings: &mut Settings) -> Option<f64> {
    record(Trace::Select(
        settings.default.to_bits(),
        settings.floor == 1,
    ));
    // Only the private copy may be observed by the helper.
    settings.default = 20.;
    settings.floor ^= 1;
    (a.token[1] != 0).then_some(f64::from_bits(a.token[0]))
}
fn action(v: Option<f64>) -> Action {
    let mut token = [0; 28];
    token[0] = v.unwrap_or(0.).to_bits();
    token[1] = u64::from(v.is_some());
    Action {
        select: choose,
        observe,
        token,
    }
}
fn time(ms: i64) -> Clock {
    DateTime::from_timestamp_millis(ms).unwrap().naive_utc()
}
fn exchange(now: Clock) -> Exchange {
    Exchange {
        sequence: Some(SEQUENCE),
        one: [0; 24],
        first: FIRST,
        two: [0; 48],
        now,
    }
}
fn request<'a>(exchange: &'a Exchange, action: &'a Action) -> Request<'a> {
    Request {
        settings: Settings {
            cap: 0,
            unused: [0; 3],
            min: 0.,
            default: 0.75,
            max: 1.,
            floor: 0,
        },
        user: ORIGINAL,
        effective: SELECTED,
        action,
        exchange,
        flag: true,
        deadline: None,
        context: None,
    }
}
fn checks() -> Checks {
    Checks {
        pending: L1Map::new(),
        counts: L1Map::new(),
        history: L1Map::new(),
        total: 0,
        other: 0x12345678,
        scale: 1.,
    }
}
fn queued(result: Early, ms: Clock, seq: u64) {
    let Ok(Some(Success::Queued(meta, due))) = result else {
        panic!("missing queued reply")
    };
    assert_eq!((meta, due), ([FIRST, seq], ms));
}
fn row(s: &Checks, clock: Clock) -> &Row {
    s.pending.get(&clock).unwrap().last().unwrap()
}
#[test]
fn context_exits_before_history_or_selector() {
    let (e, a, mut s) = (exchange(time(20)), action(Some(1.)), checks());
    let mut r = request(&e, &a);
    r.context = Some([1; 32]);
    traces();
    assert!(matches!(preflight(&mut s, &mut r), Ok(None)));
    assert!(traces().is_empty());
    assert!(s.history.is_empty() && s.counts.is_empty() && s.pending.is_empty());
    assert_eq!(s.total, 0);
}
#[test]
fn classify_extremes_by_sign_and_exponent() {
    // Sign / exponent / significand transitions, with both zeros preserved.
    for sign in [0, 1_u64 << 63] {
        for exp in 0_u64..=0x7ff {
            for mantissa in [0, 1, 1 << 51, (1 << 52) - 1] {
                let x = f64::from_bits(sign | (exp << 52) | mantissa);
                let expected = if x == 0. || (x.is_finite() && x > 0.) {
                    x
                } else {
                    0.
                };
                assert_eq!(nonnegative(x).to_bits(), expected.to_bits());
            }
        }
    }
}
#[test]
fn skipped_delay_overwrites_only_the_effective_clock() {
    let mut s = checks();
    for (i, v) in [
        0.,
        -0.,
        -1.,
        -f64::from_bits(1),
        f64::NEG_INFINITY,
        f64::INFINITY,
        f64::from_bits(0x7ff0000000000001),
        -f64::NAN,
    ]
    .into_iter()
    .enumerate()
    {
        let (e, a) = (exchange(time(i as i64)), action(Some(v)));
        let mut r = request(&e, &a);
        traces();
        assert!(matches!(preflight(&mut s, &mut r), Ok(None)));
        assert_eq!(traces(), [Trace::Select(0.75_f64.to_bits(), false)]);
        assert_eq!(s.history.get(&SELECTED), Some(&e.now));
        assert_eq!(s.history.len(), 1);
        assert!(s.counts.is_empty() && s.pending.is_empty());
        assert_eq!(s.total, 0);
    }
}
#[test]
fn fallback_is_dropped_once_and_bypasses_floor() {
    let (e, a, mut s) = (exchange(time(0)), action(None), checks());
    let mut r = request(&e, &a);
    r.settings.floor = 1;
    s.scale = 2.;
    traces();
    queued(preflight(&mut s, &mut r), time(800), SEQUENCE);
    assert_eq!(
        traces(),
        [
            Trace::Select(0.75_f64.to_bits(), true),
            Trace::Boundary(Event::Discard),
            Trace::Boundary(Event::Clone)
        ]
    );
    assert_eq!(s.history.get(&SELECTED), Some(&e.now));
    assert_eq!(s.counts.get(&ORIGINAL), Some(&1));
    assert_eq!(s.counts.get(&SELECTED), None);
    assert_eq!((s.total, s.other), (1, 0x12345678));
    assert_eq!((r.settings.default, r.settings.floor), (0.75, 1));
    let w = row(&s, time(800));
    assert_eq!(
        (w.user, w.meta, w.flag, w.context, w.deadline),
        (ORIGINAL, [FIRST, SEQUENCE], true, None, None)
    );
    assert_eq!(w.action.token, a.token);
    drop(s);
    assert_eq!(traces(), [Trace::Boundary(Event::Release)]);
}
#[test]
fn floor_precedes_scale_and_uses_the_second_operand_on_nan() {
    for (v, scale, floor, default, ms) in [
        (0.25, 2., true, 0.75, Some(1500)),
        (0.25, 2., false, 0.75, Some(500)),
        (1., 2., true, 0.75, Some(2000)),
        (0.75, 2., true, 0.75, Some(1500)),
        (f64::NAN, 2., true, 0.75, Some(1500)),
        (0.75, 2., true, f64::NAN, None),
        (-0.25, -2., false, 0.75, Some(500)),
        (1., f64::NAN, false, 0.75, None),
        (f64::from_bits(1), 1., false, 0.75, Some(0)),
        (1., 0., false, 0.75, None),
    ] {
        let (e, a, mut s) = (exchange(time(0)), action(Some(v)), checks());
        s.scale = scale;
        let mut r = request(&e, &a);
        r.settings.floor = u8::from(floor);
        r.settings.default = default;
        let out = preflight(&mut s, &mut r);
        if let Some(d) = ms {
            queued(out, time(d), SEQUENCE)
        } else {
            assert!(matches!(out, Ok(None)));
            assert!(s.counts.is_empty())
        }
    }
}
#[test]
fn strict_expiration_creates_the_count_but_skips_queue_and_clone() {
    let (e, a, mut s) = (exchange(time(1000)), action(Some(0.400_999)), checks());
    let mut r = request(&e, &a);
    r.deadline = Some(1399);
    traces();
    assert!(matches!(preflight(&mut s, &mut r), Err(Error::Expired)));
    assert_eq!(traces(), [Trace::Select(0.75_f64.to_bits(), false)]);
    assert_eq!(s.history.get(&SELECTED), Some(&time(1000)));
    assert_eq!(s.counts.get(&ORIGINAL), Some(&0));
    assert!(s.pending.is_empty());
    assert_eq!(s.total, 0);
    r.deadline = Some(1400);
    let due = time(1400) + TimeDelta::microseconds(999);
    queued(preflight(&mut s, &mut r), due, SEQUENCE);
    assert_eq!(row(&s, due).deadline, Some(1400));
}
#[test]
fn clock_and_unsigned_deadline_boundaries() {
    for (now, v, limit, due) in [
        (time(-900), 0.25, Some(0), time(-650)),
        (Clock::MAX, 1., None, Clock::MAX),
        (
            time(0),
            1e12,
            Some(u64::MAX),
            time(0) + TimeDelta::nanoseconds(i64::MAX),
        ),
    ] {
        let (mut e, a, mut s) = (exchange(now), action(Some(v)), checks());
        e.sequence = None;
        let mut r = request(&e, &a);
        r.deadline = limit;
        queued(preflight(&mut s, &mut r), due, 0);
        assert_eq!(row(&s, due).meta, [FIRST, 0]);
    }
}
#[test]
fn repeated_bucket_preserves_order_and_saturates_independently() {
    let (e, mut a, mut s) = (exchange(time(0)), action(Some(1.)), checks());
    s.total = u64::MAX - 1;
    s.counts.insert(ORIGINAL, u64::MAX - 2);
    for id in 1..=5 {
        a.token[2] = id;
        queued(
            preflight(&mut s, &mut request(&e, &a)),
            time(1000),
            SEQUENCE,
        );
        assert_eq!(s.total, u64::MAX);
        assert_eq!(
            s.counts.get(&ORIGINAL),
            Some(&(u64::MAX - 2).saturating_add(id))
        );
    }
    assert_eq!(s.pending.len(), 1);
    let rows = s.pending.get(&time(1000)).unwrap();
    assert_eq!(
        rows.iter().map(|w| w.action.token[2]).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );
}
#[test]
fn ring_hit_at_64_then_promotion_on_miss() {
    let (mut e, a, mut s) = (exchange(time(0)), action(Some(1.)), checks());
    let mut q = VecDeque::with_capacity(64);
    for i in 0..64 {
        q.push_back((time(i * 1000), Vec::new()))
    }
    q.pop_front();
    q.push_back((time(64_000), Vec::new()));
    assert!(!q.as_slices().1.is_empty());
    s.pending = L1Map::Small(q);
    queued(
        preflight(&mut s, &mut request(&e, &a)),
        time(1000),
        SEQUENCE,
    );
    assert!(!s.pending.is_large());
    e.now = time(64_000);
    queued(
        preflight(&mut s, &mut request(&e, &a)),
        time(65_000),
        SEQUENCE,
    );
    assert!(s.pending.is_large());
    assert_eq!(s.pending.len(), 65);
    assert_eq!(s.pending.get(&time(1000)).unwrap().len(), 1);
}
#[test]
fn tree_demotes_only_below_32() {
    for n in [31_i64, 32] {
        let (e, a, mut s) = (exchange(time(0)), action(Some(1.)), checks());
        let entries: BTreeMap<_, _> = (1..=n).map(|i| (time(i * 1000), Vec::new())).collect();
        s.pending = L1Map::Large(entries);
        queued(
            preflight(&mut s, &mut request(&e, &a)),
            time(1000),
            SEQUENCE,
        );
        assert_eq!(s.pending.is_large(), n >= 32);
        assert_eq!(s.pending.len(), n as usize);
    }
}
#[test]
fn clone_failure_keeps_two_vacant_entries_without_charging() {
    let (e, mut a, mut s) = (exchange(time(0)), action(Some(1.)), checks());
    a.observe = |event| {
        if event == Event::Clone {
            panic!("synthetic clone boundary")
        }
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        preflight(&mut s, &mut request(&e, &a))
    }));
    assert!(result.is_err());
    assert_eq!(s.history.get(&SELECTED), Some(&time(0)));
    assert_eq!(s.counts.get(&ORIGINAL), Some(&0));
    assert_eq!(s.pending.get(&time(1000)).unwrap().len(), 0);
    assert_eq!(s.total, 0);
}

#[test]
fn floor_tests_for_one_byte_of_value_one() {
    for flag in [0, 1, 2, 128, 255] {
        let (e, a, mut s) = (exchange(time(0)), action(Some(0.25)), checks());
        let mut r = request(&e, &a);
        r.settings.floor = flag;
        let due = if flag == 1 { time(750) } else { time(250) };
        queued(preflight(&mut s, &mut r), due, SEQUENCE);
    }
}
